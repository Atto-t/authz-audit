"""
LLM Backends for Two-Stage Authorization Auditing (v0.1.0)

Supports:
  1. OpenAI-compatible APIs (OpenAI, Ollama, vLLM, OpenRouter, etc.)
  2. Local GPU models (Unsloth / Hugging Face Transformers + LoRA, 1-pass logit Stage 1)
"""

from __future__ import annotations

import concurrent.futures
import gc
import json
import logging
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("authz_audit.llm")


def extract_first_json(text: str) -> Optional[dict]:
    """Extract the first valid JSON object from LLM output, with regex fallback."""
    text = text.strip()
    depth, in_str, esc, start_idx = 0, False, False, -1
    for idx, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                if depth == 0:
                    start_idx = idx
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start_idx != -1:
                    try:
                        return json.loads(text[start_idx : idx + 1])
                    except Exception:
                        break

    tp_m = re.search(r'"is_true_positive"\s*:\s*(true|false)', text, re.I)
    tier_m = re.search(r'"verdict_tier"\s*:\s*"(HIGH|SUSPECT|SAFE)"', text, re.I)
    score_m = re.search(r'"confidence_score"\s*:\s*(\d+)', text)
    if tp_m or tier_m:
        proof_m = re.search(r'"missing_authorization_proof"\s*:\s*(null|"[^"]*)', text)
        remed_m = re.search(r'"implicit_protection_check"\s*:\s*"([^"]*)', text)
        return {
            "is_true_positive": (tp_m.group(1).lower() == "true") if tp_m else (tier_m.group(1).upper() != "SAFE"),
            "verdict_tier": tier_m.group(1).upper() if tier_m else ("HIGH" if (tp_m and tp_m.group(1).lower() == "true") else "SAFE"),
            "confidence_score": int(score_m.group(1)) if score_m else 75,
            "missing_authorization_proof": proof_m.group(1).strip('"') if proof_m and proof_m.group(1) != "null" else "",
            "step_by_step_dataflow_analysis": text[:450],
            "implicit_protection_check": remed_m.group(1) if remed_m else text[-250:],
        }
    return None


def get_prompts(lang: str = "en") -> Tuple[str, str]:
    """Return (stage1_system_prompt, stage2_system_prompt) in the requested language."""
    if lang.lower().startswith("ja"):
        s1 = (
            "あなたは高精度なソースコードセキュリティ監査AIです。"
            "同一ファイルのWeb APIエンドポイント群を比較し、他のエンドポイントには認証・認可ガードがあるのに特定の操作エンドポイントにだけガードが欠落しているケース（BFLA）、"
            "またはパスパラメータでリソースIDを受け取るのに所有者フィルタリング（user_id等）が欠落しているケース（IDOR）のみを true と判定してください。\n"
            "必ず以下のキー順序のJSONオブジェクトとして出力してください：\n"
            '{"is_true_positive": bool, "confidence_score": int, "missing_authorization_proof": strまたはnull}'
        )
        s2 = (
            "あなたはWebアプリケーションのセキュリティ監査官（Verifier）です。\n"
            "渡されたソースコード抜粋と「Related DI / Helper Definitions」を読み、特に `[SUSPECT / TARGET]` とマークされた関数を精査してください。\n"
            "【重要な審査ルール】\n"
            "1. 添付されたDI関数（例: `Depends(get_xxx_service)`）の内部や関数冒頭のヘルパー（例: `_require_admin(request)`）でログイン認証や権限確認が行われている場合や、`ctx: Auth` / `CurrentUser` が渡されてサービス層で権限解決を行う設計の場合は、安易に HIGH にせず SAFE または SUSPECT に分類すること。\n"
            "2. 逆に、隣の関数には認証依存があるのに、対象関数には認証依存もDI経由の認証も一切なく、そのままDB取得・更新・削除・管理操作を実行している場合は明確に HIGH とすること。\n"
            "3. 以下の3段階で `verdict_tier` を判定すること：\n"
            '   * "HIGH"   : 明確な認証欠落（未認証で機密取得・更新・削除・管理API実行が可能）または明確なIDOR（is_true_positive: true, score: 85-100）\n'
            '   * "SUSPECT": サービス層・別ファイル・親ルーター次第で脆弱になり得るため人間による目視確認が必要（is_true_positive: true, score: 65-84）\n'
            '   * "SAFE"   : コードやDI内で認証・認可済み、または公開設定・OAuth・Webhook・410 Gone・静的アセット等（is_true_positive: false, score: 0-50）\n\n'
            "余計な前置きや繰り返しは出力せず、以下の1つのJSONオブジェクトのみを日本語で簡潔に出力して即終了してください：\n"
            '{"is_true_positive": bool, "verdict_tier": "HIGH"|"SUSPECT"|"SAFE", "confidence_score": int, "missing_authorization_proof": "脆弱または要確認の関数名と根拠", "step_by_step_dataflow_analysis": "該当行番号とデータフロー・確認すべき別ファイル", "implicit_protection_check": "推奨修正パッチ案または棄却理由"}'
        )
        return s1, s2

    s1 = (
        "You are a precision static security auditor for Python Web APIs. "
        "Compare endpoints within the same module. Return is_true_positive=true ONLY when:\n"
        "1. BFLA (CWE-862): Sibling endpoints enforce authentication/authorization guards, "
        "while a state-changing or sensitive target endpoint lacks any guard.\n"
        "2. IDOR / BOLA (CWE-639): An endpoint accepts a resource ID parameter without ownership "
        "or tenant scoping (e.g., user_id / org_id filter).\n"
        "Output ONLY a single JSON object in this exact key order:\n"
        '{"is_true_positive": bool, "confidence_score": int, "missing_authorization_proof": string or null}'
    )
    s2 = (
        "You are a Web Application Security Verifier.\n"
        "Inspect the provided source code excerpts and 'Related DI / Helper Definitions', focusing on `[SUSPECT / TARGET]` functions.\n"
        "Verification Rules:\n"
        "1. If authentication or authorization is enforced inside an attached DI function (e.g., `Depends(get_xxx_service)`), "
        "an early helper call (e.g., `_require_admin(request)`), or via a principal object (`ctx: Auth` / `CurrentUser`) "
        "resolved in the service layer, classify as SAFE or SUSPECT rather than HIGH.\n"
        "2. If sibling endpoints enforce auth guards while the target endpoint performs DB reads, mutations, deletions, "
        "or admin operations with zero auth dependencies or checks, classify as HIGH.\n"
        "3. Assign `verdict_tier` using these tiers:\n"
        '   * "HIGH"   : Clear missing authorization or IDOR (is_true_positive: true, confidence_score: 85-100)\n'
        '   * "SUSPECT": Potentially vulnerable depending on middleware/parent router/service layer; needs manual review (is_true_positive: true, confidence_score: 65-84)\n'
        '   * "SAFE"   : Properly protected in code/DI, or intentionally public (login, OAuth callback, webhook, health, static asset, 410 Gone) (is_true_positive: false, confidence_score: 0-50)\n\n'
        "Output ONLY a single concise JSON object in English with no preamble:\n"
        '{"is_true_positive": bool, "verdict_tier": "HIGH"|"SUSPECT"|"SAFE", "confidence_score": int, "missing_authorization_proof": "target function and evidence", "step_by_step_dataflow_analysis": "line numbers, dataflow, and related files to check", "implicit_protection_check": "recommended fix or dismissal reason"}'
    )
    return s1, s2


class BaseLLMBackend(ABC):
    @abstractmethod
    def run_stage1(
        self,
        items: List[Dict[str, Any]],
        system_prompt: str,
        prob_threshold: float,
    ) -> List[Dict[str, Any]]:
        """Screen bundles and return items whose p_true >= prob_threshold."""

    @abstractmethod
    def run_stage2(
        self,
        items: List[Dict[str, Any]],
        system_prompt: str,
    ) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Verify Stage 1 hits and return list of (item, parsed_verdict)."""


class OpenAICompatibleBackend(BaseLLMBackend):
    """Works with OpenAI, Ollama, vLLM, LM Studio, OpenRouter, etc."""

    def __init__(
        self,
        model: str = "gpt-4o-mini",
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        max_workers: int = 4,
        timeout: float = 90.0,
    ):
        from openai import OpenAI

        resolved_base = base_url or os.environ.get("OPENAI_BASE_URL")
        resolved_key = api_key or os.environ.get("OPENAI_API_KEY")
        if not resolved_key:
            if resolved_base:
                resolved_key = "local-no-key-required"
            else:
                raise ValueError(
                    "OPENAI_API_KEY is not set. Export OPENAI_API_KEY or pass --api-key / --base-url (e.g., Ollama)."
                )

        self.model = model
        self.max_workers = max_workers
        self.client = OpenAI(api_key=resolved_key, base_url=resolved_base, timeout=timeout)

    def _chat_json(self, system_prompt: str, user_content: str, max_tokens: int) -> dict:
        for attempt in range(3):
            try:
                kwargs: Dict[str, Any] = {
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_content},
                    ],
                    "temperature": 0.0,
                    "max_tokens": max_tokens,
                }
                try:
                    resp = self.client.chat.completions.create(
                        **kwargs,
                        response_format={"type": "json_object"},
                    )
                except Exception:
                    resp = self.client.chat.completions.create(**kwargs)
                raw = (resp.choices[0].message.content or "").strip()
                return extract_first_json(raw) or {}
            except Exception as exc:
                logger.warning("API request failed (attempt %d/3): %s", attempt + 1, exc)
                time.sleep(2 ** attempt)
        return {}

    def run_stage1(
        self,
        items: List[Dict[str, Any]],
        system_prompt: str,
        prob_threshold: float,
    ) -> List[Dict[str, Any]]:
        hits: List[Dict[str, Any]] = []
        total = len(items)
        t0 = time.time()

        def _eval_one(idx_item: Tuple[int, Dict[str, Any]]) -> Tuple[int, Dict[str, Any], float]:
            idx, item = idx_item
            verdict = self._chat_json(system_prompt, item["stage1_user"], max_tokens=180)
            is_tp = bool(verdict.get("is_true_positive", False))
            conf = float(verdict.get("confidence_score", 70 if is_tp else 15))
            conf = max(0.0, min(100.0, conf))
            p_true = (conf / 100.0) if is_tp else min(conf / 100.0, 0.35)
            return idx, item, p_true

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(_eval_one, (i, it)) for i, it in enumerate(items, 1)]
            done = 0
            for fut in concurrent.futures.as_completed(futures):
                idx, item, pt = fut.result()
                done += 1
                item["p_true"] = pt
                if pt >= prob_threshold:
                    hits.append(item)
                if done % 10 == 0 or done == total:
                    logger.info(
                        "[Stage 1] %d/%d evaluated (%.1fs) -> hits: %d",
                        done, total, time.time() - t0, len(hits),
                    )
        return hits

    def run_stage2(
        self,
        items: List[Dict[str, Any]],
        system_prompt: str,
    ) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        results: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        total = len(items)

        def _verify_one(item: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            verdict = self._chat_json(system_prompt, item["stage2_user"], max_tokens=500)
            return item, verdict

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(_verify_one, it) for it in items]
            for done, fut in enumerate(concurrent.futures.as_completed(futures), 1):
                item, verdict = fut.result()
                results.append((item, verdict))
                res_key = item["bundle"]["target_resource_key"]
                tier = str(verdict.get("verdict_tier", "SAFE")).upper()
                score = verdict.get("confidence_score", 0)
                logger.info("[%3d/%3d] %-7s | %s (P1:%.2f / S2:%s)", done, total, tier, res_key, item["p_true"], score)
        return results


class LocalTransformersBackend(BaseLLMBackend):
    """Local GPU backend supporting Unsloth / Hugging Face 4-bit models and 1-pass logit Stage 1."""

    def __init__(
        self,
        model_name: str,
        max_seq_length: int = 16384,
        load_in_4bit: bool = True,
    ):
        import torch

        os.environ.setdefault("TORCHDYNAMO_DISABLE", "1")
        os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
        torch.backends.cuda.matmul.allow_tf32 = True
        torch.backends.cudnn.allow_tf32 = True

        self.torch = torch
        self.device = "cuda" if torch.cuda.is_available() else "cpu"

        try:
            from unsloth import FastLanguageModel

            logger.info("Loading model with Unsloth: %s", model_name)
            self.model, self.tokenizer = FastLanguageModel.from_pretrained(
                model_name=model_name,
                max_seq_length=max_seq_length,
                dtype=torch.bfloat16,
                load_in_4bit=load_in_4bit,
            )
            FastLanguageModel.for_inference(self.model)
        except ImportError:
            from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

            logger.info("Unsloth not installed; loading with Transformers: %s", model_name)
            quant_cfg = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_compute_dtype=torch.bfloat16) if load_in_4bit else None
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
            self.model = AutoModelForCausalLM.from_pretrained(
                model_name,
                quantization_config=quant_cfg,
                device_map="auto",
                torch_dtype=torch.bfloat16,
            )
            self.model.eval()

        self.tokenizer.padding_side = "left"
        if self.tokenizer.pad_token is None:
            self.tokenizer.pad_token = self.tokenizer.eos_token
        if hasattr(self.model, "generation_config"):
            self.model.generation_config.max_length = None

        vram_gb = (torch.cuda.get_device_properties(0).total_memory / (1024**3)) if torch.cuda.is_available() else 0.0
        is_80 = vram_gb > 70
        is_40 = (not is_80) and (vram_gb > 35)
        self.s1_token_budget = 68000 if is_80 else (34000 if is_40 else 10000)
        self.s1_max_bs = 48 if is_80 else (24 if is_40 else 4)
        self.s2_token_budget = 42000 if is_80 else (22000 if is_40 else 6000)
        self.s2_max_bs = 12 if is_80 else (6 if is_40 else 1)
        logger.info("Local GPU VRAM: %.1f GB | S1 budget=%d (BS=%d) | S2 budget=%d (BS=%d)",
                    vram_gb, self.s1_token_budget, self.s1_max_bs, self.s2_token_budget, self.s2_max_bs)

    @staticmethod
    def _pack_batches(items: list, token_budget: int, max_bs: int) -> List[list]:
        batches, cur_batch, cur_max_len = [], [], 0
        for item in items:
            tlen = item["tlen"]
            next_max = max(cur_max_len, tlen)
            if cur_batch and (len(cur_batch) >= max_bs or (len(cur_batch) + 1) * next_max > token_budget):
                batches.append(cur_batch)
                cur_batch, cur_max_len = [item], tlen
            else:
                cur_batch.append(item)
                cur_max_len = next_max
        if cur_batch:
            batches.append(cur_batch)
        return batches

    def run_stage1(
        self,
        items: List[Dict[str, Any]],
        system_prompt: str,
        prob_threshold: float,
    ) -> List[Dict[str, Any]]:
        torch = self.torch
        prefix_s1 = '{"is_true_positive": '
        true_ids = sorted({ids[0] for s in ("true", " true", "True", " True") for ids in [self.tokenizer.encode(s, add_special_tokens=False)] if len(ids) == 1})
        false_ids = sorted({ids[0] for s in ("false", " false", "False", " False") for ids in [self.tokenizer.encode(s, add_special_tokens=False)] if len(ids) == 1})
        true_ids_t = torch.tensor(true_ids, device=self.device)
        false_ids_t = torch.tensor(false_ids, device=self.device)

        work_items = []
        for item in items:
            prompt = f"<|im_start|>system\n{system_prompt}<|im_end|>\n<|im_start|>user\n{item['stage1_user']}<|im_end|>\n<|im_start|>assistant\n{prefix_s1}"
            tlen = len(self.tokenizer.encode(prompt, add_special_tokens=False))
            if tlen <= 9500:
                item["prompt"] = prompt
                item["tlen"] = tlen
                work_items.append(item)

        work_items.sort(key=lambda x: x["tlen"])
        batches = self._pack_batches(work_items, self.s1_token_budget, self.s1_max_bs)
        hits: List[Dict[str, Any]] = []
        t0 = time.time()
        done = 0

        with torch.inference_mode():
            for b_num, batch in enumerate(batches, 1):
                sub_batches = [batch]
                while sub_batches:
                    cur = sub_batches.pop(0)
                    inputs = None
                    try:
                        inputs = self.tokenizer(
                            [x["prompt"] for x in cur],
                            return_tensors="pt",
                            padding=True,
                            truncation=True,
                            max_length=9600,
                        ).to(self.device)
                        out = self.model(**inputs, use_cache=False)
                        probs = torch.softmax(out.logits[:, -1, :].float(), dim=-1)
                        p_true_all = probs[:, true_ids_t].sum(dim=-1)
                        p_false_all = probs[:, false_ids_t].sum(dim=-1)
                        rel_p_true = (p_true_all / (p_true_all + p_false_all + 1e-9)).cpu().tolist()
                        for item, pt in zip(cur, rel_p_true):
                            done += 1
                            item["p_true"] = pt
                            if pt >= prob_threshold:
                                hits.append(item)
                        logger.info("[S1 Batch %d/%d | %d/%d] BS:%d | %.1fs -> Total hits:%d",
                                    b_num, len(batches), done, len(work_items), len(cur), time.time() - t0, len(hits))
                        del inputs, out, probs
                    except torch.cuda.OutOfMemoryError:
                        if inputs is not None:
                            del inputs
                        gc.collect()
                        torch.cuda.empty_cache()
                        if len(cur) > 1:
                            mid = len(cur) // 2
                            sub_batches.insert(0, cur[mid:])
                            sub_batches.insert(0, cur[:mid])
                        else:
                            done += 1
        return hits

    def run_stage2(
        self,
        items: List[Dict[str, Any]],
        system_prompt: str,
    ) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        from transformers import StoppingCriteria, StoppingCriteriaList

        torch = self.torch
        prefix_s2 = '{"is_true_positive": '

        class _BatchJSONCloseStop(StoppingCriteria):
            def __init__(self, tokenizer, input_len: int, check_every: int = 8):
                self.tokenizer = tokenizer
                self.input_len = input_len
                self.check_every = check_every
                self.step = 0

            @staticmethod
            def _closed(text: str) -> bool:
                depth, in_str, esc, started = 0, False, False, False
                for ch in text:
                    if in_str:
                        if esc:
                            esc = False
                        elif ch == "\\":
                            esc = True
                        elif ch == '"':
                            in_str = False
                    else:
                        if ch == '"':
                            in_str = True
                        elif ch == "{":
                            depth += 1
                            started = True
                        elif ch == "}":
                            depth -= 1
                            if started and depth == 0:
                                return True
                return False

            def __call__(self, input_ids, scores, **kwargs) -> bool:
                self.step += 1
                if self.step < 24 or (self.step % self.check_every != 0):
                    return False
                for row in input_ids[:, self.input_len:]:
                    if not self._closed("{" + self.tokenizer.decode(row, skip_special_tokens=True)):
                        return False
                return True

        work_items = []
        for item in items:
            v_prompt = f"<|im_start|>system\n{system_prompt}<|im_end|>\n<|im_start|>user\n{item['stage2_user']}<|im_end|>\n<|im_start|>assistant\n{prefix_s2}"
            tlen = len(self.tokenizer.encode(v_prompt, add_special_tokens=False))
            if tlen <= 11000:
                item["v_prompt"] = v_prompt
                item["tlen"] = tlen
                work_items.append(item)

        work_items.sort(key=lambda x: x["tlen"])
        batches = self._pack_batches(work_items, self.s2_token_budget, self.s2_max_bs)
        results: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        s2_done = 0

        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

        with torch.inference_mode():
            for batch in batches:
                sub_batches = [batch]
                while sub_batches:
                    cur = sub_batches.pop(0)
                    inputs, outputs = None, None
                    try:
                        inputs = self.tokenizer(
                            [x["v_prompt"] for x in cur],
                            return_tensors="pt",
                            padding=True,
                            truncation=True,
                            max_length=11200,
                        ).to(self.device)
                        in_len = inputs.input_ids.shape[1]
                        stop = StoppingCriteriaList([_BatchJSONCloseStop(self.tokenizer, in_len, check_every=8)])
                        outputs = self.model.generate(
                            **inputs,
                            max_new_tokens=420,
                            do_sample=False,
                            use_cache=True,
                            repetition_penalty=1.06,
                            stopping_criteria=stop,
                            pad_token_id=self.tokenizer.pad_token_id,
                        )
                        for b_idx, item in enumerate(cur):
                            s2_done += 1
                            raw = prefix_s2 + self.tokenizer.decode(outputs[b_idx][in_len:], skip_special_tokens=True).strip()
                            verdict = extract_first_json(raw) or {}
                            results.append((item, verdict))
                            logger.info("[%3d/%3d] %-7s | %s (P1:%.2f / S2:%s)",
                                        s2_done, len(work_items), str(verdict.get("verdict_tier", "SAFE")).upper(),
                                        item["bundle"]["target_resource_key"], item["p_true"], verdict.get("confidence_score", 0))
                        del inputs, outputs
                        if torch.cuda.is_available():
                            torch.cuda.empty_cache()
                    except torch.cuda.OutOfMemoryError:
                        if inputs is not None:
                            del inputs
                        if outputs is not None:
                            del outputs
                        gc.collect()
                        torch.cuda.empty_cache()
                        if len(cur) > 1:
                            mid = len(cur) // 2
                            sub_batches.insert(0, cur[mid:])
                            sub_batches.insert(0, cur[:mid])
                        else:
                            s2_done += 1
        return results