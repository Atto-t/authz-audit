"""
Two-Stage Authorization Audit Pipeline (v0.1.0)
"""

from __future__ import annotations

import json
import logging
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

from authz_audit.ast_extractor import ResourceComparisonBundle, prioritize_helpers
from authz_audit.llm_backends import BaseLLMBackend, get_prompts

logger = logging.getLogger("authz_audit.pipeline")


@dataclass
class AuditConfig:
    stage1_prob_threshold: float = 0.45
    stage2_max_candidates: int = 120
    max_per_repo: int = 18
    max_per_file: int = 2
    max_lines_per_fn: int = 85
    lang: str = "en"


def get_exact_code_snippet(
    repo_root: Path,
    endpoints: List[Dict[str, Any]],
    max_lines_per_fn: int = 85,
) -> str:
    """Slice exact source lines for each endpoint and attach prioritized DI/auth helpers."""
    file_cache: Dict[str, List[str]] = {}
    snippets: List[str] = []
    headers_added = set()
    seen_ranges = set()
    helper_pool: Dict[str, str] = {}

    for ep in endpoints:
        rel_path = ep["file_path"]
        if rel_path not in file_cache:
            full_path = repo_root / rel_path
            file_cache[rel_path] = (
                full_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if full_path.exists()
                else []
            )
        lines = file_cache[rel_path]
        if not lines:
            continue

        if rel_path not in headers_added:
            headers_added.add(rel_path)
            header = "\n".join(f"{i + 1:4d}: {l}" for i, l in enumerate(lines[:38]))
            snippets.append(f"#### File Header (`{rel_path}`)\n```python\n{header}\n```")

        s = max(1, int(ep["start_line"]) - 2)
        e = min(len(lines), min(int(ep["end_line"]) + 2, s + max_lines_per_fn))
        if (rel_path, s, e) in seen_ranges:
            continue
        seen_ranges.add((rel_path, s, e))
        tag = "[PROTECTED ANCHOR]" if ep.get("has_explicit_auth_guard") else "[SUSPECT / TARGET]"
        cls_prefix = f"{ep['class_name']}." if ep.get("class_name") else ""
        code_block = "\n".join(f"{i:4d}: {lines[i - 1]}" for i in range(s, e + 1))
        snippets.append(
            f"#### {tag} `{cls_prefix}{ep['function_name']}` (`{rel_path}` L{s}-L{e} | `{ep['route_decorator']}`)\n"
            f"```python\n{code_block}\n```"
        )

        for hk, hv in (ep.get("called_helper_functions") or {}).items():
            if hk not in helper_pool:
                helper_pool[hk] = hv

    prioritized_pool = prioritize_helpers(helper_pool, limit=5)
    if prioritized_pool:
        h_blocks = "\n".join(f"# {k}\n{v[:450]}" for k, v in prioritized_pool.items())
        snippets.append(f"#### Related DI / Helper Definitions\n```python\n{h_blocks}\n```")

    return "\n\n".join(snippets)


def _dedup_by_resource(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return list({r["resource"]: r for r in records}.values())


def run_audit_pipeline(
    bundles: List[ResourceComparisonBundle],
    backend: BaseLLMBackend,
    config: AuditConfig,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Run Stage 1 screening and Stage 2 verification on extracted AST bundles."""
    t_start = time.time()
    s1_prompt, s2_prompt = get_prompts(config.lang)

    work_items: List[Dict[str, Any]] = []
    for b_obj in bundles:
        b = b_obj.model_dump()
        eps = b["related_endpoints"][:4]
        b_trimmed = {
            "repository_name": b["repository_name"],
            "target_resource_key": b["target_resource_key"],
            "global_auth_summary": b.get("global_auth_summary", ""),
            "suspect_functions": b.get("suspect_functions", []),
            "related_endpoints": eps,
        }
        work_items.append({
            "bundle": b,
            "eps": eps,
            "stage1_user": json.dumps(b_trimmed, ensure_ascii=False),
            "p_true": 0.0,
        })

    logger.info("=== Stage 1 Screening: %d bundles ===", len(work_items))
    raw_hits = backend.run_stage1(work_items, s1_prompt, config.stage1_prob_threshold)
    t_s1_end = time.time()

    # Fair-share cap per repository and per file
    raw_hits.sort(key=lambda x: (x["bundle"].get("local_only_suspected", False), -x["p_true"]))
    stage1_selected: List[Dict[str, Any]] = []
    repo_counts: Dict[str, int] = defaultdict(int)
    file_counts: Dict[str, int] = defaultdict(int)

    for item in raw_hits:
        repo_n = item["bundle"]["repository_name"]
        file_n = f"{repo_n}::{item['bundle']['file_path']}"
        if repo_counts[repo_n] >= config.max_per_repo or file_counts[file_n] >= config.max_per_file:
            continue
        stage1_selected.append(item)
        repo_counts[repo_n] += 1
        file_counts[file_n] += 1
        if len(stage1_selected) >= config.stage2_max_candidates:
            break

    logger.info(
        "Stage 1 complete (%.1fs) -> raw hits: %d -> Stage 2 queue: %d",
        t_s1_end - t_start, len(raw_hits), len(stage1_selected),
    )

    s2_items: List[Dict[str, Any]] = []
    for item in stage1_selected:
        b, eps = item["bundle"], item["eps"]
        code_snip = get_exact_code_snippet(Path(b["repo_root"]), eps, max_lines_per_fn=config.max_lines_per_fn)
        ep_sum = [
            {
                "func": f"{e['class_name']}.{e['function_name']}" if e.get("class_name") else e["function_name"],
                "route": e["route_decorator"],
                "file": e["file_path"],
                "start_line": e["start_line"],
                "end_line": e["end_line"],
                "lines": f"L{e['start_line']}-L{e['end_line']}",
                "has_explicit_auth_guard": e.get("has_explicit_auth_guard", False),
            }
            for e in eps
        ]
        v_user = (
            f"Repository: {b['repository_name']}\n"
            f"Resource: {b['target_resource_key']}\n"
            f"Local-Only Suspected: {b.get('local_only_suspected', False)}\n"
            f"Target Suspects: {b.get('suspect_functions', [])}\n"
            f"Global Auth Summary: {b.get('global_auth_summary', 'None')}\n\n"
            f"Actual Source Code:\n{code_snip[:11500]}"
        )
        s2_items.append({
            **item,
            "ep_sum": ep_sum,
            "code_snip": code_snip,
            "stage2_user": v_user,
        })

    logger.info("=== Stage 2 Verification: %d items ===", len(s2_items))
    s2_results = backend.run_stage2(s2_items, s2_prompt) if s2_items else []

    verified_findings: List[Dict[str, Any]] = []
    suspect_findings: List[Dict[str, Any]] = []
    safe_candidates: List[Dict[str, Any]] = []

    for item, v_verdict in s2_results:
        b = item["bundle"]
        tier = str(v_verdict.get("verdict_tier", "")).upper()
        is_tp = bool(v_verdict.get("is_true_positive", False))
        score = int(v_verdict.get("confidence_score", 0) or 0)
        if tier not in ("HIGH", "SUSPECT", "SAFE"):
            tier = "HIGH" if (is_tp and score >= 85) else ("SUSPECT" if (is_tp or score >= 65) else "SAFE")

        record = {
            "repository": b["repository_name"],
            "resource": b["target_resource_key"],
            "file_path": b["file_path"],
            "local_only_suspected": bool(b.get("local_only_suspected", False)),
            "verdict_tier": tier,
            "stage1_p_true": round(float(item["p_true"]), 4),
            "suspect_functions": b.get("suspect_functions", []),
            "verdict": v_verdict,
            "endpoints_summary": item["ep_sum"],
            "code_inspection": item["code_snip"],
        }

        if tier == "HIGH":
            verified_findings.append(record)
        elif tier == "SUSPECT":
            suspect_findings.append(record)
        else:
            safe_candidates.append(record)

    verified_findings = _dedup_by_resource(verified_findings)
    suspect_findings = _dedup_by_resource(suspect_findings)
    safe_candidates = _dedup_by_resource(safe_candidates)

    sort_key = lambda x: (
        x.get("local_only_suspected", False),
        -int(x["verdict"].get("confidence_score", 0) or 0),
        -float(x["stage1_p_true"]),
    )
    verified_findings.sort(key=sort_key)
    suspect_findings.sort(key=sort_key)

    total_sec = time.time() - t_start
    summary = {
        "total_bundles": len(work_items),
        "stage1_raw_hits": len(raw_hits),
        "stage1_selected": len(stage1_selected),
        "high_count": len(verified_findings),
        "suspect_count": len(suspect_findings),
        "safe_count": len(safe_candidates),
        "elapsed_seconds": round(total_sec, 1),
    }
    return verified_findings, suspect_findings, safe_candidates, summary