"""
authz-audit Command-Line Interface (v0.1.0)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Dict, List, Optional

from authz_audit import __version__
from authz_audit.ast_extractor import (
    ResourceComparisonBundle,
    clone_repository,
    extract_bundles_from_repo,
)
from authz_audit.llm_backends import (
    BaseLLMBackend,
    LocalTransformersBackend,
    OpenAICompatibleBackend,
)
from authz_audit.pipeline import AuditConfig, run_audit_pipeline
from authz_audit.reporter import (
    write_json_reports,
    write_markdown_report,
    write_sarif_report,
)
from authz_audit.screener import add_screener_arguments, run_screener_cli

logger = logging.getLogger("authz_audit.cli")


def _build_backend(args: argparse.Namespace) -> BaseLLMBackend:
    if args.backend == "local":
        return LocalTransformersBackend(
            model_name=args.model,
            load_in_4bit=not args.no_4bit,
        )
    return OpenAICompatibleBackend(
        model=args.model,
        api_key=args.api_key,
        base_url=args.base_url,
        max_workers=args.workers,
    )


def run_scan_cli(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    work_dir = Path(args.work_dir).resolve()
    targets: List[Dict[str, object]] = []

    if args.targets_json:
        payload = json.loads(Path(args.targets_json).read_text(encoding="utf-8"))
        for t in payload.get("targets", [])[: args.limit]:
            hr_files = t.get("ast_metrics", {}).get("high_risk_files", []) if args.high_risk_only else []
            targets.append({"kind": "url", "value": t["url"], "pinpoint": hr_files})
    elif args.url:
        targets.append({"kind": "url", "value": args.url, "pinpoint": []})
    elif args.path:
        targets.append({"kind": "local", "value": args.path, "pinpoint": []})
    else:
        logger.error("Specify a local path, --url <github-url>, or --targets-json <file>.")
        return 2

    all_bundles: List[ResourceComparisonBundle] = []
    for t in targets:
        if t["kind"] == "url":
            repo_path = clone_repository(str(t["value"]), work_dir, recent_days=args.recent_days)
        else:
            repo_path = Path(str(t["value"])).resolve()
            if not repo_path.is_dir():
                logger.error("Target directory not found: %s", repo_path)
                return 2

        bundles, stats, is_local_only = extract_bundles_from_repo(
            repo_path,
            pinpoint_files=list(t["pinpoint"]),
            recent_days=args.recent_days,
        )
        all_bundles.extend(bundles)
        local_tag = " [LOCAL-ONLY]" if is_local_only else ""
        logger.info(
            "AST Extracted %-24s%s | py:%d -> web:%d | EPs:%d | bundles:%d",
            repo_path.name, local_tag, stats["total_py"], stats["web_api_files"],
            stats["total_endpoints"], stats["final_bundles"],
        )

    if not all_bundles:
        logger.info("No candidate authorization bundles found. Exiting cleanly.")
        return 0

    if args.ast_only:
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / "ast_bundles.json"
        out_file.write_text(
            json.dumps([b.model_dump() for b in all_bundles], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"AST-only mode: saved {len(all_bundles)} bundles -> {out_file}")
        return 0

    backend = _build_backend(args)
    cfg = AuditConfig(
        stage1_prob_threshold=args.threshold,
        stage2_max_candidates=args.max_candidates,
        max_per_repo=args.max_per_repo,
        max_per_file=args.max_per_file,
        lang=args.lang,
    )
    verified, suspect, safe, summary = run_audit_pipeline(all_bundles, backend, cfg)

    out_dir = Path(args.output_dir)
    write_json_reports(out_dir, verified, suspect, safe)
    md_path = write_markdown_report(out_dir / "AUDIT_REPORT.md", verified, suspect, safe, summary)

    sarif_path = None
    if args.sarif:
        sarif_path = write_sarif_report(Path(args.sarif), verified, suspect)

    print("\n" + "=" * 76)
    print(f"authz-audit v{__version__} Summary (Elapsed: {summary['elapsed_seconds']}s)")
    print(f"  Bundles evaluated : {summary['total_bundles']}")
    print(f"  HIGH findings     : {summary['high_count']}")
    print(f"  SUSPECT findings  : {summary['suspect_count']}")
    print(f"  SAFE dismissed    : {summary['safe_count']}")
    print(f"  Markdown report   : {md_path}")
    if sarif_path:
        print(f"  SARIF report      : {sarif_path}")
    print("=" * 76)

    if args.fail_on_high and verified:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="authz-audit",
        description="Static AST + LLM security auditing tool for detecting missing authorization (BFLA / IDOR / CWE-862) in Python Web APIs.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # Subcommand 1: scan
    p_scan = sub.add_parser("scan", help="Run AST extraction and 2-stage LLM authorization audit.")
    p_scan.add_argument("path", nargs="?", default=None, help="Local repository directory to audit.")
    p_scan.add_argument("--url", default=None, help="Remote GitHub repository URL to clone and audit.")
    p_scan.add_argument("--targets-json", default=None, help="Batch screening JSON file produced by `authz-audit screen`.")
    p_scan.add_argument("--limit", type=int, default=30, help="Max repositories when using --targets-json (default: 30).")
    p_scan.add_argument("--high-risk-only", action="store_true", help="Only scan files flagged by screener.")
    p_scan.add_argument("--recent-days", type=int, default=None, help="Only audit files modified within the last N days.")
    p_scan.add_argument("--ast-only", action="store_true", help="Stop after AST extraction (no LLM calls).")

    p_scan.add_argument("--backend", choices=["openai", "local"], default="openai", help="LLM backend (default: openai).")
    p_scan.add_argument("--model", default="gpt-4o-mini", help="Model name or local HuggingFace/LoRA path (default: gpt-4o-mini).")
    p_scan.add_argument("--base-url", default=None, help="OpenAI-compatible base URL (e.g., http://localhost:11434/v1 for Ollama).")
    p_scan.add_argument("--api-key", default=None, help="API key (defaults to OPENAI_API_KEY env var).")
    p_scan.add_argument("--workers", type=int, default=4, help="Parallel API workers for openai backend (default: 4).")
    p_scan.add_argument("--no-4bit", action="store_true", help="Disable 4-bit quantization for local backend.")

    p_scan.add_argument("--threshold", type=float, default=0.45, help="Stage 1 probability threshold (default: 0.45).")
    p_scan.add_argument("--max-candidates", type=int, default=120, help="Max bundles sent to Stage 2 (default: 120).")
    p_scan.add_argument("--max-per-repo", type=int, default=18, help="Max Stage 2 bundles per repo (default: 18).")
    p_scan.add_argument("--max-per-file", type=int, default=2, help="Max Stage 2 bundles per file (default: 2).")
    p_scan.add_argument("--lang", choices=["en", "ja"], default="en", help="Report explanation language (default: en).")

    p_scan.add_argument("-o", "--output-dir", default="audit_output", help="Output directory (default: audit_output).")
    p_scan.add_argument("--sarif", default=None, help="Optional SARIF 2.1.0 output path for GitHub Code Scanning.")
    p_scan.add_argument("--work-dir", default=".authz_audit_tmp", help="Temporary directory for cloned repositories.")
    p_scan.add_argument("--fail-on-high", action="store_true", help="Exit with code 1 if any HIGH finding is detected (for CI).")
    p_scan.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging.")

    # Subcommand 2: screen
    p_screen = sub.add_parser("screen", help="Run fast AST-only authorization surface pre-screening.")
    add_screener_arguments(p_screen)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return run_scan_cli(args)
    if args.command == "screen":
        return run_screener_cli(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())