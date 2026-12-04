"""
Audit Report Exporters: JSON, Markdown, and SARIF 2.1.0 (v0.1.0)
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

from authz_audit import __version__


def write_json_reports(
    output_dir: Path,
    verified: List[Dict[str, Any]],
    suspect: List[Dict[str, Any]],
    safe: List[Dict[str, Any]],
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "verified": output_dir / "verified_findings.json",
        "suspect": output_dir / "suspect_findings.json",
        "safe": output_dir / "safe_candidates.json",
    }
    paths["verified"].write_text(json.dumps(verified, indent=2, ensure_ascii=False), encoding="utf-8")
    paths["suspect"].write_text(json.dumps(suspect, indent=2, ensure_ascii=False), encoding="utf-8")
    paths["safe"].write_text(json.dumps(safe, indent=2, ensure_ascii=False), encoding="utf-8")
    return paths


def write_markdown_report(
    output_path: Path,
    verified: List[Dict[str, Any]],
    suspect: List[Dict[str, Any]],
    safe: List[Dict[str, Any]],
    summary: Dict[str, Any],
) -> Path:
    high_by_repo: Dict[str, int] = defaultdict(int)
    for r in verified:
        label = f"{r['repository']} (local-only)" if r.get("local_only_suspected") else r["repository"]
        high_by_repo[label] += 1

    md_lines = [
        f"# Authorization Security Audit Report (`authz-audit` v{__version__})\n",
        f"- **Evaluated Bundles:** {summary.get('total_bundles', 0)} (Elapsed: {summary.get('elapsed_seconds', 0)}s)",
        f"- **HIGH (Priority Findings):** {len(verified)} | Breakdown: `{dict(high_by_repo)}`",
        f"- **SUSPECT (Manual Review Required):** {len(suspect)}",
        f"- **SAFE (Dismissed):** {len(safe)}\n---\n",
    ]

    md_lines.append("## Section 1: HIGH — Priority Findings\n")
    if not verified:
        md_lines.append("_No HIGH findings detected._\n")
    for idx, f in enumerate(verified, 1):
        v = f["verdict"]
        local_badge = " `[LOCAL-ONLY / LOW PRIORITY]`" if f.get("local_only_suspected") else ""
        file_ref = f["endpoints_summary"][0]["file"] if f.get("endpoints_summary") else f.get("file_path", "")
        md_lines.append(f"### [HIGH #{idx}] `{f['resource']}`{local_badge} (`{file_ref}`)")
        md_lines.append(
            f"- **Target Functions:** `{', '.join(f['suspect_functions'])}` | "
            f"**Stage1 P(true):** `{f['stage1_p_true']}` | **Stage2 Score:** `{v.get('confidence_score')}`"
        )
        md_lines.append(f"- **Proof:** {v.get('missing_authorization_proof')}")
        md_lines.append(f"- **Dataflow:** {v.get('step_by_step_dataflow_analysis')}")
        md_lines.append(f"- **Remediation:** {v.get('implicit_protection_check')}\n")
        md_lines.append(f["code_inspection"] + "\n---\n")

    md_lines.append("\n## Section 2: SUSPECT — Manual Review Candidates (Top 30)\n")
    if not suspect:
        md_lines.append("_None_\n")
    for idx, s in enumerate(suspect[:30], 1):
        v = s["verdict"]
        local_badge = " `[LOCAL-ONLY]`" if s.get("local_only_suspected") else ""
        file_ref = s["endpoints_summary"][0]["file"] if s.get("endpoints_summary") else s.get("file_path", "")
        md_lines.append(f"### [SUSPECT #{idx}] `{s['resource']}`{local_badge} (`{file_ref}`)")
        md_lines.append(
            f"- **Target Functions:** `{', '.join(s['suspect_functions'])}` | "
            f"**Stage1 P(true):** `{s['stage1_p_true']}` | **Stage2 Score:** `{v.get('confidence_score')}`"
        )
        md_lines.append(f"- **Concern:** {v.get('missing_authorization_proof')}")
        md_lines.append(f"- **Dataflow to Verify:** {v.get('step_by_step_dataflow_analysis')}")
        md_lines.append(f"- **Notes:** {v.get('implicit_protection_check')}\n")
        md_lines.append(s["code_inspection"] + "\n---\n")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(md_lines), encoding="utf-8")
    return output_path


def write_sarif_report(
    output_path: Path,
    verified: List[Dict[str, Any]],
    suspect: List[Dict[str, Any]],
    include_suspect: bool = True,
) -> Path:
    """Export findings in SARIF 2.1.0 format for GitHub Code Scanning."""
    rules = [
        {
            "id": "AUTHZ-BFLA-HIGH",
            "name": "MissingAuthorizationHighConfidence",
            "shortDescription": {"text": "Missing authorization guard (BFLA / IDOR) detected with high confidence."},
            "fullDescription": {
                "text": "An API endpoint appears to lack authentication or authorization controls enforced by sibling routes (CWE-862 / CWE-639)."
            },
            "properties": {
                "tags": ["security", "external/cwe/cwe-862", "external/cwe/cwe-639"],
                "precision": "high",
                "security-severity": "8.0",
            },
        },
        {
            "id": "AUTHZ-BFLA-SUSPECT",
            "name": "MissingAuthorizationSuspect",
            "shortDescription": {"text": "Potential missing authorization guard requiring manual review."},
            "fullDescription": {
                "text": "An API endpoint lacks an explicit route-level guard; verify middleware, parent router, or service-layer authorization."
            },
            "properties": {
                "tags": ["security", "external/cwe/cwe-862", "external/cwe/cwe-639"],
                "precision": "medium",
                "security-severity": "5.5",
            },
        },
    ]

    results = []
    targets = [(verified, "AUTHZ-BFLA-HIGH", "error")]
    if include_suspect:
        targets.append((suspect, "AUTHZ-BFLA-SUSPECT", "warning"))

    for records, rule_id, level in targets:
        for rec in records:
            v = rec.get("verdict", {})
            suspect_eps = [
                ep for ep in rec.get("endpoints_summary", [])
                if not ep.get("has_explicit_auth_guard", False)
            ] or rec.get("endpoints_summary", [])
            primary = suspect_eps[0] if suspect_eps else {}
            uri = primary.get("file") or rec.get("file_path", "unknown.py")
            start_line = max(1, int(primary.get("start_line", 1) or 1))
            end_line = max(start_line, int(primary.get("end_line", start_line) or start_line))

            proof = v.get("missing_authorization_proof") or "Missing authorization guard detected."
            remediation = v.get("implicit_protection_check") or ""
            msg = f"[{rec['verdict_tier']}] Target: {', '.join(rec.get('suspect_functions', []))} — {proof}"
            if remediation:
                msg += f" | Guidance: {remediation}"

            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start_line, "endLine": end_line},
                        }
                    }
                ],
            })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "authz-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/Atto-t/authz-audit",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return output_path