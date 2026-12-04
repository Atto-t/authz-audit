# authz-audit

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://sarifweb.azurewebsites.net/)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Atto-t/authz-audit/blob/main/notebooks/colab_quickstart.ipynb)

**Static AST + Two-Stage LLM security auditing tool for detecting missing authorization (BFLA / IDOR / CWE-862) in Python Web APIs.**

Traditional SAST tools excel at syntactic sinks (`eval`, SQL injection), but struggle with **missing controls**—a route that forgot `Depends(require_admin)` or `@login_required` looks completely valid to a regex scanner.

`authz-audit` solves this by extracting **endpoint siblings, router-level dependencies, and 2-hop DI chains via Python AST**, comparing unprotected routes against protected anchor routes in the same module, and verifying real dataflow with a two-stage LLM pipeline.

---

## Architecture

```mermaid
flowchart LR
    A[Python Repo<br/>FastAPI / Django / Flask] --> B[AST Extractor<br/>Routes + 2-Hop DI Chains]
    B --> C[Comparison Bundles<br/>Protected Anchor vs Suspects]
    C --> D[Stage 1: Screening<br/>Fast Probability Triage]
    D --> E[Stage 2: Verifier<br/>Exact Code + Helper Dataflow]
    E --> F[Reports<br/>Markdown / JSON / SARIF 2.1.0]
```

### Key Features
- **Framework-Aware AST Extraction:** Supports FastAPI, Flask, Django / DRF, Starlette, Litestar, and class-based views.
- **2-Hop DI & Guard Resolution:** Traces indirect `Depends(...)` chains, `APIRouter(dependencies=...)`, class-level `permission_classes`, and `before_request` hooks to cut false positives.
- **Flexible LLM Backends:** Runs with **OpenAI-compatible APIs** (OpenAI, Ollama, vLLM, OpenRouter) with zero GPU required, or **local 4-bit GPU models** (Unsloth / Hugging Face Transformers with 1-pass logit Stage 1).
- **CI/CD Ready:** Exports **SARIF 2.1.0** for GitHub Code Scanning and supports `--fail-on-high` exit codes.
- **Bilingual Output:** Generates audit reports in English (`--lang en`, default) or Japanese (`--lang ja`).

---

## 30-Second Quickstart

```bash
git clone https://github.com/Atto-t/authz-audit.git
cd authz-audit
pip install -e .
```

### 1. Audit a local repository (OpenAI API)
```bash
export OPENAI_API_KEY="sk-..."
authz-audit scan ./path/to/your-api --model gpt-4o-mini -o audit_output
```

### 2. Audit locally with Ollama (100% Free, No Data Leaves Your Machine)
```bash
authz-audit scan ./path/to/your-api \
  --base-url http://localhost:11434/v1 \
  --model qwen2.5-coder:14b \
  -o audit_output
```

### 3. Audit a GitHub repository directly
```bash
authz-audit scan --url https://github.com/owner/repo --model gpt-4o-mini --sarif results.sarif
```

### 4. Fast AST-only surface check (No LLM required)
```bash
authz-audit screen --local ./path/to/your-api -o screening_report.json
```

---

## Sample Audit Output

Example finding generated against a synthetic FastAPI billing router where a state-changing route omits the admin guard enforced by sibling routes:

```markdown
### [HIGH #1] `demo-api::app/routers/billing` (`app/routers/billing.py`)
- **Target Functions:** `update_plan_settings` | **Stage1 P(true):** `0.98` | **Stage2 Score:** `92`
- **Proof:** `update_plan_settings` (PUT `/plans/{plan_id}`) modifies global billing configuration without `Depends(require_admin)`, whereas sibling route `delete_plan` enforces `Depends(require_admin)`.
- **Dataflow:** `app/routers/billing.py` L42-L58 directly writes `payload.price_cents` to the `plans` table without checking caller identity or role.
- **Remediation:** Add `admin: User = Depends(require_admin)` to `update_plan_settings` or enforce it via `APIRouter(dependencies=[Depends(require_admin)])`.
```

---

## GitHub Actions (SARIF / Code Scanning)

Copy [`.github/workflows/authz-audit.yml`](.github/workflows/authz-audit.yml) into your repository and set `OPENAI_API_KEY` in **Settings → Secrets and variables → Actions** to surface missing authorization alerts directly in the GitHub **Security** tab on every PR.

```yaml
- name: Run authz-audit
  env:
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
  run: |
    authz-audit scan . \
      --model gpt-4o-mini \
      --recent-days 14 \
      --sarif authz-audit.sarif \
      --fail-on-high
```

---

## Real-World Trophy Case

Vulnerabilities discovered in production open-source projects using this pipeline and responsibly disclosed to maintainers:

| Project | Vulnerability | Status | Advisory / Reference |
| :--- | :--- | :--- | :--- |
| [ForeactLabs/OpenExecutive](https://github.com/ForeactLabs/OpenExecutive) | Missing Authorization / BFLA (CWE-862) | Fixed (Credited) | [GHSA-5cc4-xrp4-cf3p](https://github.com/ForeactLabs/OpenExecutive/security/advisories/GHSA-5cc4-xrp4-cf3p) |
| [AleksNeStu/ai-real-estate-assistant](https://github.com/AleksNeStu/ai-real-estate-assistant) | BOLA / IDOR & PII Exposure (Leads API) | Fixed (Credited) | [Release v5.7.4](https://github.com/AleksNeStu/ai-real-estate-assistant/releases/tag/v5.7.4) |

> *3 additional reports are currently under coordinated disclosure and will be listed here once patched and published by maintainers.*

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `authz-audit scan <path>` | Run AST extraction + 2-stage LLM verification on a local repo |
| `authz-audit scan --url <repo>` | Clone and audit a remote GitHub repo |
| `authz-audit scan <path> --ast-only` | Export AST comparison bundles without calling any LLM |
| `authz-audit scan <path> --backend local --model <hf_or_lora>` | Run locally on GPU using 4-bit Transformers / Unsloth |
| `authz-audit screen --local <path>` | Fast AST-only authorization coverage & asymmetry check |

---

## Responsible Use & Disclaimer

`authz-audit` is designed for **defensive security auditing, CI/CD guardrails, and authorized code review**. Only run this tool on codebases you own or have explicit permission to audit, and always follow coordinated vulnerability disclosure practices.

## License

MIT License — see [LICENSE](LICENSE).