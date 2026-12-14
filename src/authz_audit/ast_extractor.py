"""
AST Endpoint Extractor & DI Auth-Chain Analyzer (v0.1.1)

Extracts Python Web API endpoints (FastAPI, Flask, Django/DRF, Starlette, etc.),
resolves 2-hop dependency-injection authorization chains, detects global middleware
(e.g., Django 5.1+ LoginRequiredMiddleware, DRF DEFAULT_PERMISSION_CLASSES), and
builds ResourceComparisonBundle objects for LLM verification.
"""

from __future__ import annotations

import ast
import re
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from pydantic import BaseModel

SKIP_DIR_NAMES: Set[str] = {
    "test", "tests", "testing", "__tests__", "testproject",
    "example", "examples", "demo", "demos", "sample", "samples",
    "benchmark", "benchmarks", "docs", "doc", "docs_src", "tutorial", "tutorials",
    "scripts", "migrations", "alembic", "venv", ".venv", "node_modules", ".git",
    "__pycache__", "dist", "build",
}

AUTH_HELPER_KEYWORDS = (
    "auth", "admin", "require", "verify", "check", "guard", "perm",
    "role", "owner", "principal", "caller", "user", "session", "token", "access",
)

NOISY_HELPER_NAMES: Set[str] = {
    "get", "post", "put", "delete", "patch",
    "decorator_get", "decorator_post", "decorator_put", "decorator_delete",
}

LOCAL_ONLY_PATTERNS = re.compile(
    r"(LocalAccessMiddleware|is_loopback|127\.0\.0\.1.*only|local[- ]only workbench|single[- ]user)",
    re.IGNORECASE,
)


def detect_local_only_repo(repo_root: Path) -> bool:
    """Detect whether a repository is explicitly designed as a local-only / single-user app."""
    for p in repo_root.rglob("*.py"):
        if p.name in ("main.py", "app.py", "server.py", "local_access.py", "middleware.py"):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")[:8000]
                if LOCAL_ONLY_PATTERNS.search(text):
                    return True
            except OSError:
                continue
    return False


def prioritize_helpers(helper_dict: Dict[str, str], limit: int = 5) -> Dict[str, str]:
    """Filter out generic HTTP method names and prioritize auth/authz-related helpers."""
    items = [
        (name, code)
        for name, code in helper_dict.items()
        if name.lower() not in NOISY_HELPER_NAMES
    ]
    items.sort(key=lambda item: 0 if any(k in item[0].lower() for k in AUTH_HELPER_KEYWORDS) else 1)
    return dict(items[:limit])


def get_recently_modified_files(repo_dir: Path, days: int) -> Set[str]:
    """Return relative paths of Python files modified in git history within the last N days."""
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "log", f"--since={days} days ago", "--name-only", "--pretty=format:"],
            capture_output=True,
            text=True,
            check=True,
        )
        return {line.strip().replace("\\", "/") for line in res.stdout.splitlines() if line.strip().endswith(".py")}
    except Exception:
        return set()


def clone_repository(url: str, dest_dir: Path, recent_days: Optional[int] = None) -> Path:
    """Clone a remote git repository into dest_dir (shallow clone)."""
    clone_url = url if url.endswith(".git") else f"{url.rstrip('/')}.git"
    repo_name = clone_url.rstrip("/").split("/")[-1].replace(".git", "")
    target = dest_dir / repo_name
    if not target.exists():
        dest_dir.mkdir(parents=True, exist_ok=True)
        cmd = ["git", "clone", "--depth", "1", clone_url, str(target)]
        if recent_days is not None:
            cmd = ["git", "clone", "--shallow-since", f"{recent_days} days ago", clone_url, str(target)]
        subprocess.run(cmd, check=True)
    return target


class EndpointContext(BaseModel):
    file_path: str
    class_name: Optional[str] = None
    function_name: str
    start_line: int
    end_line: int
    route_decorator: str
    decorators_and_dependencies: List[str]
    controller_code: str
    called_helper_functions: Dict[str, str]
    has_explicit_auth_guard: bool


class ResourceComparisonBundle(BaseModel):
    repository_name: str
    repo_root: str
    target_resource_key: str
    file_path: str
    local_only_suspected: bool = False
    global_auth_summary: str
    suspect_functions: List[str]
    related_endpoints: List[EndpointContext]


class PrecisionWebASTAnalyzer:
    EXCLUDED_PATH_PATTERNS = re.compile(
        r"(\bmodels\.py\b|/models/|/dbs/|/cache/|/storage/|/validators/|/repositories/|"
        r"/schemas/|/services/|/adapters/|/clients?/|/sdk/|/utils/|/helpers/|"
        r"/hooks/|/guardrails?/|/telemetry/|/plumbing/|/custom_httpx/|/llms/|/dispatcher/)",
        re.I,
    )
    NOISE_CLASS_KEYWORDS = (
        "Client", "Storage", "Cache", "Table", "Store", "Validator", "Serializer",
        "Repository", "Backend", "Protocol", "Queue", "Manager", "Runner",
        "Getter", "Batch", "Pipeline", "Plugin", "Model", "Adapter", "Schema",
        "Service", "Dispatcher", "Handler", "Hook", "Generator", "Limiter", "Refresher",
    )
    STRICT_WEB_BASE_CLASSES = (
        "APIView", "ViewSet", "ModelViewSet", "GenericViewSet", "ReadOnlyModelViewSet",
        "Resource", "MethodView", "Endpoint", "OrganizationEndpoint", "ProjectEndpoint",
        "PGChildNodeView", "NodeView", "BaseTableView", "AuthenticatedApiResource",
    )
    HTTP_METHODS = ("get", "post", "put", "delete", "patch")

    WEB_FRAMEWORK_IMPORT_RE = re.compile(
        r"\b(fastapi|flask|flask_restx|flask_restful|django|rest_framework|starlette|litestar|tornado|gradio|sanic|aiohttp)\b"
    )
    EXPLICIT_AUTH_RE = re.compile(
        r"(Depends\s*\([^)]*(?:auth|user|admin|perm|token|key|verify|session|current_|require|access|scope|principal|login)|"
        r"Security\s*\(|:\s*(?:Auth|PathOrgAuth|CurrentUser|CurrentActiveUser|CurrentAppAdmin|ActiveOrg|UserPayload|Identity)\b|"
        r"CurrentActiveUser|CurrentUser|CurrentActiveMCPUser|Superuser|user_api_key_auth|get_login_user|get_admin_user|"
        r"desktop_principal|browser_user|settings_admin|verify_proxy_hmac|"
        r"management_endpoint_wrapper|login_required|pga_login_required|roles_required|permission_required|"
        r"rbac_permission_required|console_account_admission|edit_permission_required|requires\s*\(|"
        r"setup_required|login_or_token_required|admin_required|check_precondition|get_verified_user|IsAuthenticated|"
        r"user_passes_test|staff_member_required|IsAdminUser)",
        re.I,
    )
    DJANGO_OPT_OUT_RE = re.compile(
        r"(@\s*login_not_required\b|\blogin_required\s*=\s*False\b|permission_classes\s*=\s*\[[^\]]*AllowAny)",
        re.I,
    )
    DJANGO_MIDDLEWARE_RE = re.compile(
        r"MIDDLEWARE\s*[\+=]*\s*[\[\(][\s\S]{0,4000}?LoginRequiredMiddleware",
        re.S,
    )
    DRF_DEFAULT_PERM_RE = re.compile(
        r"['\"]DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*(\[[^\]]+\]|\([^\)]+\))",
        re.S,
    )

    def __init__(
        self,
        repo_path: Path,
        pinpoint_files: Optional[List[str]] = None,
        recent_files: Optional[Set[str]] = None,
    ):
        self.repo_path = repo_path.resolve()
        self.repo_name = self.repo_path.name
        self.pinpoint_files = [p.strip("/") for p in (pinpoint_files or [])]
        self.recent_files = recent_files
        self.local_only_suspected = detect_local_only_repo(self.repo_path)
        self.django_login_required_middleware = False
        self.global_functions: Dict[str, str] = {}
        self.di_auth_functions: Set[str] = set()
        self.class_hierarchy_guards: Dict[str, str] = {}
        self.global_auth_hooks: List[str] = []
        self.parent_router_guards: List[str] = []
        self.endpoints: List[dict] = []
        self.stats: Dict[str, int] = {
            "total_py": 0,
            "web_api_files": 0,
            "total_endpoints": 0,
            "skipped_safe_bundles": 0,
            "final_bundles": 0,
        }

    def _should_skip_path(self, fp: Path) -> bool:
        rel_parts = {part.lower() for part in fp.relative_to(self.repo_path).parts[:-1]}
        return bool(rel_parts & SKIP_DIR_NAMES)

    def analyze(self) -> List[ResourceComparisonBundle]:
        all_py_files = [
            p for p in self.repo_path.rglob("*.py")
            if not self._should_skip_path(p)
        ]
        self.stats["total_py"] = len(all_py_files)

        # Pass 1: Collect helper functions, global hooks, middleware, and class-level guards
        for fp in all_py_files:
            self._collect_global_context(fp)

        # Pass 1.5: 2-hop propagation for indirect DI auth chains
        for fn_name, code in self.global_functions.items():
            if self.EXPLICIT_AUTH_RE.search(code):
                self.di_auth_functions.add(fn_name)
        for _ in range(2):
            newly_added = set()
            for fn_name, code in self.global_functions.items():
                if fn_name in self.di_auth_functions:
                    continue
                for dep_fn in re.findall(r"Depends\s*\(\s*([a-zA-Z_]\w*)", code):
                    if dep_fn in self.di_auth_functions:
                        newly_added.add(fn_name)
                        break
            self.di_auth_functions.update(newly_added)

        # Pass 2: Extract web API endpoints
        for fp in all_py_files:
            rel_path_clean = str(fp.relative_to(self.repo_path)).replace("\\", "/")
            rel_str = "/" + rel_path_clean
            if self.recent_files is not None and rel_path_clean not in self.recent_files:
                continue
            if self.pinpoint_files:
                if not any(rel_str.endswith(pf) for pf in self.pinpoint_files):
                    continue
            else:
                if self.EXCLUDED_PATH_PATTERNS.search(rel_str):
                    continue
            self._extract_endpoints(fp)

        self.stats["total_endpoints"] = len(self.endpoints)
        global_summary = "\n".join(self.global_auth_hooks[:8]) if self.global_auth_hooks else "None"

        grouped = defaultdict(list)
        for ep in self.endpoints:
            grouped[ep["resource_key"]].append(ep["context"])

        bundles: List[ResourceComparisonBundle] = []
        for resource_key, contexts in grouped.items():
            if len(contexts) < 2:
                continue

            guarded_count = sum(1 for c in contexts if c.has_explicit_auth_guard)
            unguarded_count = len(contexts) - guarded_count
            has_id_param = any(re.search(r"(\{[a-zA-Z0-9_]*id\}|<[^>]*id>)", c.route_decorator, re.I) for c in contexts)
            has_asymmetry = guarded_count > 0 and unguarded_count > 0

            if not has_asymmetry and not has_id_param:
                self.stats["skipped_safe_bundles"] += 1
                continue

            contexts.sort(key=lambda x: (not x.has_explicit_auth_guard))
            anchor = contexts[0]
            if has_asymmetry:
                suspects = [c for c in contexts[1:] if not c.has_explicit_auth_guard]
            else:
                suspects = [c for c in contexts[1:] if re.search(r"(\{[a-zA-Z0-9_]*id\}|<[^>]*id>)", c.route_decorator, re.I)]

            if not suspects:
                self.stats["skipped_safe_bundles"] += 1
                continue

            for w_idx, i in enumerate(range(0, min(len(suspects), 9), 3)):
                sub_suspects = suspects[i : i + 3]
                win_eps = [anchor] + sub_suspects
                suspect_names = [
                    (f"{c.class_name}.{c.function_name}" if c.class_name else c.function_name)
                    for c in sub_suspects
                ]
                key_suffix = f"_win{w_idx}" if len(suspects) > 3 else ""
                bundles.append(
                    ResourceComparisonBundle(
                        repository_name=self.repo_name,
                        repo_root=str(self.repo_path),
                        target_resource_key=f"{resource_key}{key_suffix}",
                        file_path=anchor.file_path,
                        local_only_suspected=self.local_only_suspected,
                        global_auth_summary=global_summary,
                        suspect_functions=suspect_names,
                        related_endpoints=win_eps,
                    )
                )

        self.stats["final_bundles"] = len(bundles)
        return bundles

    def _collect_global_context(self, file_path: Path) -> None:
        try:
            source = file_path.read_text(encoding="utf-8", errors="ignore")
            rel_fp = str(file_path.relative_to(self.repo_path)).replace("\\", "/")

            for inc in re.findall(r"include_router\s*\(([^)]*dependencies\s*=\s*\[[^\]]+\][^)]*)\)", source, re.S):
                clean_inc = re.sub(r"\s+", " ", inc.strip())
                if len(clean_inc) < 200:
                    self.parent_router_guards.append(f"Parent_IncludeRouter: {clean_inc}")

            # Django 5.1+ LoginRequiredMiddleware detection (default-authenticated unless @login_not_required)
            if "LoginRequiredMiddleware" in source and self.DJANGO_MIDDLEWARE_RE.search(source):
                self.django_login_required_middleware = True
                note = (
                    f"[Django 5.1+ LoginRequiredMiddleware enabled in {rel_fp}] "
                    "Views require authentication by default unless opted out via @login_not_required or login_required=False. "
                    "Do NOT flag missing authentication alone; still verify role/admin authorization (BFLA) and ownership checks (IDOR)."
                )
                if note not in self.global_auth_hooks:
                    self.global_auth_hooks.insert(0, note)

            # DRF DEFAULT_PERMISSION_CLASSES detection
            if "DEFAULT_PERMISSION_CLASSES" in source:
                for m in self.DRF_DEFAULT_PERM_RE.finditer(source):
                    perms = re.sub(r"\s+", " ", m.group(1).strip())[:180]
                    note = f"[DRF DEFAULT_PERMISSION_CLASSES in {rel_fp}] {perms}"
                    if note not in self.global_auth_hooks:
                        self.global_auth_hooks.append(note)

            if re.search(r"(before_request|add_middleware)", source):
                for m in re.finditer(r"@(?:app|blueprint|self)\.before_request\s*\ndef\s+(\w+)\s*\([^)]*\):([\s\S]{1,300})", source):
                    hook_body = re.sub(r"\s+", " ", m.group(2).strip())[:180]
                    self.global_auth_hooks.append(f"[Global before_request in {rel_fp}] def {m.group(1)}: {hook_body}")

            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    code = ast.get_source_segment(source, node)
                    if code and 25 < len(code) < 3500:
                        self.global_functions[node.name] = code[:1000]
                elif isinstance(node, ast.ClassDef):
                    cname = node.name
                    guard_methods = []
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if item.name in ("check_precondition", "dispatch_request", "before_request", "initial", "check_permissions", "has_permission"):
                                m_code = (ast.get_source_segment(source, item) or "")[:800]
                                guard_methods.append(f"{cname}.{item.name}:\n{m_code}")
                                self.global_functions[f"{cname}.{item.name}"] = m_code
                                self.global_functions[item.name] = m_code
                    if guard_methods:
                        self.class_hierarchy_guards[cname] = "\n".join(guard_methods)[:1000]
        except Exception:
            pass

    def _is_trivial_endpoint(self, node: ast.AST, code_str: str) -> bool:
        if re.search(r"if\s+config\.SERVER_MODE\s+is\s+(?:not\s+True|False)\s*:", code_str):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            real_stmts = [
                s for s in node.body
                if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
            ]
            if len(real_stmts) == 1 and isinstance(real_stmts[0], ast.Return):
                ret_src = code_str[code_str.find("return"):]
                if "RedirectResponse" in ret_src or "status_code=410" in ret_src:
                    return True
                if not [c for c in ast.walk(real_stmts[0]) if isinstance(c, ast.Call)]:
                    return True
        return False

    def _extract_decorator_name(self, dec_node: ast.AST) -> List[str]:
        target = dec_node.func if isinstance(dec_node, ast.Call) else dec_node
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name):
                return [f"{target.value.id}.{target.attr}", target.attr]
            return [target.attr]
        return []

    def _extract_endpoints(self, file_path: Path) -> None:
        try:
            source = file_path.read_text(encoding="utf-8", errors="ignore")
            if not self.WEB_FRAMEWORK_IMPORT_RE.search(source):
                return
            tree = ast.parse(source)
        except Exception:
            return

        self.stats["web_api_files"] += 1
        file_level_guards = []
        for rd in re.findall(r"(?:APIRouter|Blueprint)\s*\([^)]*dependencies\s*=\s*\[([^\]]+)\]", source, re.S):
            file_level_guards.append(f"Router_Global_Dependencies: [{rd.strip()}]")
        for ad in re.findall(r"^(\w+\s*=\s*Annotated\[[^\]]+(?:Depends|Security)[^\]]+\])", source, re.M):
            file_level_guards.append(f"TypeAlias_Guard: {ad.strip()}")
        for br in re.findall(r"@\w+\.before_request\s*\ndef\s+(\w+)", source):
            file_level_guards.append(f"File_Before_Request_Hook: {br}()")

        unique_mod_key = str(file_path.relative_to(self.repo_path).with_suffix("")).replace("\\", "/")
        processed_nodes = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                cname = node.name
                bases = [ast.get_source_segment(source, b) or "" for b in node.bases]
                base_str = ", ".join(bases)
                if any(k in cname for k in self.NOISE_CLASS_KEYWORDS):
                    continue
                if not any(vb in base_str for vb in self.STRICT_WEB_BASE_CLASSES):
                    continue

                class_decs = [ast.get_source_segment(source, d) or "" for d in node.decorator_list]
                class_decs.append(f"Inherited_Base_Classes: {cname}({base_str})")
                class_src = ast.get_source_segment(source, node) or ""
                perm_match = re.findall(r"((?:permission_classes|authentication_classes|decorators|login_required)\s*=\s*[^\n]+)", class_src)

                inherited_guards = {}
                for b_name in bases:
                    clean_b = b_name.split(".")[-1].strip()
                    if clean_b in self.class_hierarchy_guards:
                        inherited_guards[f"BaseClass_Guard_{clean_b}"] = self.class_hierarchy_guards[clean_b]

                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in self.HTTP_METHODS:
                        processed_nodes.add(id(item))
                        item_code = ast.get_source_segment(source, item) or ""
                        if self._is_trivial_endpoint(item, item_code):
                            continue
                        item_decs = [ast.get_source_segment(source, d) or "" for d in item.decorator_list]
                        self._register_node(
                            item, source, file_path, f"{unique_mod_key}::{cname}",
                            f"ClassView:{cname}.{item.name}",
                            file_level_guards + class_decs + perm_match + item_decs,
                            inherited_guards, class_name=cname,
                        )

            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and id(node) not in processed_nodes:
                route_dec = None
                other_decs = list(file_level_guards)
                for dec in node.decorator_list:
                    dec_src = ast.get_source_segment(source, dec) or ""
                    if re.search(r"^\s*@?\w*(?:router|app|blueprint|api|bp)\w*\.(get|post|put|delete|patch|route|websocket|api_route)\s*\(", dec_src, re.I):
                        route_dec = dec_src
                    else:
                        other_decs.append(dec_src)
                if route_dec:
                    if re.search(r"(\.ico|\.css|\.js|\.png|\.svg|favicon|translations\.js|/ping\b|/health\b|/healthz\b|/ready\b|/metrics\b|/version\b)", route_dec, re.I):
                        continue
                    fn_code = ast.get_source_segment(source, node) or ""
                    if self._is_trivial_endpoint(node, fn_code):
                        continue
                    self._register_node(node, source, file_path, unique_mod_key, route_dec, other_decs, {}, class_name=None)

    def _register_node(
        self,
        node: ast.AST,
        source: str,
        file_path: Path,
        unique_mod_key: str,
        route_dec: str,
        base_decs: List[str],
        inherited_guards: Dict[str, str],
        class_name: Optional[str],
    ) -> None:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        other_decs = list(base_decs)
        if self.parent_router_guards:
            other_decs.extend(self.parent_router_guards[:2])
        func_args_src = ast.get_source_segment(source, node.args) or ""
        if func_args_src:
            other_decs.append(f"Signature_Args: {func_args_src}")

        dec_lines = [d.lineno for d in node.decorator_list if hasattr(d, "lineno")]
        start_line = min(dec_lines + [node.lineno])
        end_line = getattr(node, "end_lineno", node.lineno + 40)

        controller_code = (ast.get_source_segment(source, node) or "")[:2000]
        raw_helpers = dict(inherited_guards)

        has_di_chain_auth = False
        for dep_fn in re.findall(r"Depends\s*\(\s*([a-zA-Z_]\w*)", func_args_src + " " + route_dec):
            if dep_fn in self.di_auth_functions:
                has_di_chain_auth = True
            if dep_fn in self.global_functions:
                raw_helpers[f"DI_{dep_fn}"] = self.global_functions[dep_fn][:600]

        for dec in node.decorator_list:
            for d_name in self._extract_decorator_name(dec):
                if d_name in self.global_functions:
                    raw_helpers[f"decorator_{d_name}"] = self.global_functions[d_name][:700]
                    break

        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                fn = child.func.id if isinstance(child.func, ast.Name) else (child.func.attr if isinstance(child.func, ast.Attribute) else None)
                if fn and fn in self.global_functions and fn != node.name:
                    raw_helpers[fn] = self.global_functions[fn][:650]

        called_helpers = prioritize_helpers(raw_helpers, limit=5)

        joined_guard_signals = " ".join(other_decs) + " " + route_dec + " " + controller_code[:450]
        is_explicit_opt_out = bool(self.DJANGO_OPT_OUT_RE.search(joined_guard_signals))
        if is_explicit_opt_out:
            other_decs.append("Auth_OptOut: Explicit public opt-out (@login_not_required / login_required=False / AllowAny)")

        has_guard = (not is_explicit_opt_out) and (
            has_di_chain_auth or bool(self.EXPLICIT_AUTH_RE.search(joined_guard_signals))
        )

        ep_context = EndpointContext(
            file_path=str(file_path.relative_to(self.repo_path)).replace("\\", "/"),
            class_name=class_name,
            function_name=node.name,
            start_line=start_line,
            end_line=end_line,
            route_decorator=route_dec,
            decorators_and_dependencies=other_decs,
            controller_code=controller_code,
            called_helper_functions=called_helpers,
            has_explicit_auth_guard=has_guard,
        )
        self.endpoints.append({"resource_key": f"{self.repo_name}::{unique_mod_key}", "context": ep_context})


def extract_bundles_from_repo(
    repo_path: Path,
    pinpoint_files: Optional[List[str]] = None,
    recent_days: Optional[int] = None,
) -> Tuple[List[ResourceComparisonBundle], Dict[str, int], bool]:
    """Run AST extraction on a single local repository directory."""
    recent_set = get_recently_modified_files(repo_path, recent_days) if recent_days else None
    analyzer = PrecisionWebASTAnalyzer(repo_path, pinpoint_files=pinpoint_files, recent_files=recent_set)
    bundles = analyzer.analyze()
    return bundles, analyzer.stats, analyzer.local_only_suspected