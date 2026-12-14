#!/usr/bin/env python3
"""
Python Web API Auth-Surface Screener (v0.1.0)

Static AST-based pre-screening tool for detecting authorization boundary
asymmetry (e.g., mixed protected/unprotected routes, dynamic ID parameters)
across local Python repositories or GitHub repositories.
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import json
import logging
import os
import re
import sqlite3
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import requests
from requests.adapters import HTTPAdapter

try:
    from authz_audit import __version__
except ImportError:
    __version__ = "0.1.0"

logger = logging.getLogger("AuthSurfaceScreener")

EXCLUDE_REPO_NAME_RE = re.compile(
    r"(^|-|_)(sdk|client|python-client|api-client|cli|docs|documentation|tutorial|tutorials|"
    r"examples|awesome|benchmarks|cookbook|cheatsheet|course|demo|starter|template)($|-|_)"
    r"|(-python$|^python-)",
    re.IGNORECASE,
)

SERVER_INDICATOR_DESC_RE = re.compile(
    r"\b(server|proxy|gateway|platform|application|backend|webui|dashboard|service|self-hosted|studio|engine|agent|crm|erp|lms)\b",
    re.IGNORECASE,
)

EXCLUDE_DESC_RE = re.compile(
    r"\b(official python library|client library|python sdk|api client|wrapper for)\b",
    re.IGNORECASE,
)

IGNORE_DIR_NAMES: Set[str] = {
    "test", "tests", "testing", "__tests__", "e2e", "benchmark", "benchmarks",
    "example", "examples", "sample", "samples", "cookbook", "cookbooks",
    "doc", "docs", "docs_src", "documentation", "site", "migration", "migrations", "alembic",
    "node_modules", "venv", ".venv", "dist", "build", "notebook", "notebooks",
    "script", "scripts", "tool", "tools", "bin", "deploy", "docker", "ci",
    ".github", ".git", "frontend", "web_ui", "assets", "static", "public", "__pycache__",
}

SDK_RESOURCE_PATH_RE = re.compile(r"(^|/)resources/.*\.py$", re.IGNORECASE)

DEP_FILE_RE = re.compile(
    r"(^|/)(pyproject\.toml|requirements([_-]\w+)?\.txt|setup\.(py|cfg)|Pipfile|poetry\.lock|uv\.lock|environment\.ya?ml)$",
    re.IGNORECASE,
)

WEB_FRAMEWORKS: Dict[str, int] = {
    "fastapi": 30, "litestar": 30, "djangorestframework": 30, "django-ninja": 30,
    "flask": 25, "flask-restx": 28, "flask-restful": 28, "quart": 25,
    "sanic": 25, "starlette": 25, "tornado": 20, "falcon": 20,
    "bentoml": 20, "gradio": 15,
}

AST_IMPORT_FRAMEWORKS: Dict[str, str] = {
    "fastapi": "fastapi", "litestar": "litestar", "rest_framework": "djangorestframework",
    "ninja": "django-ninja", "flask": "flask", "flask_restx": "flask-restx",
    "flask_restful": "flask-restful", "quart": "quart", "sanic": "sanic",
    "starlette": "starlette", "tornado": "tornado", "falcon": "falcon",
    "bentoml": "bentoml", "gradio": "gradio",
}

AUTH_AND_DB_LIBS: Dict[str, int] = {
    "fastapi-users": 18, "django-guardian": 18, "casbin": 18, "oso": 18,
    "authlib": 15, "pyjwt": 12, "python-jose": 12, "jwcrypto": 12,
    "passlib": 10, "bcrypt": 10, "argon2-cffi": 10, "flask-login": 15,
    "flask-jwt-extended": 15, "flask-security": 15, "dj-rest-auth": 15,
    "django-allauth": 15, "djangorestframework-simplejwt": 15,
    "sqlalchemy": 10, "flask-sqlalchemy": 12, "sqlmodel": 10,
    "tortoise-orm": 10, "peewee": 8, "prisma": 8, "motor": 8, "beanie": 8,
}

ROUTE_HIGH_PRIORITY_RE = re.compile(
    r"(^|/)(routers?|routes?|endpoints?|views?|controllers?|blueprints?|.*_app|.*_api)(/|[._-].*\.py$|\.py$)",
    re.IGNORECASE,
)
ROUTE_MED_PRIORITY_RE = re.compile(
    r"(^|/)(api|server|proxy|v1|v2|handlers?|management|apps?|console|service_api)(/|[._-].*\.py$|\.py$)",
    re.IGNORECASE,
)
AUTH_FILE_RE = re.compile(
    r"(^|/)(auth\w*|permissions?|rbac|acl|security|deps|dependencies|middlewares?|"
    r"tenants?|organizations?|orgs?|users?|members?|login|wraps)\.py$",
    re.IGNORECASE,
)

AUTH_IDENTIFIERS: Set[str] = {
    "Depends", "Security", "login_required", "permission_classes", "IsAuthenticated",
    "IsAdminUser", "has_permission", "has_object_permission", "check_object_permissions",
    "current_user", "get_current_user", "get_current_active_user", "require_auth",
    "require_permission", "require_role", "requires_auth", "jwt_required",
    "authenticated", "verify_token", "validate_token", "authorize", "user_api_key_auth",
    "get_user_id", "get_current_tenant", "verify_api_key", "setup_required",
    "account_initialization_required", "validate_app_token", "api_key_required","LoginRequiredMiddleware",
}

TENANT_RESOURCE_IDENTIFIERS: Set[str] = {
    "user_id", "owner_id", "org_id", "organization_id", "tenant_id",
    "workspace_id", "project_id", "team_id", "account_id", "created_by", "current_tenant_id",
}

DYNAMIC_PARAM_RE = re.compile(r"(\{[a-zA-Z0-9_]+\}|<([a-zA-Z0-9_]+:)?[a-zA-Z0-9_]+>)")

DEFAULT_DISCOVERY_TOPICS = (
    "fastapi", "django", "flask",
    "topic:ai", "topic:llm", "topic:agent", "topic:rag",
    "topic:self-hosted", "topic:platform", "topic:mlops",
)


@dataclass
class ASTAnalysisMetrics:
    total_endpoints: int = 0
    protected_endpoints: int = 0
    router_level_protected_endpoints: int = 0
    unprotected_endpoints: int = 0
    dynamic_id_endpoints: int = 0
    db_query_calls: int = 0
    auth_signals_found: List[str] = field(default_factory=list)
    tenant_signals_found: List[str] = field(default_factory=list)
    high_risk_files: List[str] = field(default_factory=list)
    suspicious_unprotected_endpoints: List[str] = field(default_factory=list)
    sample_protected_endpoints: List[str] = field(default_factory=list)
    inferred_frameworks: List[str] = field(default_factory=list)


@dataclass
class RepoEvaluationResult:
    url: str
    full_name: str
    commit_sha: str = ""
    stars: int = 0
    days_since_last_push: int = 999
    has_security_policy: bool = False
    python_ratio: float = 0.0
    score: int = 0
    is_eligible: bool = False
    rejection_reason: Optional[str] = None
    detected_frameworks: List[str] = field(default_factory=list)
    detected_auth_db_libs: List[str] = field(default_factory=list)
    target_backend_dirs: List[str] = field(default_factory=list)
    route_file_count: int = 0
    auth_file_count: int = 0
    ast_metrics: ASTAnalysisMetrics = field(default_factory=ASTAnalysisMetrics)
    score_breakdown: Dict[str, int] = field(default_factory=dict)


class EvaluationCacheDB:
    def __init__(self, db_path: str):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_evaluations (
                    full_name TEXT PRIMARY KEY,
                    cache_key TEXT,
                    evaluated_at TEXT,
                    payload_json TEXT
                )
                """
            )

    def get(self, full_name: str, commit_sha: str) -> Optional[RepoEvaluationResult]:
        if not commit_sha:
            return None
        expected_key = f"{__version__}:{commit_sha}"
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT cache_key, payload_json FROM repo_evaluations WHERE full_name = ?",
                (full_name,),
            ).fetchone()
            if row and row[0] == expected_key:
                data = json.loads(row[1])
                ast_data = data.pop("ast_metrics", {})
                res = RepoEvaluationResult(**data)
                res.ast_metrics = ASTAnalysisMetrics(**ast_data)
                return res
        return None

    def set(self, result: RepoEvaluationResult) -> None:
        if not result.commit_sha:
            return
        cache_key = f"{__version__}:{result.commit_sha}"
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO repo_evaluations (full_name, cache_key, evaluated_at, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    result.full_name,
                    cache_key,
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(asdict(result), ensure_ascii=False),
                ),
            )


class EndpointASTAnalyzer:
    HTTP_DECORATOR_METHODS = {
        "get", "post", "put", "delete", "patch", "options", "head",
        "route", "api_route", "websocket", "api_view", "action",
        "http_get", "http_post", "http_put", "http_delete", "api",
    }
    CBV_METHOD_NAMES = {
        "get", "post", "put", "delete", "patch",
        "list", "retrieve", "create", "update", "partial_update", "destroy",
    }
    CBV_BASE_EXACT_NAMES = {
        "APIView", "ViewSet", "ModelViewSet", "GenericViewSet", "ReadOnlyModelViewSet",
        "GenericAPIView", "ListCreateAPIView", "RetrieveUpdateDestroyAPIView",
        "RequestHandler", "MethodView", "View", "Resource", "AuthenticatedApiResource",
    }
    DB_QUERY_METHODS = {
        "filter", "filter_by", "where", "select", "get_or_404",
        "get_object_or_404", "find_one", "find", "execute", "scalar", "scalars", "query",
    }

    @classmethod
    def analyze_source(cls, source_code: str, file_path: str, metrics: ASTAnalysisMetrics) -> None:
        try:
            tree = ast.parse(source_code)
        except (SyntaxError, ValueError, TypeError):
            return

        auth_found: Set[str] = set(metrics.auth_signals_found)
        tenant_found: Set[str] = set(metrics.tenant_signals_found)
        inferred_fw: Set[str] = set(metrics.inferred_frameworks)
        high_risk_files_set: Set[str] = set(metrics.high_risk_files)
        file_has_router_auth = False

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".")[0].lower()
                    if root_pkg in AST_IMPORT_FRAMEWORKS:
                        inferred_fw.add(AST_IMPORT_FRAMEWORKS[root_pkg])
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_pkg = node.module.split(".")[0].lower()
                if root_pkg in AST_IMPORT_FRAMEWORKS:
                    inferred_fw.add(AST_IMPORT_FRAMEWORKS[root_pkg])
            elif isinstance(node, ast.Call):
                func_name = cls._extract_name(node.func)
                if func_name in {"APIRouter", "include_router", "Blueprint"}:
                    for kw in node.keywords:
                        if kw.arg == "dependencies":
                            kw_dump = ast.dump(kw.value)
                            if any(sig in kw_dump for sig in AUTH_IDENTIFIERS):
                                file_has_router_auth = True
                                auth_found.add("APIRouter(dependencies)")
                elif func_name == "add_resource" and len(node.args) >= 2:
                    second_arg = node.args[1]
                    if isinstance(second_arg, ast.Constant) and isinstance(second_arg.value, str):
                        if DYNAMIC_PARAM_RE.search(second_arg.value):
                            metrics.dynamic_id_endpoints += 1
            elif isinstance(node, ast.Name):
                if node.id in AUTH_IDENTIFIERS:
                    auth_found.add(node.id)
                if node.id in TENANT_RESOURCE_IDENTIFIERS:
                    tenant_found.add(node.id)
            elif isinstance(node, ast.Attribute):
                if node.attr in AUTH_IDENTIFIERS:
                    auth_found.add(node.attr)
                if node.attr in TENANT_RESOURCE_IDENTIFIERS:
                    tenant_found.add(node.attr)
                if node.attr in cls.DB_QUERY_METHODS:
                    metrics.db_query_calls += 1

        prev_unprotected = metrics.unprotected_endpoints
        is_sdk_resource_file = bool(SDK_RESOURCE_PATH_RE.search(file_path))

        for node in ast.iter_child_nodes(tree):
            if isinstance(node, ast.ClassDef) and not is_sdk_resource_file:
                cls._analyze_class_node(node, file_path, metrics, auth_found, file_has_router_auth)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls._analyze_function_node(
                    node, file_path, metrics, auth_found,
                    class_has_auth=False, file_has_router_auth=file_has_router_auth,
                )

        if metrics.unprotected_endpoints > prev_unprotected:
            high_risk_files_set.add(file_path)

        metrics.auth_signals_found = sorted(auth_found)
        metrics.tenant_signals_found = sorted(tenant_found)
        metrics.inferred_frameworks = sorted(inferred_fw)
        metrics.high_risk_files = sorted(high_risk_files_set)

    @classmethod
    def _analyze_class_node(
        cls,
        class_node: ast.ClassDef,
        file_path: str,
        metrics: ASTAnalysisMetrics,
        auth_found: Set[str],
        file_has_router_auth: bool,
    ) -> None:
        base_names = {cls._extract_name(b) for b in class_node.bases if b}
        is_cbv = bool(base_names & cls.CBV_BASE_EXACT_NAMES) or any(
            b.endswith(("Resource", "View", "ViewSet", "Api")) and "SyncAPI" not in b and "AsyncAPI" not in b
            for b in base_names
        )
        class_has_auth = False
        for dec in class_node.decorator_list:
            if any(sig in ast.dump(dec) for sig in AUTH_IDENTIFIERS):
                class_has_auth = True
        for item in class_node.body:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    t_name = cls._extract_name(target)
                    if t_name in {"permission_classes", "authentication_classes", "guards", "method_decorators"}:
                        if "AllowAny" not in ast.dump(item.value):
                            class_has_auth = True
                            auth_found.add(t_name)
        for item in class_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls._analyze_function_node(
                    item, file_path, metrics, auth_found,
                    class_has_auth=class_has_auth,
                    file_has_router_auth=file_has_router_auth,
                    is_cbv=is_cbv,
                )

    @classmethod
    def _analyze_function_node(
        cls,
        func_node: ast.AST,
        file_path: str,
        metrics: ASTAnalysisMetrics,
        auth_found: Set[str],
        class_has_auth: bool = False,
        file_has_router_auth: bool = False,
        is_cbv: bool = False,
    ) -> None:
        if not isinstance(func_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        is_endpoint = False
        has_dynamic_param = False
        for dec in func_node.decorator_list:
            dec_name = cls._extract_decorator_name(dec)
            if dec_name.lower() in cls.HTTP_DECORATOR_METHODS:
                is_endpoint = True
                if isinstance(dec, ast.Call) and dec.args:
                    first_arg = dec.args[0]
                    if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                        if DYNAMIC_PARAM_RE.search(first_arg.value):
                            has_dynamic_param = True
        if not is_endpoint and is_cbv and func_node.name in cls.CBV_METHOD_NAMES:
            is_endpoint = True
            if func_node.name in {"retrieve", "update", "partial_update", "destroy", "put", "delete", "patch"}:
                has_dynamic_param = True
        if not is_endpoint:
            return

        metrics.total_endpoints += 1
        arg_names = [a.arg for a in func_node.args.args if a.arg != "self"]
        if any(a == "id" or a.endswith("_id") or a == "pk" for a in arg_names):
            has_dynamic_param = True
        if has_dynamic_param:
            metrics.dynamic_id_endpoints += 1

        func_dump = ast.dump(func_node)
        direct_auth = class_has_auth or any(
            re.search(rf"\b{re.escape(sig)}\b", func_dump) for sig in AUTH_IDENTIFIERS
        )
        id_tag = "[ID]" if has_dynamic_param else ""

        if direct_auth:
            metrics.protected_endpoints += 1
            if len(metrics.sample_protected_endpoints) < 6:
                metrics.sample_protected_endpoints.append(f"{file_path}:{func_node.name}{id_tag}(AUTH)")
        elif file_has_router_auth:
            metrics.protected_endpoints += 1
            metrics.router_level_protected_endpoints += 1
            if len(metrics.sample_protected_endpoints) < 6:
                metrics.sample_protected_endpoints.append(f"{file_path}:{func_node.name}{id_tag}(ROUTER_AUTH)")
        else:
            metrics.unprotected_endpoints += 1
            entry = f"{file_path}:{func_node.name}{id_tag}(NO_AUTH)"
            if has_dynamic_param:
                metrics.suspicious_unprotected_endpoints.insert(0, entry)
            else:
                metrics.suspicious_unprotected_endpoints.append(entry)
            metrics.suspicious_unprotected_endpoints = metrics.suspicious_unprotected_endpoints[:12]

    @staticmethod
    def _extract_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        if isinstance(node, ast.Call):
            return EndpointASTAnalyzer._extract_name(node.func)
        return ""

    @staticmethod
    def _extract_decorator_name(dec: ast.AST) -> str:
        if isinstance(dec, ast.Call):
            return EndpointASTAnalyzer._extract_name(dec.func)
        return EndpointASTAnalyzer._extract_name(dec)


class AuthSurfaceScreener:
    def __init__(
        self,
        github_token: Optional[str] = None,
        min_score: int = 75,
        max_inactive_days: int = 120,
        cache_db_path: Optional[str] = ".auth_surface_cache.db",
        excluded_names: Optional[Set[str]] = None,
        max_workers: int = 12,
    ):
        self.api_session = requests.Session()
        self.raw_session = requests.Session()

        pool_size = max(20, max_workers + 4)
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        self.api_session.mount("https://", adapter)
        self.raw_session.mount("https://", adapter)

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"authz-audit/{__version__}",
        }
        token = github_token or os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
            self.raw_session.headers.update({"Authorization": f"Bearer {token}"})
        self.api_session.headers.update(headers)

        self.has_token = bool(token)
        self.min_score = min_score
        self.max_inactive_days = max_inactive_days
        self.max_workers = max_workers
        self.excluded_names = {n.strip().lower() for n in (excluded_names or set()) if n.strip()}
        self.cache = EvaluationCacheDB(cache_db_path) if cache_db_path else None

    def _api_get(self, url: str, params: Optional[Dict[str, Any]] = None) -> Optional[Any]:
        for attempt in range(4):
            try:
                resp = self.api_session.get(url, params=params, timeout=15)
            except requests.RequestException:
                time.sleep(2 ** attempt)
                continue
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code in (403, 429):
                retry_after = resp.headers.get("Retry-After")
                remaining = resp.headers.get("X-RateLimit-Remaining")
                reset_ts = resp.headers.get("X-RateLimit-Reset")
                if retry_after:
                    wait_sec = int(retry_after) + 2
                elif remaining == "0" and reset_ts:
                    wait_sec = max(int(reset_ts) - int(time.time()), 1) + 2
                else:
                    wait_sec = 15 * (attempt + 1)
                logger.warning("Rate limit hit (%s). Sleeping %ss...", resp.status_code, min(wait_sec, 120))
                time.sleep(min(wait_sec, 120))
                continue
            if resp.status_code in (500, 502, 503, 504):
                time.sleep(2 ** attempt)
                continue
            return None
        return None

    def _fetch_raw_file(self, owner: str, repo: str, branch: str, path: str) -> Tuple[str, str]:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
        for attempt in range(2):
            try:
                resp = self.raw_session.get(raw_url, timeout=10)
                if resp.status_code == 200:
                    return path, resp.text
                if resp.status_code == 429:
                    time.sleep(3 * (attempt + 1))
            except requests.RequestException:
                time.sleep(1)
        return path, ""

    def _fetch_raw_files_parallel(
        self, owner: str, repo: str, branch: str, paths: List[str]
    ) -> Dict[str, str]:
        results: Dict[str, str] = {}
        if not paths:
            return results
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(self._fetch_raw_file, owner, repo, branch, p) for p in paths]
            for fut in concurrent.futures.as_completed(futures):
                p, content = fut.result()
                if content:
                    results[p] = content
        return results

    def discover_github_repositories(
        self,
        min_stars: int = 1000,
        max_stars: int = 500000,
        max_per_query: int = 25,
        topics: Iterable[str] = DEFAULT_DISCOVERY_TOPICS,
    ) -> List[str]:
        if not self.has_token:
            logger.warning("GITHUB_TOKEN is not set (unauthenticated limit: 60 req/hour).")

        star_range = f"stars:{min_stars}..{max_stars}"
        discovered_urls: List[str] = []
        seen: Set[str] = set()

        for topic in topics:
            q = f"{topic} {star_range} language:Python archived:false"
            logger.info("Searching GitHub: '%s'", q)
            data = self._api_get(
                "https://api.github.com/search/repositories",
                params={"q": q, "sort": "stars", "order": "desc", "per_page": min(30, max_per_query)},
            )
            if not data or not data.get("items"):
                continue
            for item in data["items"]:
                html_url = item["html_url"]
                repo_name = item.get("name", "").lower()
                full_name = item.get("full_name", "").lower()
                if repo_name in self.excluded_names or full_name in self.excluded_names:
                    continue
                if html_url not in seen:
                    seen.add(html_url)
                    discovered_urls.append(html_url)
            time.sleep(2.1)
        return discovered_urls

    @staticmethod
    def _parse_url(url: str) -> Tuple[str, str]:
        cleaned = url.strip().rstrip("/").replace(".git", "")
        parts = cleaned.split("/")
        if len(parts) < 2:
            raise ValueError(f"Invalid GitHub repository URL or slug: {url}")
        return parts[-2], parts[-1]

    @staticmethod
    def _normalize_dep_text(text: str) -> str:
        return text.lower().replace("_", "-")

    @staticmethod
    def _is_ignored_path(path: str) -> bool:
        parts = [p.lower() for p in path.split("/")[:-1]]
        return any(p in IGNORE_DIR_NAMES for p in parts)

    def _compute_score(self, result: RepoEvaluationResult, dep_contents: Dict[str, str], is_local: bool = False) -> None:
        combined_deps = self._normalize_dep_text("\n".join(dep_contents.values()))
        detected_fw_set = {
            fw for fw in WEB_FRAMEWORKS
            if re.search(rf"(^|[^a-z0-9-]){re.escape(fw)}([^a-z0-9-]|$)", combined_deps)
        }
        auth_db_pts = 0
        for lib, pts in AUTH_AND_DB_LIBS.items():
            if re.search(rf"(^|[^a-z0-9-]){re.escape(lib)}([^a-z0-9-]|$)", combined_deps):
                result.detected_auth_db_libs.append(lib)
                auth_db_pts = min(auth_db_pts + pts, 25)

        detected_fw_set.update(result.ast_metrics.inferred_frameworks)
        result.detected_frameworks = sorted(detected_fw_set)
        fw_pts = max((WEB_FRAMEWORKS.get(fw, 20) for fw in result.detected_frameworks), default=0)

        m = result.ast_metrics
        result.score_breakdown["framework"] = fw_pts
        result.score_breakdown["auth_db_libs"] = auth_db_pts
        result.score_breakdown["structure"] = min(result.route_file_count * 2, 10) + min(result.auth_file_count * 3, 5)
        result.score_breakdown["endpoints"] = min(m.total_endpoints * 2, 14) + min(m.dynamic_id_endpoints * 2, 6)
        result.score_breakdown["auth_tenant_context"] = (
            min(len(m.auth_signals_found) * 4, 10)
            + min(len(m.tenant_signals_found) * 4, 6)
            + (4 if m.db_query_calls >= 3 else 0)
        )
        asymmetry_pts = 0
        if m.protected_endpoints >= 1 and m.unprotected_endpoints >= 1:
            asymmetry_pts += 15
        if m.dynamic_id_endpoints >= 1 and (m.tenant_signals_found or m.db_query_calls >= 2):
            asymmetry_pts += 5
        result.score_breakdown["auth_asymmetry_bonus"] = asymmetry_pts

        if not is_local:
            result.score_breakdown["popularity_bonus"] = 15 if result.stars >= 25000 else 8
            result.score_breakdown["maintenance_signals"] = (
                (5 if result.has_security_policy else 0) + (5 if result.days_since_last_push <= 30 else 0)
            )

        result.score = sum(result.score_breakdown.values())

        has_real_auth_code = bool(m.protected_endpoints >= 1 or m.auth_signals_found)
        if not result.detected_frameworks:
            result.rejection_reason = "No server-side Web framework detected"
        elif m.total_endpoints < 2:
            result.rejection_reason = f"Endpoints ({m.total_endpoints}) < 2"
        elif not has_real_auth_code:
            result.rejection_reason = "No auth enforcement found"
        elif not is_local and result.score < self.min_score:
            result.rejection_reason = f"Score ({result.score}) < {self.min_score}"
        else:
            result.is_eligible = True

    def evaluate_local_directory(self, local_path: str) -> RepoEvaluationResult:
        root = Path(local_path).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Directory not found: {root}")

        result = RepoEvaluationResult(url=str(root), full_name=root.name, days_since_last_push=0)
        dep_files: List[Path] = []
        py_files: List[Tuple[str, Path]] = []
        route_candidates: List[Tuple[int, int, str, Path]] = []
        auth_candidates: List[Tuple[str, Path]] = []

        for fp in root.rglob("*"):
            if not fp.is_file():
                continue
            rel = str(fp.relative_to(root)).replace("\\", "/")
            if rel.lower().endswith("security.md"):
                result.has_security_policy = True
            if self._is_ignored_path(rel):
                continue
            size = fp.stat().st_size
            if DEP_FILE_RE.search(rel) and size < 400_000:
                dep_files.append(fp)
            if rel.endswith(".py") and not rel.endswith("__init__.py") and 80 <= size <= 500_000:
                py_files.append((rel, fp))
                if AUTH_FILE_RE.search(rel):
                    auth_candidates.append((rel, fp))
                priority = 0
                if ROUTE_HIGH_PRIORITY_RE.search(rel):
                    priority += 5
                if ROUTE_MED_PRIORITY_RE.search(rel):
                    priority += 3
                if SDK_RESOURCE_PATH_RE.search(rel):
                    priority -= 4
                if priority > 0:
                    route_candidates.append((priority, min(size, 50_000), rel, fp))

        result.route_file_count = len(route_candidates)
        result.auth_file_count = len(auth_candidates)
        result.target_backend_dirs = sorted({
            rel.split("/")[0] if "/" in rel else "."
            for _, _, rel, _ in route_candidates
        })[:5]

        dep_contents = {
            str(p.relative_to(root)): p.read_text(encoding="utf-8", errors="ignore")
            for p in dep_files[:12]
        }

        for rel, fp in py_files:
            code = fp.read_text(encoding="utf-8", errors="ignore")
            EndpointASTAnalyzer.analyze_source(code, rel, result.ast_metrics)

        self._compute_score(result, dep_contents, is_local=True)
        return result

    def evaluate_repository(self, repo_url: str, use_cache: bool = True) -> RepoEvaluationResult:
        owner, repo = self._parse_url(repo_url)
        full_name = f"{owner}/{repo}"
        result = RepoEvaluationResult(url=f"https://github.com/{full_name}", full_name=full_name)

        if repo.lower() in self.excluded_names or full_name.lower() in self.excluded_names:
            result.rejection_reason = "Excluded by exclude-list"
            return result

        if EXCLUDE_REPO_NAME_RE.search(repo):
            result.rejection_reason = f"SDK/Client exclusion ({repo})"
            return result

        meta = self._api_get(f"https://api.github.com/repos/{owner}/{repo}")
        if not meta:
            result.rejection_reason = "Not found or inaccessible"
            return result
        if meta.get("archived", False) or meta.get("disabled", False) or meta.get("fork", False):
            result.rejection_reason = "Archived, disabled, or fork"
            return result

        description = meta.get("description") or ""
        if EXCLUDE_DESC_RE.search(description) and not SERVER_INDICATOR_DESC_RE.search(description):
            result.rejection_reason = "Pure SDK/Client description"
            return result

        result.stars = meta.get("stargazers_count", 0)
        default_branch = meta.get("default_branch", "main")

        pushed_at_str = meta.get("pushed_at")
        if pushed_at_str:
            pushed_dt = datetime.fromisoformat(pushed_at_str.replace("Z", "+00:00"))
            result.days_since_last_push = (datetime.now(timezone.utc) - pushed_dt).days
            if result.days_since_last_push > self.max_inactive_days:
                result.rejection_reason = f"Inactive ({result.days_since_last_push}d ago)"
                return result

        langs = self._api_get(f"https://api.github.com/repos/{owner}/{repo}/languages") or {}
        total_bytes = sum(langs.values())
        py_bytes = langs.get("Python", 0)
        result.python_ratio = round(py_bytes / total_bytes, 3) if total_bytes > 0 else 0.0
        if meta.get("language") != "Python" and result.python_ratio < 0.15 and py_bytes < 50_000:
            result.rejection_reason = f"Insufficient Python ({result.python_ratio * 100:.1f}%)"
            return result

        tree_data = self._api_get(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}",
            params={"recursive": "1"},
        )
        if not tree_data or "tree" not in tree_data:
            result.rejection_reason = "Failed to fetch Git tree"
            return result

        result.commit_sha = tree_data.get("sha", "")
        if use_cache and self.cache and result.commit_sha:
            cached = self.cache.get(full_name, result.commit_sha)
            if cached:
                return cached

        tree_items = tree_data.get("tree", [])
        if tree_data.get("truncated", False):
            for item in list(tree_items):
                if item.get("type") == "tree" and item.get("path", "").lower() in {
                    "backend", "api", "server", "src", repo.lower().replace("-", "_")
                }:
                    sub_tree = self._api_get(item["url"], params={"recursive": "1"})
                    if sub_tree and "tree" in sub_tree:
                        prefix = item["path"]
                        for sub_item in sub_tree["tree"]:
                            sub_item["path"] = f"{prefix}/{sub_item.get('path', '')}"
                            tree_items.append(sub_item)

        dep_files, py_files, route_candidates, auth_candidates = [], [], [], []
        for item in tree_items:
            if item.get("type") != "blob":
                continue
            path: str = item.get("path", "")
            size: int = item.get("size") if item.get("size") is not None else 1000
            if path.lower().endswith("security.md"):
                result.has_security_policy = True
            if self._is_ignored_path(path):
                continue
            if DEP_FILE_RE.search(path) and size < 400_000:
                dep_files.append(path)
            if path.endswith(".py") and not path.endswith("__init__.py") and 80 <= size <= 500_000:
                py_files.append(path)
                if AUTH_FILE_RE.search(path):
                    auth_candidates.append(path)
                priority = 0
                if ROUTE_HIGH_PRIORITY_RE.search(path):
                    priority += 5
                if ROUTE_MED_PRIORITY_RE.search(path):
                    priority += 3
                if SDK_RESOURCE_PATH_RE.search(path):
                    priority -= 4
                if priority > 0:
                    route_candidates.append((priority, min(size, 50_000), path))

        if len(py_files) < 5:
            result.rejection_reason = f"Too few Python files ({len(py_files)})"
            if self.cache:
                self.cache.set(result)
            return result

        result.route_file_count = len(route_candidates)
        result.auth_file_count = len(auth_candidates)
        result.target_backend_dirs = sorted({
            r_path.split("/")[0] if "/" in r_path else "."
            for _, _, r_path in route_candidates
            if (r_path.split("/")[0] if "/" in r_path else ".").lower() not in IGNORE_DIR_NAMES
        })[:5]

        dep_files.sort(key=lambda p: p.count("/"))
        dep_contents = self._fetch_raw_files_parallel(owner, repo, default_branch, dep_files[:12])

        route_candidates.sort(key=lambda x: (-x[0], -x[1]))
        sample_paths = list(dict.fromkeys(
            [p for _, _, p in route_candidates[:22]] + sorted(auth_candidates, key=lambda p: p.count("/"))[:4]
        )) or py_files[:12]

        sampled_codes = self._fetch_raw_files_parallel(owner, repo, default_branch, sample_paths[:26])
        for path, code in sampled_codes.items():
            EndpointASTAnalyzer.analyze_source(code, path, result.ast_metrics)

        self._compute_score(result, dep_contents, is_local=False)
        if self.cache:
            self.cache.set(result)
        return result

    def evaluate_batch(
        self,
        repo_urls: List[str],
        output_json_path: str,
        top_k: int = 50,
        use_cache: bool = True,
    ) -> List[RepoEvaluationResult]:
        unique_urls = list(dict.fromkeys(repo_urls))
        results: List[RepoEvaluationResult] = []
        parent = os.path.dirname(os.path.abspath(output_json_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

        logger.info("Evaluating %d repositories (v%s)...", len(unique_urls), __version__)
        for idx, url in enumerate(unique_urls, 1):
            res = self.evaluate_repository(url, use_cache=use_cache)
            results.append(res)
            m = res.ast_metrics
            sec_badge = "SecMD" if res.has_security_policy else "     "
            status_str = f"PASS (Score:{res.score:3d})" if res.is_eligible else f"SKIP [{res.rejection_reason}]"
            logger.info(
                "[%3d/%3d] %-32s Stars:%6d | %s | EPs:%3d(Auth:%d/NoAuth:%d/ID:%d) | %s",
                idx, len(unique_urls), res.full_name, res.stars, sec_badge,
                m.total_endpoints, m.protected_endpoints, m.unprotected_endpoints, m.dynamic_id_endpoints,
                status_str,
            )

        eligible = [r for r in results if r.is_eligible]
        eligible.sort(key=lambda x: (x.score, x.stars), reverse=True)
        selected = eligible[:top_k]

        export_payload = {
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_scanned": len(unique_urls),
            "total_eligible": len(eligible),
            "targets": [asdict(r) for r in selected],
        }
        with open(output_json_path, "w", encoding="utf-8") as f:
            json.dump(export_payload, f, indent=2, ensure_ascii=False)

        print(f"\nSaved {len(selected)} eligible repositories -> {output_json_path}")
        for r in selected:
            m = r.ast_metrics
            print(
                f"  - {r.full_name:<35} Score:{r.score:3d} | EPs:{m.total_endpoints:3d} "
                f"(Auth:{m.protected_endpoints} / NoAuth:{m.unprotected_endpoints}) | "
                f"HighRiskFiles:{len(m.high_risk_files)}"
            )
        return results


def load_exclude_file(path: Optional[str]) -> Set[str]:
    if not path:
        return set()
    p = Path(path)
    if not p.exists():
        logger.warning("Exclude file not found: %s", path)
        return set()
    return {
        line.strip().lower()
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def add_screener_arguments(parser: argparse.ArgumentParser) -> None:
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--local", metavar="DIR", help="Screen a local Python project directory.")
    mode.add_argument("--repos", nargs="+", metavar="URL_OR_SLUG", help="Screen specific GitHub repo URLs or owner/repo slugs.")
    mode.add_argument("--discover", action="store_true", help="Discover and screen Python Web API repos via GitHub Search API.")

    parser.add_argument("--token", default=None, help="GitHub PAT (defaults to GITHUB_TOKEN env var).")
    parser.add_argument("--min-stars", type=int, default=1000, help="Minimum GitHub stars for --discover (default: 1000).")
    parser.add_argument("--max-stars", type=int, default=500000, help="Maximum GitHub stars for --discover (default: 500000).")
    parser.add_argument("--max-per-query", type=int, default=25, help="Max results per search query (default: 25).")
    parser.add_argument("--min-score", type=int, default=75, help="Minimum eligibility score for remote repos (default: 75).")
    parser.add_argument("--max-inactive-days", type=int, default=120, help="Skip repos inactive longer than N days (default: 120).")
    parser.add_argument("--top-k", type=int, default=50, help="Maximum repositories to write to output JSON (default: 50).")
    parser.add_argument("--exclude-file", default=None, help="Path to newline-separated repo names/slugs to skip.")
    parser.add_argument("--cache-db", default=".auth_surface_cache.db", help="SQLite cache path (pass '' to disable).")
    parser.add_argument("--no-cache", action="store_true", help="Ignore existing cache entries.")
    parser.add_argument("-o", "--output", default="screening_report.json", help="Output JSON report path.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging.")


def run_screener_cli(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    screener = AuthSurfaceScreener(
        github_token=args.token,
        min_score=args.min_score,
        max_inactive_days=args.max_inactive_days,
        cache_db_path=args.cache_db or None,
        excluded_names=load_exclude_file(args.exclude_file),
    )

    if args.local:
        res = screener.evaluate_local_directory(args.local)
        m = res.ast_metrics
        print(f"Repository  : {res.full_name}")
        print(f"Frameworks  : {', '.join(res.detected_frameworks) or 'None'}")
        print(f"Endpoints   : {m.total_endpoints} (Protected: {m.protected_endpoints} / Unprotected: {m.unprotected_endpoints} / DynamicID: {m.dynamic_id_endpoints})")
        print(f"Risk Files  : {len(m.high_risk_files)}")
        if m.suspicious_unprotected_endpoints:
            print("Unprotected :")
            for ep in m.suspicious_unprotected_endpoints:
                print(f"  - {ep}")
        Path(args.output).write_text(json.dumps(asdict(res), indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nReport saved -> {args.output}")
        return 0

    if args.repos:
        urls = [r if r.startswith("http") else f"https://github.com/{r}" for r in args.repos]
    else:
        urls = screener.discover_github_repositories(
            min_stars=args.min_stars,
            max_stars=args.max_stars,
            max_per_query=args.max_per_query,
        )

    screener.evaluate_batch(urls, output_json_path=args.output, top_k=args.top_k, use_cache=not args.no_cache)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="authz-audit-screen",
        description="Static AST pre-screener for Python Web API authorization surface coverage.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    add_screener_arguments(parser)
    args = parser.parse_args(argv)
    return run_screener_cli(args)


if __name__ == "__main__":
    sys.exit(main())