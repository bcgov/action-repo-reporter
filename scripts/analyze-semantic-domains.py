#!/usr/bin/env python3
"""Deep semantic domain analyzers for authorization, logging, and token hygiene.

Performs static AST/pattern analysis on controllers, routes, views, loggers,
and authentication modules to detect:
1. Unprotected mutating routes in NestJS, Express, and Django (AUTHZ)
2. Sensitive credential and client error logging leaks (DATA)
3. Non-constant-time token comparisons and hardcoded fallback secrets (AUTH / CRYPTO)
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
from typing import Any


def _is_ignored(path: pathlib.Path) -> bool:
    ignored_parts = {
        "node_modules", "dist", "build", ".git", ".next", ".nuxt",
        "coverage", "__pycache__", "venv", ".venv", "tests", "test",
        "__tests__", "spec", "specs", "e2e", "fixtures", "mocks",
        "migrations", ".pytest_cache",
    }
    if any(p in ignored_parts or p.startswith(".") for p in path.parts):
        return True
    name = path.name.lower()
    return bool(
        re.search(r"(?:^|\.)(test|spec)\.[a-z0-9]+$", name)
        or name.startswith("test_")
        or name.endswith("_test.go")
    )


def _safe_read_lines(file_path: pathlib.Path, repo_root: pathlib.Path | None = None) -> list[str]:
    try:
        if file_path.is_symlink() or not file_path.is_file():
            return []
        if repo_root is not None:
            resolved = file_path.resolve()
            root_resolved = repo_root.resolve()
            if not resolved.is_relative_to(root_resolved):
                return []
        if file_path.stat().st_size > 2 * 1024 * 1024:
            return []
        return file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _is_route_public(route_str: str) -> bool:
    """Check if route path contains dedicated public/auth segments rather than resource substrings."""
    segments = {s.lower() for s in re.split(r"[/._-]", route_str.strip("/")) if s}
    public_segments = {
        "login", "logout", "token", "auth", "callback", "public",
        "health", "healthz", "webhook", "register", "signup",
    }
    return bool(segments & public_segments)


def _strip_js_comments(text: str) -> str:
    """Remove // line comments and /* block comments */ while preserving newlines."""
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if s.startswith(("'", '"', "`")):
            return s
        return "\n" * s.count("\n")

    pattern = re.compile(
        r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/"
    )
    return pattern.sub(_repl, text)


def _strip_py_comments(text: str) -> str:
    """Remove # comments outside string literals while preserving newlines."""
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        in_str: str | None = None
        i = 0
        while i < len(line):
            ch = line[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"'):
                    in_str = ch
                elif ch == "#":
                    out.append("\n" if line.endswith("\n") else "")
                    break
            out.append(ch)
            i += 1
    return "".join(out)


def _iter_call_args(text: str, pattern: re.Pattern[str]) -> list[tuple[str, str]]:
    """Find calls matching `pattern` ending at '(' and return (receiver, balanced_arg_text)."""
    results: list[tuple[str, str]] = []
    for m in pattern.finditer(text):
        recv = m.group(1).lower()
        start = m.end()
        depth = 1
        i = start
        n = len(text)
        in_str: str | None = None
        while i < n and depth > 0:
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"', "`"):
                    in_str = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        if depth == 0:
            results.append((recv, text[start:i - 1]))
    return results


def _split_top_level_args(arg_text: str) -> list[str]:
    """Split a call argument string on commas at paren/brace/bracket depth 0."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_str: str | None = None
    i = 0
    while i < len(arg_text):
        ch = arg_text[i]
        if in_str:
            buf.append(ch)
            if ch == "\\":
                if i + 1 < len(arg_text):
                    buf.append(arg_text[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
                buf.append(ch)
            elif ch in ("(", "{", "["):
                depth += 1
                buf.append(ch)
            elif ch in (")", "}", "]"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                piece = "".join(buf).strip()
                if piece:
                    parts.append(piece)
                buf = []
            else:
                buf.append(ch)
        i += 1
    piece = "".join(buf).strip()
    if piece:
        parts.append(piece)
    return parts


def _nestjs_app_root(path: pathlib.Path, repo_dir: pathlib.Path) -> pathlib.Path:
    """Return the enclosing NestJS app root inside repo_dir.

    In a standard NestJS monorepo (`apps/<name>/...` or `libs/<name>/...`) sharing a root
    `nest-cli.json`/`package.json`, isolate each sub-project directory as its own boundary.
    """
    root = repo_dir.resolve()
    cur = path.resolve().parent
    while cur != root and root in cur.parents:
        if cur.parent != root and cur.parent.name in ("apps", "libs"):
            return cur
        if (cur / "nest-cli.json").is_file() or (cur / "package.json").is_file():
            return cur
        cur = cur.parent
    return root


def _nestjs_global_auth_guard_roots(repo_dir: pathlib.Path) -> set[pathlib.Path]:
    """Detect app roots registering an auth-related APP_GUARD or app.useGlobalGuards(...)."""
    auth_guard_re = re.compile(r"\b\w*(?:auth|jwt|role|perm|oidc|acl|session|keycloak)\w*guard\b", re.I)
    app_guard_provider_re = re.compile(
        r"provide\s*:\s*APP_GUARD\b[^}]{0,200}?use(?:Class|Existing|Factory|Value)\s*:\s*([^,}\n]+)",
        re.S,
    )
    use_global_re = re.compile(r"\b(?:app\.)?(useGlobalGuards)\s*\(", re.I)
    guarded_roots: set[pathlib.Path] = set()
    for p in repo_dir.rglob("*.ts"):
        if _is_ignored(p):
            continue
        if p.name != "main.ts" and not p.name.endswith(".module.ts"):
            continue
        raw = "\n".join(_safe_read_lines(p, repo_dir))
        if not raw:
            continue
        text = _strip_js_comments(raw)
        has_auth_guard = False
        for m in app_guard_provider_re.finditer(text):
            if auth_guard_re.search(m.group(1)):
                has_auth_guard = True
                break
        if not has_auth_guard:
            for _, args_str in _iter_call_args(text, use_global_re):
                if auth_guard_re.search(args_str):
                    has_auth_guard = True
                    break
        if has_auth_guard:
            guarded_roots.add(_nestjs_app_root(p, repo_dir))
    return guarded_roots


def analyze_authz_nestjs(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Detect unprotected mutating endpoints in NestJS controllers."""
    findings = []
    guarded_roots = _nestjs_global_auth_guard_roots(repo_dir)
    ts_files = [p for p in repo_dir.rglob("*.controller.ts") if not _is_ignored(p)]
    all_ts = [p for p in repo_dir.rglob("*.ts") if not _is_ignored(p) and p not in ts_files]
    for p in all_ts:
        lines = _safe_read_lines(p, repo_dir)
        if any("@Controller" in ln for ln in lines):
            ts_files.append(p)

    mutating_verbs = ("@Post", "@Put", "@Delete", "@Patch")
    guard_terms = ("@UseGuards", "@Roles", "@Public", "@Auth")

    for path in sorted(ts_files):
        if _nestjs_app_root(path, repo_dir) in guarded_roots:
            continue
        lines = _safe_read_lines(path, repo_dir)
        rel_path = str(path.relative_to(repo_dir))

        in_class = False
        class_has_guard = False
        class_dec_block: list[str] = []
        method_dec_block: list[str] = []

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()

            # Collect decorator lines
            if stripped.startswith("@"):
                if not in_class:
                    class_dec_block.append(stripped)
                else:
                    method_dec_block.append(stripped)
                continue

            # Class declaration
            m_cls = re.search(r"\bclass\s+(\w+)", line)
            if m_cls and not in_class:
                has_ctrl = any("@Controller" in d for d in class_dec_block)
                if has_ctrl:
                    in_class = True
                    class_has_guard = any(
                        any(term in d for term in ("@UseGuards", "@Roles", "@Auth"))
                        for d in class_dec_block
                    )
                class_dec_block.clear()
                continue

            if not in_class:
                if not stripped.startswith("//") and not stripped.startswith("/*"):
                    class_dec_block.clear()
                continue

            # Method signature: matches `async? methodName(...)`
            m_method = re.search(
                r"(?:public\s+|private\s+|protected\s+)?(?:async\s+)?([a-zA-Z0-9_]+)\s*\([^)]*\)",
                line,
            )
            if m_method and method_dec_block:
                verb = next(
                    (v for v in mutating_verbs if any(v in d for d in method_dec_block)),
                    None,
                )
                if verb and not class_has_guard:
                    # Check if method decorators include guard
                    method_guarded = any(
                        any(term in d for term in guard_terms)
                        for d in method_dec_block
                    )
                    # Check if any route decorator argument is public
                    verb_line = next(d for d in method_dec_block if verb in d)
                    m_route = re.search(r"['\"]([^'\"]+)['\"]", verb_line)
                    route_path = m_route.group(1) if m_route else ""

                    if not method_guarded and not _is_route_public(route_path):
                        snippet = f"{verb_line}\n{line.strip()}"
                        findings.append({
                            "severity": "Medium",
                            "rule_id": "authz.nestjs.unprotected-mutating-endpoint",
                            "authz_verification": "unverified",
                            "title": f"Unprotected mutating endpoint in NestJS controller ({verb.lstrip('@')})",
                            "evidence": [{
                                "file": rel_path,
                                "line": idx,
                                "snippet": snippet[:200],
                            }],
                            "impact": "No controller/method guard or APP_GUARD was detected by static inspection; verify whether authentication/authorization is enforced by middleware, gateway, or reverse proxy before treating as High.",
                            "recommendation": "Decorate the controller or method with `@UseGuards(JwtAuthGuard)` and appropriate role authorization decorators (or confirm upstream auth middleware).",
                            "domain": "AUTHZ",
                            "source": "semantic-analyzer",
                            "cwes": [284, 862],
                            "owasp": "A01 Broken Access Control",
                        })
                method_dec_block.clear()
                continue

            # Statement boundary: clear method decorator block if non-decorator code intervenes
            if stripped and not stripped.startswith("//") and not stripped.startswith("/*"):
                if not any(stripped.startswith(k) for k in ("public", "private", "protected", "async")):
                    method_dec_block.clear()

            # Class closed
            if in_class and stripped == "}":
                in_class = False
                class_has_guard = False
                method_dec_block.clear()

    return findings


def _express_parent_guarded_files(
    repo_dir: pathlib.Path,
    middleware_auth_re: re.Pattern[str],
) -> set[pathlib.Path]:
    """Return route files mounted exclusively under auth middleware in parent Express app/server files."""
    guarded_mounts: set[pathlib.Path] = set()
    unguarded_mounts: set[pathlib.Path] = set()
    mount_candidates = [
        p for p in repo_dir.rglob("*")
        if p.suffix in (".js", ".ts", ".mjs", ".cjs")
        and not _is_ignored(p)
        and any(k in p.name.lower() for k in ("app", "server", "index", "route", "router"))
    ]
    require_re = re.compile(
        r"(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['\"](\.[^'\"]+)['\"]\s*\)"
        r"|import\s+(\w+)\s+from\s+['\"](\.[^'\"]+)['\"]"
    )
    use_call_re = re.compile(r"\b(\w+)\.use\s*\(", re.I)

    def _resolve_import(importer: pathlib.Path, spec: str) -> pathlib.Path | None:
        base = (importer.parent / spec).resolve()
        root = repo_dir.resolve()
        if not base.is_relative_to(root):
            return None
        for cand in (
            base,
            pathlib.Path(f"{base}.js"),
            pathlib.Path(f"{base}.ts"),
            base / "index.js",
            base / "index.ts",
        ):
            if cand.is_file() and cand.resolve().is_relative_to(root):
                return cand.resolve()
        return None

    for p in mount_candidates:
        raw = "\n".join(_safe_read_lines(p, repo_dir))
        if not raw:
            continue
        text = _strip_js_comments(raw)
        imports: dict[str, pathlib.Path] = {}
        for m in require_re.finditer(text):
            ident = m.group(1) or m.group(3)
            spec = m.group(2) or m.group(4)
            target = _resolve_import(p, spec)
            if ident and target:
                imports[ident] = target
        if not imports:
            continue
        global_auth_by_recv: dict[str, bool] = {}
        for recv, arg_text in _iter_call_args(text, use_call_re):
            parts = _split_top_level_args(arg_text)
            if not parts:
                continue
            referenced_any = False
            seen_auth = global_auth_by_recv.get(recv, False)
            for part in parts:
                if part.startswith(("'", '"')):
                    continue
                if part in imports:
                    referenced_any = True
                    target = imports[part]
                    if seen_auth:
                        guarded_mounts.add(target)
                    else:
                        unguarded_mounts.add(target)
                elif middleware_auth_re.search(part):
                    seen_auth = True
            if not referenced_any:
                # Global middleware applies only to the same receiver (`app` vs `router`),
                # and only when mounted without a path prefix or on `/`.
                first_is_nonroot_path = (
                    parts[0].startswith(("'", '"', "`"))
                    and parts[0].strip("'\"`") not in ("", "/")
                )
                if seen_auth and not first_is_nonroot_path:
                    global_auth_by_recv[recv] = True
    return guarded_mounts - unguarded_mounts


def analyze_authz_express(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Detect unprotected mutating routes in Express route handlers."""
    findings = []
    route_files = [
        p for p in repo_dir.rglob("*")
        if p.suffix in (".js", ".ts")
        and not _is_ignored(p)
        and (
            "route" in p.name.lower()
            or "router" in p.name.lower()
            or "server" in p.name.lower()
            or "app" in p.name.lower()
        )
    ]

    mutating_re = re.compile(
        r"\b(router|app)\.(post|put|delete|patch)\s*\(\s*(['\"][^'\"]+['\"])\s*,(.*)",
        re.I,
    )
    middleware_auth_re = re.compile(
        r"\b(?:auth|authenticate|jwt|verify(?:Token)?|guard|requireAuth|checkRole|isLoggedIn|isAuthenticated|checkJwt|validateToken|oidc|keycloak\.protect|passport\.authenticate)\b",
        re.I,
    )
    router_use_re = re.compile(
        r"\b(router|app)\.use\s*\((.*)\)",
        re.I,
    )
    parent_guarded = _express_parent_guarded_files(repo_dir, middleware_auth_re)

    for path in sorted(route_files):
        if path.resolve() in parent_guarded:
            continue
        lines = _safe_read_lines(path, repo_dir)
        rel_path = str(path.relative_to(repo_dir))

        router_guarded: set[str] = set()

        for idx, line in enumerate(lines, 1):
            # Check for router-level middleware registrations: router.use(requireAuth)
            m_use = router_use_re.search(line)
            if m_use:
                obj_name = m_use.group(1).lower()
                use_args = m_use.group(2)
                if middleware_auth_re.search(use_args):
                    router_guarded.add(obj_name)

            m = mutating_re.search(line)
            if not m:
                continue

            obj = m.group(1).lower()
            verb = m.group(2).upper()
            route_str = m.group(3).strip("'\"")
            rest_of_line = m.group(4)

            # If the router or app has file-level auth middleware preceding this route, route is protected
            if obj in router_guarded:
                continue

            # Skip public auth routes by segment match
            if _is_route_public(route_str):
                continue

            # Accumulate multi-line route definition if closing paren is on later line
            statement = rest_of_line
            cur = idx
            while cur < len(lines) and ")" not in statement and cur < idx + 5:
                statement += " " + lines[cur].strip()
                cur += 1

            # Extract arguments between the path and the terminal handler
            # Split statement up to closing paren
            call_body = statement.split(")", 1)[0]
            args = [a.strip() for a in call_body.split(",") if a.strip()]

            # If args has <= 1 entry, only the terminal handler was passed (no middleware)
            # If args has > 1 entries, middlewares are args[:-1]
            has_auth_middleware = False
            if len(args) > 1:
                middleware_args = args[:-1]
                has_auth_middleware = any(middleware_auth_re.search(arg) for arg in middleware_args)

            if not has_auth_middleware:
                findings.append({
                    "severity": "Medium",
                    "rule_id": "authz.express.unauthenticated-mutating-route",
                    "authz_verification": "unverified",
                    "title": f"Unauthenticated mutating route in Express ({verb} {route_str})",
                    "evidence": [{
                        "file": rel_path,
                        "line": idx,
                        "snippet": line.strip()[:200],
                    }],
                    "impact": "No inline or parent-router auth middleware was detected by static inspection; verify whether authentication is enforced by an API gateway, custom middleware, or reverse proxy before treating as High.",
                    "recommendation": "Insert authentication and authorization middleware (e.g. `passport.authenticate` or `verifyToken`) before the route handler, or confirm upstream enforcement.",
                    "domain": "AUTHZ",
                    "source": "semantic-analyzer",
                    "cwes": [284, 862],
                    "owasp": "A01 Broken Access Control",
                })

    return findings


def _django_app_scope(path: pathlib.Path, repo_dir: pathlib.Path) -> pathlib.Path:
    """Return the enclosing Django project root (dir containing manage.py) inside repo_dir."""
    root = repo_dir.resolve()
    cur = path.resolve().parent
    while cur != root and root in cur.parents:
        if (cur / "manage.py").is_file():
            return cur
        cur = cur.parent
    return root


def _is_non_prod_settings_file(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in ("test", "dev", "local", "example", "sample"))


def _django_extract_default_perms(node: ast.expr) -> list[str] | None:
    if isinstance(node, (ast.List, ast.Tuple)):
        return [
            elt.value for elt in node.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
        ]
    return None


def _django_global_protections(
    repo_dir: pathlib.Path,
) -> tuple[dict[pathlib.Path, bool], dict[pathlib.Path, bool], dict[pathlib.Path, set[tuple[str, str]]]]:
    """Inspect Django settings.py and urls.py per project root for global auth protections.

    Returns (login_mw_by_root, drf_default_perm_by_root, url_wrapped_only_by_root).
    Note: Django's built-in AuthenticationMiddleware attaches request.user only; it
    does not reject unauthenticated requests, so it is intentionally excluded.
    `url_wrapped_only_by_root` only contains `(module_hint, view_name)` pairs that have
    at least one `login_required(...)` mount and zero unwrapped mounts in the project root.
    """
    login_mw_by_root: dict[pathlib.Path, bool] = {}
    drf_perm_by_root: dict[pathlib.Path, bool] = {}
    wrapped_mounts: dict[pathlib.Path, set[tuple[str, str]]] = {}
    unwrapped_mounts: dict[pathlib.Path, set[tuple[str, str]]] = {}
    login_mw_re = re.compile(
        r"LoginRequiredMiddleware|GlobalLoginRequired|RequireLoginMiddleware|"
        r"AuthRequiredMiddleware|KeycloakMiddleware|OIDCAuthentication",
        re.I,
    )
    def _split_view_ref(expr: str, import_map: dict[str, tuple[str, bool]]) -> tuple[str, str]:
        """Return normalized (module_path, view_name) so mixed import styles cancel in set diffs."""
        parts = expr.split(".")
        vname = parts[-1]
        if len(parts) > 1:
            mod_alias = ".".join(parts[:-1])
            mapped = import_map.get(mod_alias)
            if mapped:
                mod_hint = mapped[0]
            else:
                base = import_map.get(parts[0])
                if base:
                    mod_hint = ".".join([base[0], *parts[1:-1]])
                else:
                    mod_hint = mod_alias
        else:
            mapped = import_map.get(vname)
            mod_hint = mapped[0] if mapped else ""
        return mod_hint.replace(".", "/").strip("/").lower(), vname

    def _call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return ""

    def _expr_dotted(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = _expr_dotted(node.value)
            return f"{prefix}.{node.attr}" if prefix else None
        return None

    def _collect_url_view_refs(
        node: ast.AST,
        wrapped: bool,
        import_map: dict[str, tuple[str, bool]],
        scope: pathlib.Path,
    ) -> None:
        if isinstance(node, ast.Call):
            cname = _call_name(node.func)
            if cname == "login_required":
                for arg in node.args[:1]:
                    _collect_url_view_refs(arg, True, import_map, scope)
                return
            if cname == "include":
                return
            if cname == "as_view":
                dotted = _expr_dotted(node.func.value) if isinstance(node.func, ast.Attribute) else None
                if dotted:
                    target = wrapped_mounts if wrapped else unwrapped_mounts
                    target.setdefault(scope, set()).add(_split_view_ref(dotted, import_map))
                return
            # Non-auth wrappers like csrf_exempt(view), never_cache(view), cache_page(60)(view).
            if isinstance(node.func, ast.Call):
                for arg in node.args:
                    _collect_url_view_refs(arg, wrapped, import_map, scope)
                return
            for arg in node.args:
                _collect_url_view_refs(arg, wrapped, import_map, scope)
            return
        dotted = _expr_dotted(node)
        if dotted and dotted not in ("login_required", "include") and not dotted.endswith((".login_required", ".include")):
            target = wrapped_mounts if wrapped else unwrapped_mounts
            target.setdefault(scope, set()).add(_split_view_ref(dotted, import_map))

    def _resolve_py_import_module(urls_file: pathlib.Path, level: int, module: str | None) -> str:
        if level > 0:
            base = urls_file.resolve().parent
            for _ in range(level - 1):
                base = base.parent
            try:
                rel_dir = base.relative_to(repo_dir.resolve()).as_posix()
            except ValueError:
                rel_dir = ""
            parts = [rel_dir] if rel_dir and rel_dir != "." else []
            if module:
                parts.append(module.replace(".", "/"))
            return "/".join(parts)
        return (module or "").replace(".", "/")

    for p in sorted(repo_dir.rglob("*.py")):
        if _is_ignored(p):
            continue
        name = p.name.lower()
        scope = _django_app_scope(p, repo_dir)
        if "settings" in name and not _is_non_prod_settings_file(name):
            raw = "\n".join(_safe_read_lines(p, repo_dir))
            if not raw:
                continue
            try:
                tree = ast.parse(raw, filename=str(p))
            except SyntaxError:
                continue
            last_login_mw: bool | None = None
            last_perms: list[str] | None = None
            saw_rf = False
            for node in tree.body:
                if not isinstance(node, ast.Assign):
                    continue
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "MIDDLEWARE":
                        if isinstance(node.value, (ast.List, ast.Tuple)):
                            last_login_mw = any(
                                isinstance(elt, ast.Constant)
                                and isinstance(elt.value, str)
                                and bool(login_mw_re.search(elt.value))
                                for elt in node.value.elts
                            )
                        else:
                            # Non-literal replacement cannot be statically verified as enforcing login.
                            last_login_mw = False
                    elif isinstance(tgt, ast.Name) and tgt.id == "REST_FRAMEWORK":
                        saw_rf = True
                        last_perms = None
                        if isinstance(node.value, ast.Dict):
                            for k, v in zip(node.value.keys, node.value.values):
                                if isinstance(k, ast.Constant) and k.value == "DEFAULT_PERMISSION_CLASSES":
                                    last_perms = _django_extract_default_perms(v)
                    elif (
                        isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.value, ast.Name)
                        and tgt.value.id == "REST_FRAMEWORK"
                        and isinstance(tgt.slice, ast.Constant)
                        and tgt.slice.value == "DEFAULT_PERMISSION_CLASSES"
                    ):
                        saw_rf = True
                        last_perms = _django_extract_default_perms(node.value)
            if last_login_mw is not None:
                login_mw_by_root[scope] = last_login_mw
            if saw_rf:
                is_auth_default = bool(
                    last_perms
                    and not any("AllowAny" in pr for pr in last_perms)
                    and any(
                        any(ok in pr for ok in ("IsAuthenticated", "IsAdminUser", "DjangoModelPermissions"))
                        for pr in last_perms
                    )
                )
                drf_perm_by_root[scope] = is_auth_default
        elif name == "urls.py":
            raw = "\n".join(_safe_read_lines(p, repo_dir))
            if not raw:
                continue
            try:
                utree = ast.parse(raw, filename=str(p))
            except SyntaxError:
                continue
            import_map: dict[str, tuple[str, bool]] = {}
            for unode in utree.body:
                if isinstance(unode, ast.ImportFrom):
                    mod_path = _resolve_py_import_module(p, unode.level, unode.module)
                    for alias in unode.names:
                        local = alias.asname or alias.name
                        if unode.module:
                            # `from pkg.views import View` -> module is `pkg/views`,
                            # `from . import views` -> module is `<rel>/views`.
                            candidate = f"{mod_path}/{alias.name}" if mod_path else alias.name
                            cand_file = repo_dir / f"{candidate}.py"
                            if cand_file.is_file() or (repo_dir / candidate).is_dir():
                                import_map[local] = (candidate, True)
                            else:
                                import_map[local] = (mod_path, False)
                        else:
                            # `from . import views`
                            candidate = f"{mod_path}/{alias.name}" if mod_path else alias.name
                            import_map[local] = (candidate, True)
                elif isinstance(unode, ast.Import):
                    for alias in unode.names:
                        local = alias.asname or alias.name.split(".")[0]
                        import_map[local] = (alias.name.replace(".", "/"), True)
            for unode in ast.walk(utree):
                if isinstance(unode, ast.Call) and _call_name(unode.func) in ("path", "re_path", "url"):
                    if len(unode.args) >= 2:
                        _collect_url_view_refs(unode.args[1], False, import_map, scope)

    url_wrapped_only: dict[pathlib.Path, set[tuple[str, str]]] = {}
    for scope, wset in wrapped_mounts.items():
        uset = unwrapped_mounts.get(scope, set())
        url_wrapped_only[scope] = wset - uset
    return login_mw_by_root, drf_perm_by_root, url_wrapped_only


def _is_django_view_url_wrapped(
    rel_path: str,
    view_name: str,
    url_wrapped: set[tuple[str, str]],
) -> bool:
    """Match a view's module path and name against wrapped-only URL mounts."""
    norm = rel_path.replace("\\", "/").lower()
    if norm.endswith(".py"):
        norm = norm[:-3]
    for mod_hint, vname in url_wrapped:
        if vname != view_name:
            continue
        if not mod_hint:
            return True
        if norm == mod_hint or norm.endswith("/" + mod_hint) or mod_hint.endswith("/" + vname.lower()):
            if mod_hint.endswith("/" + vname.lower()):
                parent_mod = mod_hint[: -(len(vname) + 1)]
                if norm == parent_mod or norm.endswith("/" + parent_mod):
                    return True
            else:
                return True
    return False


def analyze_authz_django(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Detect unprotected mutating views in Django applications using AST parsing."""
    findings = []
    login_mw_by_root, drf_perm_by_root, url_wrapped_by_root = _django_global_protections(repo_dir)
    py_files = [
        p for p in repo_dir.rglob("*.py")
        if not _is_ignored(p)
        and ("views" in p.name.lower() or "viewsets" in p.name.lower() or "api" in p.name.lower())
    ]

    for path in sorted(py_files):
        scope = _django_app_scope(path, repo_dir)
        has_login_mw = login_mw_by_root.get(scope, False)
        has_drf_default_perm = drf_perm_by_root.get(scope, False)
        url_wrapped = url_wrapped_by_root.get(scope, set())
        lines = _safe_read_lines(path, repo_dir)
        rel_path = str(path.relative_to(repo_dir))
        content = "\n".join(lines)
        if not content.strip():
            continue

        try:
            tree = ast.parse(content, filename=str(path))
        except SyntaxError:
            continue

        for node in tree.body:
            # 1. Function-Based Views
            if isinstance(node, ast.FunctionDef):
                has_request_arg = any(arg.arg == "request" for arg in node.args.args)
                if not has_request_arg:
                    continue

                if _is_route_public(node.name):
                    continue

                is_protected = False
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Name) and dec.id in (
                        "login_required", "permission_required", "staff_member_required",
                    ):
                        is_protected = True
                    elif isinstance(dec, ast.Call):
                        fn_name = ""
                        if isinstance(dec.func, ast.Name):
                            fn_name = dec.func.id
                        elif isinstance(dec.func, ast.Attribute):
                            fn_name = dec.func.attr
                        if fn_name in ("login_required", "permission_required", "staff_member_required"):
                            is_protected = True
                        elif fn_name == "permission_classes" and dec.args:
                            if isinstance(dec.args[0], (ast.List, ast.Tuple)):
                                classes = [
                                    elt.id for elt in dec.args[0].elts
                                    if isinstance(elt, ast.Name)
                                ]
                                if (
                                    any(c in ("IsAuthenticated", "IsAdminUser") for c in classes)
                                    and "AllowAny" not in classes
                                ):
                                    is_protected = True

                # Check if function body contains mutation checks or mutations
                mutating = False
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Compare):
                        src = ast.unparse(sub)
                        if "request.method" in src and any(v in src for v in ("POST", "PUT", "DELETE", "PATCH")):
                            mutating = True
                            break

                if mutating and not is_protected and not has_login_mw and not _is_django_view_url_wrapped(rel_path, node.name, url_wrapped):
                    line_no = node.lineno
                    snippet = lines[line_no - 1].strip() if line_no <= len(lines) else f"def {node.name}(request):"
                    findings.append({
                        "severity": "Medium",
                        "rule_id": "authz.django.unprotected-mutating-view",
                        "authz_verification": "unverified",
                        "title": f"Unprotected mutating Django view function: {node.name}",
                        "evidence": [{
                            "file": rel_path,
                            "line": line_no,
                            "snippet": snippet[:200],
                        }],
                        "impact": "No per-view decorator or recognized global login middleware was detected by static inspection; verify whether authentication is enforced via custom middleware, URL wrappers, or upstream proxy before treating as High.",
                        "recommendation": "Decorate the view with `@login_required` or apply DRF permission classes requiring authentication, or confirm upstream auth middleware.",
                        "domain": "AUTHZ",
                        "source": "semantic-analyzer",
                        "cwes": [284, 862],
                        "owasp": "A01 Broken Access Control",
                    })

            # 2. Class-Based Views / DRF ViewSets
            elif isinstance(node, ast.ClassDef):
                base_names = []
                for b in node.bases:
                    if isinstance(b, ast.Name):
                        base_names.append(b.id)
                    elif isinstance(b, ast.Attribute):
                        base_names.append(b.attr)

                if not any(b in ("View", "APIView", "ViewSet", "ModelViewSet") for b in base_names):
                    continue

                has_auth_mixin = any(
                    m in ("LoginRequiredMixin", "PermissionRequiredMixin") for m in base_names
                )

                # Inspect class body exclusively for mutating methods and permission_classes
                has_mutating_method = any(
                    isinstance(sub, ast.FunctionDef)
                    and sub.name in ("post", "put", "delete", "patch", "create", "update", "destroy")
                    for sub in node.body
                )
                if not has_mutating_method:
                    continue

                perm_classes: list[str] = []
                has_perm_attr = False
                is_literal_empty_perm = False
                for sub in node.body:
                    if isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == "permission_classes":
                                has_perm_attr = True
                                if isinstance(sub.value, (ast.List, ast.Tuple)):
                                    if len(sub.value.elts) == 0:
                                        is_literal_empty_perm = True
                                    else:
                                        for elt in sub.value.elts:
                                            if isinstance(elt, ast.Name):
                                                perm_classes.append(elt.id)
                                            elif isinstance(elt, ast.Attribute):
                                                perm_classes.append(elt.attr)

                explicit_opt_out = has_perm_attr and (is_literal_empty_perm or "AllowAny" in perm_classes)
                is_drf_base = any(b in ("APIView", "ViewSet", "ModelViewSet") for b in base_names)
                protected_globally = has_login_mw or (is_drf_base and has_drf_default_perm and not has_perm_attr)
                is_protected = (
                    _is_django_view_url_wrapped(rel_path, node.name, url_wrapped)
                    or has_auth_mixin
                    or protected_globally
                    or (
                        has_perm_attr
                        and len(perm_classes) > 0
                        and "AllowAny" not in perm_classes
                        and any(c in ("IsAuthenticated", "IsAdminUser") for c in perm_classes)
                    )
                )

                if not is_protected:
                    line_no = node.lineno
                    snippet = lines[line_no - 1].strip() if line_no <= len(lines) else f"class {node.name}:"
                    if explicit_opt_out:
                        sev = "High"
                        rule_id = "authz.django.explicit-open-cbv"
                        ver = "explicit_allow_any" if "AllowAny" in perm_classes else "explicit_empty_permissions"
                        impact = "State-changing class-based view explicitly clears or opens `permission_classes`, allowing unauthenticated API invocation."
                    else:
                        sev = "Medium"
                        rule_id = "authz.django.unprotected-mutating-cbv"
                        ver = "unverified"
                        impact = "No authentication mixin, permission class, or recognized global protection was detected by static inspection; verify middleware or upstream auth before treating as High."
                    findings.append({
                        "severity": sev,
                        "rule_id": rule_id,
                        "authz_verification": ver,
                        "title": f"Django class-based view lacking authentication or permission classes: {node.name}",
                        "evidence": [{
                            "file": rel_path,
                            "line": line_no,
                            "snippet": snippet[:200],
                        }],
                        "impact": impact,
                        "recommendation": "Add `LoginRequiredMixin` or declare `permission_classes = [IsAuthenticated]` on the view.",
                        "domain": "AUTHZ",
                        "source": "semantic-analyzer",
                        "cwes": [284, 862],
                        "owasp": "A01 Broken Access Control",
                    })

    return findings


def _consume_quoted(text: str, start: int, quote: str) -> int:
    """Return index just past the matching unescaped quote character."""
    i = start + 1
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == quote:
            return i + 1
        else:
            i += 1
    return n


def _scan_js_segment(text: str, start: int = 0, *, stop_on_brace: bool = False) -> tuple[int, str, list[str]]:
    """Strip static string/template prose while preserving balanced ${...} expressions."""
    out: list[str] = []
    exprs: list[str] = []
    i = start
    n = len(text)
    depth = 1 if stop_on_brace else 0

    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            i = _consume_quoted(text, i, ch)
            out.append(ch * 2)
        elif ch == "`":
            i += 1
            out.append(" ")
            while i < n:
                tch = text[i]
                if tch == "\\":
                    i += 2
                elif tch == "`":
                    i += 1
                    break
                elif tch == "$" and i + 1 < n and text[i + 1] == "{":
                    next_i, expr_stripped, sub_exprs = _scan_js_segment(text, i + 2, stop_on_brace=True)
                    out.append(" " + expr_stripped + " ")
                    exprs.append(expr_stripped)
                    exprs.extend(sub_exprs)
                    i = next_i
                else:
                    i += 1
            out.append(" ")
        elif stop_on_brace and ch == "{":
            depth += 1
            out.append(ch)
            i += 1
        elif stop_on_brace and ch == "}":
            depth -= 1
            i += 1
            if depth == 0:
                break
            out.append(ch)
        else:
            out.append(ch)
            i += 1

    return i, "".join(out), exprs


def analyze_sensitive_logging(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Detect raw HTTP client error object logging and direct token logging."""
    findings = []
    code_files = [
        p for p in repo_dir.rglob("*")
        if p.suffix in (".ts", ".js", ".py") and not _is_ignored(p)
    ]

    # Matches bare error object arguments passed to logger (e.g. logger.error(err) or logger.error(err, context))
    raw_err_re = re.compile(
        r"\b(?:logger|console)\.(?:error|warn|debug|info)\s*\((?:[^)]*,\s*)?\b(err|error|axiosError|e)\b(?!\s*[:.\[])(?:\s*[,)])",
        re.I,
    )
    raw_axios_err_re = re.compile(
        r"\b(?:logger|console)\.(?:error|warn|debug|info)\s*\((?:[^)]*,\s*)?\b(?:axiosError|httpError|(?:err|error|e)\.(?:config|request|response|headers))\b(?!\s*[:.\[])(?:\s*[,)])",
        re.I,
    )

    logger_call_re = re.compile(
        r"\b(?:logger|console)\.(?:log|info|debug|warn|error)\s*\((.*)\)",
        re.I,
    )

    for path in sorted(code_files):
        lines = _safe_read_lines(path, repo_dir)
        rel_path = str(path.relative_to(repo_dir))
        content = "\n".join(lines)

        # 1. Raw HTTP client error object logging
        # Only flag if the error explicitly accesses HTTP client properties or appears in an immediate HTTP catch block
        has_http_client = bool(re.search(r"\b(?:axios|fetch|request|urllib|httpx)\b", content, re.I))
        if has_http_client:
            for idx, line in enumerate(lines, 1):
                is_match = bool(raw_axios_err_re.search(line))
                if not is_match and raw_err_re.search(line):
                    chunk = "\n".join(lines[max(0, idx - 7):idx])
                    if re.search(r"\b(?:axios(?:\.\w+)?|fetch|https?\.request|https?\.get|https?\.post|requests(?:\.\w+)?|httpx(?:\.\w+)?|urllib\.request\.urlopen)\s*\(", chunk, re.I):
                        is_match = True
                if is_match:
                    findings.append({
                        "severity": "Medium",
                        "rule_id": "data.raw-http-error-logging",
                        "title": "Raw HTTP client error object passed directly to logger",
                        "evidence": [{
                            "file": rel_path,
                            "line": idx,
                            "snippet": line.strip()[:200],
                        }],
                        "impact": "Serializing raw HTTP client error objects directly to logs exposes full request configurations, which frequently contain Authorization headers and Bearer tokens.",
                        "recommendation": "Log only `error.message` or `error.code` rather than serializing the entire HTTP error object.",
                        "domain": "DATA",
                        "source": "semantic-analyzer",
                        "cwes": [532],
                        "owasp": "A09 Security Logging and Monitoring Failures",
                    })

        # 2. Direct token / authorization header logging (excluding static string literals)
        for idx, line in enumerate(lines, 1):
            m_call = logger_call_re.search(line)
            if not m_call:
                continue

            arg_content = m_call.group(1).strip()
            is_leak = False
            matched_kw = ""

            _, stripped, tmpl_exprs = _scan_js_segment(arg_content)

            # Check balanced ${...} interpolations in template literals
            for expr in tmpl_exprs:
                m_tmpl = re.search(
                    r"\b(token|jwt|accessToken|refreshToken|bearer|client_secret)\b",
                    expr,
                    re.I,
                )
                if m_tmpl and not any(fp in expr.lower() for fp in ("token.length", "token.id", "tokencount")):
                    is_leak = True
                    matched_kw = m_tmpl.group(1)
                    break

            if not is_leak:
                m_fstr = re.search(
                    r'f[\'"].*?\{[^}]*\b(token|jwt|accessToken|refreshToken|bearer|client_secret)\b[^}]*\}.*?[\'"]',
                    arg_content,
                    re.I,
                )
                if m_fstr:
                    is_leak = True
                    matched_kw = m_fstr.group(1)

            # Check for header authorization expression
            if not is_leak and re.search(
                r"\breq\.headers(?:\.authorization|\[[\"']authorization[\"']\])",
                arg_content,
                re.I,
            ):
                is_leak = True
                matched_kw = "req.headers.authorization"

            # Check for token variables outside static string and template prose
            if not is_leak:
                m_var = re.search(
                    r"\b(token|jwt|accessToken|refreshToken|bearer|client_secret)\b(?!\s*[:.\[])",
                    stripped,
                    re.I,
                )
                if m_var:
                    # Filter out non-sensitive metric names like tokenCount or totalLength
                    var_name = m_var.group(1)
                    if not any(fp in line.lower() for fp in ("token.length", "token.id", "tokencount")):
                        is_leak = True
                        matched_kw = var_name

            if is_leak:
                findings.append({
                    "severity": "High",
                    "rule_id": "data.credential-logging",
                    "title": f"Potential credential or authorization token disclosure in logger call ({matched_kw})",
                    "evidence": [{
                        "file": rel_path,
                        "line": idx,
                        "snippet": line.strip()[:200],
                    }],
                    "impact": "Writing tokens, credentials, or raw authorization headers to logs leaks sensitive authentication secrets to log storage and monitoring pipelines.",
                    "recommendation": "Redact authorization tokens and sensitive credential headers prior to emitting log records.",
                    "domain": "DATA",
                    "source": "semantic-analyzer",
                    "cwes": [532],
                    "owasp": "A09 Security Logging and Monitoring Failures",
                })

    return findings


def analyze_token_crypto_hygiene(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Detect non-constant-time token comparisons and hardcoded fallback secrets."""
    findings = []
    code_files = [
        p for p in repo_dir.rglob("*")
        if p.suffix in (".ts", ".js", ".py") and not _is_ignored(p)
    ]

    timing_re = re.compile(
        r"\b(token|signature|hmac|expectedHash|calculatedHash)\s*===?\s*(?!\s*(?:null|undefined|''|\"\"|None|\d+))\b([a-zA-Z0-9_.]+)",
        re.I,
    )

    fallback_secret_patterns = [
        # Python: os.environ.get('SECRET_KEY', 'default') inside call
        re.compile(
            r"os\.environ\.get\(\s*['\"](?:JWT_SECRET|SECRET_KEY|TOKEN_SECRET)['\"]\s*,\s*['\"][^'\"]{3,}['\"]\s*\)",
            re.I,
        ),
        # Python: os.environ.get('SECRET_KEY') or 'default'
        re.compile(
            r"(?:os\.environ\.get\(\s*['\"](?:JWT_SECRET|SECRET_KEY|TOKEN_SECRET)['\"][^)]*\)|os\.environ\[\s*['\"](?:JWT_SECRET|SECRET_KEY|TOKEN_SECRET)['\"]\s*\])\s*or\s*['\"][^'\"]{3,}['\"]",
            re.I,
        ),
        # JavaScript / TypeScript: process.env.SECRET || 'default' or ?? 'default'
        re.compile(
            r"process\.env\.(?:JWT_SECRET|SECRET_KEY|TOKEN_SECRET)\s*(?:\|\||\?\?)\s*['\"][^'\"]{3,}['\"]",
            re.I,
        ),
    ]

    for path in sorted(code_files):
        lines = _safe_read_lines(path, repo_dir)
        rel_path = str(path.relative_to(repo_dir))

        for idx, line in enumerate(lines, 1):
            # Timing attack check
            m_time = timing_re.search(line)
            if m_time and not any(safe in line for safe in ("timingSafeEqual", "compare_digest", "typeof")):
                findings.append({
                    "severity": "Medium",
                    "rule_id": "crypto.non-constant-time-compare",
                    "title": "Non-constant-time comparison for authentication token or cryptographic hash",
                    "evidence": [{
                        "file": rel_path,
                        "line": idx,
                        "snippet": line.strip()[:200],
                    }],
                    "impact": "Standard equality comparison terminates early on first byte mismatch, leaking secret timing differences to attackers via side-channel analysis.",
                    "recommendation": "Use `crypto.timingSafeEqual()` in Node.js or `hmac.compare_digest()` in Python for constant-time comparison.",
                    "domain": "CRYPTO",
                    "source": "semantic-analyzer",
                    "cwes": [208, 327],
                    "owasp": "A02 Cryptographic Failures",
                })

            # Hardcoded fallback secret check
            if any(p.search(line) for p in fallback_secret_patterns):
                findings.append({
                    "severity": "High",
                    "rule_id": "auth.hardcoded-fallback-secret",
                    "title": "Hardcoded fallback secret for cryptographic token signing",
                    "evidence": [{
                        "file": rel_path,
                        "line": idx,
                        "snippet": line.strip()[:200],
                    }],
                    "impact": "If the environment secret is missing or unset, the application silently signs or validates tokens using an insecure default key.",
                    "recommendation": "Fail closed at application startup if required authentication secrets are omitted from the environment.",
                    "domain": "AUTH",
                    "source": "semantic-analyzer",
                    "cwes": [798, 321],
                    "owasp": "A07 Identification and Authentication Failures",
                })

    return findings


def analyze_semantic_domains(repo_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Run all semantic analyzers across repo tree and return findings list."""
    findings: list[dict[str, Any]] = []
    findings.extend(analyze_authz_nestjs(repo_dir))
    findings.extend(analyze_authz_express(repo_dir))
    findings.extend(analyze_authz_django(repo_dir))
    findings.extend(analyze_sensitive_logging(repo_dir))
    findings.extend(analyze_token_crypto_hygiene(repo_dir))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo_dir", nargs="?", default="target", help="Path to repository root (default: target)")
    args = parser.parse_args()
    results = analyze_semantic_domains(pathlib.Path(args.repo_dir))
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
