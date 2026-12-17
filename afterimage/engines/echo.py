"""ECHO — Project Structure Engine powered by Tree-sitter."""

from __future__ import annotations

import os
import posixpath
import re
import sys
from dataclasses import dataclass, field
from typing import Any

from afterimage.ingest import SourceFile
from afterimage.schema import EvidenceItem, GraphEdge, GraphNode

try:
    from tree_sitter import Language, Parser
    import tree_sitter_javascript
    import tree_sitter_python

    TREE_SITTER_AVAILABLE = True
except Exception:  # pragma: no cover - fallback if native bindings unavailable
    TREE_SITTER_AVAILABLE = False

PYTHON_STDLIB = set(getattr(sys, "stdlib_module_names", set())) | {
    "os",
    "sys",
    "json",
    "re",
    "math",
    "time",
    "datetime",
    "pathlib",
    "typing",
    "collections",
    "itertools",
    "functools",
    "hashlib",
    "sqlite3",
    "subprocess",
    "shutil",
    "tempfile",
    "zipfile",
    "dataclasses",
    "logging",
    "unittest",
    "urllib",
    "http",
    "io",
    "csv",
    "uuid",
    "enum",
    "abc",
    "contextlib",
    "copy",
    "inspect",
    "traceback",
    "ast",
    "posixpath",
    "html",
}

NODE_BUILTINS = {
    "fs",
    "path",
    "http",
    "https",
    "crypto",
    "os",
    "url",
    "util",
    "events",
    "stream",
    "buffer",
    "child_process",
    "querystring",
    "zlib",
    "assert",
    "readline",
    "node:fs",
    "node:path",
    "node:http",
    "node:crypto",
}


@dataclass
class SymbolDef:
    node_id: str
    name: str
    kind: str  # function | class | route
    file_path: str
    line_start: int
    line_end: int
    params: list[str] = field(default_factory=list)
    has_varargs: bool = False
    is_method: bool = False
    required_params: int = 0
    max_params: int | None = None
    decorators: list[str] = field(default_factory=list)


@dataclass
class ImportRef:
    file_path: str
    module: str
    names: list[str]
    line: int
    snippet: str
    is_relative: bool = False
    resolved_file: str | None = None
    external_pkg: str | None = None


@dataclass
class CallRef:
    caller_file: str
    caller_symbol_id: str
    callee_name: str
    arg_count: int
    kwarg_names: list[str]
    line: int
    snippet: str


@dataclass
class EnvRef:
    file_path: str
    key: str
    has_default: bool
    line: int
    snippet: str


@dataclass
class RouteRef:
    node_id: str
    file_path: str
    path: str
    methods: list[str]
    handler_name: str
    handler_params: list[str]
    line: int
    snippet: str


@dataclass
class EchoOutput:
    nodes: dict[str, GraphNode] = field(default_factory=dict)
    edges: list[GraphEdge] = field(default_factory=list)
    symbols_by_file: dict[str, list[SymbolDef]] = field(default_factory=dict)
    symbols_by_name: dict[str, list[SymbolDef]] = field(default_factory=dict)
    imports: list[ImportRef] = field(default_factory=list)
    calls: list[CallRef] = field(default_factory=list)
    env_refs: list[EnvRef] = field(default_factory=list)
    routes: list[RouteRef] = field(default_factory=list)
    syntax_errors: list[dict[str, Any]] = field(default_factory=list)
    tree_sitter_active: bool = TREE_SITTER_AVAILABLE


_PARSER_CACHE: dict[str, Parser] = {}


def _make_parser(lang_name: str) -> Parser | None:
    if not TREE_SITTER_AVAILABLE:
        return None
    cache_key = "js" if lang_name in {"javascript", "typescript"} else lang_name
    if cache_key in _PARSER_CACHE:
        return _PARSER_CACHE[cache_key]
    if cache_key == "python":
        lang = Language(tree_sitter_python.language())
    elif cache_key == "js":
        lang = Language(tree_sitter_javascript.language())
    else:
        return None
    try:
        parser = Parser(lang)
    except TypeError:  # pragma: no cover - tree-sitter <0.22 fallback
        parser = Parser()
        parser.set_language(lang)
    _PARSER_CACHE[cache_key] = parser
    return parser


def _node_text(ts_node: Any, src_bytes: bytes) -> str:
    return src_bytes[ts_node.start_byte : ts_node.end_byte].decode("utf-8", errors="replace")


def _line_snippet(lines: list[str], line_1idx: int) -> str:
    if 1 <= line_1idx <= len(lines):
        return lines[line_1idx - 1].strip()
    return ""


def _parse_python_params(params_node: Any, src_bytes: bytes, is_method: bool) -> tuple[list[str], int, int | None, bool]:
    params: list[str] = []
    required = 0
    has_varargs = False
    has_kwargs = False

    if params_node is None:
        return params, required, 0, False

    for child in params_node.children:
        ctype = child.type
        if ctype == "identifier":
            name = _node_text(child, src_bytes)
            params.append(name)
            required += 1
        elif ctype == "typed_parameter":
            ident = next((c for c in child.children if c.type == "identifier"), None)
            name = _node_text(ident, src_bytes) if ident else _node_text(child, src_bytes)
            params.append(name)
            required += 1
        elif ctype in {"default_parameter", "typed_default_parameter"}:
            ident = next((c for c in child.children if c.type == "identifier"), None)
            name = _node_text(ident, src_bytes) if ident else _node_text(child, src_bytes).split("=")[0].strip()
            params.append(name)
        elif ctype == "list_splat_pattern":
            has_varargs = True
        elif ctype == "dictionary_splat_pattern":
            has_kwargs = True

    if is_method and params and params[0] in {"self", "cls"}:
        params = params[1:]
        required = max(0, required - 1)

    max_params = None if (has_varargs or has_kwargs) else len(params)
    return params, required, max_params, has_varargs or has_kwargs


def _extract_route_decorator(dec_text: str) -> tuple[str, list[str]] | None:
    m = re.search(r"@\w+\.(route|get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"](.*)\)", dec_text, re.DOTALL)
    if not m:
        return None
    verb = m.group(1).upper()
    route_path = m.group(2)
    rest = m.group(3)
    if verb == "ROUTE":
        mm = re.search(r"methods\s*=\s*\[([^\]]+)\]", rest)
        if mm:
            methods = [x.strip().strip("'\"").upper() for x in mm.group(1).split(",") if x.strip()]
        else:
            methods = ["GET"]
    else:
        methods = [verb]
    return route_path, methods


def _resolve_python_import(current_file: str, module: str, is_relative: bool, file_set: set[str]) -> str | None:
    if is_relative:
        # e.g. '.models' or '..database'
        dots = len(module) - len(module.lstrip("."))
        tail = module.lstrip(".")
        base_dir = posixpath.dirname(current_file)
        for _ in range(max(0, dots - 1)):
            base_dir = posixpath.dirname(base_dir)
        rel_mod = tail.replace(".", "/")
        candidates = []
        if rel_mod:
            candidates.append(posixpath.normpath(posixpath.join(base_dir, f"{rel_mod}.py")))
            candidates.append(posixpath.normpath(posixpath.join(base_dir, rel_mod, "__init__.py")))
        else:
            candidates.append(posixpath.normpath(posixpath.join(base_dir, "__init__.py")))
        for c in candidates:
            c_clean = c.lstrip("./")
            if c_clean in file_set:
                return c_clean
        return None

    mod_path = module.replace(".", "/")
    candidates = [
        f"{mod_path}.py",
        f"{mod_path}/__init__.py",
    ]
    # Also handle from pkg.sub import item where pkg/sub.py exists
    parts = mod_path.split("/")
    for idx in range(len(parts), 0, -1):
        prefix = "/".join(parts[:idx])
        candidates.append(f"{prefix}.py")
        candidates.append(f"{prefix}/__init__.py")

    for c in candidates:
        if c in file_set:
            return c
    return None


def _resolve_js_import(current_file: str, specifier: str, file_set: set[str]) -> str | None:
    if not specifier.startswith("."):
        return None
    base_dir = posixpath.dirname(current_file)
    joined = posixpath.normpath(posixpath.join(base_dir, specifier)).lstrip("./")
    for ext in ("", ".js", ".mjs", ".ts", ".jsx", ".tsx", "/index.js", "/index.ts"):
        candidate = f"{joined}{ext}"
        if candidate in file_set:
            return candidate
    return None


def _normalize_pkg_name(raw_module: str) -> str:
    if raw_module.startswith("@"):
        parts = raw_module.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else raw_module
    return raw_module.split(".")[0].split("/")[0]


def run_echo(files: list[SourceFile]) -> EchoOutput:
    """Analyze project structure with Tree-sitter and cross-file symbol resolution."""
    out = EchoOutput()
    file_set = {f.rel_path for f in files}
    edge_counter = 0

    def next_edge_id() -> str:
        nonlocal edge_counter
        edge_counter += 1
        return f"edge_echo_{edge_counter:04d}"

    def ensure_dir(dir_path: str) -> str:
        if not dir_path or dir_path == ".":
            return "dir:."
        dir_id = f"dir:{dir_path}"
        if dir_id in out.nodes:
            return dir_id
        parent_dir = posixpath.dirname(dir_path)
        parent_id = ensure_dir(parent_dir) if parent_dir else None
        out.nodes[dir_id] = GraphNode(
            id=dir_id,
            label=posixpath.basename(dir_path),
            type="directory",
            language="folder",
            file_path=dir_path,
            parent_id=parent_id,
            engines=["ECHO"],
            basis="observed",
            confidence="high",
        )
        if parent_id:
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=parent_id,
                    target=dir_id,
                    type="contains",
                    engine="ECHO",
                    label="contains",
                    basis="observed",
                    confidence="high",
                )
            )
        return dir_id

    # 1. Create file & directory nodes
    for sf in files:
        parent_dir = posixpath.dirname(sf.rel_path)
        parent_id = ensure_dir(parent_dir) if parent_dir else None
        node_type = "config" if (sf.is_manifest or sf.is_lockfile or sf.language in {"json", "toml", "yaml", "env_template", "dockerfile"}) else "file"
        file_id = f"file:{sf.rel_path}"
        out.nodes[file_id] = GraphNode(
            id=file_id,
            label=posixpath.basename(sf.rel_path),
            type=node_type,
            language=sf.language,
            file_path=sf.rel_path,
            parent_id=parent_id,
            line_start=1,
            line_end=max(1, len(sf.lines)),
            metrics={"lines": len(sf.lines), "bytes": sf.size_bytes, "in_degree": 0, "out_degree": 0},
            origin={"sha256": sf.sha256, "basis": "observed"},
            engines=["ECHO", "ORIGIN"],
            basis="observed",
            confidence="high",
        )
        if parent_id:
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=parent_id,
                    target=file_id,
                    type="contains",
                    engine="ECHO",
                    label="contains",
                    basis="observed",
                    confidence="high",
                )
            )

    py_parser = _make_parser("python")
    js_parser = _make_parser("javascript")

    # 2. Parse each Python / JS file using Tree-sitter
    for sf in files:
        file_id = f"file:{sf.rel_path}"
        if sf.language == "python" and py_parser is not None:
            _analyze_python_file(sf, file_id, py_parser, file_set, out, next_edge_id)
        elif sf.language in {"javascript", "typescript"} and js_parser is not None:
            _analyze_js_file(sf, file_id, js_parser, file_set, out, next_edge_id)

    # 3. Resolve cross-file imports and external packages
    for imp in out.imports:
        src_file_id = f"file:{imp.file_path}"
        if imp.resolved_file:
            target_id = f"file:{imp.resolved_file}"
            label = f"imports {', '.join(imp.names[:3])}" if imp.names else f"imports {imp.module}"
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=src_file_id,
                    target=target_id,
                    type="imports",
                    engine="ECHO",
                    label=label,
                    basis="static_inference",
                    confidence="high",
                    evidence=EvidenceItem(
                        file_path=imp.file_path,
                        line_start=imp.line,
                        line_end=imp.line,
                        snippet=imp.snippet,
                    ),
                )
            )
        elif imp.external_pkg:
            pkg_id = f"pkg:{imp.external_pkg}"
            if pkg_id not in out.nodes:
                out.nodes[pkg_id] = GraphNode(
                    id=pkg_id,
                    label=imp.external_pkg,
                    type="external_package",
                    language="package",
                    engines=["ECHO", "ORIGIN", "CONTRACT"],
                    basis="static_inference",
                    confidence="high",
                    metrics={"in_degree": 0, "out_degree": 0},
                )
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=src_file_id,
                    target=pkg_id,
                    type="depends_on",
                    engine="ECHO",
                    label=f"imports {imp.external_pkg}",
                    basis="static_inference",
                    confidence="high",
                    evidence=EvidenceItem(
                        file_path=imp.file_path,
                        line_start=imp.line,
                        line_end=imp.line,
                        snippet=imp.snippet,
                    ),
                )
            )

    # 4. Resolve intra-project function calls
    seen_call_edges: set[tuple[str, str, int]] = set()
    for call in out.calls:
        candidates = out.symbols_by_name.get(call.callee_name, [])
        if not candidates:
            continue
        # Prefer target in imported files or same file
        imported_targets = {
            imp.resolved_file for imp in out.imports if imp.file_path == call.caller_file and imp.resolved_file
        }
        matched: SymbolDef | None = None
        for c in candidates:
            if c.file_path == call.caller_file or c.file_path in imported_targets:
                matched = c
                break
        if matched is None and len(candidates) == 1:
            matched = candidates[0]
        if matched is None or matched.node_id == call.caller_symbol_id:
            continue

        key = (call.caller_symbol_id, matched.node_id, call.line)
        if key in seen_call_edges:
            continue
        seen_call_edges.add(key)
        out.edges.append(
            GraphEdge(
                id=next_edge_id(),
                source=call.caller_symbol_id,
                target=matched.node_id,
                type="calls",
                engine="ECHO",
                label=f"calls {matched.name}()",
                basis="static_inference",
                confidence="high" if matched.file_path in imported_targets or matched.file_path == call.caller_file else "medium",
                evidence=EvidenceItem(
                    file_path=call.caller_file,
                    line_start=call.line,
                    line_end=call.line,
                    snippet=call.snippet,
                ),
            )
        )

    # 5. Compute in/out degrees
    for edge in out.edges:
        if edge.source in out.nodes:
            out.nodes[edge.source].metrics["out_degree"] = out.nodes[edge.source].metrics.get("out_degree", 0) + 1
        if edge.target in out.nodes:
            out.nodes[edge.target].metrics["in_degree"] = out.nodes[edge.target].metrics.get("in_degree", 0) + 1

    return out


def _analyze_python_file(
    sf: SourceFile,
    file_id: str,
    parser: Parser,
    file_set: set[str],
    out: EchoOutput,
    next_edge_id: Any,
) -> None:
    src_bytes = sf.text.encode("utf-8", errors="replace")
    tree = parser.parse(src_bytes)
    root = tree.root_node

    if root.has_error:
        out.syntax_errors.append({"file_path": sf.rel_path, "language": "python"})

    def walk(node: Any, class_ctx: str | None = None, fn_ctx: str | None = None, decorators: list[str] | None = None) -> None:
        ntype = node.type
        if ntype == "decorated_definition":
            decs = [_node_text(c, src_bytes) for c in node.children if c.type == "decorator"]
            for c in node.children:
                if c.type in {"function_definition", "class_definition"}:
                    walk(c, class_ctx=class_ctx, fn_ctx=fn_ctx, decorators=decs)
            return

        if ntype == "class_definition":
            name_node = node.child_by_field_name("name")
            cname = _node_text(name_node, src_bytes) if name_node else "AnonymousClass"
            ls = node.start_point[0] + 1
            le = node.end_point[0] + 1
            cid = f"cls:{sf.rel_path}::{cname}"
            out.nodes[cid] = GraphNode(
                id=cid,
                label=cname,
                type="class",
                language="python",
                file_path=sf.rel_path,
                parent_id=file_id,
                line_start=ls,
                line_end=le,
                metrics={"lines": le - ls + 1, "in_degree": 0, "out_degree": 0},
                engines=["ECHO"],
                basis="observed",
                confidence="high",
            )
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=file_id,
                    target=cid,
                    type="contains",
                    engine="ECHO",
                    label="defines class",
                    basis="observed",
                    confidence="high",
                )
            )
            sym = SymbolDef(node_id=cid, name=cname, kind="class", file_path=sf.rel_path, line_start=ls, line_end=le)
            out.symbols_by_file.setdefault(sf.rel_path, []).append(sym)
            out.symbols_by_name.setdefault(cname, []).append(sym)
            body = node.child_by_field_name("body")
            if body:
                for child in body.children:
                    walk(child, class_ctx=cname, fn_ctx=fn_ctx)
            return

        if ntype == "function_definition":
            name_node = node.child_by_field_name("name")
            fname = _node_text(name_node, src_bytes) if name_node else "anonymous"
            qual_name = f"{class_ctx}.{fname}" if class_ctx else fname
            ls = node.start_point[0] + 1
            le = node.end_point[0] + 1
            fid = f"fn:{sf.rel_path}::{qual_name}"
            params_node = node.child_by_field_name("parameters")
            params, req, max_p, varargs = _parse_python_params(params_node, src_bytes, is_method=class_ctx is not None)
            decs = decorators or []

            out.nodes[fid] = GraphNode(
                id=fid,
                label=f"{qual_name}()",
                type="function",
                language="python",
                file_path=sf.rel_path,
                parent_id=f"cls:{sf.rel_path}::{class_ctx}" if class_ctx else file_id,
                line_start=ls,
                line_end=le,
                metrics={"lines": le - ls + 1, "params": params, "in_degree": 0, "out_degree": 0},
                engines=["ECHO"],
                basis="observed",
                confidence="high",
            )
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=f"cls:{sf.rel_path}::{class_ctx}" if class_ctx else file_id,
                    target=fid,
                    type="contains",
                    engine="ECHO",
                    label="defines function",
                    basis="observed",
                    confidence="high",
                )
            )
            sym = SymbolDef(
                node_id=fid,
                name=fname,
                kind="function",
                file_path=sf.rel_path,
                line_start=ls,
                line_end=le,
                params=params,
                has_varargs=varargs,
                is_method=class_ctx is not None,
                required_params=req,
                max_params=max_p,
                decorators=decs,
            )
            out.symbols_by_file.setdefault(sf.rel_path, []).append(sym)
            out.symbols_by_name.setdefault(fname, []).append(sym)

            for dec in decs:
                route_info = _extract_route_decorator(dec)
                if route_info:
                    rpath, methods = route_info
                    rid = f"route:{','.join(methods)} {rpath}@{sf.rel_path}"
                    out.nodes[rid] = GraphNode(
                        id=rid,
                        label=f"{','.join(methods)} {rpath}",
                        type="route",
                        language="python",
                        file_path=sf.rel_path,
                        parent_id=file_id,
                        line_start=ls,
                        line_end=le,
                        metrics={"methods": methods, "path": rpath, "in_degree": 0, "out_degree": 0},
                        engines=["ECHO", "CONTRACT"],
                        basis="observed",
                        confidence="high",
                    )
                    out.edges.append(
                        GraphEdge(
                            id=next_edge_id(),
                            source=rid,
                            target=fid,
                            type="defines_route",
                            engine="ECHO",
                            label="handled by",
                            basis="observed",
                            confidence="high",
                            evidence=EvidenceItem(
                                file_path=sf.rel_path,
                                line_start=ls,
                                line_end=ls,
                                snippet=dec.strip(),
                            ),
                        )
                    )
                    out.routes.append(
                        RouteRef(
                            node_id=rid,
                            file_path=sf.rel_path,
                            path=rpath,
                            methods=methods,
                            handler_name=fname,
                            handler_params=params,
                            line=ls,
                            snippet=dec.strip(),
                        )
                    )

            body = node.child_by_field_name("body")
            if body:
                for child in body.children:
                    walk(child, class_ctx=class_ctx, fn_ctx=fid)
            return

        if ntype == "import_statement":
            text = _node_text(node, src_bytes)
            line_no = node.start_point[0] + 1
            for mod in re.findall(r"import\s+([a-zA-Z0-9_\.]+)", text):
                resolved = _resolve_python_import(sf.rel_path, mod, False, file_set)
                top = _normalize_pkg_name(mod)
                ext = None if (resolved or top in PYTHON_STDLIB) else top
                out.imports.append(
                    ImportRef(
                        file_path=sf.rel_path,
                        module=mod,
                        names=[],
                        line=line_no,
                        snippet=text.strip(),
                        resolved_file=resolved,
                        external_pkg=ext,
                    )
                )
            return

        if ntype == "import_from_statement":
            text = _node_text(node, src_bytes)
            line_no = node.start_point[0] + 1
            m = re.match(r"from\s+(\.+[a-zA-Z0-9_\.]*|[a-zA-Z0-9_\.]+)\s+import\s+(.+)", text.replace("\n", " "))
            if m:
                mod = m.group(1)
                raw_names = m.group(2).strip("() ")
                names = [n.strip().split(" as ")[0].strip() for n in raw_names.split(",") if n.strip()]
                is_rel = mod.startswith(".")
                resolved = _resolve_python_import(sf.rel_path, mod, is_rel, file_set)
                # Also try `from routes import tasks` -> `routes/tasks.py`
                if resolved is None and not is_rel:
                    for nm in names:
                        candidate = f"{mod.replace('.', '/')}/{nm}.py"
                        if candidate in file_set:
                            resolved = candidate
                            break
                top = _normalize_pkg_name(mod.lstrip("."))
                ext = None if (is_rel or resolved or top in PYTHON_STDLIB) else top
                out.imports.append(
                    ImportRef(
                        file_path=sf.rel_path,
                        module=mod,
                        names=names,
                        line=line_no,
                        snippet=text.strip(),
                        is_relative=is_rel,
                        resolved_file=resolved,
                        external_pkg=ext,
                    )
                )
            return

        if ntype == "call":
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            fn_text = _node_text(fn_node, src_bytes) if fn_node else ""
            args_text = _node_text(args_node, src_bytes) if args_node else ""
            line_no = node.start_point[0] + 1
            snippet = _line_snippet(sf.lines, line_no)

            # Detect os.getenv("KEY") / os.environ.get("KEY")
            env_m = re.search(r"os\.(?:getenv|environ\.get)\(\s*['\"]([A-Za-z0-9_]+)['\"](?:\s*,\s*([^)]+))?", f"{fn_text}{args_text}")
            if env_m:
                out.env_refs.append(
                    EnvRef(
                        file_path=sf.rel_path,
                        key=env_m.group(1),
                        has_default=env_m.group(2) is not None,
                        line=line_no,
                        snippet=snippet,
                    )
                )

            # Track function calls for ECHO call graph and CONTRACT arity checks
            callee = fn_text.split(".")[-1] if fn_text else ""
            if callee and args_node is not None:
                pos_count = 0
                kw_names: list[str] = []
                has_splat = False
                for ac in args_node.named_children:
                    if ac.type == "keyword_argument":
                        knode = ac.child_by_field_name("name")
                        if knode:
                            kw_names.append(_node_text(knode, src_bytes))
                    elif ac.type in {"list_splat", "dictionary_splat"}:
                        has_splat = True
                    elif ac.type != "comment":
                        pos_count += 1
                if not has_splat:
                    out.calls.append(
                        CallRef(
                            caller_file=sf.rel_path,
                            caller_symbol_id=fn_ctx or file_id,
                            callee_name=callee,
                            arg_count=pos_count,
                            kwarg_names=kw_names,
                            line=line_no,
                            snippet=snippet,
                        )
                    )

        if ntype == "subscript":
            sub_text = _node_text(node, src_bytes)
            m_env = re.match(r"os\.environ\[\s*['\"]([A-Za-z0-9_]+)['\"]\s*\]", sub_text)
            if m_env:
                line_no = node.start_point[0] + 1
                out.env_refs.append(
                    EnvRef(
                        file_path=sf.rel_path,
                        key=m_env.group(1),
                        has_default=False,
                        line=line_no,
                        snippet=_line_snippet(sf.lines, line_no),
                    )
                )

        for child in node.children:
            walk(child, class_ctx=class_ctx, fn_ctx=fn_ctx)

    walk(root)


def _analyze_js_file(
    sf: SourceFile,
    file_id: str,
    parser: Parser,
    file_set: set[str],
    out: EchoOutput,
    next_edge_id: Any,
) -> None:
    src_bytes = sf.text.encode("utf-8", errors="replace")
    tree = parser.parse(src_bytes)
    root = tree.root_node

    if root.has_error:
        out.syntax_errors.append({"file_path": sf.rel_path, "language": sf.language})

    def walk(node: Any, fn_ctx: str | None = None) -> None:
        ntype = node.type
        if ntype == "function_declaration":
            name_node = node.child_by_field_name("name")
            fname = _node_text(name_node, src_bytes) if name_node else "anonymous"
            ls = node.start_point[0] + 1
            le = node.end_point[0] + 1
            fid = f"fn:{sf.rel_path}::{fname}"
            params_node = node.child_by_field_name("parameters")
            params = [
                _node_text(c, src_bytes)
                for c in (params_node.named_children if params_node else [])
                if c.type in {"identifier", "assignment_pattern"}
            ]
            out.nodes[fid] = GraphNode(
                id=fid,
                label=f"{fname}()",
                type="function",
                language=sf.language,
                file_path=sf.rel_path,
                parent_id=file_id,
                line_start=ls,
                line_end=le,
                metrics={"lines": le - ls + 1, "params": params, "in_degree": 0, "out_degree": 0},
                engines=["ECHO"],
                basis="observed",
                confidence="high",
            )
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=file_id,
                    target=fid,
                    type="contains",
                    engine="ECHO",
                    label="defines function",
                    basis="observed",
                    confidence="high",
                )
            )
            sym = SymbolDef(
                node_id=fid,
                name=fname,
                kind="function",
                file_path=sf.rel_path,
                line_start=ls,
                line_end=le,
                params=params,
                required_params=len(params),
                max_params=len(params),
            )
            out.symbols_by_file.setdefault(sf.rel_path, []).append(sym)
            out.symbols_by_name.setdefault(fname, []).append(sym)
            for child in node.children:
                walk(child, fn_ctx=fid)
            return

        if ntype == "import_statement":
            text = _node_text(node, src_bytes)
            line_no = node.start_point[0] + 1
            m = re.search(r"from\s+['\"]([^'\"]+)['\"]|import\s+['\"]([^'\"]+)['\"]", text)
            if m:
                spec = m.group(1) or m.group(2)
                resolved = _resolve_js_import(sf.rel_path, spec, file_set)
                pkg = _normalize_pkg_name(spec)
                ext = None if (spec.startswith(".") or resolved or pkg in NODE_BUILTINS) else pkg
                out.imports.append(
                    ImportRef(
                        file_path=sf.rel_path,
                        module=spec,
                        names=[],
                        line=line_no,
                        snippet=text.strip(),
                        is_relative=spec.startswith("."),
                        resolved_file=resolved,
                        external_pkg=ext,
                    )
                )
            return

        if ntype == "call_expression":
            text = _node_text(node, src_bytes)
            line_no = node.start_point[0] + 1
            req_m = re.match(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", text)
            if req_m:
                spec = req_m.group(1)
                resolved = _resolve_js_import(sf.rel_path, spec, file_set)
                pkg = _normalize_pkg_name(spec)
                ext = None if (spec.startswith(".") or resolved or pkg in NODE_BUILTINS) else pkg
                out.imports.append(
                    ImportRef(
                        file_path=sf.rel_path,
                        module=spec,
                        names=[],
                        line=line_no,
                        snippet=_line_snippet(sf.lines, line_no),
                        is_relative=spec.startswith("."),
                        resolved_file=resolved,
                        external_pkg=ext,
                    )
                )

        if ntype == "member_expression":
            text = _node_text(node, src_bytes)
            env_m = re.match(r"process\.env\.([A-Za-z0-9_]+)", text)
            if env_m:
                line_no = node.start_point[0] + 1
                out.env_refs.append(
                    EnvRef(
                        file_path=sf.rel_path,
                        key=env_m.group(1),
                        has_default=False,
                        line=line_no,
                        snippet=_line_snippet(sf.lines, line_no),
                    )
                )

        for child in node.children:
            walk(child, fn_ctx=fn_ctx)

    walk(root)
