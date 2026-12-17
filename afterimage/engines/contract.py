"""CONTRACT — Relationship & Assumption Intelligence Engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from afterimage.engines.echo import EchoOutput
from afterimage.engines.origin import OriginOutput, normalize_dep_name
from afterimage.schema import ContractRecord, EvidenceItem, Finding, GraphEdge

# Common Python import name -> PyPI distribution aliases
PYTHON_IMPORT_ALIASES = {
    "pil": "pillow",
    "yaml": "pyyaml",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "dotenv": "python-dotenv",
    "sklearn": "scikit-learn",
    "jwt": "pyjwt",
    "dateutil": "python-dateutil",
    "psycopg2": "psycopg2-binary",
    "jose": "python-jose",
    "werkzeug": "flask",
    "jinja2": "flask",
    "markupsafe": "flask",
    "click": "flask",
    "itsdangerous": "flask",
}


@dataclass
class ContractOutput:
    contracts: list[ContractRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    edges: list[GraphEdge] = field(default_factory=list)


def run_contract(echo: EchoOutput, origin: OriginOutput) -> ContractOutput:
    """Validate manifest, call-signature, env-var, and route contracts."""
    out = ContractOutput()
    c_idx = 0
    f_idx = 0
    e_idx = 0

    def next_contract_id() -> str:
        nonlocal c_idx
        c_idx += 1
        return f"ctr_{c_idx:03d}"

    def next_finding_id() -> str:
        nonlocal f_idx
        f_idx += 1
        return f"fnd_contract_{f_idx:02d}"

    def next_edge_id() -> str:
        nonlocal e_idx
        e_idx += 1
        return f"edge_contract_{e_idx:04d}"

    declared_by_norm = {d.norm_name: d for d in origin.declared_deps}
    imported_pkg_norms: set[str] = set()

    # 1. Dependency contract: external imports vs dependency manifests
    undeclared_by_pkg: dict[str, list] = {}
    for imp in echo.imports:
        if not imp.external_pkg:
            continue
        raw_pkg = imp.external_pkg
        norm = normalize_dep_name(raw_pkg)
        alias_norm = normalize_dep_name(PYTHON_IMPORT_ALIASES.get(raw_pkg.lower(), norm))
        imported_pkg_norms.add(norm)
        imported_pkg_norms.add(alias_norm)

        if norm in declared_by_norm or alias_norm in declared_by_norm:
            dep = declared_by_norm.get(norm) or declared_by_norm.get(alias_norm)
            out.contracts.append(
                ContractRecord(
                    id=next_contract_id(),
                    category="dependency",
                    name=f"{imp.file_path} -> {dep.name}",
                    status="verified",
                    provider=f"{dep.file_path}:{dep.line}",
                    consumer=f"{imp.file_path}:{imp.line}",
                    detail=f"Imported package '{raw_pkg}' matches declared dependency '{dep.name} ({dep.version_spec})'.",
                    basis="static_inference",
                    confidence="high",
                    evidence=[
                        EvidenceItem(file_path=imp.file_path, line_start=imp.line, line_end=imp.line, snippet=imp.snippet),
                        EvidenceItem(file_path=dep.file_path, line_start=dep.line, line_end=dep.line, snippet=dep.snippet),
                    ],
                )
            )
        else:
            undeclared_by_pkg.setdefault(raw_pkg, []).append(imp)

    for raw_pkg, imps in undeclared_by_pkg.items():
        evidences = [
            EvidenceItem(file_path=i.file_path, line_start=i.line, line_end=i.line, snippet=i.snippet)
            for i in imps
        ]
        manifest_hint = sorted({d.file_path for d in origin.declared_deps})
        manifest_str = ", ".join(manifest_hint) if manifest_hint else "project dependency manifest"
        node_ids = [f"pkg:{raw_pkg}"] + [f"file:{i.file_path}" for i in imps]

        out.contracts.append(
            ContractRecord(
                id=next_contract_id(),
                category="dependency",
                name=f"undeclared:{raw_pkg}",
                status="mismatch",
                provider=manifest_str,
                consumer=f"{imps[0].file_path}:{imps[0].line}",
                detail=f"Package '{raw_pkg}' is imported in source but missing from {manifest_str}.",
                basis="static_inference",
                confidence="high",
                evidence=evidences,
            )
        )
        out.findings.append(
            Finding(
                id=next_finding_id(),
                engine="CONTRACT",
                severity="critical",
                title=f"Undeclared dependency imported: {raw_pkg}",
                description=(
                    f"Source file {imps[0].file_path} imports '{raw_pkg}' (line {imps[0].line}), "
                    f"but '{raw_pkg}' is not declared in {manifest_str}."
                ),
                basis="static_inference",
                confidence="high",
                node_ids=node_ids,
                evidence=evidences,
                recommendation=f"Add a pinned entry for '{raw_pkg}' to {manifest_str} to avoid ImportError in clean environments.",
            )
        )

    # Check declared dependencies with no observed static imports
    for dep in origin.declared_deps:
        if dep.norm_name not in imported_pkg_norms:
            # Skip known server/runtime runners commonly absent from direct imports
            if dep.norm_name in {"gunicorn", "uvicorn", "pytest", "ruff", "black", "mypy", "flask-migrate"}:
                continue
            out.contracts.append(
                ContractRecord(
                    id=next_contract_id(),
                    category="dependency",
                    name=f"unused_or_dynamic:{dep.name}",
                    status="unverified",
                    provider=f"{dep.file_path}:{dep.line}",
                    consumer="(no static import)",
                    detail=f"'{dep.name}' is declared in {dep.file_path} but no static import was detected (may be loaded dynamically or via CLI).",
                    basis="estimated",
                    confidence="medium",
                    evidence=[EvidenceItem(file_path=dep.file_path, line_start=dep.line, line_end=dep.line, snippet=dep.snippet)],
                )
            )

    # 2. Call-signature arity & keyword argument contracts (intra-project)
    imported_files_by_src: dict[str, set[str]] = {}
    for imp in echo.imports:
        if imp.resolved_file:
            imported_files_by_src.setdefault(imp.file_path, set()).add(imp.resolved_file)

    for call in echo.calls:
        candidates = echo.symbols_by_name.get(call.callee_name, [])
        if not candidates:
            continue
        allowed_files = imported_files_by_src.get(call.caller_file, set()) | {call.caller_file}
        scoped = [c for c in candidates if c.file_path in allowed_files]
        if len(scoped) != 1:
            continue
        sym = scoped[0]
        if sym.kind != "function":
            continue

        total_args = call.arg_count + len(call.kwarg_names)
        unknown_kwargs = [kw for kw in call.kwarg_names if not sym.has_varargs and kw not in sym.params]
        too_few = total_args < sym.required_params
        too_many = sym.max_params is not None and total_args > sym.max_params

        if too_few or too_many or unknown_kwargs:
            reason_parts = []
            if too_few:
                reason_parts.append(f"passed {total_args} arg(s), requires at least {sym.required_params}")
            if too_many:
                reason_parts.append(f"passed {total_args} arg(s), accepts at most {sym.max_params}")
            if unknown_kwargs:
                reason_parts.append(f"unknown keyword(s): {', '.join(unknown_kwargs)}")
            detail = f"Call to {sym.name}({', '.join(sym.params)}) at {call.caller_file}:{call.line} — {'; '.join(reason_parts)}."

            evs = [
                EvidenceItem(file_path=call.caller_file, line_start=call.line, line_end=call.line, snippet=call.snippet, note="Call site"),
                EvidenceItem(file_path=sym.file_path, line_start=sym.line_start, line_end=sym.line_start, snippet=f"def {sym.name}({', '.join(sym.params)}):", note="Target definition"),
            ]
            out.contracts.append(
                ContractRecord(
                    id=next_contract_id(),
                    category="call_signature",
                    name=f"{call.callee_name}()",
                    status="mismatch",
                    provider=f"{sym.file_path}:{sym.line_start}",
                    consumer=f"{call.caller_file}:{call.line}",
                    detail=detail,
                    basis="static_inference",
                    confidence="medium",
                    evidence=evs,
                )
            )
            out.findings.append(
                Finding(
                    id=next_finding_id(),
                    engine="CONTRACT",
                    severity="warning",
                    title=f"Function contract mismatch calling {sym.name}()",
                    description=detail,
                    basis="static_inference",
                    confidence="medium",
                    node_ids=[call.caller_symbol_id, sym.node_id, f"file:{call.caller_file}", f"file:{sym.file_path}"],
                    evidence=evs,
                    recommendation=f"Align the call in {call.caller_file}:{call.line} with {sym.file_path}:{sym.line_start}.",
                )
            )
            out.edges.append(
                GraphEdge(
                    id=next_edge_id(),
                    source=call.caller_symbol_id,
                    target=sym.node_id,
                    type="contract_link",
                    engine="CONTRACT",
                    label="signature mismatch",
                    basis="static_inference",
                    confidence="medium",
                    evidence=evs[0],
                )
            )

    # 3. Environment variable contracts against .env.example / .env.sample
    if origin.env_template_keys or echo.env_refs:
        for env in echo.env_refs:
            in_template = env.key in origin.env_template_keys
            if in_template:
                out.contracts.append(
                    ContractRecord(
                        id=next_contract_id(),
                        category="env_var",
                        name=env.key,
                        status="verified",
                        provider=".env.example",
                        consumer=f"{env.file_path}:{env.line}",
                        detail=f"Environment variable '{env.key}' is documented in env template.",
                        basis="static_inference",
                        confidence="high",
                        evidence=[EvidenceItem(file_path=env.file_path, line_start=env.line, line_end=env.line, snippet=env.snippet)],
                    )
                )
            elif not env.has_default:
                ev = EvidenceItem(file_path=env.file_path, line_start=env.line, line_end=env.line, snippet=env.snippet)
                out.contracts.append(
                    ContractRecord(
                        id=next_contract_id(),
                        category="env_var",
                        name=env.key,
                        status="mismatch",
                        provider="env template (missing)",
                        consumer=f"{env.file_path}:{env.line}",
                        detail=f"Required environment variable '{env.key}' has no fallback default and is missing from .env.example.",
                        basis="static_inference",
                        confidence="high",
                        evidence=[ev],
                    )
                )
                out.findings.append(
                    Finding(
                        id=next_finding_id(),
                        engine="CONTRACT",
                        severity="warning",
                        title=f"Undocumented required env var: {env.key}",
                        description=(
                            f"{env.file_path}:{env.line} reads required environment variable '{env.key}' without a default, "
                            "and no matching entry exists in .env.example."
                        ),
                        basis="static_inference",
                        confidence="high",
                        node_ids=[f"file:{env.file_path}"],
                        evidence=[ev],
                        recommendation=f"Document '{env.key}=' in .env.example or provide a safe fallback default.",
                    )
                )

    # 4. Route path parameter contracts (e.g. /tasks/<int:task_id> -> def get_task(task_id))
    for rt in echo.routes:
        path_params = re.findall(r"<(?:[a-zA-Z_]+:)?([a-zA-Z_][a-zA-Z0-9_]*)>", rt.path)
        missing = [p for p in path_params if p not in rt.handler_params]
        if missing:
            ev = EvidenceItem(file_path=rt.file_path, line_start=rt.line, line_end=rt.line, snippet=rt.snippet)
            out.contracts.append(
                ContractRecord(
                    id=next_contract_id(),
                    category="route_param",
                    name=f"{','.join(rt.methods)} {rt.path}",
                    status="mismatch",
                    provider=rt.path,
                    consumer=f"{rt.handler_name}({', '.join(rt.handler_params)})",
                    detail=f"Route defines parameter(s) {', '.join(missing)} missing from handler {rt.handler_name}().",
                    basis="static_inference",
                    confidence="high",
                    evidence=[ev],
                )
            )
            out.findings.append(
                Finding(
                    id=next_finding_id(),
                    engine="CONTRACT",
                    severity="warning",
                    title=f"Route handler parameter mismatch on {rt.path}",
                    description=f"Route '{rt.path}' binds {', '.join(missing)}, which is absent from {rt.handler_name}().",
                    basis="static_inference",
                    confidence="high",
                    node_ids=[rt.node_id, f"file:{rt.file_path}"],
                    evidence=[ev],
                    recommendation=f"Add {', '.join(missing)} to {rt.handler_name}() parameters.",
                )
            )
        else:
            out.contracts.append(
                ContractRecord(
                    id=next_contract_id(),
                    category="route_param",
                    name=f"{','.join(rt.methods)} {rt.path}",
                    status="verified",
                    provider=rt.path,
                    consumer=f"{rt.file_path}:{rt.line}",
                    detail=f"Route '{rt.path}' handled by {rt.handler_name}({', '.join(rt.handler_params)}).",
                    basis="observed",
                    confidence="high",
                    evidence=[EvidenceItem(file_path=rt.file_path, line_start=rt.line, line_end=rt.line, snippet=rt.snippet)],
                )
            )

    return out
