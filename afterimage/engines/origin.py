"""ORIGIN — Provenance Intelligence Engine."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from afterimage.engines.echo import EchoOutput
from afterimage.ingest import IngestionResult, SourceFile
from afterimage.schema import EvidenceItem, Finding, OriginRecord


@dataclass
class DeclaredDep:
    name: str
    norm_name: str
    version_spec: str
    pinned: bool
    file_path: str
    line: int
    snippet: str


@dataclass
class OriginOutput:
    records: list[OriginRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    declared_deps: list[DeclaredDep] = field(default_factory=list)
    has_lockfile: bool = False
    lockfiles: list[str] = field(default_factory=list)
    env_template_keys: set[str] = field(default_factory=set)
    git_summary: dict[str, Any] = field(default_factory=dict)


def normalize_dep_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _parse_requirements(sf: SourceFile) -> list[DeclaredDep]:
    deps: list[DeclaredDep] = []
    for idx, raw in enumerate(sf.lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--", "git+", "http:", "https:")):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$", line)
        if not m:
            continue
        pkg = m.group(1)
        spec = m.group(2).strip()
        pinned = spec.startswith("==") and "*" not in spec
        deps.append(
            DeclaredDep(
                name=pkg,
                norm_name=normalize_dep_name(pkg),
                version_spec=spec or "unpinned",
                pinned=pinned,
                file_path=sf.rel_path,
                line=idx,
                snippet=raw.strip(),
            )
        )
    return deps


def _parse_pyproject(sf: SourceFile) -> list[DeclaredDep]:
    deps: list[DeclaredDep] = []
    text = sf.text
    # Extract quoted dependency strings in dependencies = [...]
    in_deps = False
    for idx, raw in enumerate(sf.lines, start=1):
        stripped = raw.strip()
        if re.match(r"^(dependencies|optional-dependencies)\s*=", stripped) or stripped.startswith("dependencies ="):
            in_deps = True
        if in_deps:
            for item in re.findall(r"['\"]([A-Za-z0-9_.\-]+(?:\[[^\]]+\])?\s*[^'\"]*)['\"]", stripped):
                m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$", item.strip())
                if m:
                    pkg = m.group(1)
                    spec = m.group(2).strip()
                    deps.append(
                        DeclaredDep(
                            name=pkg,
                            norm_name=normalize_dep_name(pkg),
                            version_spec=spec or "unpinned",
                            pinned=spec.startswith("=="),
                            file_path=sf.rel_path,
                            line=idx,
                            snippet=stripped,
                        )
                    )
            if "]" in stripped:
                in_deps = False
    return deps


def _parse_package_json(sf: SourceFile) -> list[DeclaredDep]:
    deps: list[DeclaredDep] = []
    try:
        data = json.loads(sf.text)
    except Exception:
        return deps
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg, spec in block.items():
            spec_str = str(spec)
            pinned = bool(re.match(r"^\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$", spec_str))
            line_no = 1
            for idx, raw in enumerate(sf.lines, start=1):
                if f'"{pkg}"' in raw:
                    line_no = idx
                    break
            deps.append(
                DeclaredDep(
                    name=pkg,
                    norm_name=normalize_dep_name(pkg),
                    version_spec=spec_str,
                    pinned=pinned,
                    file_path=sf.rel_path,
                    line=line_no,
                    snippet=f'"{pkg}": "{spec_str}"',
                )
            )
    return deps


def _collect_git_file_metadata(git_root: Path) -> tuple[dict[str, dict[str, str]], dict[str, Any]]:
    file_meta: dict[str, dict[str, str]] = {}
    summary: dict[str, Any] = {"present": True}
    try:
        cnt = subprocess.run(
            ["git", "-C", str(git_root), "rev-list", "--count", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if cnt.returncode == 0:
            summary["commit_count"] = int(cnt.stdout.strip() or 0)
        head = subprocess.run(
            ["git", "-C", str(git_root), "log", "-1", "--format=%h|%an|%aI|%s"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if head.returncode == 0 and head.stdout.strip():
            parts = head.stdout.strip().split("|", 3)
            if len(parts) == 4:
                summary["head_commit"] = parts[0]
                summary["head_author"] = parts[1]
                summary["head_date"] = parts[2]
                summary["head_subject"] = parts[3]

        log = subprocess.run(
            ["git", "-C", str(git_root), "log", "-n", "40", "--name-only", "--format=__COMMIT__%h|%an"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if log.returncode == 0:
            cur_commit = ""
            cur_author = ""
            for line in log.stdout.splitlines():
                if line.startswith("__COMMIT__"):
                    c_part = line[len("__COMMIT__") :].split("|", 1)
                    cur_commit = c_part[0]
                    cur_author = c_part[1] if len(c_part) > 1 else ""
                elif line.strip():
                    fp = line.strip().replace("\\", "/")
                    if fp not in file_meta:
                        file_meta[fp] = {"last_commit": cur_commit, "last_author": cur_author}
    except Exception:
        pass
    return file_meta, summary


def run_origin(ingestion: IngestionResult, echo: EchoOutput) -> OriginOutput:
    """Collect file hashes, dependency provenance, lockfile status, and git metadata."""
    out = OriginOutput()
    finding_idx = 0

    def next_finding_id() -> str:
        nonlocal finding_idx
        finding_idx += 1
        return f"fnd_origin_{finding_idx:02d}"

    git_file_meta: dict[str, dict[str, str]] = {}
    if ingestion.has_git and ingestion.git_root is not None:
        git_file_meta, out.git_summary = _collect_git_file_metadata(ingestion.git_root)
        out.records.append(
            OriginRecord(
                id="origin_git_repo",
                kind="git_repo",
                name=ingestion.project_name,
                path=".git",
                last_commit=out.git_summary.get("head_commit", ""),
                last_author=out.git_summary.get("head_author", ""),
                basis="observed",
                notes=f"{out.git_summary.get('commit_count', 0)} commits observed in archive",
            )
        )
    else:
        out.git_summary = {"present": False}
        out.findings.append(
            Finding(
                id=next_finding_id(),
                engine="ORIGIN",
                severity="info",
                title="No Git history present in uploaded archive",
                description=(
                    "The project archive does not contain a .git directory, so commit history and authorship provenance "
                    "cannot be observed from this single ZIP."
                ),
                basis="observed",
                confidence="high",
                node_ids=[],
                evidence=[],
                recommendation="Include .git in the project ZIP or upload a Baseline + Current ZIP pair for Change DNA diffing.",
            )
        )

    for sf in ingestion.files:
        gmeta = git_file_meta.get(sf.rel_path, {})
        file_node = echo.nodes.get(f"file:{sf.rel_path}")
        if file_node is not None:
            file_node.origin.update(
                {
                    "sha256": sf.sha256,
                    "last_commit": gmeta.get("last_commit"),
                    "last_author": gmeta.get("last_author"),
                    "basis": "observed",
                }
            )
        out.records.append(
            OriginRecord(
                id=f"origin_file_{sf.rel_path}",
                kind="file",
                name=sf.rel_path.split("/")[-1],
                path=sf.rel_path,
                sha256=sf.sha256,
                lines=len(sf.lines),
                bytes=sf.size_bytes,
                language=sf.language,
                last_commit=gmeta.get("last_commit", ""),
                last_author=gmeta.get("last_author", ""),
                basis="observed",
            )
        )

        lower_name = sf.rel_path.split("/")[-1].lower()
        if sf.is_lockfile:
            out.has_lockfile = True
            out.lockfiles.append(sf.rel_path)
            out.records.append(
                OriginRecord(
                    id=f"origin_lock_{sf.rel_path}",
                    kind="lockfile",
                    name=lower_name,
                    path=sf.rel_path,
                    sha256=sf.sha256,
                    basis="observed",
                    notes="Exact dependency build record present",
                )
            )

        if sf.language == "env_template":
            for line in sf.lines:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#") and "=" in cleaned:
                    out.env_template_keys.add(cleaned.split("=", 1)[0].strip())

        if lower_name.startswith("requirements") and lower_name.endswith(".txt"):
            out.declared_deps.extend(_parse_requirements(sf))
        elif lower_name == "pyproject.toml":
            out.declared_deps.extend(_parse_pyproject(sf))
        elif lower_name == "package.json":
            out.declared_deps.extend(_parse_package_json(sf))

    unpinned_evidence: list[EvidenceItem] = []
    unpinned_names: list[str] = []
    for dep in out.declared_deps:
        out.records.append(
            OriginRecord(
                id=f"origin_dep_{dep.file_path}_{dep.name}",
                kind="dependency",
                name=dep.name,
                path=dep.file_path,
                version_spec=dep.version_spec,
                pinned=dep.pinned,
                declared_in=dep.file_path,
                basis="observed",
                notes="Exact pin" if dep.pinned else "Floating or unpinned version range",
            )
        )
        pkg_node = echo.nodes.get(f"pkg:{dep.name}") or echo.nodes.get(f"pkg:{dep.norm_name}")
        if pkg_node is not None:
            pkg_node.origin = {
                "version": dep.version_spec,
                "pinned": dep.pinned,
                "declared_in": f"{dep.file_path}:{dep.line}",
                "basis": "observed",
            }
        if not dep.pinned:
            unpinned_names.append(dep.name)
            unpinned_evidence.append(
                EvidenceItem(
                    file_path=dep.file_path,
                    line_start=dep.line,
                    line_end=dep.line,
                    snippet=dep.snippet,
                )
            )

    # Finding: No build record / lockfile proving exact dependency versions
    if out.declared_deps and not out.has_lockfile:
        manifest_files = sorted({d.file_path for d in out.declared_deps})
        manifest_evidence = [
            EvidenceItem(file_path=mf, line_start=1, line_end=1, snippet=f"Declared {len([d for d in out.declared_deps if d.file_path == mf])} dependencies without companion lockfile")
            for mf in manifest_files
        ]
        out.findings.append(
            Finding(
                id=next_finding_id(),
                engine="ORIGIN",
                severity="warning",
                title="No build record proving exact dependency versions",
                description=(
                    f"Declared dependencies exist in {', '.join(manifest_files)}, but no lockfile "
                    "(poetry.lock, uv.lock, requirements.lock, package-lock.json) or build provenance record was found."
                ),
                basis="static_inference",
                confidence="high",
                node_ids=[f"file:{mf}" for mf in manifest_files],
                evidence=manifest_evidence,
                recommendation="Generate and commit a lockfile (e.g., uv.lock, poetry.lock, or package-lock.json) to guarantee reproducible builds.",
            )
        )

    if unpinned_evidence:
        out.findings.append(
            Finding(
                id=next_finding_id(),
                engine="ORIGIN",
                severity="warning",
                title="Unpinned or floating dependency specifications",
                description=(
                    f"Packages without exact version pins ({', '.join(unpinned_names[:6])}) can resolve to different versions across builds."
                ),
                basis="observed",
                confidence="high",
                node_ids=[f"file:{ev.file_path}" for ev in unpinned_evidence],
                evidence=unpinned_evidence[:8],
                recommendation="Pin exact dependency versions (e.g., pkg==x.y.z) or lock transitive dependencies.",
            )
        )

    if ingestion.excluded_secrets:
        for sec_path in ingestion.excluded_secrets:
            out.records.append(
                OriginRecord(
                    id=f"origin_secret_{sec_path}",
                    kind="secret_excluded",
                    name=sec_path.split("/")[-1],
                    path=sec_path,
                    basis="observed",
                    notes="Excluded from content indexing by secret-protection policy",
                )
            )
        out.findings.append(
            Finding(
                id=next_finding_id(),
                engine="ORIGIN",
                severity="info",
                title="Sensitive / secret-like files excluded from scan",
                description=(
                    f"AFTERIMAGE skipped {len(ingestion.excluded_secrets)} secret-like file(s) "
                    f"({', '.join(ingestion.excluded_secrets[:4])}) so credentials are never stored or surfaced."
                ),
                basis="observed",
                confidence="high",
                node_ids=[],
                evidence=[],
                recommendation="Ensure private keys and .env files are excluded from source archives and managed via a secrets manager.",
            )
        )

    return out
