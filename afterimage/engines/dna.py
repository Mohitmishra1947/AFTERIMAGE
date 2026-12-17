"""DNA — Change Intelligence & Blast-Radius Engine."""

from __future__ import annotations

import re
import subprocess
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from afterimage.engines.echo import EchoOutput
from afterimage.ingest import IngestionResult
from afterimage.schema import ChangeRecord, EvidenceItem, Finding, GraphEdge


@dataclass
class DnaOutput:
    changes: list[ChangeRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    edges: list[GraphEdge] = field(default_factory=list)


def _build_reverse_adj(echo: EchoOutput) -> dict[str, list[tuple[str, str]]]:
    """Map target_node_id -> list of (dependent_node_id, edge_type)."""
    rev: dict[str, list[tuple[str, str]]] = {}
    for edge in echo.edges:
        if edge.type in {"imports", "calls", "defines_route"}:
            # For defines_route (route -> fn), if fn changes, route is impacted!
            rev.setdefault(edge.target, []).append((edge.source, edge.type))
    return rev


def _compute_blast_radius(
    seed_node_ids: list[str],
    echo: EchoOutput,
    rev_adj: dict[str, list[tuple[str, str]]],
    max_hops: int = 3,
) -> list[dict[str, Any]]:
    visited: set[str] = set(seed_node_ids)
    queue: deque[tuple[str, int]] = deque((nid, 0) for nid in seed_node_ids if nid in echo.nodes)
    impacted: list[dict[str, Any]] = []

    while queue:
        curr, hop = queue.popleft()
        if hop >= max_hops:
            continue
        for dep_id, etype in rev_adj.get(curr, []):
            if dep_id in visited or dep_id not in echo.nodes:
                continue
            visited.add(dep_id)
            next_hop = hop + 1
            node = echo.nodes[dep_id]
            impacted.append(
                {
                    "node_id": dep_id,
                    "label": node.label,
                    "type": node.type,
                    "file_path": node.file_path,
                    "hop": next_hop,
                    "via": etype,
                    "basis": "static_inference" if next_hop == 1 else "estimated",
                    "confidence": "high" if next_hop == 1 else "medium",
                }
            )
            queue.append((dep_id, next_hop))
    return impacted


def _find_changed_symbols_in_commit(git_root: Path, commit_hash: str, echo: EchoOutput) -> list[dict[str, Any]]:
    changed_syms: list[dict[str, Any]] = []
    try:
        res = subprocess.run(
            ["git", "-C", str(git_root), "show", "--unified=0", "--format=", commit_hash],
            capture_output=True,
            text=True,
            timeout=6,
        )
        if res.returncode != 0:
            return changed_syms
        cur_file: str | None = None
        for line in res.stdout.splitlines():
            if line.startswith("+++ b/"):
                cur_file = line[6:].strip().replace("\\", "/")
            elif line.startswith("@@ ") and cur_file:
                m = re.search(r"\+(\d+)(?:,(\d+))?", line)
                if not m:
                    continue
                start_ln = int(m.group(1))
                count = int(m.group(2) or "1")
                end_ln = start_ln + max(0, count - 1)
                for sym in echo.symbols_by_file.get(cur_file, []):
                    if sym.line_start <= end_ln and sym.line_end >= start_ln:
                        if not any(s["node_id"] == sym.node_id for s in changed_syms):
                            changed_syms.append(
                                {
                                    "node_id": sym.node_id,
                                    "name": sym.name,
                                    "file_path": cur_file,
                                    "line_start": sym.line_start,
                                    "line_end": sym.line_end,
                                }
                            )
    except Exception:
        pass
    return changed_syms


def run_dna(
    ingestion: IngestionResult,
    echo: EchoOutput,
    baseline_ingestion: IngestionResult | None = None,
    baseline_echo: EchoOutput | None = None,
) -> DnaOutput:
    """Analyze Git history or baseline-vs-current ZIP diff and compute downstream impact."""
    out = DnaOutput()
    rev_adj = _build_reverse_adj(echo)
    f_idx = 0
    e_idx = 0

    def next_finding_id() -> str:
        nonlocal f_idx
        f_idx += 1
        return f"fnd_dna_{f_idx:02d}"

    def next_edge_id() -> str:
        nonlocal e_idx
        e_idx += 1
        return f"edge_dna_{e_idx:04d}"

    # Mode A: Dual-ZIP comparison
    if baseline_ingestion is not None and baseline_echo is not None:
        base_map = {f.rel_path: f for f in baseline_ingestion.files}
        curr_map = {f.rel_path: f for f in ingestion.files}

        files_changed: list[dict[str, Any]] = []
        symbols_changed: list[dict[str, Any]] = []
        seed_nodes: list[str] = []

        for path in sorted(set(base_map) | set(curr_map)):
            bfile = base_map.get(path)
            cfile = curr_map.get(path)
            if bfile is None and cfile is not None:
                files_changed.append({"file_path": path, "status": "added"})
                seed_nodes.append(f"file:{path}")
            elif cfile is None and bfile is not None:
                files_changed.append({"file_path": path, "status": "removed"})
            elif bfile is not None and cfile is not None and bfile.sha256 != cfile.sha256:
                files_changed.append({"file_path": path, "status": "modified"})
                seed_nodes.append(f"file:{path}")
                # Compare AST symbols
                b_syms = {s.name: s for s in baseline_echo.symbols_by_file.get(path, [])}
                c_syms = {s.name: s for s in echo.symbols_by_file.get(path, [])}
                for sname in sorted(set(b_syms) | set(c_syms)):
                    bs = b_syms.get(sname)
                    cs = c_syms.get(sname)
                    if bs is None and cs is not None:
                        symbols_changed.append({"node_id": cs.node_id, "name": sname, "file_path": path, "status": "added"})
                        seed_nodes.append(cs.node_id)
                    elif cs is None and bs is not None:
                        symbols_changed.append({"node_id": bs.node_id, "name": sname, "file_path": path, "status": "removed"})
                    elif bs is not None and cs is not None and (bs.params != cs.params or (bs.line_end - bs.line_start) != (cs.line_end - cs.line_start)):
                        symbols_changed.append({"node_id": cs.node_id, "name": sname, "file_path": path, "status": "modified"})
                        seed_nodes.append(cs.node_id)

        impacted = _compute_blast_radius(seed_nodes, echo, rev_adj)
        change = ChangeRecord(
            id="chg_zip_diff_01",
            source="dual_zip_diff",
            ref=f"{baseline_ingestion.project_name} -> {ingestion.project_name}",
            title=f"Dual-ZIP snapshot diff ({len(files_changed)} files changed)",
            files_changed=files_changed,
            symbols_changed=symbols_changed,
            impacted_nodes=impacted,
            basis="observed",
            impact_basis="static_inference" if any(i["hop"] == 1 for i in impacted) else "estimated",
            confidence="high",
        )
        out.changes.append(change)

        if impacted:
            for imp in impacted[:12]:
                if seed_nodes:
                    out.edges.append(
                        GraphEdge(
                            id=next_edge_id(),
                            source=seed_nodes[0],
                            target=imp["node_id"],
                            type="impacted_by",
                            engine="DNA",
                            label=f"hop {imp['hop']} impact",
                            basis=imp["basis"],
                            confidence=imp["confidence"],
                        )
                    )
            out.findings.append(
                Finding(
                    id=next_finding_id(),
                    engine="DNA",
                    severity="warning",
                    title=f"Snapshot changes affect {len(impacted)} downstream component(s)",
                    description=(
                        f"Comparing {baseline_ingestion.project_name} against {ingestion.project_name} found "
                        f"{len(files_changed)} changed file(s) with {len(impacted)} statically reachable dependent component(s)."
                    ),
                    basis="static_inference",
                    confidence="high",
                    node_ids=seed_nodes + [i["node_id"] for i in impacted],
                    evidence=[
                        EvidenceItem(file_path=fc["file_path"], note=f"File {fc['status']} between snapshots")
                        for fc in files_changed[:6]
                    ],
                    recommendation="Review and test directly dependent routes and callers listed in Change DNA.",
                )
            )
        return out

    # Mode B: Git commit history inside ZIP
    if not ingestion.has_git or ingestion.git_root is None:
        return out

    try:
        log = subprocess.run(
            ["git", "-C", str(ingestion.git_root), "log", "-n", "8", "--name-status", "--format=__COMMIT__%h|%an|%aI|%s"],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except Exception:
        return out

    if log.returncode != 0:
        return out

    commits: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in log.stdout.splitlines():
        if line.startswith("__COMMIT__"):
            parts = line[len("__COMMIT__") :].split("|", 3)
            if len(parts) == 4:
                current = {
                    "hash": parts[0],
                    "author": parts[1],
                    "timestamp": parts[2],
                    "subject": parts[3],
                    "files": [],
                }
                commits.append(current)
        elif line.strip() and current is not None:
            parts = line.split("\t", 1)
            if len(parts) == 2:
                status_code, fp = parts[0].strip(), parts[1].strip().replace("\\", "/")
                current["files"].append({"file_path": fp, "status": status_code})

    for idx, c in enumerate(commits):
        syms = _find_changed_symbols_in_commit(ingestion.git_root, c["hash"], echo) if idx < 4 else []
        seed_nodes = [s["node_id"] for s in syms] + [
            f"file:{f['file_path']}" for f in c["files"] if f"file:{f['file_path']}" in echo.nodes
        ]
        impacted = _compute_blast_radius(seed_nodes, echo, rev_adj)
        out.changes.append(
            ChangeRecord(
                id=f"chg_git_{c['hash']}",
                source="git_commit",
                ref=c["hash"],
                title=c["subject"],
                author=c["author"],
                timestamp=c["timestamp"],
                files_changed=c["files"],
                symbols_changed=syms,
                impacted_nodes=impacted,
                basis="observed",
                impact_basis="static_inference" if any(i["hop"] == 1 for i in impacted) else "estimated",
                confidence="high" if impacted else "medium",
            )
        )

        # Create DNA impact finding & edges for the latest significant commit
        if idx == 0 and impacted:
            for imp in impacted[:12]:
                anchor = syms[0]["node_id"] if syms else (seed_nodes[0] if seed_nodes else None)
                if anchor:
                    out.edges.append(
                        GraphEdge(
                            id=next_edge_id(),
                            source=anchor,
                            target=imp["node_id"],
                            type="impacted_by",
                            engine="DNA",
                            label=f"hop {imp['hop']} impact",
                            basis=imp["basis"],
                            confidence=imp["confidence"],
                        )
                    )
            sym_names = ", ".join(s["name"] + "()" for s in syms[:3]) or ", ".join(f["file_path"] for f in c["files"][:3])
            dependent_files = sorted({i["file_path"] for i in impacted if i.get("file_path")})
            evs = [
                EvidenceItem(
                    file_path=s["file_path"],
                    line_start=s["line_start"],
                    line_end=s["line_end"],
                    snippet=f"Modified in commit {c['hash']}: {c['subject']}",
                )
                for s in syms[:3]
            ] or [
                EvidenceItem(
                    file_path=f["file_path"],
                    snippet=f"Changed ({f['status']}) in commit {c['hash']}: {c['subject']}",
                )
                for f in c["files"][:3]
            ]
            out.findings.append(
                Finding(
                    id=next_finding_id(),
                    engine="DNA",
                    severity="warning",
                    title=f"Recent change to {sym_names} affects {len(dependent_files)} dependent module(s)",
                    description=(
                        f"Commit {c['hash']} ('{c['subject']}') modified {sym_names}. "
                        f"Static dependency traversal finds {len(impacted)} reachable component(s) across "
                        f"{len(dependent_files)} module(s): {', '.join(dependent_files[:5])}."
                    ),
                    basis="static_inference",
                    confidence="high",
                    node_ids=seed_nodes + [i["node_id"] for i in impacted],
                    evidence=evs,
                    recommendation="Verify callers and exposed routes before merging or deploying.",
                )
            )

    return out
