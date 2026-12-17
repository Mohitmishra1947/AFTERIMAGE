"""Unified AFTERIMAGE analysis pipeline orchestrating ECHO, ORIGIN, CONTRACT, and DNA."""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path
from typing import Any

from afterimage.engines.contract import run_contract
from afterimage.engines.dna import run_dna
from afterimage.engines.echo import run_echo
from afterimage.engines.origin import run_origin
from afterimage.ingest import IngestionResult, ingest_directory, ingest_uploaded_folder, ingest_zip
from afterimage.schema import ScanResult, utc_now_iso


def analyze_zip_paths(
    zip_path: Path,
    project_name_hint: str | None = None,
    baseline_zip_path: Path | None = None,
    source_mode: str | None = None,
) -> dict[str, Any]:
    """Run all 4 AFTERIMAGE engines on a project ZIP (and optional baseline ZIP)."""
    with tempfile.TemporaryDirectory(prefix="afterimage_") as tmpdir:
        tmp_root = Path(tmpdir)
        curr_ingest = ingest_zip(zip_path, tmp_root / "current", project_name_hint=project_name_hint)
        base_ingest: IngestionResult | None = None
        if baseline_zip_path is not None:
            base_ingest = ingest_zip(baseline_zip_path, tmp_root / "baseline")

        return _run_engines(
            curr_ingest=curr_ingest,
            base_ingest=base_ingest,
            source_mode=source_mode or ("dual_zip" if base_ingest is not None else "zip"),
        )


def analyze_uploaded_folder(
    entries: list[tuple[str, bytes]],
    project_name_hint: str | None = None,
    baseline_entries: list[tuple[str, bytes]] | None = None,
) -> dict[str, Any]:
    """Run all 4 AFTERIMAGE engines on files uploaded from a normal folder."""
    with tempfile.TemporaryDirectory(prefix="afterimage_dir_") as tmpdir:
        tmp_root = Path(tmpdir)
        curr_ingest = ingest_uploaded_folder(entries, tmp_root / "current", project_name_hint=project_name_hint)
        base_ingest: IngestionResult | None = None
        if baseline_entries:
            base_ingest = ingest_uploaded_folder(baseline_entries, tmp_root / "baseline")

        return _run_engines(
            curr_ingest=curr_ingest,
            base_ingest=base_ingest,
            source_mode="dual_folder" if base_ingest is not None else "folder",
        )


def analyze_directory(
    folder_path: Path,
    project_name_hint: str | None = None,
    baseline_folder_path: Path | None = None,
) -> dict[str, Any]:
    """Run all 4 AFTERIMAGE engines directly on a local directory on disk."""
    curr_ingest = ingest_directory(folder_path, project_name_hint=project_name_hint)
    base_ingest: IngestionResult | None = None
    if baseline_folder_path is not None:
        base_ingest = ingest_directory(baseline_folder_path)

    return _run_engines(
        curr_ingest=curr_ingest,
        base_ingest=base_ingest,
        source_mode="dual_folder" if base_ingest is not None else "folder",
    )


def _run_engines(
    curr_ingest: IngestionResult,
    base_ingest: IngestionResult | None = None,
    source_mode: str = "zip",
) -> dict[str, Any]:
    echo_out = run_echo(curr_ingest.files)
    origin_out = run_origin(curr_ingest, echo_out)
    contract_out = run_contract(echo_out, origin_out)

    base_echo = run_echo(base_ingest.files) if base_ingest is not None else None
    dna_out = run_dna(
        ingestion=curr_ingest,
        echo=echo_out,
        baseline_ingestion=base_ingest,
        baseline_echo=base_echo,
    )

    all_findings = contract_out.findings + dna_out.findings + origin_out.findings
    severity_rank = {"critical": 0, "warning": 1, "info": 2}
    all_findings.sort(key=lambda f: (severity_rank.get(f.severity, 3), f.engine, f.id))

    all_edges = echo_out.edges + contract_out.edges + dna_out.edges

    for f in all_findings:
        for nid in f.node_ids:
            node = echo_out.nodes.get(nid)
            if node is not None:
                if f.id not in node.finding_ids:
                    node.finding_ids.append(f.id)
                if f.engine not in node.engines:
                    node.engines.append(f.engine)

    for edge in all_edges:
        for end_id in (edge.source, edge.target):
            node = echo_out.nodes.get(end_id)
            if node is not None and edge.engine not in node.engines:
                node.engines.append(edge.engine)

    lang_counts: dict[str, int] = {}
    for sf in curr_ingest.files:
        lang_counts[sf.language] = lang_counts.get(sf.language, 0) + 1

    ignored_total = sum(curr_ingest.ignored_counts.values())
    scan_id = f"scan_{uuid.uuid4().hex[:10]}"

    result = ScanResult(
        scan_id=scan_id,
        project_name=curr_ingest.project_name,
        created_at=utc_now_iso(),
        source_mode=source_mode,
        summary={
            "components": len(echo_out.nodes),
            "relationships": len(all_edges),
            "findings": len(all_findings),
            "changes": len(dna_out.changes),
            "files_analyzed": len(curr_ingest.files),
            "files_ignored": ignored_total,
            "ignored_breakdown": curr_ingest.ignored_counts,
            "languages": lang_counts,
            "has_git_history": curr_ingest.has_git,
            "has_lockfile": origin_out.has_lockfile,
            "lockfiles": origin_out.lockfiles,
            "tree_sitter_active": echo_out.tree_sitter_active,
            "syntax_errors": echo_out.syntax_errors,
            "git_summary": origin_out.git_summary,
        },
        nodes=[n.to_dict() for n in echo_out.nodes.values()],
        edges=[e.to_dict() for e in all_edges],
        findings=[f.to_dict() for f in all_findings],
        changes=[c.to_dict() for c in dna_out.changes],
        contracts=[c.to_dict() for c in contract_out.contracts],
        origins=[o.to_dict() for o in origin_out.records],
    )
    return result.to_dict()
