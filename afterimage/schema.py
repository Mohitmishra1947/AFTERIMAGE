"""Normalized Reality Graph and forensics data schema for AFTERIMAGE."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

BasisType = Literal["observed", "static_inference", "estimated"]
ConfidenceLevel = Literal["high", "medium", "low"]
EngineType = Literal["ECHO", "DNA", "CONTRACT", "ORIGIN"]
SeverityType = Literal["critical", "warning", "info"]


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp without microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class EvidenceItem:
    """Concrete file/line/snippet evidence supporting a node, edge, or finding."""

    file_path: str
    line_start: int | None = None
    line_end: int | None = None
    snippet: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GraphNode:
    """Single component in the unified AFTERIMAGE Reality Graph."""

    id: str
    label: str
    type: str  # directory | file | class | function | route | external_package | config
    language: str = "unknown"
    file_path: str | None = None
    parent_id: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    metrics: dict[str, Any] = field(default_factory=dict)
    origin: dict[str, Any] = field(default_factory=dict)
    engines: list[str] = field(default_factory=lambda: ["ECHO"])
    finding_ids: list[str] = field(default_factory=list)
    basis: BasisType = "observed"
    confidence: ConfidenceLevel = "high"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GraphEdge:
    """Directed relationship connecting two components with engine provenance."""

    id: str
    source: str
    target: str
    type: str  # contains | imports | calls | defines_route | depends_on | impacted_by | contract_link
    engine: EngineType = "ECHO"
    label: str = ""
    basis: BasisType = "static_inference"
    confidence: ConfidenceLevel = "high"
    evidence: EvidenceItem | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class Finding:
    """Actionable investigation finding emitted by any AFTERIMAGE engine."""

    id: str
    engine: EngineType
    severity: SeverityType
    title: str
    description: str
    basis: BasisType
    confidence: ConfidenceLevel
    node_ids: list[str] = field(default_factory=list)
    evidence: list[EvidenceItem] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChangeRecord:
    """Observed or diffed change event plus static/estimated downstream impact."""

    id: str
    source: str  # git_commit | dual_zip_diff
    ref: str
    title: str
    author: str = ""
    timestamp: str = ""
    files_changed: list[dict[str, Any]] = field(default_factory=list)
    symbols_changed: list[dict[str, Any]] = field(default_factory=list)
    impacted_nodes: list[dict[str, Any]] = field(default_factory=list)
    basis: BasisType = "observed"
    impact_basis: BasisType = "static_inference"
    confidence: ConfidenceLevel = "high"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ContractRecord:
    """Extracted interface/dependency/env/route contract and validation status."""

    id: str
    category: str  # dependency | call_signature | env_var | route_param
    name: str
    status: Literal["verified", "mismatch", "unverified"]
    provider: str
    consumer: str
    detail: str
    basis: BasisType = "static_inference"
    confidence: ConfidenceLevel = "high"
    evidence: list[EvidenceItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class OriginRecord:
    """Provenance record for a project file, dependency manifest, or build lockfile."""

    id: str
    kind: str  # file | dependency | lockfile | git_repo | secret_excluded
    name: str
    path: str
    sha256: str = ""
    version_spec: str = ""
    pinned: bool | None = None
    declared_in: str = ""
    lines: int = 0
    bytes: int = 0
    language: str = ""
    last_commit: str = ""
    last_author: str = ""
    basis: BasisType = "observed"
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Complete AFTERIMAGE investigation payload."""

    scan_id: str
    project_name: str
    created_at: str
    source_mode: str  # zip | dual_zip | sample
    summary: dict[str, Any]
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    changes: list[dict[str, Any]]
    contracts: list[dict[str, Any]]
    origins: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
