# AFTERIMAGE — System Architecture & Data Schema

> **Tagline:** See beyond the code.  
> **Core Promise:** Upload any supported project. Discover what you didn't know about it.

---

## 1. Epistemic & Confidence Model

Every claim AFTERIMAGE makes carries two mandatory attributes so engineers never mistake a heuristic guess for a verified fact:

| Attribute | Values | Meaning |
|---|---|---|
| `basis` | `observed` | Directly measured from bytes, hashes, manifests, AST syntax, or Git commit logs without inference. |
| | `static_inference` | Derived via deterministic static analysis (e.g., cross-file import resolution, undeclared package detection, reverse-dependency traversal). |
| | `estimated` | Predictive or heuristic assessment (e.g., transitive change blast-radius risk score, potentially unused dependency). |
| `confidence` | `high` (`0.85–1.0`) | Direct syntactic/cryptographic match or unambiguous path resolution. |
| | `medium` (`0.55–0.84`) | Heuristic resolution or pattern with possible dynamic/runtime exceptions. |
| | `low` (`0.0–0.54`) | Weak signal or speculative impact across dynamic boundaries. |

AFTERIMAGE explicitly avoids claiming runtime behavior when no execution trace has been observed.

---

## 2. Unified Reality Graph Schema

All four engines (**ECHO**, **DNA**, **CONTRACT**, **ORIGIN**) write into one normalized JSON document (`ScanResult`).

### Top-Level `ScanResult`

```json
{
  "scan_id": "scan_8f3a1c2b",
  "project_name": "taskflow-flask",
  "created_at": "2026-12-18T01:45:00Z",
  "source_mode": "zip | dual_zip",
  "summary": {
    "components": 128,
    "relationships": 346,
    "findings": 8,
    "changes": 3,
    "files_analyzed": 18,
    "files_ignored": 42,
    "languages": { "python": 14, "javascript": 2, "config": 2 },
    "has_git_history": true,
    "has_lockfile": false
  },
  "nodes": [],
  "edges": [],
  "findings": [],
  "changes": [],
  "contracts": [],
  "origins": []
}
```

### `GraphNode`

```json
{
  "id": "file:routes/tasks.py",
  "label": "tasks.py",
  "type": "directory | file | module | function | class | route | external_package | config",
  "language": "python",
  "file_path": "routes/tasks.py",
  "parent_id": "dir:routes",
  "line_start": 1,
  "line_end": 94,
  "metrics": {
    "lines": 94,
    "complexity_hint": 6,
    "in_degree": 3,
    "out_degree": 5
  },
  "origin": {
    "sha256": "a3f9...",
    "version": null,
    "declared_in": null,
    "last_commit": "4d8e21a",
    "basis": "observed"
  },
  "engines": ["ECHO", "DNA", "CONTRACT", "ORIGIN"],
  "finding_ids": ["fnd_01", "fnd_04"]
}
```

### `GraphEdge`

```json
{
  "id": "edge_0012",
  "source": "file:routes/tasks.py",
  "target": "file:models.py",
  "type": "contains | imports | calls | defines_route | depends_on | impacted_by | contract_link",
  "engine": "ECHO | DNA | CONTRACT | ORIGIN",
  "label": "imports Task, get_tasks",
  "basis": "static_inference",
  "confidence": "high",
  "evidence": {
    "file_path": "routes/tasks.py",
    "line_start": 4,
    "line_end": 4,
    "snippet": "from models import Task, list_tasks_by_owner"
  }
}
```

### `Finding`

```json
{
  "id": "fnd_01",
  "engine": "CONTRACT | ECHO | DNA | ORIGIN",
  "severity": "critical | warning | info",
  "title": "Undeclared dependency imported in source",
  "description": "Package 'requests' is imported in services/webhook.py but is not declared in requirements.txt.",
  "basis": "static_inference",
  "confidence": "high",
  "node_ids": ["file:services/webhook.py", "pkg:requests"],
  "evidence": [
    {
      "file_path": "services/webhook.py",
      "line_start": 3,
      "line_end": 3,
      "snippet": "import requests"
    },
    {
      "file_path": "requirements.txt",
      "line_start": 1,
      "line_end": 8,
      "snippet": "Flask==3.1.0\n..."
    }
  ],
  "recommendation": "Pin requests==<version> in requirements.txt and regenerate a lockfile."
}
```

---

## 3. Four-Engine Architecture

1. **ECHO (Structure Engine)**
   - Parses Python & JavaScript/TypeScript source files using **Tree-sitter** (resilient to partial syntax errors).
   - Builds `directory`, `file`, `class`, `function`, `route`, and `external_package` nodes.
   - Resolves intra-project relative/module imports and function call targets.
2. **ORIGIN (Provenance Engine)**
   - Computes SHA-256 digests, file sizes, and language inventory (`observed`).
   - Parses `requirements.txt`, `pyproject.toml`, `package.json` and checks for lockfiles (`poetry.lock`, `uv.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`).
   - Flags unpinned specs, missing lockfiles/build attestations, and excluded secret files.
3. **CONTRACT (Relationship Engine)**
   - **Manifest vs Source:** Detects packages imported in source but missing from dependency manifests, and declared packages with zero static imports.
   - **Call Signature Arity:** Compares internal function call argument counts against local function definitions.
   - **Environment Variables:** Compares `os.environ` / `os.getenv` / `process.env` reads against `.env.example` / `.env.sample`.
   - **Route Contracts:** Inspects Flask/Express route path parameters (`<id>`, `:id`) against handler parameters.
4. **DNA (Change Intelligence Engine)**
   - Reads `.git` commit history (when included in the ZIP) **or** runs a dual-ZIP structural diff (`baseline.zip` vs `current.zip`).
   - Traverses reverse dependencies (`imports`, `calls`) up to 3 hops to compute direct (`static_inference`) and transitive (`estimated`) impacted modules.

---

## 4. Safe Ingestion Rules

- **Zip Slip Guard:** Resolves every archive entry path and rejects paths escaping the extraction root.
- **Zip Bomb Guard:** Enforces max archive entries (`5,000`), max uncompressed size (`50 MB`), and max per-file size (`512 KB`).
- **Noise & Secret Exclusions:**
  - Skips `node_modules/`, `.venv/`, `venv/`, `__pycache__/`, `dist/`, `build/`, `.next/`, `.cache/`, `.tox/`.
  - Never indexes secret files (`.env`, `.env.local`, `*.pem`, `*.key`, `*.p12`, `id_rsa*`)—instead records a non-sensitive `ORIGIN` notice that secret files were excluded.
- **Zero Code Execution:** Uploaded source is never imported or executed.

---

## 5. Local MVP vs AWS Serverless Deployment

| Concern | Local MVP (Implemented Here) | AWS Serverless Production Pattern |
|---|---|---|
| Upload & Storage | Local temp extraction + SQLite | Browser uploads directly via **Presigned S3 URL** (avoids API Gateway 10 MB / 29s limits) |
| Compute | Local Python + Flask (`analyzer.py`) | **AWS Lambda** triggered asynchronously by S3 `ObjectCreated` event |
| Metadata & Summary | SQLite `scans` table | **Amazon DynamoDB** (scan status, counts, timestamps; stays well below 400 KB item limit) |
| Full Graph & Reports | SQLite JSON column / export endpoints | **Amazon S3** objects (`graph.json`, `report.md`, `report.html`) |
| Observability | Python structured logging | **Amazon CloudWatch** Logs & Metrics |
