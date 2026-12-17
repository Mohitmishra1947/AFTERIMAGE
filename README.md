# AFTERIMAGE

**The intelligence and forensics engine for software.**  
_See beyond the code._

AFTERIMAGE inspects any uploaded project **folder**, **local directory**, or **`.zip` archive** and unifies four investigation engines into one evidence-backed **Project Map** (`Reality Graph`). Every claim explicitly separates **Verified Facts** (`observed`), **Code Checks** (`static_inference`), and **Predicted Impact** (`estimated`)—never guessing runtime behavior without an observed run.

---

## Four Investigation Engines

| Engine | Role | What It Discovers |
|---|---|---|
| **ECHO** | Project Structure | Parses Python & JavaScript/TypeScript with **Tree-sitter** to map folders, files, classes, functions, HTTP routes, cross-file imports, and call relationships. |
| **DNA** | Change Intelligence | Reads `.git` commit history or diffs two project snapshots (Dual-Folder / Dual-ZIP) and traces downstream dependent modules up to 3 hops. |
| **CONTRACT** | Code Checks | Flags undeclared packages imported in source, internal function call arity/keyword mismatches, undocumented required env vars vs `.env.example`, and route parameter mismatches. |
| **ORIGIN** | Provenance & Files | Computes SHA-256 checksums, checks manifest pinning and lockfile presence, reads Git file provenance, and audits excluded secret files. |

---

## Key Capabilities

- **Clean Project Map (Cytoscape.js):**
  - Switch between **Folder Map** (grouped architectural modules), **File Map** (individual files in a 4-column left-to-right flow), and **Functions** (full symbol call graph).
  - Hover any node or connection arrow for live evidence previews; click to inspect lines, dependencies, checksums, and issues in the **Floating Inspector Chamber**; double-click to focus or expand folders.
  - Collapsible icon-rail sidebar triggered on logo hover, paired with **Packages**, **Configs & Assets**, **Focus Selected**, and **Arrow Labels** filters.
- **Flexible & Safe Ingestion:**
  - Accepts **Project Folders** (browse or drag-and-drop), **Local Folder Paths**, or **`.zip` Archives** (including Dual-ZIP / Dual-Folder comparisons).
  - Blocks Zip Slip path traversal, enforces archive/file size caps, ignores `node_modules`/`.venv`/`build`/`__pycache__`, and never indexes secrets (`.env`, `*.pem`, `*.key`).
- **Exportable Reports:** Download full forensic summaries as **Markdown (`.md`)**, **Graph JSON (`.json`)**, or **Standalone HTML (`.html`)**.
- **Fast & Compact Storage:** Reuses cached Tree-sitter parsers and stores `zlib`-compressed JSON blobs in SQLite WAL mode locally, or S3 + DynamoDB on AWS.

---

## Architecture

### Local Workstation & AWS Serverless Pipeline

```mermaid
flowchart LR
  User["Developer Browser<br/>(Folder / ZIP / Local Path)"] -->|Local Mode| Flask["Flask API + UI<br/>(app.py)"]
  Flask --> Core["AFTERIMAGE Core<br/>(ECHO · DNA · CONTRACT · ORIGIN)"]
  Core --> SQLite["SQLite (WAL + zlib)"]

  User -->|AWS Mode: Presign| HttpApi["API Gateway HTTP API"]
  HttpApi --> ApiLambda["ApiFunction (Lambda)"]
  ApiLambda -->|Presigned PUT URL| S3["Amazon S3<br/>(uploads/ & graphs/)"]
  User -->|Direct ZIP Upload| S3
  S3 -->|ObjectCreated| AnalyzerLambda["AnalyzerFunction (Lambda)"]
  AnalyzerLambda --> Core
  AnalyzerLambda -->|Full Graph JSON| S3
  AnalyzerLambda -->|Status & Summary| DDB["Amazon DynamoDB<br/>(ScansTable + GSI1)"]
  ApiLambda --> DDB
  ApiLambda --> S3
  ApiLambda -.-> CW["Amazon CloudWatch<br/>(Logs & Alarms)"]
  AnalyzerLambda -.-> CW
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete Reality Graph JSON schema, confidence model, and design notes.

---

## Project Structure

```text
.
├── app.py                      # Local Flask server & API routes
├── ARCHITECTURE.md             # Normalized graph schema & AWS design spec
├── requirements.txt            # Python dependencies (local + test)
├── .gitignore
├── .samignore
├── afterimage/
│   ├── analyzer.py             # Orchestrates ECHO, ORIGIN, CONTRACT, DNA
│   ├── ingest.py               # Safe ZIP, uploaded folder, and directory ingestion
│   ├── reports.py              # Markdown, JSON, and standalone HTML exporters
│   ├── sample_project.py       # Generates pre-seeded Flask sample with Git history
│   ├── schema.py               # GraphNode, GraphEdge, Finding, Change/Contract/Origin schemas
│   ├── storage.py              # SQLite persistence (WAL + zlib compression)
│   └── engines/
│       ├── echo.py             # Tree-sitter structural & symbol resolver
│       ├── dna.py              # Git history & dual-snapshot blast radius
│       ├── contract.py         # Manifest, signature, env-var, and route checks
│       └── origin.py           # SHA-256 checksums, lockfiles, and provenance
├── aws/
│   ├── lambda_handlers.py      # api_handler & analyzer_handler (boto3)
│   ├── requirements-lambda.txt # Lambda runtime dependencies
│   └── template.yaml           # AWS SAM / CloudFormation stack
├── static/
│   ├── index.html              # 6-screen workstation UI
│   ├── styles.css              # Dark forest-green & gold UI styling
│   ├── app.js                  # Cytoscape.js map, folder dropzone, floating chamber
│   ├── logo.svg                # AFTERIMAGE vector mark & favicon
│   └── vendor/
│       └── cytoscape.min.js    # Bundled Cytoscape.js for offline use
└── tests/
    ├── test_afterimage.py      # Ingestion, 4-engine, dual-ZIP, folder & Flask API tests
    └── test_aws_handlers.py    # Mocked S3/DynamoDB Lambda flow & SAM template tests
```

---

## Quick Start

### 1. Run Locally

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5050** in your browser. On first launch, AFTERIMAGE seeds an example Flask application (`taskflow-flask`) with 3 Git commits so you can inspect the **Project Map** immediately or scan your own folder/ZIP.

### 2. Run Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 3. Deploy to AWS (SAM)

```powershell
sam build --template-file aws/template.yaml
sam deploy --guided
```
