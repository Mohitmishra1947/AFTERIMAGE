# AFTERIMAGE Investigation Report — taskflow-flask

- **Scan ID:** `scan_211afb507c`
- **Generated:** `2026-12-17T21:46:58+00:00`
- **Source Mode:** `sample`

## 1. Project Reality Summary

| Metric | Value |
|---|---|
| Detected Components | 34 |
| Relationships | 62 |
| Findings | 6 |
| Changes Tracked | 3 |
| Files Analyzed | 11 |
| Files Ignored (noise/secrets) | 0 |
| Git History Present | Yes |
| Lockfile / Build Record Present | No |

## 2. Investigation Findings

### 1. [CRITICAL] Undeclared dependency imported: requests
- **Engine:** `CONTRACT` | **Basis:** `static_inference` | **Confidence:** `high`
- **Description:** Source file services/webhook.py imports 'requests' (line 4), but 'requests' is not declared in requirements.txt.
- **Recommendation:** Add a pinned entry for 'requests' to requirements.txt to avoid ImportError in clean environments.
- **Evidence (`services/webhook.py:4`):**
```
import requests
```

### 2. [WARNING] Function contract mismatch calling dispatch_event()
- **Engine:** `CONTRACT` | **Basis:** `static_inference` | **Confidence:** `medium`
- **Description:** Call to dispatch_event(event_name, payload) at routes/tasks.py:14 — passed 1 arg(s), requires at least 2.
- **Recommendation:** Align the call in routes/tasks.py:14 with services/webhook.py:7.
- **Evidence (`routes/tasks.py:14`):**
```
dispatch_event('tasks.listed')
```
- **Evidence (`services/webhook.py:7`):**
```
def dispatch_event(event_name, payload):
```

### 3. [WARNING] Undocumented required env var: WEBHOOK_SECRET
- **Engine:** `CONTRACT` | **Basis:** `static_inference` | **Confidence:** `high`
- **Description:** routes/tasks.py:20 reads required environment variable 'WEBHOOK_SECRET' without a default, and no matching entry exists in .env.example.
- **Recommendation:** Document 'WEBHOOK_SECRET=' in .env.example or provide a safe fallback default.
- **Evidence (`routes/tasks.py:20`):**
```
secret = os.environ['WEBHOOK_SECRET']
```

### 4. [WARNING] Recent change to get_connection(), fetch_rows() affects 5 dependent module(s)
- **Engine:** `DNA` | **Basis:** `static_inference` | **Confidence:** `high`
- **Description:** Commit dfe0aa2 ('refactor(db): switch fetch_rows to dict rows with ordering') modified get_connection(), fetch_rows(). Static dependency traversal finds 15 reachable component(s) across 5 module(s): app.py, models.py, routes/health.py, routes/projects.py, routes/tasks.py.
- **Recommendation:** Verify callers and exposed routes before merging or deploying.
- **Evidence (`database.py:9`):**
```
Modified in commit dfe0aa2: refactor(db): switch fetch_rows to dict rows with ordering
```
- **Evidence (`database.py:15`):**
```
Modified in commit dfe0aa2: refactor(db): switch fetch_rows to dict rows with ordering
```

### 5. [WARNING] No build record proving exact dependency versions
- **Engine:** `ORIGIN` | **Basis:** `static_inference` | **Confidence:** `high`
- **Description:** Declared dependencies exist in requirements.txt, but no lockfile (poetry.lock, uv.lock, requirements.lock, package-lock.json) or build provenance record was found.
- **Recommendation:** Generate and commit a lockfile (e.g., uv.lock, poetry.lock, or package-lock.json) to guarantee reproducible builds.
- **Evidence (`requirements.txt:1`):**
```
Declared 4 dependencies without companion lockfile
```

### 6. [WARNING] Unpinned or floating dependency specifications
- **Engine:** `ORIGIN` | **Basis:** `observed` | **Confidence:** `high`
- **Description:** Packages without exact version pins (python-dotenv) can resolve to different versions across builds.
- **Recommendation:** Pin exact dependency versions (e.g., pkg==x.y.z) or lock transitive dependencies.
- **Evidence (`requirements.txt:4`):**
```
python-dotenv>=1.0.0
```

## 3. Change DNA & Impact Analysis

### `dfe0aa2` — refactor(db): switch fetch_rows to dict rows with ordering
- **Source:** `git_commit` | **Basis:** `observed` | **Impact Basis:** `static_inference`
- **Author:** Maya Lin (2026-12-18T03:16:54+05:30)
- **Changed Files:** `database.py`
- **Potentially Affected Components:**
  - `index()` (function, hop 1, `static_inference` / `high`)
  - `healthcheck()` (function, hop 1, `static_inference` / `high`)
  - `list_tasks()` (function, hop 1, `static_inference` / `high`)
  - `list_projects()` (function, hop 1, `static_inference` / `high`)
  - `app.py` (file, hop 1, `static_inference` / `high`)
  - `models.py` (file, hop 1, `static_inference` / `high`)
  - `health.py` (file, hop 1, `static_inference` / `high`)
  - `GET /` (route, hop 2, `estimated` / `medium`)
  - `GET /health` (route, hop 2, `estimated` / `medium`)
  - `get_tasks()` (function, hop 2, `estimated` / `medium`)
  - `get_projects()` (function, hop 2, `estimated` / `medium`)
  - `projects.py` (file, hop 2, `estimated` / `medium`)
  - `tasks.py` (file, hop 2, `estimated` / `medium`)
  - `GET /api/tasks` (route, hop 3, `estimated` / `medium`)
  - `GET /api/projects` (route, hop 3, `estimated` / `medium`)

### `c6b8a7d` — feat(tasks): emit webhook notification on task listing
- **Source:** `git_commit` | **Basis:** `observed` | **Impact Basis:** `static_inference`
- **Author:** Maya Lin (2026-12-18T03:16:53+05:30)
- **Changed Files:** `routes/tasks.py`
- **Potentially Affected Components:**
  - `GET /api/tasks` (route, hop 1, `static_inference` / `high`)
  - `app.py` (file, hop 1, `static_inference` / `high`)

### `7bd40bd` — feat: bootstrap TaskFlow Flask service
- **Source:** `git_commit` | **Basis:** `observed` | **Impact Basis:** `static_inference`
- **Author:** Maya Lin (2026-12-18T03:16:51+05:30)
- **Changed Files:** `.env.example`, `app.py`, `database.py`, `models.py`, `requirements.txt`, `routes/__init__.py`, `routes/health.py`, `routes/projects.py`, `routes/tasks.py`, `services/webhook.py`, `static/dashboard.js`
- **Potentially Affected Components:**
  - `GET /` (route, hop 1, `static_inference` / `high`)
  - `GET /health` (route, hop 1, `static_inference` / `high`)
  - `GET /api/projects` (route, hop 1, `static_inference` / `high`)
  - `GET /api/tasks` (route, hop 1, `static_inference` / `high`)
  - `GET /api/tasks/<int:task_id>` (route, hop 1, `static_inference` / `high`)

## 4. Contract Lens Summary

| Category | Contract | Status | Provider | Consumer | Basis |
|---|---|---|---|---|---|
| `dependency` | `app.py -> Flask` | **verified** | `requirements.txt:1` | `app.py:3` | `static_inference` |
| `dependency` | `routes/health.py -> Flask` | **verified** | `requirements.txt:1` | `routes/health.py:3` | `static_inference` |
| `dependency` | `routes/projects.py -> Flask` | **verified** | `requirements.txt:1` | `routes/projects.py:3` | `static_inference` |
| `dependency` | `routes/tasks.py -> Flask` | **verified** | `requirements.txt:1` | `routes/tasks.py:4` | `static_inference` |
| `dependency` | `undeclared:requests` | **mismatch** | `requirements.txt` | `services/webhook.py:4` | `static_inference` |
| `dependency` | `unused_or_dynamic:SQLAlchemy` | **unverified** | `requirements.txt:2` | `(no static import)` | `estimated` |
| `dependency` | `unused_or_dynamic:Werkzeug` | **unverified** | `requirements.txt:3` | `(no static import)` | `estimated` |
| `dependency` | `unused_or_dynamic:python-dotenv` | **unverified** | `requirements.txt:4` | `(no static import)` | `estimated` |
| `call_signature` | `dispatch_event()` | **mismatch** | `services/webhook.py:7` | `routes/tasks.py:14` | `static_inference` |
| `env_var` | `DATABASE_URL` | **verified** | `.env.example` | `database.py:6` | `static_inference` |
| `env_var` | `WEBHOOK_SECRET` | **mismatch** | `env template (missing)` | `routes/tasks.py:20` | `static_inference` |
| `route_param` | `GET /` | **verified** | `/` | `app.py:17` | `observed` |
| `route_param` | `GET /health` | **verified** | `/health` | `routes/health.py:10` | `observed` |
| `route_param` | `GET /api/projects` | **verified** | `/api/projects` | `routes/projects.py:10` | `observed` |
| `route_param` | `GET /api/tasks` | **verified** | `/api/tasks` | `routes/tasks.py:12` | `observed` |
| `route_param` | `GET /api/tasks/<int:task_id>` | **verified** | `/api/tasks/<int:task_id>` | `routes/tasks.py:19` | `observed` |

## 5. Origin & Provenance Inventory (Sample)

| Kind | Name | Path | Version / Note | Basis |
|---|---|---|---|---|
| `git_repo` | `taskflow-flask` | `.git` | `3 commits observed in archive` | `observed` |
| `dependency` | `Flask` | `requirements.txt` | `==3.1.0` | `observed` |
| `dependency` | `SQLAlchemy` | `requirements.txt` | `==2.0.36` | `observed` |
| `dependency` | `Werkzeug` | `requirements.txt` | `==3.1.3` | `observed` |
| `dependency` | `python-dotenv` | `requirements.txt` | `>=1.0.0` | `observed` |

---
_Generated by AFTERIMAGE — static, structural, and provenance evidence only. Runtime behavior is not claimed unless directly observed._