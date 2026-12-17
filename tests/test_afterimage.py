"""End-to-end tests for AFTERIMAGE ingestion, 4-engine analysis, storage, and Flask API."""

from __future__ import annotations

import io
import tempfile
import zipfile
from pathlib import Path

import pytest

from afterimage.analyzer import analyze_zip_paths
from afterimage.ingest import IngestionError, ingest_zip
from afterimage.sample_project import generate_sample_scan
from afterimage.storage import ScanStore
from app import create_app


def _make_zip(target: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            zf.writestr(rel, content)
    return target


def test_ingest_blocks_zip_slip_and_filters_secrets_and_noise(tmp_path: Path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../outside.txt", "pwned")

    with pytest.raises(IngestionError, match="Zip Slip"):
        ingest_zip(evil_zip, tmp_path / "extract_evil")

    clean_zip = _make_zip(
        tmp_path / "proj.zip",
        {
            "myproj/app.py": "print('ok')\n",
            "myproj/.env": "API_KEY=supersecret\n",
            "myproj/certs/server.key": "PRIVATE KEY\n",
            "myproj/node_modules/pkg/index.js": "module.exports = 1;\n",
            "myproj/.env.example": "API_KEY=\n",
        },
    )
    res = ingest_zip(clean_zip, tmp_path / "extract_clean")
    paths = {f.rel_path for f in res.files}
    assert "app.py" in paths
    assert ".env.example" in paths
    assert ".env" not in paths
    assert "certs/server.key" not in paths
    assert "node_modules/pkg/index.js" not in paths
    assert res.ignored_counts["secrets"] == 2
    assert res.ignored_counts["ignored_dirs"] == 1


def test_sample_flask_scan_discovers_all_core_findings():
    scan = generate_sample_scan()
    s = scan["summary"]
    assert s["tree_sitter_active"] is True
    assert s["has_git_history"] is True
    assert s["has_lockfile"] is False
    assert s["components"] > 15
    assert s["relationships"] > 15
    assert s["changes"] >= 3

    titles = [f["title"] for f in scan["findings"]]
    assert any("Undeclared dependency imported: requests" in t for t in titles)
    assert any("No build record proving exact dependency versions" in t for t in titles)
    assert any("Recent change to" in t for t in titles)
    assert any("WEBHOOK_SECRET" in t for t in titles)

    # Verify ECHO cross-file import edges exist
    import_edges = [e for e in scan["edges"] if e["type"] == "imports"]
    assert any(e["source"] == "file:app.py" and e["target"] == "file:database.py" for e in import_edges)
    assert any(e["source"] == "file:routes/tasks.py" and e["target"] == "file:models.py" for e in import_edges)

    # Verify epistemic distinction is always present
    for f in scan["findings"]:
        assert f["basis"] in {"observed", "static_inference", "estimated"}
        assert f["confidence"] in {"high", "medium", "low"}


def test_dual_zip_diff_computes_downstream_impact(tmp_path: Path):
    base_zip = _make_zip(
        tmp_path / "v1.zip",
        {
            "svc/db.py": "def query_user(uid):\n    return {'id': uid}\n",
            "svc/api.py": "from db import query_user\n\ndef handle(uid):\n    return query_user(uid)\n",
        },
    )
    curr_zip = _make_zip(
        tmp_path / "v2.zip",
        {
            "svc/db.py": "def query_user(uid, include_roles=False):\n    return {'id': uid, 'roles': include_roles}\n",
            "svc/api.py": "from db import query_user\n\ndef handle(uid):\n    return query_user(uid)\n",
        },
    )

    scan = analyze_zip_paths(curr_zip, project_name_hint="svc-v2", baseline_zip_path=base_zip)
    assert scan["source_mode"] == "dual_zip"
    assert len(scan["changes"]) == 1
    chg = scan["changes"][0]
    assert any(fc["file_path"] == "db.py" and fc["status"] == "modified" for fc in chg["files_changed"])
    assert any(sc["name"] == "query_user" and sc["status"] == "modified" for sc in chg["symbols_changed"])
    assert any(imp["file_path"] == "api.py" for imp in chg["impacted_nodes"])


def test_flask_api_upload_and_report_exports(tmp_path: Path):
    db_path = tmp_path / "test.db"
    flask_app = create_app(db_path=db_path, seed_sample=True)
    client = flask_app.test_client()

    # Pre-seeded sample scan is listed
    home = client.get("/")
    assert home.status_code == 200
    assert b"AFTERIMAGE" in home.data

    vendor = client.get("/static/vendor/cytoscape.min.js")
    assert vendor.status_code == 200

    logo = client.get("/static/logo.svg")
    assert logo.status_code == 200
    assert b"<svg" in logo.data

    demo_json = client.get("/static/sample-scan.json")
    assert demo_json.status_code == 200
    assert demo_json.get_json()["project_name"] == "taskflow-flask"

    r = client.get("/api/scans")
    assert r.status_code == 200
    scans = r.get_json()["scans"]
    assert len(scans) == 1
    sample_id = scans[0]["scan_id"]

    # Export reports in md, json, html
    for fmt in ("md", "json", "html"):
        rep = client.get(f"/api/scans/{sample_id}/report.{fmt}")
        assert rep.status_code == 200
        assert len(rep.data) > 200

    # Upload a custom ZIP
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo/requirements.txt", "flask\n")
        zf.writestr("demo/main.py", "import httpx\nfrom flask import Flask\napp = Flask(__name__)\n")
    buf.seek(0)

    up = client.post(
        "/api/scans/upload",
        data={"project_name": "demo-app", "project_zip": (buf, "demo.zip")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201
    uploaded = up.get_json()
    assert uploaded["project_name"] == "demo-app"
    assert any("httpx" in f["title"] for f in uploaded["findings"])

    # Verify SQLite compressed persistence
    store = ScanStore(db_path)
    loaded = store.get_scan(uploaded["scan_id"])
    assert loaded is not None
    assert loaded["project_name"] == "demo-app"

    import json, sqlite3
    with sqlite3.connect(db_path) as conn:
        raw_blob = conn.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (uploaded["scan_id"],)).fetchone()[0]
    assert isinstance(raw_blob, bytes)
    assert len(raw_blob) < len(json.dumps(loaded).encode("utf-8"))


def test_folder_upload_and_local_directory_endpoints(tmp_path: Path):
    db_path = tmp_path / "folder_test.db"
    flask_app = create_app(db_path=db_path, seed_sample=False)
    client = flask_app.test_client()

    # 1. Browser folder upload (/api/scans/upload-folder)
    import json
    res = client.post(
        "/api/scans/upload-folder",
        data={
            "project_name": "my-folder-app",
            "paths_json": json.dumps([
                "my-folder-app/app.py",
                "my-folder-app/routes/api.py",
                "my-folder-app/requirements.txt",
                "my-folder-app/.env",
            ]),
            "folder_files": [
                (io.BytesIO(b"from routes.api import ping\n"), "app.py"),
                (io.BytesIO(b"import httpx\ndef ping():\n    return 'pong'\n"), "api.py"),
                (io.BytesIO(b"Flask==3.1.0\n"), "requirements.txt"),
                (io.BytesIO(b"SECRET=123\n"), ".env"),
            ],
        },
        content_type="multipart/form-data",
    )
    assert res.status_code == 201
    folder_scan = res.get_json()
    assert folder_scan["project_name"] == "my-folder-app"
    assert folder_scan["source_mode"] == "folder"
    assert any("httpx" in f["title"] for f in folder_scan["findings"])
    assert folder_scan["summary"]["ignored_breakdown"]["secrets"] == 1

    # 2. Local directory path scan (/api/scans/local-folder)
    proj_dir = tmp_path / "local_proj"
    (proj_dir / "services").mkdir(parents=True)
    (proj_dir / "requirements.txt").write_text("Flask==3.1.0\n", encoding="utf-8")
    (proj_dir / "app.py").write_text("from services.helper import run_job\nrun_job()\n", encoding="utf-8")
    (proj_dir / "services" / "helper.py").write_text("import yaml\ndef run_job():\n    return True\n", encoding="utf-8")
    (proj_dir / ".env").write_text("TOKEN=abc\n", encoding="utf-8")

    local_res = client.post(
        "/api/scans/local-folder",
        json={"folder_path": str(proj_dir), "project_name": "local-proj-scan"},
    )
    assert local_res.status_code == 201
    local_scan = local_res.get_json()
    assert local_scan["project_name"] == "local-proj-scan"
    assert local_scan["summary"]["files_analyzed"] == 3
    assert any("yaml" in f["title"] for f in local_scan["findings"])

