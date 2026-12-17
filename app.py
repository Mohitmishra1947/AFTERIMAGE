"""AFTERIMAGE Flask API & Investigation Workstation server."""

from __future__ import annotations

import gzip
import json
import logging
import os
import tempfile
from pathlib import Path

from flask import Flask, Request, Response, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from afterimage.analyzer import analyze_directory, analyze_uploaded_folder, analyze_zip_paths
from afterimage.ingest import IngestionError
from afterimage.reports import render_html_report, render_json_report, render_markdown_report
from afterimage.sample_project import generate_sample_scan
from afterimage.storage import ScanStore

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "afterimage.db"

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("afterimage")


class LargeFolderRequest(Request):
    """Allow folder uploads with up to 6,000 multipart entries."""

    max_form_parts = 6000


def create_app(db_path: Path | None = None, seed_sample: bool = True) -> Flask:
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.request_class = LargeFolderRequest
    app.config["MAX_CONTENT_LENGTH"] = 55 * 1024 * 1024  # 55 MB request cap

    store = ScanStore(db_path or DB_PATH)
    if seed_sample and not store.list_scans(limit=1):
        try:
            sample_scan = generate_sample_scan()
            store.save_scan(sample_scan)
            logger.info("Seeded initial sample scan: %s", sample_scan["scan_id"])
        except Exception as exc:
            logger.warning("Could not seed sample scan on startup: %s", exc)

    @app.after_request
    def optimize_response(response: Response) -> Response:
        if request.path.startswith("/static/vendor/"):
            response.headers["Cache-Control"] = "public, max-age=86400"
        if (
            response.status_code == 200
            and not response.direct_passthrough
            and "gzip" in request.headers.get("Accept-Encoding", "").lower()
            and "Content-Encoding" not in response.headers
            and response.mimetype
            in {"application/json", "text/html", "text/markdown", "text/css", "application/javascript", "text/javascript"}
        ):
            data = response.get_data()
            if len(data) > 2048:
                compressed = gzip.compress(data, compresslevel=5)
                response.set_data(compressed)
                response.headers["Content-Encoding"] = "gzip"
                response.headers["Content-Length"] = str(len(compressed))
                response.headers["Vary"] = "Accept-Encoding"
        return response

    @app.get("/")
    def index():
        return send_from_directory(BASE_DIR, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "afterimage"})

    @app.get("/api/scans")
    def list_scans():
        return jsonify({"scans": store.list_scans()})

    @app.get("/api/scans/<scan_id>")
    def get_scan(scan_id: str):
        scan = store.get_scan(scan_id)
        if scan is None:
            return jsonify({"error": "Scan not found"}), 404
        return jsonify(scan)

    @app.delete("/api/scans/<scan_id>")
    def delete_scan(scan_id: str):
        deleted = store.delete_scan(scan_id)
        if not deleted:
            return jsonify({"error": "Scan not found"}), 404
        return jsonify({"deleted": True, "scan_id": scan_id})

    @app.post("/api/scans/sample")
    def create_sample_scan():
        scan = generate_sample_scan()
        store.save_scan(scan)
        return jsonify(scan), 201

    @app.post("/api/scans/upload")
    def upload_scan():
        if "project_zip" not in request.files:
            return jsonify({"error": "Missing 'project_zip' file upload"}), 400
        project_file = request.files["project_zip"]
        if not project_file or not project_file.filename:
            return jsonify({"error": "Empty filename for project_zip"}), 400

        project_name = (request.form.get("project_name") or "").strip() or Path(secure_filename(project_file.filename)).stem
        baseline_file = request.files.get("baseline_zip")

        with tempfile.TemporaryDirectory(prefix="afterimage_up_") as tmpdir:
            tmp = Path(tmpdir)
            curr_zip = tmp / "project.zip"
            project_file.save(curr_zip)

            base_zip: Path | None = None
            if baseline_file and baseline_file.filename:
                base_zip = tmp / "baseline.zip"
                baseline_file.save(base_zip)

            try:
                scan = analyze_zip_paths(
                    zip_path=curr_zip,
                    project_name_hint=project_name,
                    baseline_zip_path=base_zip,
                )
            except IngestionError as exc:
                return jsonify({"error": str(exc)}), 400
            except Exception as exc:
                logger.exception("Analysis failed")
                return jsonify({"error": f"Analysis failed: {exc}"}), 500

        store.save_scan(scan)
        return jsonify(scan), 201

    @app.post("/api/scans/upload-folder")
    def upload_folder_scan():
        files = request.files.getlist("folder_files")
        if not files:
            return jsonify({"error": "No files received in folder upload"}), 400

        try:
            paths_list = json.loads(request.form.get("paths_json") or "[]")
        except json.JSONDecodeError:
            return jsonify({"error": "Invalid paths_json payload"}), 400

        if len(paths_list) != len(files):
            paths_list = [f.filename or f"file_{idx}" for idx, f in enumerate(files)]

        entries = [(rel, f.read()) for rel, f in zip(paths_list, files)]

        baseline_files = request.files.getlist("baseline_files")
        baseline_entries: list[tuple[str, bytes]] | None = None
        if baseline_files:
            try:
                base_paths = json.loads(request.form.get("baseline_paths_json") or "[]")
            except json.JSONDecodeError:
                base_paths = []
            if len(base_paths) != len(baseline_files):
                base_paths = [f.filename or f"file_{idx}" for idx, f in enumerate(baseline_files)]
            baseline_entries = [(rel, f.read()) for rel, f in zip(base_paths, baseline_files)]

        project_name = (request.form.get("project_name") or "").strip() or None
        try:
            scan = analyze_uploaded_folder(
                entries=entries,
                project_name_hint=project_name,
                baseline_entries=baseline_entries,
            )
        except IngestionError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            logger.exception("Folder analysis failed")
            return jsonify({"error": f"Folder analysis failed: {exc}"}), 500

        store.save_scan(scan)
        return jsonify(scan), 201

    @app.post("/api/scans/local-folder")
    def scan_local_folder():
        body = request.get_json(silent=True) or {}
        raw_path = (body.get("folder_path") or "").strip().strip('"')
        if not raw_path:
            return jsonify({"error": "Please enter a local project folder path"}), 400

        folder = Path(raw_path).expanduser()
        baseline_raw = (body.get("baseline_path") or "").strip().strip('"')
        baseline_folder = Path(baseline_raw).expanduser() if baseline_raw else None
        project_name = (body.get("project_name") or "").strip() or None

        try:
            scan = analyze_directory(
                folder_path=folder,
                project_name_hint=project_name,
                baseline_folder_path=baseline_folder,
            )
        except IngestionError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            logger.exception("Local directory analysis failed")
            return jsonify({"error": f"Local directory analysis failed: {exc}"}), 500

        store.save_scan(scan)
        return jsonify(scan), 201

    @app.get("/api/scans/<scan_id>/report.<fmt>")
    def export_report(scan_id: str, fmt: str):
        scan = store.get_scan(scan_id)
        if scan is None:
            return jsonify({"error": "Scan not found"}), 404

        safe_name = secure_filename(scan["project_name"]) or scan_id
        fmt_lower = fmt.lower()
        if fmt_lower == "md":
            content = render_markdown_report(scan)
            return Response(
                content,
                mimetype="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{safe_name}-afterimage-report.md"'},
            )
        if fmt_lower == "json":
            content = render_json_report(scan)
            return Response(
                content,
                mimetype="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{safe_name}-afterimage-report.json"'},
            )
        if fmt_lower == "html":
            content = render_html_report(scan)
            return Response(
                content,
                mimetype="text/html; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{safe_name}-afterimage-report.html"'},
            )
        return jsonify({"error": f"Unsupported report format: {fmt}"}), 400

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5050"))
    host = "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"
    debug = not bool(os.environ.get("PORT"))
    app.run(host=host, port=port, debug=debug)
