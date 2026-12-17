"""AWS Lambda handlers for AFTERIMAGE (API Gateway HTTP API + S3 async analyzer)."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config
from botocore.exceptions import ClientError

from afterimage.analyzer import analyze_zip_paths
from afterimage.ingest import IngestionError
from afterimage.reports import render_html_report, render_json_report, render_markdown_report
from afterimage.schema import utc_now_iso

logger = logging.getLogger("afterimage.aws")
logger.setLevel(logging.INFO)

_BOTO_CONFIG = Config(
    retries={"total_max_attempts": 3, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=15,
)

_S3_CLIENT: Any = None
_SCANS_TABLE: Any = None


def _get_s3_client(s3_client: Any = None) -> Any:
    global _S3_CLIENT
    if s3_client is not None:
        return s3_client
    if _S3_CLIENT is None:
        _S3_CLIENT = boto3.client("s3", config=_BOTO_CONFIG)
    return _S3_CLIENT


def _get_scans_table(scans_table: Any = None) -> Any:
    global _SCANS_TABLE
    if scans_table is not None:
        return scans_table
    if _SCANS_TABLE is None:
        table_name = os.environ["SCANS_TABLE_NAME"]
        _SCANS_TABLE = boto3.resource("dynamodb", config=_BOTO_CONFIG).Table(table_name)
    return _SCANS_TABLE


def _json_response(status_code: int, payload: Any) -> dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": os.environ.get("ALLOWED_ORIGIN", "*"),
            "Access-Control-Allow-Headers": "Content-Type,Authorization",
            "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
        },
        "body": json.dumps(payload),
    }


def _text_response(status_code: int, content: str, content_type: str, filename: str | None = None) -> dict[str, Any]:
    headers = {
        "Content-Type": content_type,
        "Access-Control-Allow-Origin": os.environ.get("ALLOWED_ORIGIN", "*"),
    }
    if filename:
        headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return {
        "statusCode": status_code,
        "headers": headers,
        "body": content,
    }


def _parse_json_body(event: dict[str, Any]) -> dict[str, Any]:
    raw_body = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        import base64

        raw_body = base64.b64decode(raw_body).decode("utf-8")
    try:
        parsed = json.loads(raw_body)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _read_s3_json(s3: Any, bucket: str, key: str) -> dict[str, Any]:
    response = s3.get_object(Bucket=bucket, Key=key)
    body = response["Body"]
    try:
        raw = body.read()
    finally:
        body.close()
    return json.loads(raw.decode("utf-8"))


def api_handler(
    event: dict[str, Any],
    context: Any = None,
    *,
    s3_client: Any = None,
    scans_table: Any = None,
) -> dict[str, Any]:
    """Handle API Gateway HTTP API (payload v2) requests for AFTERIMAGE."""
    req_ctx = event.get("requestContext", {}).get("http", {})
    method = (req_ctx.get("method") or event.get("httpMethod") or "GET").upper()
    raw_path = event.get("rawPath") or event.get("path") or "/"
    path_params = event.get("pathParameters") or {}
    query_params = event.get("queryStringParameters") or {}

    if method == "OPTIONS":
        return _json_response(204, {})

    if method == "GET" and raw_path == "/api/health":
        return _json_response(200, {"status": "ok", "service": "afterimage-lambda"})

    bucket = os.environ["ARTIFACTS_BUCKET_NAME"]
    s3 = _get_s3_client(s3_client)
    table = _get_scans_table(scans_table)

    # POST /api/scans/presign -> create PENDING scan record + presigned S3 upload URL
    if method == "POST" and raw_path == "/api/scans/presign":
        body = _parse_json_body(event)
        project_name = str(body.get("project_name") or "uploaded-project").strip()[:120]
        scan_id = f"scan_{uuid.uuid4().hex[:10]}"
        upload_key = f"uploads/{scan_id}/project.zip"
        now_iso = utc_now_iso()

        table.put_item(
            Item={
                "scan_id": scan_id,
                "entity_type": "SCAN",
                "created_at": now_iso,
                "project_name": project_name,
                "status": "PENDING",
                "source_mode": "zip",
                "upload_s3_key": upload_key,
                "summary": {},
            }
        )

        upload_url = s3.generate_presigned_url(
            "put_object",
            Params={
                "Bucket": bucket,
                "Key": upload_key,
                "ContentType": "application/zip",
            },
            ExpiresIn=900,
        )
        return _json_response(
            201,
            {
                "scan_id": scan_id,
                "project_name": project_name,
                "status": "PENDING",
                "upload_url": upload_url,
                "upload_s3_key": upload_key,
                "required_headers": {"Content-Type": "application/zip"},
            },
        )

    # GET /api/scans -> query recent scans using GSI1 (no full table scan)
    if method == "GET" and raw_path == "/api/scans":
        resp = table.query(
            IndexName="GSI1",
            KeyConditionExpression=Key("entity_type").eq("SCAN"),
            ScanIndexForward=False,
            Limit=25,
        )
        items = resp.get("Items", [])
        return _json_response(200, {"scans": items})

    # Routes scoped to /api/scans/{scan_id}
    scan_id = path_params.get("scan_id")
    if not scan_id and raw_path.startswith("/api/scans/"):
        tail = raw_path[len("/api/scans/") :]
        scan_id = tail.split("/", 1)[0]

    if not scan_id:
        return _json_response(404, {"error": "Route not found"})

    item = table.get_item(Key={"scan_id": scan_id}).get("Item")
    if not item:
        return _json_response(404, {"error": "Scan not found"})

    # DELETE /api/scans/{scan_id}
    if method == "DELETE" and raw_path == f"/api/scans/{scan_id}":
        for key_field in ("upload_s3_key", "graph_s3_key"):
            s3_key = item.get(key_field)
            if s3_key:
                try:
                    s3.delete_object(Bucket=bucket, Key=s3_key)
                except ClientError:
                    logger.warning("Could not delete S3 object %s", s3_key)
        table.delete_item(Key={"scan_id": scan_id})
        return _json_response(200, {"deleted": True, "scan_id": scan_id})

    # GET /api/scans/{scan_id}
    if method == "GET" and raw_path == f"/api/scans/{scan_id}":
        if item.get("status") != "COMPLETED" or not item.get("graph_s3_key"):
            return _json_response(200, item)

        if query_params.get("presigned") == "1":
            graph_url = s3.generate_presigned_url(
                "get_object",
                Params={"Bucket": bucket, "Key": item["graph_s3_key"]},
                ExpiresIn=900,
            )
            return _json_response(200, {**item, "graph_url": graph_url})

        graph_payload = _read_s3_json(s3, bucket, item["graph_s3_key"])
        return _json_response(200, graph_payload)

    # GET /api/scans/{scan_id}/report.{fmt}
    if method == "GET" and raw_path.startswith(f"/api/scans/{scan_id}/report."):
        if item.get("status") != "COMPLETED" or not item.get("graph_s3_key"):
            return _json_response(409, {"error": f"Scan is currently {item.get('status', 'PENDING')}"})

        fmt = raw_path.rsplit(".", 1)[-1].lower()
        graph_payload = _read_s3_json(s3, bucket, item["graph_s3_key"])
        safe_name = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in item.get("project_name", scan_id))

        if fmt == "md":
            return _text_response(200, render_markdown_report(graph_payload), "text/markdown; charset=utf-8", f"{safe_name}-afterimage.md")
        if fmt == "json":
            return _text_response(200, render_json_report(graph_payload), "application/json; charset=utf-8", f"{safe_name}-afterimage.json")
        if fmt == "html":
            return _text_response(200, render_html_report(graph_payload), "text/html; charset=utf-8", f"{safe_name}-afterimage.html")
        return _json_response(400, {"error": f"Unsupported report format: {fmt}"})

    return _json_response(404, {"error": "Route not found"})


def analyzer_handler(
    event: dict[str, Any],
    context: Any = None,
    *,
    s3_client: Any = None,
    scans_table: Any = None,
) -> dict[str, Any]:
    """Process S3 ObjectCreated events on uploads/<scan_id>/project.zip."""
    s3 = _get_s3_client(s3_client)
    table = _get_scans_table(scans_table)
    processed: list[dict[str, Any]] = []

    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        raw_key = record["s3"]["object"]["key"]
        key = urllib.parse.unquote_plus(raw_key)

        parts = key.split("/")
        if len(parts) < 3 or parts[0] != "uploads" or not key.endswith(".zip"):
            logger.info("Skipping non-upload key: %s", key)
            continue

        scan_id = parts[1]
        existing = table.get_item(Key={"scan_id": scan_id}).get("Item") or {}
        project_name = existing.get("project_name") or scan_id

        table.update_item(
            Key={"scan_id": scan_id},
            UpdateExpression="SET #st = :st, updated_at = :ts",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":st": "PROCESSING", ":ts": utc_now_iso()},
        )

        try:
            with tempfile.TemporaryDirectory(prefix="afterimage_lambda_") as tmpdir:
                local_zip = Path(tmpdir) / "project.zip"
                s3.download_file(bucket, key, str(local_zip))
                scan_result = analyze_zip_paths(local_zip, project_name_hint=project_name, source_mode="zip")
                scan_result["scan_id"] = scan_id

            graph_key = f"graphs/{scan_id}.json"
            s3.put_object(
                Bucket=bucket,
                Key=graph_key,
                Body=json.dumps(scan_result, separators=(",", ":")).encode("utf-8"),
                ContentType="application/json",
            )

            table.update_item(
                Key={"scan_id": scan_id},
                UpdateExpression="SET #st = :st, summary = :sum, graph_s3_key = :gk, updated_at = :ts",
                ExpressionAttributeNames={"#st": "status"},
                ExpressionAttributeValues={
                    ":st": "COMPLETED",
                    ":sum": scan_result["summary"],
                    ":gk": graph_key,
                    ":ts": utc_now_iso(),
                },
            )
            processed.append({"scan_id": scan_id, "status": "COMPLETED", "graph_s3_key": graph_key})
            logger.info("Completed scan %s -> s3://%s/%s", scan_id, bucket, graph_key)
        except (IngestionError, Exception) as exc:
            table.update_item(
                Key={"scan_id": scan_id},
                UpdateExpression="SET #st = :st, error_message = :err, updated_at = :ts",
                ExpressionAttributeNames={"#st": "status"},
                ExpressionAttributeValues={
                    ":st": "FAILED",
                    ":err": str(exc)[:500],
                    ":ts": utc_now_iso(),
                },
            )
            logger.exception("Scan %s failed", scan_id)
            raise

    return {"processed": processed}
