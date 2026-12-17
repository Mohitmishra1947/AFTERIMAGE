"""Tests for AFTERIMAGE AWS Lambda handlers and SAM CloudFormation template."""

from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path
from typing import Any

import yaml

from aws.lambda_handlers import analyzer_handler, api_handler


class _FakeS3Body:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data

    def close(self) -> None:
        return None


class _FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.exceptions = type("Exceptions", (), {})()

    def put_object(self, Bucket: str, Key: str, Body: bytes, **kwargs: Any) -> dict[str, Any]:
        self.objects[(Bucket, Key)] = Body if isinstance(Body, bytes) else Body.encode("utf-8")
        return {"ETag": "fake-etag"}

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        return {"Body": _FakeS3Body(self.objects[(Bucket, Key)])}

    def download_file(self, Bucket: str, Key: str, Filename: str) -> None:
        Path(Filename).write_bytes(self.objects[(Bucket, Key)])

    def delete_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        self.objects.pop((Bucket, Key), None)
        return {}

    def generate_presigned_url(self, ClientMethod: str, Params: dict[str, Any], ExpiresIn: int = 3600) -> str:
        return f"https://{Params['Bucket']}.s3.amazonaws.com/{Params['Key']}?op={ClientMethod}&exp={ExpiresIn}"


class _FakeDynamoTable:
    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}

    def put_item(self, Item: dict[str, Any]) -> dict[str, Any]:
        self.items[Item["scan_id"]] = dict(Item)
        return {}

    def get_item(self, Key: dict[str, Any]) -> dict[str, Any]:
        item = self.items.get(Key["scan_id"])
        return {"Item": dict(item)} if item else {}

    def update_item(
        self,
        Key: dict[str, Any],
        UpdateExpression: str,
        ExpressionAttributeNames: dict[str, str],
        ExpressionAttributeValues: dict[str, Any],
    ) -> dict[str, Any]:
        item = self.items.setdefault(Key["scan_id"], {"scan_id": Key["scan_id"]})
        if ":st" in ExpressionAttributeValues:
            item["status"] = ExpressionAttributeValues[":st"]
        if ":sum" in ExpressionAttributeValues:
            item["summary"] = ExpressionAttributeValues[":sum"]
        if ":gk" in ExpressionAttributeValues:
            item["graph_s3_key"] = ExpressionAttributeValues[":gk"]
        if ":err" in ExpressionAttributeValues:
            item["error_message"] = ExpressionAttributeValues[":err"]
        if ":ts" in ExpressionAttributeValues:
            item["updated_at"] = ExpressionAttributeValues[":ts"]
        return {}

    def query(self, **kwargs: Any) -> dict[str, Any]:
        sorted_items = sorted(self.items.values(), key=lambda x: x.get("created_at", ""), reverse=True)
        return {"Items": sorted_items[: kwargs.get("Limit", 25)]}

    def delete_item(self, Key: dict[str, Any]) -> dict[str, Any]:
        self.items.pop(Key["scan_id"], None)
        return {}


def test_presign_analyze_fetch_and_report_flow(monkeypatch):
    monkeypatch.setenv("ARTIFACTS_BUCKET_NAME", "afterimage-test-bucket")
    monkeypatch.setenv("SCANS_TABLE_NAME", "afterimage-test-scans")

    s3 = _FakeS3Client()
    table = _FakeDynamoTable()

    # 1. Request presigned S3 upload URL
    presign_resp = api_handler(
        {
            "requestContext": {"http": {"method": "POST"}},
            "rawPath": "/api/scans/presign",
            "body": json.dumps({"project_name": "lambda-sample-app"}),
        },
        s3_client=s3,
        scans_table=table,
    )
    assert presign_resp["statusCode"] == 201
    presign_data = json.loads(presign_resp["body"])
    scan_id = presign_data["scan_id"]
    upload_key = presign_data["upload_s3_key"]
    assert presign_data["status"] == "PENDING"
    assert "put_object" in presign_data["upload_url"]

    # 2. Simulate client uploading project ZIP directly to S3
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("proj/requirements.txt", "Flask==3.1.0\n")
        zf.writestr("proj/app.py", "import requests\nfrom flask import Flask\napp = Flask(__name__)\n")
    s3.put_object(Bucket="afterimage-test-bucket", Key=upload_key, Body=buf.getvalue())

    # 3. S3 ObjectCreated triggers async analyzer_handler
    analyzer_out = analyzer_handler(
        {
            "Records": [
                {
                    "s3": {
                        "bucket": {"name": "afterimage-test-bucket"},
                        "object": {"key": upload_key},
                    }
                }
            ]
        },
        s3_client=s3,
        scans_table=table,
    )
    assert analyzer_out["processed"][0]["status"] == "COMPLETED"

    # 4. List scans via GSI1 query
    list_resp = api_handler(
        {"requestContext": {"http": {"method": "GET"}}, "rawPath": "/api/scans"},
        s3_client=s3,
        scans_table=table,
    )
    assert list_resp["statusCode"] == 200
    assert json.loads(list_resp["body"])["scans"][0]["status"] == "COMPLETED"

    # 5. Fetch full Reality Graph & Markdown report
    get_resp = api_handler(
        {
            "requestContext": {"http": {"method": "GET"}},
            "rawPath": f"/api/scans/{scan_id}",
            "pathParameters": {"scan_id": scan_id},
        },
        s3_client=s3,
        scans_table=table,
    )
    assert get_resp["statusCode"] == 200
    graph = json.loads(get_resp["body"])
    assert any("requests" in f["title"] for f in graph["findings"])

    md_resp = api_handler(
        {
            "requestContext": {"http": {"method": "GET"}},
            "rawPath": f"/api/scans/{scan_id}/report.md",
            "pathParameters": {"scan_id": scan_id},
        },
        s3_client=s3,
        scans_table=table,
    )
    assert md_resp["statusCode"] == 200
    assert "AFTERIMAGE Investigation Report" in md_resp["body"]


def test_sam_template_has_required_security_and_resources():
    template_path = Path(__file__).resolve().parent.parent / "aws" / "template.yaml"
    assert template_path.exists()

    # Load YAML ignoring CloudFormation intrinsic tags (!Ref, !Sub, !GetAtt)
    class _CfnLoader(yaml.SafeLoader):
        pass

    for tag in ("!Ref", "!Sub", "!GetAtt"):
        _CfnLoader.add_constructor(tag, lambda loader, node: loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else loader.construct_sequence(node))

    doc = yaml.load(template_path.read_text(encoding="utf-8"), Loader=_CfnLoader)
    assert doc["Transform"] == "AWS::Serverless-2016-10-31"
    assert doc["Metadata"]["AWSToolsMetrics"]["AWSAgentToolkit"] == "aws-cloudformation@3"

    resources = doc["Resources"]
    for key in (
        "ArtifactsBucket",
        "ArtifactsBucketHttpsPolicy",
        "ScansTable",
        "AfterimageHttpApi",
        "ApiFunction",
        "AnalyzerFunction",
        "AnalyzerErrorsAlarm",
    ):
        assert key in resources

    bucket_props = resources["ArtifactsBucket"]["Properties"]
    pab = bucket_props["PublicAccessBlockConfiguration"]
    assert all(pab[k] is True for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"))
    assert resources["ArtifactsBucket"]["DeletionPolicy"] == "Retain"
    assert resources["ScansTable"]["DeletionPolicy"] == "Retain"
