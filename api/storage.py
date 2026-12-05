"""Photo storage: a Tigris/S3 bucket in production, a local folder when no bucket is configured (dev and tests)."""
from __future__ import annotations

import os
from pathlib import Path

_s3 = None


def _client():
    global _s3
    if _s3 is None:
        import boto3
        _s3 = boto3.client("s3", endpoint_url=os.environ.get("AWS_ENDPOINT_URL_S3"), region_name=os.environ.get("AWS_REGION", "auto"))
    return _s3


def _local(key: str) -> Path:
    p = Path(os.environ.get("HUB_PHOTOS", "/data/photos")) / key
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def put(key: str, data: bytes) -> None:
    if os.environ.get("BUCKET_NAME"):
        _client().put_object(Bucket=os.environ["BUCKET_NAME"], Key=key, Body=data, ContentType="image/jpeg")
    else:
        _local(key).write_bytes(data)


def get(key: str) -> bytes | None:
    try:
        if os.environ.get("BUCKET_NAME"):
            return _client().get_object(Bucket=os.environ["BUCKET_NAME"], Key=key)["Body"].read()
        p = _local(key)
        return p.read_bytes() if p.exists() else None
    except Exception:
        return None


def delete(key: str) -> None:
    if os.environ.get("BUCKET_NAME"):
        _client().delete_object(Bucket=os.environ["BUCKET_NAME"], Key=key)
    else:
        _local(key).unlink(missing_ok=True)


def delete_prefix(prefix: str) -> None:
    if os.environ.get("BUCKET_NAME"):
        c, b = _client(), os.environ["BUCKET_NAME"]
        for page in c.get_paginator("list_objects_v2").paginate(Bucket=b, Prefix=prefix):
            for o in page.get("Contents", []):
                c.delete_object(Bucket=b, Key=o["Key"])
    else:
        import shutil
        shutil.rmtree(_local(prefix + "x").parent, ignore_errors=True)
