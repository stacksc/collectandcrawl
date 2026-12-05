"""Nightly off-volume backup of the hub database to a Tigris (S3) bucket. Keeps 30 days. No-op unless BUCKET_NAME is set."""
from __future__ import annotations

import gzip
import logging
import os
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone

log = logging.getLogger("hub.backup")
PREFIX = "hub-db/"
KEEP_DAYS = 30
EVERY = 6 * 3600       # how often to check
MIN_GAP = 23 * 3600    # back up when the newest copy is older than this


def _client():
    import boto3
    return boto3.client("s3", endpoint_url=os.environ.get("AWS_ENDPOINT_URL_S3"), region_name=os.environ.get("AWS_REGION", "auto"))


def run_backup(db_path: str) -> str | None:
    bucket = os.environ.get("BUCKET_NAME")
    if not bucket:
        return None
    s3 = _client()
    objs = s3.list_objects_v2(Bucket=bucket, Prefix=PREFIX).get("Contents", [])
    now = datetime.now(timezone.utc)
    if objs and now - max(o["LastModified"] for o in objs) < timedelta(seconds=MIN_GAP):
        return None
    with tempfile.TemporaryDirectory() as d:
        snap, gz = os.path.join(d, "snap.db"), os.path.join(d, "snap.db.gz")
        src, dst = sqlite3.connect(db_path), sqlite3.connect(snap)
        try:
            src.backup(dst)  # consistent copy while the app keeps running
        finally:
            dst.close(); src.close()
        with open(snap, "rb") as a, gzip.open(gz, "wb") as b:
            b.write(a.read())
        key = f"{PREFIX}{now:%Y-%m-%dT%H%M%SZ}.db.gz"
        s3.upload_file(gz, bucket, key)
    for o in objs:
        if now - o["LastModified"] > timedelta(days=KEEP_DAYS):
            s3.delete_object(Bucket=bucket, Key=o["Key"])
    log.warning("backup uploaded: %s", key)
    return key


def start(db_path: str) -> None:
    if not os.environ.get("BUCKET_NAME"):
        return

    def loop():
        time.sleep(60)
        while True:
            try:
                run_backup(db_path)
            except Exception as e:  # never take the app down over a backup
                log.error("backup failed: %s", type(e).__name__)
            time.sleep(EVERY)
    threading.Thread(target=loop, daemon=True, name="backup").start()
