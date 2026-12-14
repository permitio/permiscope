"""S3 storage for record attachments (scans, referral letters, imaging reports).

Credentials come from the default AWS provider chain (the task role in
production, a named profile locally).
"""

from __future__ import annotations

import re
import uuid

import boto3

from app.config import settings

_s3 = boto3.client("s3", region_name=settings.aws_region)
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def store_attachment(
    *,
    org_id: int,
    record_id: int,
    filename: str,
    content: bytes,
    content_type: str | None,
) -> str:
    """Upload an attachment and return its object key."""
    safe_name = _UNSAFE_CHARS.sub("_", filename)[:120] or "upload.bin"
    key = f"orgs/{org_id}/records/{record_id}/{uuid.uuid4().hex}-{safe_name}"
    _s3.put_object(
        Bucket=settings.s3_bucket,
        Key=key,
        Body=content,
        ContentType=content_type or "application/octet-stream",
        ServerSideEncryption="aws:kms",
    )
    return key


def delete_attachment(key: str) -> None:
    _s3.delete_object(Bucket=settings.s3_bucket, Key=key)
