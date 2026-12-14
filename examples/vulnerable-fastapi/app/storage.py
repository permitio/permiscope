"""S3 storage for record attachments (scans, referral letters, imaging reports)."""

from __future__ import annotations

import uuid

import boto3

from app.config import settings

_s3 = boto3.client(
    "s3",
    region_name=settings.AWS_REGION,
    aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
    aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
)


def store_attachment(
    *,
    org_id: int,
    record_id: int,
    filename: str,
    content: bytes,
    content_type: str | None,
) -> str:
    """Upload an attachment and return its object key."""
    key = f"orgs/{org_id}/records/{record_id}/{uuid.uuid4().hex}-{filename}"
    _s3.put_object(
        Bucket=settings.S3_BUCKET,
        Key=key,
        Body=content,
        ContentType=content_type or "application/octet-stream",
        ServerSideEncryption="AES256",
    )
    return key


def delete_attachment(key: str) -> None:
    _s3.delete_object(Bucket=settings.S3_BUCKET, Key=key)
