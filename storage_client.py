"""
storage_client.py — Quantum Vault GCC
Google Cloud Storage backend for PDF compliance reports.

Replaces the Alibaba OSS client (oss_client.py) with the same public API, so
api.py only changes its import. Reports live under ``reports/`` in a PRIVATE
bucket (uniform access, public access prevention enforced) in me-central1.

Signed URLs are V4 and signed through the IAM Credentials API, so no private
key is needed on Cloud Run. The runtime service account therefore needs
``roles/storage.objectAdmin`` on the bucket and
``roles/iam.serviceAccountTokenCreator`` on itself.

Every function is failure-safe: storage errors are logged and never crash a scan.

Configuration (via config.py / env):
    GCS_REPORTS_BUCKET — bucket name (default: quantum-vault-reports-62701)
"""

import logging
from datetime import timedelta
from pathlib import Path
from typing import Optional

import google.auth
from google.auth.transport.requests import Request as AuthRequest
from google.cloud import storage

import config

logger = logging.getLogger("storage_client")

_client: Optional[storage.Client] = None
_PREFIX = "reports/"


def _bucket() -> storage.Bucket:
    """Return the reports bucket, creating the client lazily.

    Returns:
        :class:`google.cloud.storage.Bucket` for :data:`config.GCS_REPORTS_BUCKET`.
    """
    global _client
    if _client is None:
        _client = storage.Client()
    return _client.bucket(config.GCS_REPORTS_BUCKET)


def _enabled() -> bool:
    """True when a reports bucket is configured."""
    return bool(config.GCS_REPORTS_BUCKET)


def upload_report(local_path: Path, filename: str) -> bool:
    """Upload a PDF to ``reports/{filename}``.

    Args:
        local_path: Path of the generated PDF.
        filename: Object name without prefix.

    Returns:
        True on success, False on any failure (logged).
    """
    if not _enabled():
        logger.warning("GCS bucket not configured — skipping upload of %s", filename)
        return False
    try:
        blob = _bucket().blob(_PREFIX + filename)
        blob.upload_from_filename(str(local_path), content_type="application/pdf")
        logger.info("Uploaded report to GCS: %s", filename)
        return True
    except Exception as exc:
        logger.error("GCS upload failed for %s: %s", filename, exc)
        return False


def get_signed_report_url(filename: str, expires: int = 3600) -> str:
    """Return a V4 signed GET URL for a private report.

    Signs via the IAM Credentials API using the ambient service account, so it
    works on Cloud Run without a key file.

    Args:
        filename: Object name without prefix.
        expires: Lifetime in seconds (default 1 hour).

    Returns:
        Signed HTTPS URL, or ``""`` on failure (logged).
    """
    if not _enabled():
        return ""
    try:
        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        creds.refresh(AuthRequest())
        sa_email = getattr(creds, "service_account_email", None)
        kwargs = {}
        if sa_email and sa_email != "default":
            kwargs = {"service_account_email": sa_email, "access_token": creds.token}
        url = _bucket().blob(_PREFIX + filename).generate_signed_url(
            version="v4",
            expiration=timedelta(seconds=expires),
            method="GET",
            response_disposition=f'inline; filename="{filename}"',
            **kwargs,
        )
        logger.info("Signed URL generated for %s (expires in %ds)", filename, expires)
        return url
    except Exception as exc:
        logger.error("Failed to sign URL for %s: %s", filename, exc)
        return ""


def get_report_content(filename: str) -> Optional[bytes]:
    """Download a report's bytes (used by the /report proxy after restarts).

    Returns:
        PDF bytes, or None if missing or on error (logged).
    """
    if not _enabled():
        return None
    try:
        data = _bucket().blob(_PREFIX + filename).download_as_bytes()
        logger.info("Fetched %s from GCS (%d bytes)", filename, len(data))
        return data
    except Exception as exc:
        logger.error("GCS download failed for %s: %s", filename, exc)
        return None


def delete_report(filename: str) -> bool:
    """Delete a report object.

    Returns:
        True on success, False on failure (logged).
    """
    if not _enabled():
        return False
    try:
        _bucket().blob(_PREFIX + filename).delete()
        logger.info("Deleted %s from GCS", filename)
        return True
    except Exception as exc:
        logger.error("GCS delete failed for %s: %s", filename, exc)
        return False
