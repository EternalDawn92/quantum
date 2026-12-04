"""
db/scans.py — Quantum Vault GCC
Firestore CRUD operations for the ``scans`` collection.

All public functions accept a ``user_id`` parameter for ownership enforcement:
reads and deletes are rejected (403) when the requesting ``user_id`` does not
match the document's stored ``user_id``.

Firestore collection:  scans
Required composite index: user_id ASC + scan_time DESC
    Create via Firebase Console → Firestore → Indexes → Add index:
        Collection: scans
        Fields: user_id (Ascending), scan_time (Descending)
        Query scope: Collection
"""

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from google.cloud.firestore_v1 import Query

from firebase_client import get_firestore
from utils.report_hash import generate_report_hash

logger = logging.getLogger("db.scans")

_COLLECTION = "scans"


# ── Write ─────────────────────────────────────────────────────────────────────


def save_scan(user_id: str, results: dict[str, Any]) -> str:
    """Save a completed audit result to the Firestore ``scans`` collection.

    Extracts lightweight metadata fields (counts, score, target) for fast list
    queries and stores the full ``findings`` array for detail lookups.
    Writes the Firestore-generated ``scan_id`` back into the document body so
    the document is self-referential.

    Args:
        user_id: Firebase Auth UID of the requesting user.
        results: Full audit result :class:`dict` from :func:`audit.run_audit`.
                 Must contain at minimum ``target``, ``risk_score``,
                 ``findings``, and ``summary`` keys.

    Returns:
        ``scan_id`` — the Firestore auto-generated document ID string.
    """
    db = get_firestore()

    findings: list[dict] = results.get("findings", [])
    summary: dict = results.get("summary", {})
    severity_counts: dict = summary.get("severity_counts", {})

    # Extract the PDF filename from the /report/<filename> URL, if present
    report_url: str = results.get("report_url") or ""
    report_filename = report_url.removeprefix("/report/")

    doc: dict[str, Any] = {
        "user_id":        user_id,
        "target":         results.get("target", ""),
        "scan_time":      results.get(
            "scan_time",
            datetime.now(timezone.utc).isoformat(),
        ),
        "risk_score":     results.get("risk_score", 0),
        "finding_count":  len(findings),
        "critical_count": severity_counts.get("CRITICAL", 0),
        "high_count":     severity_counts.get("HIGH", 0),
        "status":         "complete",
        "report_filename": report_filename,
        "findings":       findings,
        "playbook":       results.get("playbook"),
    }

    _, ref = db.collection(_COLLECTION).add(doc)
    scan_id: str = ref.id

    # Generate verification hash and write scan_id back into the document
    scan_hash = generate_report_hash(scan_id)
    ref.update({"scan_id": scan_id, "scan_hash": scan_hash})

    logger.info(
        "Saved scan %s  user=%s  target=%s  findings=%d  risk=%d",
        scan_id,
        user_id,
        doc["target"],
        len(findings),
        doc["risk_score"],
    )
    return scan_id


def update_scan_report(scan_id: str, filename: str) -> None:
    """Update a Firestore scan document after a successful PDF upload to OSS.

    Stores only the filename — never the signed URL, which expires after 1 hour
    and must be generated fresh on every request via
    :func:`oss_client.get_signed_report_url`.

    Args:
        scan_id:  Firestore document ID returned by :func:`save_scan`.
        filename: Bare PDF filename, e.g.
                  ``audit_example_com_20260527_154146.pdf``.
    """
    db = get_firestore()
    db.collection(_COLLECTION).document(scan_id).update(
        {
            "report_filename": filename,
            "report_url": "",
            "status": "complete",
        }
    )
    logger.info("Updated scan %s — report_filename=%s", scan_id, filename)


# ── Read ──────────────────────────────────────────────────────────────────────


def get_scans(user_id: str) -> list[dict[str, Any]]:
    """Return all scans for a user, ordered newest-first.

    The ``findings`` array is **excluded** from each result to keep response
    sizes small for list views.  Call :func:`get_scan` to retrieve full detail.

    Args:
        user_id: Firebase Auth UID — only this user's scans are returned.

    Returns:
        List of scan metadata dicts (no ``findings`` key), ordered by
        ``scan_time`` descending.  Empty list if the user has no scans.

    Note:
        Requires a Firestore composite index on
        ``(user_id ASC, scan_time DESC)``.  See module docstring.
    """
    db = get_firestore()

    docs = (
        db.collection(_COLLECTION)
        .where("user_id", "==", user_id)
        .order_by("scan_time", direction=Query.DESCENDING)
        .stream()
    )

    results: list[dict[str, Any]] = []
    for doc in docs:
        data: dict[str, Any] = doc.to_dict()
        data["scan_id"] = doc.id
        data.pop("findings", None)   # Exclude findings from list view
        results.append(data)

    logger.info("get_scans: %d scans returned for user %s", len(results), user_id)
    return results


def get_scan(scan_id: str, user_id: str) -> dict[str, Any]:
    """Return the full scan document, including the ``findings`` array.

    Args:
        scan_id: Firestore document ID.
        user_id: Firebase Auth UID of the requesting user.

    Returns:
        Full scan document :class:`dict` including the ``findings`` array.

    Raises:
        HTTPException 404: No document with ``scan_id`` exists.
        HTTPException 403: Document exists but belongs to a different user.
    """
    db = get_firestore()
    doc_ref = db.collection(_COLLECTION).document(scan_id)
    doc = doc_ref.get()

    if not doc.exists:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    data: dict[str, Any] = doc.to_dict()
    data["scan_id"] = doc.id

    if data.get("user_id") != user_id:
        logger.warning(
            "Access denied: scan %s belongs to %s, requested by %s",
            scan_id,
            data.get("user_id"),
            user_id,
        )
        raise HTTPException(status_code=403, detail="Access denied")

    logger.info("get_scan %s returned for user %s", scan_id, user_id)
    return data


# ── Public verify ─────────────────────────────────────────────────────────────


def get_scan_by_hash(scan_hash: str) -> dict[str, Any] | None:
    """Look up a scan by its verification hash and return a public-safe summary.

    Used by the public ``GET /verify/{scan_hash}`` endpoint — no authentication
    required.  Returns only metadata fields; never exposes findings or user_id.

    Args:
        scan_hash: 32-character hex token generated by
                   :func:`utils.report_hash.generate_report_hash`.

    Returns:
        Public summary dict if found::

            {
                "verified": True,
                "target": "example.com",
                "scan_time": "2026-05-28T10:00:00+00:00",
                "risk_score": 15,
                "finding_count": 6,
                "critical_count": 4,
                "generated_by": "Quantum Vault GCC",
                "report_valid": True,
            }

        ``None`` if no scan with that hash exists.
    """
    db = get_firestore()
    docs = (
        db.collection(_COLLECTION)
        .where("scan_hash", "==", scan_hash)
        .limit(1)
        .stream()
    )
    for doc in docs:
        data: dict[str, Any] = doc.to_dict()
        return {
            "verified": True,
            "target": data.get("target", ""),
            "scan_time": data.get("scan_time", ""),
            "risk_score": data.get("risk_score", 0),
            "finding_count": data.get("finding_count", 0),
            "critical_count": data.get("critical_count", 0),
            "generated_by": "Quantum Vault GCC",
            "report_valid": True,
        }
    return None


# ── Delete ────────────────────────────────────────────────────────────────────


def delete_scan(scan_id: str, user_id: str) -> bool:
    """Delete a scan document.  Only the scan owner may delete.

    Args:
        scan_id: Firestore document ID.
        user_id: Firebase Auth UID of the requesting user.

    Returns:
        ``True`` on successful deletion.

    Raises:
        HTTPException 404: No document with ``scan_id`` exists.
        HTTPException 403: Document exists but belongs to a different user.
    """
    db = get_firestore()
    doc_ref = db.collection(_COLLECTION).document(scan_id)
    doc = doc_ref.get()

    if not doc.exists:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    data: dict[str, Any] = doc.to_dict()
    if data.get("user_id") != user_id:
        raise HTTPException(status_code=403, detail="Access denied")

    doc_ref.delete()
    logger.info("Deleted scan %s for user %s", scan_id, user_id)
    return True


def list_all_scans(limit: int = 1000) -> list[dict[str, Any]]:
    """Return the most recent scans across all users, for the admin view.

    Heavy fields (``findings``, ``playbook``) are dropped.

    Args:
        limit: Maximum number of scans to return, newest first.

    Returns:
        List of scan metadata dicts, each with ``scan_id`` set.
    """
    db = get_firestore()
    docs = (
        db.collection(_COLLECTION)
        .order_by("scan_time", direction=Query.DESCENDING)
        .limit(limit)
        .stream()
    )
    keep = ("target", "scan_time", "risk_score", "finding_count",
            "critical_count", "high_count", "user_id", "scan_hash")
    results: list[dict[str, Any]] = []
    for doc in docs:
        data = doc.to_dict() or {}
        row = {k: data.get(k) for k in keep}
        row["scan_id"] = doc.id
        results.append(row)
    logger.info("list_all_scans: %d scans returned", len(results))
    return results
