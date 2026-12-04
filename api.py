"""
api.py — Quantum Vault GCC
FastAPI backend — Layer 2, Sprints 6 + 7.

Wraps the Layer 1 audit pipeline in HTTP endpoints for the compliance dashboard.
Does NOT modify any existing modules under scanner/, analyzer/, mapper/, reporter/.

Run locally:
    uvicorn api:app --reload

Production (Railway / Docker):
    uvicorn api:app --host 0.0.0.0 --port $PORT

Authentication:
    Authenticated endpoints require ``Authorization: Bearer <firebase-id-token>``.
    Set DEV_MODE=true in .env to skip verification during local development.

Endpoints:
    POST /scan                Run full audit pipeline (auth required)
    GET  /scans               List all scans for authenticated user (auth required)
    GET  /scan/{scan_id}      Retrieve full scan detail (auth required)
    GET  /verify/{scan_hash}  Public report verification via QR hash (unauthenticated)
    GET  /reports             List all local PDFs in outputs/ (legacy, unauthenticated)
    GET  /report/{filename}   Download a specific PDF (legacy, unauthenticated)
    GET  /health              Liveness probe (unauthenticated)
"""

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

import config
from audit import generate_report, run_audit
from playbooks.generator import generate_playbook
from db.scans import delete_scan, get_scan, get_scan_by_hash, get_scans, list_all_scans, save_scan, update_scan_report
from firebase_client import describe_users, verify_token
from storage_client import get_report_content, get_signed_report_url, upload_report
from utils.scan_guard import SCAN_SLOTS, client_ip, enforce_quota, validate_target

logger = logging.getLogger("api")

# ── App initialisation ────────────────────────────────────────────────────────

app = FastAPI(
    title="Quantum Vault GCC — Audit API",
    description=(
        "Post-quantum cryptographic compliance audit API for GCC financial institutions. "
        "Scans TLS configurations, classifies quantum-vulnerable algorithms, maps findings "
        "to SAMA and NCA controls, and generates board-ready PDF reports."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

_origins = [o.strip() for o in config.ALLOWED_ORIGINS.split(",")]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Request / Response Models ─────────────────────────────────────────────────


class ScanRequest(BaseModel):
    """Request body for POST /scan."""

    target: str = Field(
        ...,
        examples=["example.com"],
        description="Hostname to audit — no scheme, no trailing slash (e.g. 'example.com')",
    )
    generate_report: bool = Field(
        default=False,
        description="If true, generate a PDF compliance report and include its download URL",
    )
    port: int = Field(
        default=443,
        ge=1,
        le=65535,
        description="TLS port to scan (default 443)",
    )


class ReportMeta(BaseModel):
    """Metadata record for a single PDF compliance report."""

    filename: str = Field(description="PDF filename, e.g. audit_example_com_20260527_154146.pdf")
    target: str = Field(description="Reconstructed hostname, e.g. example.com")
    created_at: str = Field(description="File modification time in ISO-8601 UTC")
    size_kb: float = Field(description="File size in kilobytes")


class ReportsResponse(BaseModel):
    """Response envelope for GET /reports."""

    reports: list[ReportMeta]


class HealthResponse(BaseModel):
    """Response envelope for GET /health."""

    status: str
    version: str


# ── Auth dependency ───────────────────────────────────────────────────────────


def _get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    """FastAPI dependency that extracts and verifies the Firebase Bearer token.

    Reads the ``Authorization`` request header, strips the ``Bearer `` prefix,
    and delegates to :func:`firebase_client.verify_token`.

    In ``DEV_MODE``, token verification is skipped — any non-empty
    ``Authorization`` header value is accepted.

    Args:
        authorization: Value of the ``Authorization`` HTTP header,
                       injected by FastAPI from the incoming request.

    Returns:
        Decoded token :class:`dict` with at minimum ``uid`` and ``email``.

    Raises:
        HTTPException 401: Header is missing or does not start with ``Bearer ``.
        HTTPException 401: Token is invalid, expired, or revoked.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid Authorization header — expected 'Bearer <token>'",
        )
    token = authorization.removeprefix("Bearer ").strip()
    return verify_token(token)


# ── Internal helpers ──────────────────────────────────────────────────────────

# Matches: audit_<target>_YYYYMMDD_HHMMSS.pdf
_FILENAME_RE = re.compile(r"^audit_(?P<target>.+)_\d{8}_\d{6}\.pdf$")


def _parse_target_from_filename(filename: str) -> str:
    """
    Reconstruct the target hostname from an audit PDF filename.

    Filenames are generated by :func:`audit.generate_report` and follow the pattern::

        audit_{target_underscored}_{YYYYMMDD}_{HHMMSS}.pdf

    Examples:
        ``audit_example_com_20260527_154146.pdf``  →  ``example.com``
        ``audit_www_example_org_20260527_160810.pdf``  →  ``www.example.org``

    The reversal replaces every underscore with a dot, which is a best-effort
    heuristic and works correctly for all standard hostnames.

    Args:
        filename: PDF filename string.

    Returns:
        Reconstructed hostname string, or the raw filename if the pattern
        does not match.
    """
    match = _FILENAME_RE.match(filename)
    if not match:
        return filename
    return match.group("target").replace("_", ".")


def _list_pdf_reports() -> list[ReportMeta]:
    """
    Enumerate all PDF files in :data:`config.OUTPUTS_DIR` and return metadata.

    Returns:
        List of :class:`ReportMeta` objects sorted newest-first by file mtime.
    """
    outputs_dir: Path = config.OUTPUTS_DIR
    reports: list[ReportMeta] = []

    for pdf in outputs_dir.glob("*.pdf"):
        stat = pdf.stat()
        created_at = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        size_kb = round(stat.st_size / 1024, 1)
        target = _parse_target_from_filename(pdf.name)
        reports.append(
            ReportMeta(
                filename=pdf.name,
                target=target,
                created_at=created_at,
                size_kb=size_kb,
            )
        )

    reports.sort(key=lambda r: r.created_at, reverse=True)
    return reports


def _normalise_for_json(data: dict) -> dict:
    """
    Serialise and re-parse results to ensure all values are JSON-native types.

    :func:`audit.run_audit` may embed :class:`datetime` objects, :class:`Path`
    objects, or other non-serialisable types in nested dicts.  ``json.dumps``
    with ``default=str`` converts them to strings; ``json.loads`` produces a
    clean dict tree that FastAPI's :class:`JSONResponse` can serialise without
    errors.

    Args:
        data: Raw results dict from the audit pipeline.

    Returns:
        Equivalent dict containing only JSON-native types (str, int, float,
        bool, list, dict, None).
    """
    return json.loads(json.dumps(data, default=str))


# ── Endpoints ─────────────────────────────────────────────────────────────────


@app.get(
    "/health",
    response_model=HealthResponse,
    summary="Liveness probe",
    tags=["System"],
)
def health() -> HealthResponse:
    """
    Return API liveness status and version string.

    Used by Railway, Docker health checks, and load balancers.

    Returns:
        :class:`HealthResponse` with ``status='ok'`` and ``version='1.0.0'``.
    """
    return HealthResponse(status="ok", version="1.0.0")


@app.get(
    "/verify/{scan_hash}",
    summary="Verify a compliance report by QR hash",
    tags=["Verification"],
)
def verify_report(scan_hash: str) -> JSONResponse:
    """
    Public endpoint — verify the authenticity of a compliance PDF report.

    Called when a user scans the QR code on a PDF cover page.  No authentication
    is required — anyone with the QR code can confirm the report is genuine.

    Returns only public-safe metadata (target, date, score, finding counts).
    Never exposes findings, user_id, or internal Firestore IDs.

    Args:
        scan_hash: 32-character hex token from the QR code URL path.

    Returns:
        JSON body with ``verified: true`` and report metadata on success.
        JSON body with ``verified: false`` and a message on failure.

    Status codes:
        200: Report found and verified.
        404: No report matching the hash — invalid or deleted.
    """
    result = get_scan_by_hash(scan_hash)
    if result is None:
        logger.info("GET /verify/%s — not found", scan_hash)
        return JSONResponse(
            status_code=404,
            content={"verified": False, "message": "Report not found or invalid"},
        )
    logger.info(
        "GET /verify/%s — verified  target=%s", scan_hash, result.get("target")
    )
    return JSONResponse(content=result)


@app.post(
    "/scan",
    summary="Run full cryptographic audit",
    tags=["Audit"],
)
def scan(
    request: ScanRequest,
    http_request: Request,
    user: dict = Depends(_get_current_user),
) -> JSONResponse:
    """
    Execute the full Layer 1 audit pipeline against a target hostname.

    Requires a valid Firebase ID token in the ``Authorization: Bearer`` header.

    Runs the same stages as ``python audit.py --target <host> [--report]``:

    1. **TLS Scanner** — enumerate TLS versions, cipher suites, key exchange
    2. **Cert Parser** — extract certificate chain details
    3. **Classifier** — produce :class:`~analyzer.classifier.Finding` objects
    4. **Enricher** — populate SAMA and NCA violation text on each finding
    5. **PDF Generator** *(optional)* — produce a 4-page board-ready report
    6. **Firestore** — persist result to ``scans`` collection, return ``scan_id``

    This is a **synchronous** endpoint.  Scans typically take 15–30 seconds
    depending on network latency and TLS complexity.

    Args:
        request: :class:`ScanRequest` with target, port, and generate_report.
        user: Decoded Firebase token dict, injected by :func:`_get_current_user`.

    Returns:
        JSON body with keys:

        - ``target`` — hostname audited
        - ``port`` — port scanned
        - ``scan_time`` — ISO-8601 UTC timestamp
        - ``findings`` — list of finding objects (severity, controls, violation text, …)
        - ``risk_score`` — integer 0–100
        - ``summary`` — severity counts and risk band
        - ``tls_data`` — raw TLS scan output
        - ``parsed_certificates`` — certificate chain details
        - ``errors`` — list of non-fatal error strings
        - ``report_url`` — ``/report/<filename>`` if generate_report=true, else null
        - ``scan_id`` — Firestore document ID for this scan

    Raises:
        HTTPException 401: Missing or invalid auth token.
        HTTPException 400: Target is malformed, an IP, or not publicly routable.
        HTTPException 429: Daily scan quota exhausted (per user and per IP).
        HTTPException 503: All scan slots are busy.
        HTTPException 500: The scan pipeline raised an unexpected error.
    """
    target = validate_target(request.target, request.port)
    ip = client_ip(
        http_request.headers.get("x-forwarded-for"),
        http_request.client.host if http_request.client else None,
    )
    enforce_quota(user, ip)

    if not SCAN_SLOTS.acquire(timeout=20):
        raise HTTPException(
            status_code=503,
            detail="Scanner is busy with other requests. Please try again in a minute.",
        )
    try:
        return _run_scan(request, target, user)
    finally:
        SCAN_SLOTS.release()


def _run_scan(request: ScanRequest, target: str, user: dict) -> JSONResponse:
    """Run the audit pipeline for an already-validated target and persist it.

    Args:
        request: Original scan request (port, generate_report).
        target: Hostname that passed :func:`validate_target`.
        user: Decoded Firebase token of the caller.

    Returns:
        JSONResponse with the normalised scan result (see :func:`scan`).
    """

    logger.info(
        "POST /scan  user=%s  target=%s  port=%d  generate_report=%s",
        user.get("uid"),
        target,
        request.port,
        request.generate_report,
    )

    try:
        results = run_audit(target, request.port)
    except Exception as exc:
        logger.exception("Scan pipeline failed for %s", target)
        raise HTTPException(
            status_code=500, detail=f"Scan failed: {exc}"
        ) from exc

    # A failed TLS connection yields zero findings, which would score 100/100.
    # Report it as a failed scan instead of a misleading "perfect" result.
    if not results.get("findings") and any(
        str(e).startswith("Connectivity failure") for e in results.get("errors", [])
    ):
        logger.warning("No TLS connection to %s: %s", target, results.get("errors"))
        raise HTTPException(
            status_code=422,
            detail=(
                f"Could not open a TLS connection to {target} on port 443. "
                "Check the domain serves HTTPS (try it without or with 'www.')."
            ),
        )

    results["report_url"] = None

    # Normalise before saving — converts datetime/Path to plain strings
    normalised = _normalise_for_json(results)

    # Sprint 16: generate migration playbook (before Firestore write)
    playbook = None
    try:
        _findings_ns = [SimpleNamespace(**f) for f in normalised.get("findings", [])]
        _scan_metadata = {
            "parsed_certificates": normalised.get("parsed_certificates", []),
            "server_headers": normalised.get("tls_data", {}).get("server_headers", {}),
            "detected_urls": [],
        }
        playbook = generate_playbook(target, _findings_ns, _scan_metadata)
        normalised["playbook"] = playbook.to_dict()
    except Exception as exc:
        logger.warning("Playbook generation failed for %s: %s", target, exc)
        normalised["playbook"] = None

    # Persist to Firestore BEFORE generating PDF so scan_id is available
    # for the QR verification hash embedded in the report cover page.
    scan_id: Optional[str] = None
    try:
        scan_id = save_scan(user["uid"], normalised)
        normalised["scan_id"] = scan_id
        results["scan_id"] = scan_id   # needed by pdf_generator for QR hash
    except Exception as exc:
        logger.error("Firestore save failed for %s: %s", target, exc)
        normalised["scan_id"] = None
        normalised.setdefault("errors", []).append(f"Firestore save failed: {exc}")

    # Optionally generate PDF — now has scan_id so QR can be embedded
    pdf_path: Optional[Path] = None
    if request.generate_report:
        try:
            results["_playbook"] = playbook  # Sprint 16: pass to PDF generator for page 5
            pdf_path = generate_report(results)
            normalised["report_url"] = f"/report/{pdf_path.name}"
            logger.info("PDF generated: %s", pdf_path.name)
        except Exception as exc:
            logger.error("PDF generation failed for %s: %s", target, exc)
            normalised.setdefault("errors", []).append(
                f"PDF generation failed: {exc}"
            )

    # Upload PDF to OSS; store only filename in Firestore (not the signed URL)
    if pdf_path is not None and scan_id is not None:
        uploaded = upload_report(pdf_path, pdf_path.name)
        if uploaded:
            try:
                update_scan_report(scan_id, pdf_path.name)
                # Generate a fresh 1-hour signed URL for the immediate response
                signed_url = get_signed_report_url(pdf_path.name)
                if signed_url:
                    normalised["report_url"] = signed_url
                    logger.info(
                        "OSS upload complete: scan_id=%s  signed_url generated",
                        scan_id,
                    )
            except Exception as exc:
                logger.error(
                    "Firestore report update failed for scan %s: %s", scan_id, exc
                )
        else:
            logger.warning(
                "OSS upload skipped or failed for %s — local report_url kept",
                pdf_path.name,
            )

    return JSONResponse(content=normalised)


def _require_admin(user: dict = Depends(_get_current_user)) -> dict:
    """FastAPI dependency: allow only configured admin accounts.

    An account is an admin when its UID is in ``config.ADMIN_UIDS``, or its
    email is in ``config.ADMIN_EMAILS`` and Firebase marks it verified. The
    403 detail tells the page which case applies: ``verify_email`` (right
    email, not yet verified) or ``not_admin``.
    """
    uid = user.get("uid", "")
    email = (user.get("email") or "").lower()
    if uid in config.ADMIN_UIDS:
        return user
    if email in config.ADMIN_EMAILS:
        if user.get("email_verified") or config.DEV_MODE:
            return user
        raise HTTPException(status_code=403, detail="verify_email")
    raise HTTPException(status_code=403, detail="not_admin")


@app.get("/admin/scans", summary="All scans across users (admin only)", tags=["Admin"])
def admin_scans(limit: int = 1000, admin: dict = Depends(_require_admin)) -> JSONResponse:
    """Return recent scans from every user with who ran them (email or guest).

    Args:
        limit: Maximum scans to return, newest first (1-5000).
        admin: Verified admin token, injected by :func:`_require_admin`.

    Returns:
        JSON body ``{"scans": [...]}``; each scan carries ``email`` (None for
        guests) and ``guest``. The ``user_id`` field is not returned.
    """
    limit = max(1, min(limit, 5000))
    scans = list_all_scans(limit)
    people = describe_users([s.get("user_id") or "" for s in scans])
    for s in scans:
        who = people.get(s.pop("user_id", "") or "", {"email": None, "guest": True})
        s["email"] = who["email"]
        s["guest"] = who["guest"]
    logger.info("GET /admin/scans  admin=%s  count=%d", admin.get("uid"), len(scans))
    return JSONResponse(content={"scans": scans})


@app.get(
    "/scans",
    summary="List all scans for authenticated user",
    tags=["Scans"],
)
def list_scans(user: dict = Depends(_get_current_user)) -> JSONResponse:
    """
    Return metadata for all scans belonging to the authenticated user.

    Requires a valid Firebase ID token in the ``Authorization: Bearer`` header.

    The ``findings`` array is excluded from each result — use
    ``GET /scan/{scan_id}`` to retrieve full detail for a specific scan.
    Results are ordered newest-first.

    Args:
        user: Decoded Firebase token dict, injected by :func:`_get_current_user`.

    Returns:
        JSON body with a ``scans`` list.  Each item contains:
        ``scan_id``, ``target``, ``scan_time``, ``risk_score``,
        ``finding_count``, ``critical_count``, ``high_count``,
        ``status``, ``report_filename``.

    Raises:
        HTTPException 401: Missing or invalid auth token.
    """
    scans = get_scans(user["uid"])
    logger.info("GET /scans  user=%s  count=%d", user.get("uid"), len(scans))
    return JSONResponse(content={"scans": scans})


@app.get(
    "/scan/{scan_id}",
    summary="Retrieve full scan detail",
    tags=["Scans"],
)
def get_scan_detail(
    scan_id: str,
    user: dict = Depends(_get_current_user),
) -> JSONResponse:
    """
    Return the full scan document for ``scan_id``, including the findings array.

    Requires a valid Firebase ID token.  Only the scan owner may access
    the document — returns 403 for any other authenticated user.

    Args:
        scan_id: Firestore document ID returned by ``POST /scan``.
        user: Decoded Firebase token dict, injected by :func:`_get_current_user`.

    Returns:
        Full scan document :class:`dict` with all fields including ``findings``.

    Raises:
        HTTPException 401: Missing or invalid auth token.
        HTTPException 403: Scan belongs to a different user.
        HTTPException 404: No scan with ``scan_id`` exists.
    """
    scan = get_scan(scan_id, user["uid"])

    # Return a backend-proxied URL so the browser never hits OSS directly.
    # This avoids bucket ACL / RAM policy issues that block signed URLs.
    if scan.get("report_filename"):
        scan["report_url"] = f"/report/{scan['report_filename']}"

    logger.info("GET /scan/%s  user=%s", scan_id, user.get("uid"))
    return JSONResponse(content=scan)


@app.get(
    "/scan/{scan_id}/playbook",
    summary="Get migration playbook for a scan",
    tags=["Scans"],
)
def get_scan_playbook(
    scan_id: str,
    user: dict = Depends(_get_current_user),
) -> JSONResponse:
    """
    Return just the migration playbook portion of a scan document.

    Useful for the dashboard to fetch playbook data without pulling the full
    findings payload.  Only available for scans run after Sprint 16 deployment.

    Args:
        scan_id: Firestore document ID returned by ``POST /scan``.
        user: Decoded Firebase token dict, injected by :func:`_get_current_user`.

    Returns:
        PlaybookDict JSON body.

    Raises:
        HTTPException 401: Missing or invalid auth token.
        HTTPException 403: Scan belongs to a different user.
        HTTPException 404: Scan not found, or scan has no playbook.
    """
    scan = get_scan(scan_id, user["uid"])
    playbook = scan.get("playbook")
    if not playbook:
        raise HTTPException(
            status_code=404,
            detail=(
                "No playbook available for this scan. "
                "Playbooks are generated for scans run after Sprint 16 deployment."
            ),
        )
    logger.info("GET /scan/%s/playbook  user=%s", scan_id, user.get("uid"))
    return JSONResponse(content=playbook)


@app.delete(
    "/scan/{scan_id}",
    summary="Delete a scan",
    tags=["Scans"],
)
def remove_scan(
    scan_id: str,
    user: dict = Depends(_get_current_user),
) -> JSONResponse:
    """
    Permanently delete a scan document from Firestore.

    Only the scan owner may delete.

    Args:
        scan_id: Firestore document ID.
        user: Decoded Firebase token dict, injected by :func:`_get_current_user`.

    Returns:
        JSON body ``{"deleted": true, "scan_id": "<scan_id>"}``.

    Raises:
        HTTPException 401: Missing or invalid auth token.
        HTTPException 403: Scan belongs to a different user.
        HTTPException 404: No scan with ``scan_id`` exists.
    """
    delete_scan(scan_id, user["uid"])
    logger.info("DELETE /scan/%s  user=%s", scan_id, user.get("uid"))
    return JSONResponse(content={"deleted": True, "scan_id": scan_id})


@app.get(
    "/reports",
    response_model=ReportsResponse,
    summary="List all compliance reports",
    tags=["Reports"],
)
def list_reports() -> ReportsResponse:
    """
    Return metadata for every PDF compliance report in the ``outputs/`` directory.

    Scans :data:`config.OUTPUTS_DIR` for ``*.pdf`` files and returns filename,
    reconstructed target hostname, creation timestamp, and file size.

    Returns:
        :class:`ReportsResponse` with a ``reports`` list sorted newest-first.
    """
    reports = _list_pdf_reports()
    logger.info("GET /reports  — %d reports found", len(reports))
    return ReportsResponse(reports=reports)


@app.get(
    "/report/{filename}",
    summary="Download a compliance report PDF",
    tags=["Reports"],
)
def download_report(filename: str) -> FileResponse:
    """
    Stream a specific PDF compliance report as an attachment download.

    Args:
        filename: Exact PDF filename (e.g. ``audit_example_com_20260527_154146.pdf``).
                  Must not contain path-traversal characters (``..``, ``/``, ``\\``).

    Returns:
        PDF file with ``Content-Disposition: attachment`` header.

    Raises:
        HTTPException 400: Filename contains path-traversal characters or is not a PDF.
        HTTPException 404: No report with that filename exists in ``outputs/``.
    """
    # Guard against path-traversal attacks before touching the filesystem
    if ".." in filename or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="Invalid filename")

    if not filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Only PDF reports are served at this endpoint")

    pdf_path: Path = config.OUTPUTS_DIR / filename

    if pdf_path.exists() and pdf_path.is_file():
        logger.info(
            "GET /report/%s  — local  %s KB",
            filename,
            round(pdf_path.stat().st_size / 1024, 1),
        )
        return FileResponse(
            path=str(pdf_path),
            media_type="application/pdf",
            filename=filename,
        )

    # Local copy gone (e.g. Cloud Run instance restart) — stream from OSS
    logger.info("GET /report/%s  — local not found, trying OSS", filename)
    content = get_report_content(filename)
    if content:
        return Response(
            content=content,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    raise HTTPException(status_code=404, detail=f"Report '{filename}' not found")
