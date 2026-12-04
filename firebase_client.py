"""
firebase_client.py — Quantum Vault GCC
Firebase Admin SDK singleton.

Initializes once on first import.  All other modules call :func:`get_firestore`
or :func:`verify_token` rather than importing ``firebase_admin`` directly.

When :data:`config.DEV_MODE` is ``True``, :func:`verify_token` returns a
synthetic dev user without touching Firebase, enabling local testing without
a real frontend or issued ID token.

Usage:
    from firebase_client import get_firestore, verify_token

    db = get_firestore()
    user = verify_token(token_string)      # raises HTTPException 401 on failure
"""

import json
import logging

import firebase_admin
from firebase_admin import auth, credentials, firestore
from fastapi import HTTPException

import config

logger = logging.getLogger("firebase_client")

# Module-level singleton — set once, never reset
_app: firebase_admin.App | None = None


# ── Internal initialisation ───────────────────────────────────────────────────


def _get_app() -> firebase_admin.App:
    """Return the initialised Firebase App singleton, creating it if necessary.

    Uses :func:`firebase_admin.get_app` first so this module is safe to import
    in environments that have already called :func:`firebase_admin.initialize_app`
    (e.g. test harnesses or notebooks).

    Returns:
        The active :class:`firebase_admin.App` instance.

    Raises:
        FileNotFoundError: Service-account credentials file not found.
        ValueError: Credentials file is malformed or lacks required fields.
    """
    global _app
    if _app is None:
        try:
            # Reuse an app that was already initialised elsewhere in the process
            _app = firebase_admin.get_app()
            logger.debug("Reusing existing Firebase App")
        except ValueError:
            if config.FIREBASE_CREDENTIALS_JSON:
                # Production: entire service-account JSON passed as env var string
                logger.info("Initialising Firebase Admin SDK from FIREBASE_CREDENTIALS_JSON env var")
                cred_dict = json.loads(config.FIREBASE_CREDENTIALS_JSON)
                cred = credentials.Certificate(cred_dict)
            else:
                # Local dev: load from file path
                cred_path = str(config.FIREBASE_CREDENTIALS_PATH)
                logger.info("Initialising Firebase Admin SDK from %s", cred_path)
                cred = credentials.Certificate(cred_path)
            _app = firebase_admin.initialize_app(cred)
    return _app


# ── Public interface ──────────────────────────────────────────────────────────


def get_firestore() -> firestore.client:
    """Return a Firestore client for this Firebase project.

    The client is backed by the singleton Firebase App.  Multiple calls return
    functionally equivalent clients (the SDK maintains its own connection pool).

    Returns:
        :class:`google.cloud.firestore_v1.Client` ready for collection
        reads and writes.
    """
    _get_app()
    return firestore.client()


def verify_token(token: str) -> dict:
    """Verify a Firebase ID token and return the decoded token payload.

    Performs full JWT signature verification, expiry check, and audience
    validation against the Firebase project registered in the service-account
    credentials.

    **DEV_MODE short-circuit** — when :data:`config.DEV_MODE` is ``True``,
    verification is skipped and a fixed synthetic identity is returned::

        {"uid": "dev-user-001", "email": "dev@quantumvaultgcc.com"}

    This enables local testing with ``DEV_MODE=true`` in ``.env`` without
    requiring a real Firebase-issued token.  Never enable in production.

    Args:
        token: Firebase ID token string extracted from the
               ``Authorization: Bearer <token>`` request header.

    Returns:
        Decoded token :class:`dict` with at minimum ``uid`` and ``email`` keys,
        plus any custom claims set on the Firebase user account.

    Raises:
        HTTPException 401: Token is missing, malformed, expired, or revoked.
    """
    if config.DEV_MODE:
        logger.debug("DEV_MODE — skipping Firebase token verification")
        return {"uid": "dev-user-001", "email": "dev@quantumvaultgcc.com"}

    try:
        _get_app()
        decoded: dict = auth.verify_id_token(token)
        logger.debug("Token verified for uid=%s", decoded.get("uid"))
        return decoded
    except Exception as exc:
        logger.warning("Token verification failed: %s", exc)
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired authentication token",
        ) from exc


def describe_users(uids: list[str]) -> dict[str, dict]:
    """Look up Firebase Auth accounts for the admin view.

    Args:
        uids: Firebase UIDs (duplicates are fine).

    Returns:
        Mapping of uid to ``{"email": str | None, "guest": bool}``. A uid that
        no longer exists maps to ``{"email": None, "guest": True}``.
    """
    from firebase_admin import auth as fb_auth

    unique = list(dict.fromkeys(u for u in uids if u))
    out: dict[str, dict] = {u: {"email": None, "guest": True} for u in unique}
    if config.DEV_MODE or not unique:
        return out
    app = _get_app()
    for i in range(0, len(unique), 100):
        batch = [fb_auth.UidIdentifier(u) for u in unique[i:i + 100]]
        try:
            result = fb_auth.get_users(batch, app=app)
        except Exception as exc:  # noqa: BLE001 - admin view degrades to "unknown"
            logger.warning("describe_users failed: %s", exc)
            continue
        for rec in result.users:
            out[rec.uid] = {"email": rec.email, "guest": not rec.provider_data}
    return out
