"""
config.py — Quantum Vault GCC
Central configuration. All settings, constants, and environment variables live here.
Never hardcode keys or URLs in other modules.
"""

import os
import logging
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# ── PATHS ─────────────────────────────────────────────────────────────────────
ROOT_DIR    = Path(__file__).parent
OUTPUTS_DIR = ROOT_DIR / "outputs"
DOCS_DIR    = ROOT_DIR / "docs"
OUTPUTS_DIR.mkdir(exist_ok=True)

# ── API ───────────────────────────────────────────────────────────────────────
GROQ_API_KEY     = os.getenv("GROQ_API_KEY", "")
# llama-3.3-70b-versatile was retired by Groq (found 2026-12-04); override via env.
GROQ_MODEL       = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_EXTRA_BODY  = {"reasoning_effort": "low"} if GROQ_MODEL.startswith("openai/gpt-oss") else {}
GROQ_MAX_TOKENS  = 1000

# ── FIREBASE ──────────────────────────────────────────────────────────────────
FIREBASE_CREDENTIALS_PATH = os.getenv("FIREBASE_CREDENTIALS_PATH", "firebase-credentials.json")
# Production: pass entire firebase-credentials.json content as a single-line env var.
# Takes precedence over FIREBASE_CREDENTIALS_PATH when set.
FIREBASE_CREDENTIALS_JSON = os.getenv("FIREBASE_CREDENTIALS_JSON", "")

# When True, verify_token() returns a synthetic dev user — no real Firebase needed.
# Set DEV_MODE=true in .env for local development.
DEV_MODE = os.getenv("DEV_MODE", "false").lower() == "true"

# ── CORS ──────────────────────────────────────────────────────────────────────
# Comma-separated list of allowed origins for CORS middleware.
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000")

# ── ALIBABA CLOUD OSS (Sprint 8 — PDF cloud storage) ──────────────────────────
# Bucket region: me-central-1 (Middle East — Saudi Arabia proximity)
# Report storage: Google Cloud Storage (replaced Alibaba OSS on 2026-12-04)
GCS_REPORTS_BUCKET    = os.getenv("GCS_REPORTS_BUCKET", "quantum-vault-reports-62701")

# Legacy Alibaba OSS (no longer used by api.py)
OSS_ACCESS_KEY_ID     = os.getenv("OSS_ACCESS_KEY_ID", "")
OSS_ACCESS_SECRET_KEY = os.getenv("OSS_ACCESS_SECRET_KEY", "")
OSS_BUCKET            = os.getenv("OSS_BUCKET", "quantumsa")
OSS_ENDPOINT          = os.getenv("OSS_ENDPOINT", "oss-me-central-1.aliyuncs.com")
OSS_REGION            = os.getenv("OSS_REGION", "me-central-1")

# ── SCANNER ───────────────────────────────────────────────────────────────────
SCAN_TIMEOUT_SECONDS = 60
MAX_SCAN_WORKERS     = 4

# ── SEVERITY LEVELS ───────────────────────────────────────────────────────────
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH     = "HIGH"
SEVERITY_MEDIUM   = "MEDIUM"
SEVERITY_LOW      = "LOW"
SEVERITY_INFO     = "INFO"

SEVERITY_ORDER = {
    SEVERITY_CRITICAL: 5,
    SEVERITY_HIGH:     4,
    SEVERITY_MEDIUM:   3,
    SEVERITY_LOW:      2,
    SEVERITY_INFO:     1,
}

# ── RISK SCORING ──────────────────────────────────────────────────────────────
RISK_SCORE_MAX = 100
RISK_DEDUCTIONS = {
    SEVERITY_CRITICAL: 25,
    SEVERITY_HIGH:     10,
    SEVERITY_MEDIUM:   5,
    SEVERITY_LOW:      2,
    SEVERITY_INFO:     0,
}
RISK_MAX_DEDUCTION = {
    SEVERITY_CRITICAL: 75,
    SEVERITY_HIGH:     30,
    SEVERITY_MEDIUM:   15,
    SEVERITY_LOW:      10,
}

RISK_BAND_LABELS = {
    (0,  50):  ("CRITICAL RISK",  "#EF4444"),
    (50, 70):  ("HIGH RISK",      "#F59E0B"),
    (70, 85):  ("MEDIUM RISK",    "#FBBF24"),
    (85, 100): ("LOW RISK",       "#10B981"),
}

# ── QUANTUM ALGORITHM REFERENCE ───────────────────────────────────────────────
QUANTUM_VULNERABLE_ALGORITHMS = {
    # Key exchange
    "RSA", "RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096",
    "DH", "DHE", "ECDH", "ECDHE",
    # Signatures
    "ECDSA", "DSA", "RSASSA-PKCS1-v1_5", "RSASSA-PSS",
    # Curves
    "P-256", "P-384", "P-521", "secp256r1", "secp384r1", "prime256v1",
    "X25519", "X448", "Ed25519", "Ed448",
}

QUANTUM_WEAKENED_ALGORITHMS = {
    "AES-128", "AES128", "SHA-256", "SHA256",
}

QUANTUM_SAFE_ALGORITHMS = {
    # NIST PQC Standards
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",    # FIPS 203
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",          # FIPS 204
    "SLH-DSA-sha2-128f", "SLH-DSA-sha2-192f",       # FIPS 205
    # Safe symmetric
    "AES-256", "AES256", "AES-192",
    # Safe hashing
    "SHA-384", "SHA384", "SHA-512", "SHA512", "SHA3-256", "SHA3-512",
}

MIGRATION_PATHS = {
    "RSA":    {"replacement": "ML-KEM-768", "use_case": "key_exchange"},
    "ECDH":   {"replacement": "ML-KEM-768", "use_case": "key_exchange"},
    "ECDHE":  {"replacement": "ML-KEM-768", "use_case": "key_exchange"},
    "ECDSA":  {"replacement": "ML-DSA-65",  "use_case": "signature"},
    "DSA":    {"replacement": "ML-DSA-65",  "use_case": "signature"},
    "AES-128":{"replacement": "AES-256",    "use_case": "symmetric"},
}

# ── REPORT BRANDING ───────────────────────────────────────────────────────────
REPORT_COMPANY_NAME  = "Quantum Vault GCC"
REPORT_TAGLINE       = "Post-Quantum Cryptographic Compliance"
REPORT_FOOTER        = "CONFIDENTIAL — FOR AUTHORIZED PERSONNEL ONLY"
REPORT_PRIMARY_COLOR = "#00D4FF"

# ── LOGGING ───────────────────────────────────────────────────────────────────
LOG_LEVEL  = logging.INFO
LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

logging.basicConfig(level=LOG_LEVEL, format=LOG_FORMAT)

# ── Admin access (GET /admin/scans) ────────────────────────────────────────────
# An account is an admin when its UID is listed in ADMIN_UIDS, or when its email
# is listed in ADMIN_EMAILS AND Firebase reports that email as verified.
ADMIN_EMAILS = {
    e.strip().lower()
    for e in os.getenv("ADMIN_EMAILS", "khalid@deltasense.net").split(",")
    if e.strip()
}
ADMIN_UIDS = {u.strip() for u in os.getenv("ADMIN_UIDS", "").split(",") if u.strip()}
