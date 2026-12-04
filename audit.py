"""
audit.py — Quantum Vault GCC
Main CLI entry point. All audit runs start here.

Usage:
    python audit.py --target www.example.org
    python audit.py --target www.example.org --report
    python audit.py --target www.example.org --output json
    python audit.py --targets example.com,example.net --report
"""

import argparse
import dataclasses
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import config

logger = logging.getLogger("audit")

# ── Table display constants ───────────────────────────────────────────────────

_SEPARATOR = "-" * 84

# Curve/named-key algorithms — used to pick "Key exchange curve" vs "Key exchange"
_CURVE_NAMES: frozenset[str] = frozenset(
    {"P-256", "P-384", "P-521", "X25519", "X448", "Ed25519", "Ed448"}
)


# ── Helpers for findings table ────────────────────────────────────────────────


def _short_desc(finding: dict) -> str:
    """
    Return a concise category label for the findings table column.

    Args:
        finding: Finding serialised as a dict (from dataclasses.asdict).

    Returns:
        Short description string, e.g. 'Certificate public key'.
    """
    cat = finding.get("category", "")
    alg = finding.get("algorithm", "")
    desc = finding.get("description", "")
    sev = finding.get("severity", "")

    if cat == "certificate":
        if sev == "HIGH" and "EXPIRED" in desc.upper():
            return "Certificate expired"
        return "Certificate public key"
    if cat == "key_exchange":
        return "Key exchange curve" if alg in _CURVE_NAMES else "Key exchange"
    if cat == "tls_version":
        return "Deprecated protocol"
    if cat == "cipher_suite":
        for ver in ("TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"):
            if ver in desc:
                return f"{ver} cipher"
        return "Cipher suite"
    return cat


def _action_text(finding: dict) -> str:
    """
    Return the remediation action verb phrase for the findings table column.

    Args:
        finding: Finding dict.

    Returns:
        Action string, e.g. 'Replace with ML-KEM-768'.
    """
    replacement = finding.get("replacement") or ""
    cat = finding.get("category", "")

    if not replacement or replacement.lower().startswith("no action"):
        return "No action required"
    if cat == "tls_version":
        return f"Disable, use {replacement}"
    if finding.get("quantum_vulnerable"):
        return f"Replace with {replacement}"
    return f"Upgrade to {replacement}"


def _risk_band_label(score: int) -> str:
    """
    Return the risk band label for a given score.

    Args:
        score: Integer risk score 0–100.

    Returns:
        Risk band label string.
    """
    if score < 50:
        return "CRITICAL RISK"
    if score < 70:
        return "HIGH RISK"
    if score < 85:
        return "MEDIUM RISK"
    return "LOW RISK"


# ── Argument parser ───────────────────────────────────────────────────────────


def parse_args() -> argparse.Namespace:
    """
    Parse command-line arguments for the audit CLI.

    Returns:
        Parsed argument namespace.
    """
    parser = argparse.ArgumentParser(
        prog="audit",
        description="Quantum Vault GCC — Cryptographic Audit Engine"
    )

    # ── Target selection — --target (single) or --targets (comma-separated) ──
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--target", "-t",
        help="Single target hostname to audit (e.g. www.example.org)"
    )
    target_group.add_argument(
        "--targets",
        help=(
            "Comma-separated list of target hostnames "
            "(e.g. example.com,example.net,www.example.org)"
        ),
    )

    parser.add_argument(
        "--report", "-r",
        action="store_true",
        help="Generate PDF compliance report for each target"
    )
    parser.add_argument(
        "--output", "-o",
        choices=["json", "console", "all"],
        default="console",
        help="Output format (default: console)"
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=443,
        help="Target port (default: 443)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Verbose logging"
    )
    return parser.parse_args()


# ── Core audit pipeline ───────────────────────────────────────────────────────


def run_audit(target: str, port: int = 443) -> dict:
    """
    Orchestrate the full audit pipeline.
    Scanner → CertParser → Classifier → (Mapper) → returns structured results.

    Args:
        target: Hostname to audit.
        port:   Port to scan (default 443).

    Returns:
        dict with keys: target, port, scan_time, tls_data, parsed_certificates,
                        findings (list[dict]), risk_score, summary, errors.
    """
    logger.info("Starting audit: %s:%d", target, port)

    results: dict = {
        "target":              target,
        "port":                port,
        "scan_time":           datetime.now(timezone.utc).isoformat(),
        "tls_data":            {},
        "parsed_certificates": [],
        "findings":            [],
        "risk_score":          0,
        "summary":             {},
        "errors":              [],
    }

    # ── SPRINT 1: Scanner ─────────────────────────────────────────────────────
    from scanner.tls_scanner import TLSScanner
    from scanner.cert_parser import CertParser

    print(f"  [1/4] Scanning TLS configuration...")
    logger.info("Running TLS scanner...")
    scanner = TLSScanner(target, port)
    tls_data = scanner.scan()
    results["tls_data"] = tls_data
    results["errors"].extend(tls_data.get("errors", []))

    print(f"  [2/4] Parsing certificates...")
    logger.info("Parsing certificate chain...")
    parsed_certs: list[dict] = []
    try:
        parsed_certs = CertParser.parse_chain(tls_data["certificates"])
        results["parsed_certificates"] = parsed_certs
    except Exception as exc:
        # Sprint 5: catch any residual parse errors; parse_chain itself now
        # continues on bad certs, but guard here too for safety.
        logger.error("Certificate parsing failed: %s", exc)
        results["errors"].append(f"Certificate parsing error: {exc}")

    # ── SPRINT 2: Classifier ──────────────────────────────────────────────────
    from analyzer.classifier import Classifier, Finding

    findings: list[Finding] = []   # Initialised here so Sprint 3 always has a ref
    print(f"  [3/4] Classifying findings...")
    logger.info("Running classifier...")
    try:
        classifier = Classifier()
        findings = classifier.classify(tls_data, parsed_certs)
        results["findings"] = [dataclasses.asdict(f) for f in findings]
        results["risk_score"] = classifier.score(findings)
        results["summary"] = _build_summary(results["findings"], results["risk_score"])
    except Exception as exc:
        logger.error("Classification failed: %s", exc)
        results["errors"].append(f"Classifier error: {exc}")

    # ── SPRINT 3: Mapper — enrich findings with violation text ───────────────
    from mapper.enricher import FindingEnricher

    logger.info("Running finding enricher...")
    try:
        enricher = FindingEnricher()
        findings = enricher.enrich(findings)
        # Re-serialise so sama_violation_text / nca_violation_text appear in JSON
        results["findings"] = [dataclasses.asdict(f) for f in findings]
    except Exception as exc:
        logger.error("Enrichment failed: %s", exc)
        results["errors"].append(f"Enricher error: {exc}")

    return results


def _build_summary(findings: list[dict], risk_score: int) -> dict:
    """
    Build a summary dict from classified findings and risk score.

    Args:
        findings:   List of Finding dicts (from dataclasses.asdict).
        risk_score: Integer 0–100 risk score.

    Returns:
        Summary dict with counts per severity and risk band.
    """
    counts: dict[str, int] = {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0,
    }
    for f in findings:
        sev = f.get("severity", "INFO")
        if sev in counts:
            counts[sev] += 1
    return {
        "total_findings": len(findings),
        "severity_counts": counts,
        "risk_score": risk_score,
        "risk_band": _risk_band_label(risk_score),
        "quantum_vulnerable_count": sum(
            1 for f in findings if f.get("quantum_vulnerable")
        ),
    }


# ── Console output ────────────────────────────────────────────────────────────


def print_findings_table(results: dict) -> None:
    """
    Print the findings table in the Sprint 2 acceptance criteria format.

    Columns: severity | algorithm | short description | action | SAMA controls

    Args:
        results: Full audit results dict from run_audit().
    """
    findings = results.get("findings", [])
    score    = results.get("risk_score", 0)

    print(f"\nFINDINGS ({len(findings)})")
    print(_SEPARATOR)

    if not findings:
        print("  No findings — target appears quantum-safe.")
    else:
        for f in findings:
            sev   = f.get("severity", "INFO")
            alg   = f.get("algorithm", "Unknown")
            desc  = _short_desc(f)
            action = _action_text(f)
            sama  = ", ".join(f.get("sama_controls", [])) or "—"
            nca   = ", ".join(f.get("nca_controls", [])) or "—"

            sev_col = f"[{sev}]"
            line = (
                f"  {sev_col:<11}"
                f" {alg:<16}"
                f" {desc:<26}"
                f" -> {action:<30}"
                f" SAMA: {sama:<18}"
                f" NCA: {nca}"
            )
            print(line)

    print(_SEPARATOR)
    band = _risk_band_label(score)
    print(f"RISK SCORE: {score} / 100  -- {band}\n")


def print_console_results(results: dict) -> None:
    """
    Pretty-print full audit results to console (header + findings + detail).

    Args:
        results: Full audit results dict from run_audit().
    """
    print("\n" + "=" * 60)
    print("  QUANTUM VAULT GCC -- AUDIT RESULTS")
    print("=" * 60)
    print(f"  Target:     {results['target']}")
    print(f"  Scan Time:  {results['scan_time']}")

    # ── Findings table (Sprint 2 primary output) ──────────────────────────────
    print_findings_table(results)

    # ── TLS version detail ────────────────────────────────────────────────────
    tls_data = results.get("tls_data", {})
    if tls_data:
        print("  TLS VERSIONS:")
        for v in tls_data.get("tls_versions", []):
            status = "SUPPORTED" if v["supported"] else "not supported"
            print(
                f"    {v['version']}: {status} "
                f"({len(v['accepted_cipher_suites'])} ciphers)"
            )
        ke = tls_data.get("key_exchange", {})
        print(
            f"\n  KEY EXCHANGE:  {ke.get('algorithms', [])}  "
            f"curves={ke.get('curves', [])}"
        )

    # ── Certificate chain ─────────────────────────────────────────────────────
    certs = results.get("parsed_certificates", [])
    if certs:
        print("\n  CERTIFICATES:")
        for c in certs:
            vuln_flag    = " [QUANTUM-VULNERABLE]" if c["quantum_vulnerable"] else ""
            expired_flag = " [EXPIRED]"            if c["is_expired"]        else ""
            print(
                f"    [{c['chain_index']}] {c['subject_cn']}"
                f"{vuln_flag}{expired_flag}"
            )
            print(
                f"        Algorithm: {c['public_key_algorithm']} "
                f"({c['public_key_size']} bit)"
            )
            print(
                f"        Expires:   {c['valid_to']}  "
                f"(days left: {c['days_until_expiry']})"
            )

    # ── Errors ────────────────────────────────────────────────────────────────
    if results["errors"]:
        print("\n  ERRORS:")
        for e in results["errors"]:
            print(f"    !  {e}")

    print("=" * 60 + "\n")


# ── JSON / PDF output ─────────────────────────────────────────────────────────


def save_json_results(results: dict, target: str) -> Path:
    """
    Serialise full audit results as an indented JSON file in outputs/.

    Args:
        results: Full audit results dict from run_audit().
        target:  Hostname string (used in the filename).

    Returns:
        Path to the written JSON file.
    """
    filename = (
        f"audit_{target.replace('.', '_')}_"
        f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
    )
    path = config.OUTPUTS_DIR / filename
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, default=str)
    logger.info("JSON saved: %s", path)
    return path


def generate_report(results: dict) -> Path:
    """
    Generate a PDF compliance report from audit results.

    Delegates to :class:`reporter.pdf_generator.PDFGenerator`.
    Produces a 4-page dark-themed board-ready PDF saved to outputs/.

    Args:
        results: Full audit results dict from :func:`run_audit`.

    Returns:
        :class:`~pathlib.Path` to the generated PDF file in ``outputs/``.
    """
    from reporter.pdf_generator import PDFGenerator
    return PDFGenerator().generate(results)


# ── Entry point ───────────────────────────────────────────────────────────────


def _audit_one_target(target: str, port: int, args: argparse.Namespace) -> None:
    """
    Run the full audit pipeline for a single target and dispatch output.

    Args:
        target: Hostname to audit.
        port:   TLS port.
        args:   Parsed CLI namespace (report, output flags).
    """
    print(f"\nAuditing: {target}:{port}")
    print("-" * 50)

    try:
        results = run_audit(target, port)
    except Exception as exc:
        logger.error("Audit failed for %s: %s", target, exc)
        print(f"  ERROR: Audit failed — {exc}")
        return

    # ── Output dispatch ───────────────────────────────────────────────────────
    if args.output in ("console", "all"):
        print_console_results(results)

    if args.output in ("json", "all"):
        path = save_json_results(results, target)
        print(f"JSON saved: {path}")

    if args.report:
        print(f"  [4/4] Generating report...")
        try:
            from types import SimpleNamespace
            from playbooks.generator import generate_playbook
            try:
                _findings_ns = [SimpleNamespace(**f) for f in results.get("findings", [])]
                _scan_metadata = {
                    "parsed_certificates": results.get("parsed_certificates", []),
                    "server_headers": results.get("tls_data", {}).get("server_headers", {}),
                    "detected_urls": [],
                }
                results["_playbook"] = generate_playbook(target, _findings_ns, _scan_metadata)
            except Exception as exc:
                logger.warning("Playbook generation skipped: %s", exc)
                results["_playbook"] = None
            pdf_path = generate_report(results)
            print(f"\nReport saved: {pdf_path}")
        except Exception as exc:
            logger.error("PDF generation failed for %s: %s", target, exc)
            print(f"  ERROR: PDF generation failed — {exc}")


def main() -> None:
    """
    CLI entry point. Parses arguments, runs the audit pipeline for one or
    more targets, and dispatches output to console, JSON, and/or PDF.

    Supports:
        --target  single hostname
        --targets comma-separated list of hostnames (Sprint 5)
    """
    args = parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    logger.info("Quantum Vault GCC Audit Engine starting")

    # ── Build target list ─────────────────────────────────────────────────────
    if args.targets:
        targets = [t.strip() for t in args.targets.split(",") if t.strip()]
        if not targets:
            logger.error("--targets produced an empty list — check your input")
            sys.exit(1)
    else:
        targets = [args.target]

    logger.info(
        "Targets (%d): %s  port=%d",
        len(targets), ", ".join(targets), args.port
    )

    # ── Audit each target sequentially ────────────────────────────────────────
    for target in targets:
        _audit_one_target(target, args.port, args)

    logger.info("All audits complete")


if __name__ == "__main__":
    main()
