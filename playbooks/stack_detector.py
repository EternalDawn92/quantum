from __future__ import annotations
"""Fingerprint the banking stack from TLS and HTTP scan metadata."""
from dataclasses import dataclass, field
from typing import Any, List, Tuple


@dataclass
class StackDetectorInput:
    """Input data for stack detection derived from a TLS scan."""

    domain: str
    tls_cert_cn: str
    tls_cert_issuer_org: str
    tls_cert_issuer_cn: str
    server_headers: dict
    detected_urls: List[str]
    findings: List[Any]


@dataclass
class StackDetectionResult:
    """Result of banking stack fingerprinting."""

    detected_stack: str
    confidence: str
    triggered_signals: List[str]
    score: int


_T24_SIGNALS = [
    # HIGH confidence signals (weight 40)
    (lambda i: "temenos" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_temenos"),
    (lambda i: "t24" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_t24"),
    (lambda i: "temenos" in i.tls_cert_issuer_org.lower(), 40, "cert_issuer_org_contains_temenos"),
    (lambda i: any("/IRIS/" in url.upper() for url in i.detected_urls), 40, "url_contains_IRIS"),
    (lambda i: i.server_headers.get("X-Temenos-Version") is not None, 40, "header_X-Temenos-Version_present"),
    # MEDIUM confidence signals (weight 20)
    (lambda i: "jboss" in i.server_headers.get("Server", "").lower(), 20, "server_header_contains_jboss"),
    (lambda i: "wildfly" in i.server_headers.get("Server", "").lower(), 20, "server_header_contains_wildfly"),
    (lambda i: "wildfly" in i.server_headers.get("X-Powered-By", "").lower(), 20, "x_powered_by_contains_wildfly"),
    (lambda i: any("/BrowserWeb/" in url for url in i.detected_urls), 20, "url_contains_BrowserWeb"),
    (lambda i: any("/transact/" in url.lower() for url in i.detected_urls), 20, "url_contains_transact"),
    (lambda i: "transact" in i.tls_cert_cn.lower(), 20, "cert_cn_contains_transact"),
]

_FLEXCUBE_SIGNALS = [
    # HIGH confidence signals (weight 40)
    (lambda i: "flexcube" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_flexcube"),
    (lambda i: "fcubs" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_fcubs"),
    (lambda i: "oracle" in i.tls_cert_issuer_org.lower(), 40, "cert_issuer_org_contains_oracle"),
    (lambda i: any("/FCJNeoWeb/" in url for url in (u.upper() for u in i.detected_urls)), 40, "url_contains_FCJNeoWeb"),
    (lambda i: any("/FCUBS" in url.upper() for url in i.detected_urls), 40, "url_contains_FCUBS"),
    (lambda i: i.server_headers.get("X-Oracle-DMS-ECID") is not None, 40, "header_X-Oracle-DMS-ECID_present"),
    # MEDIUM confidence signals (weight 20)
    (lambda i: "weblogic" in i.server_headers.get("Server", "").lower(), 20, "server_header_contains_weblogic"),
    (lambda i: "weblogic" in i.server_headers.get("X-Powered-By", "").lower(), 20, "x_powered_by_contains_weblogic"),
    (lambda i: any("/OracleSSO" in url for url in (u.upper() for u in i.detected_urls)), 20, "url_contains_OracleSSO"),
    (lambda i: "weblogic" in i.tls_cert_cn.lower(), 20, "cert_cn_contains_weblogic"),
]

_IMAL_SIGNALS = [
    # HIGH confidence signals (weight 40)
    (lambda i: "imal" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_imal"),
    (lambda i: "path-solutions" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_path-solutions"),
    (lambda i: "azentio" in i.tls_cert_cn.lower(), 40, "cert_cn_contains_azentio"),
    (lambda i: "path solutions" in i.tls_cert_issuer_org.lower(), 40, "cert_issuer_org_contains_path_solutions"),
    (lambda i: "azentio" in i.tls_cert_issuer_org.lower(), 40, "cert_issuer_org_contains_azentio"),
    (lambda i: any("/iMAL" in url for url in i.detected_urls), 40, "url_contains_iMAL"),
    (lambda i: i.server_headers.get("X-iMAL-Version") is not None, 40, "header_X-iMAL-Version_present"),
    # MEDIUM confidence signals (weight 20)
    (lambda i: any("/imal" in url.lower() for url in i.detected_urls), 20, "url_contains_imal_lowercase"),
    (lambda i: any("/imobile" in url.lower() for url in i.detected_urls), 20, "url_contains_iMobile"),
    (lambda i: "jasper" in i.server_headers.get("X-Powered-By", "").lower(), 20, "x_powered_by_contains_jasper"),
    (lambda i: "pathsolutions" in i.tls_cert_cn.lower(), 20, "cert_cn_contains_pathsolutions"),
]


def _score_signals(
    input: StackDetectorInput,
    signals: list,
) -> Tuple[List[str], int]:
    """Evaluate a signal list against input and return (triggered_labels, total_score)."""
    triggered: List[str] = []
    total_score = 0
    for condition_fn, weight, label in signals:
        try:
            if condition_fn(input):
                triggered.append(label)
                total_score += weight
        except Exception:
            pass
    return triggered, total_score


def _confidence_level(score: int) -> str:
    """Map a numeric score to a confidence label."""
    if score >= 40:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def detect_stack(input: StackDetectorInput) -> StackDetectionResult:
    """Score T24, FLEXCUBE, and iMAL signals independently and return the winning stack."""
    t24_triggered, t24_score = _score_signals(input, _T24_SIGNALS)
    fc_triggered, fc_score = _score_signals(input, _FLEXCUBE_SIGNALS)
    imal_triggered, imal_score = _score_signals(input, _IMAL_SIGNALS)

    # Collect all stacks that meet the detection threshold
    _PRECEDENCE = {"T24": 0, "FLEXCUBE": 1, "iMAL": 2}
    candidates = []
    for name, score, triggered in (
        ("T24", t24_score, t24_triggered),
        ("FLEXCUBE", fc_score, fc_triggered),
        ("iMAL", imal_score, imal_triggered),
    ):
        conf = _confidence_level(score)
        if conf != "LOW":
            candidates.append((name, score, conf, triggered))

    if not candidates:
        return StackDetectionResult("UNKNOWN", "LOW", [], 0)

    # Pick highest score; on tie: T24 > FLEXCUBE > iMAL (GCC market prevalence order)
    candidates.sort(key=lambda c: (-c[1], _PRECEDENCE.get(c[0], 99)))
    winner_name, winner_score, winner_conf, winner_triggered = candidates[0]
    return StackDetectionResult(winner_name, winner_conf, winner_triggered, winner_score)


def detect_stack_from_scan(scan_data: dict) -> StackDetectionResult:
    """Extract fields safely from a raw scan dict and detect banking stack."""
    parsed_certs = scan_data.get("parsed_certificates", []) or []
    first_cert = parsed_certs[0] if parsed_certs else {}

    cn = first_cert.get("subject_cn", "") or first_cert.get("common_name", "") or ""
    issuer_org = first_cert.get("issuer_org", "") or first_cert.get("issuer_organization", "") or ""
    issuer_cn = first_cert.get("issuer_cn", "") or first_cert.get("issuer_common_name", "") or ""

    input_data = StackDetectorInput(
        domain=scan_data.get("target", ""),
        tls_cert_cn=cn,
        tls_cert_issuer_org=issuer_org,
        tls_cert_issuer_cn=issuer_cn,
        server_headers=scan_data.get("server_headers", {}) or {},
        detected_urls=scan_data.get("detected_urls", []) or [],
        findings=scan_data.get("findings", []) or [],
    )
    return detect_stack(input_data)
