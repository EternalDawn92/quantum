"""
ai_client.py — Quantum Vault GCC
Single AI interface for the entire project. All modules call this, never the
provider SDK directly. Swapping providers in the future = change this file only.

Provider: Groq (model from config.GROQ_MODEL)
Groq is used for: vulnerability classification, migration playbook generation,
risk narrative generation, and unknown algorithm analysis.

Cost discipline:
- Always check vulnerability_db.py BEFORE calling this
- Only call for unknown/ambiguous findings not in the lookup table
- Use structured JSON prompts so output is always parseable
"""

import json
import logging
from typing import Optional

from groq import Groq
import config

logger = logging.getLogger("ai_client")
_client: Optional[Groq] = None


def get_client() -> Groq:
    """
    Returns a singleton Groq client.
    Initializes on first call, reuses on subsequent calls.
    """
    global _client
    if _client is None:
        if not config.GROQ_API_KEY:
            raise ValueError(
                "GROQ_API_KEY not set. Copy .env.example to .env and add your key."
            )
        _client = Groq(api_key=config.GROQ_API_KEY)
        logger.info("Groq client initialized")
    return _client


def classify_algorithm(algorithm: str, context: dict = None) -> dict:
    """
    Uses Groq to classify an unknown cryptographic algorithm not found in
    vulnerability_db.py. Only call this after a DB lookup miss.

    Args:
        algorithm: Algorithm name/identifier string
        context:   Optional dict of surrounding context (e.g. TLS version, cert type)

    Returns:
        dict with keys: quantum_vulnerable, severity, reason, replacement,
                        harvest_risk, timeline, sama_controls, nca_controls
    """
    context_str = json.dumps(context, indent=2) if context else "No additional context."

    prompt = f"""You are a post-quantum cryptography expert advising GCC financial institutions.

Classify this cryptographic algorithm for quantum vulnerability:

Algorithm: {algorithm}
Context: {context_str}

Respond ONLY with a valid JSON object. No explanation, no markdown, no preamble.

Required JSON structure:
{{
  "quantum_vulnerable": true or false,
  "severity": "CRITICAL" or "HIGH" or "MEDIUM" or "LOW" or "INFO",
  "reason": "one sentence explanation",
  "replacement": "recommended post-quantum replacement or null if already safe",
  "harvest_risk": "CRITICAL" or "HIGH" or "MEDIUM" or "LOW" or "NONE",
  "timeline": "estimated risk timeline e.g. 2028-2031 or N/A",
  "sama_controls": ["list of SAMA control IDs e.g. 4.3.1"],
  "nca_controls": ["list of NCA ECC control IDs e.g. 2-4-1"]
}}

Severity guide:
- CRITICAL: quantum-vulnerable asymmetric crypto (RSA, ECC, DH variants)
- HIGH: quantum-weakened symmetric crypto (AES-128) or classically weak
- MEDIUM: deprecated protocol versions
- LOW: suboptimal but not dangerous
- INFO: quantum-safe, no action needed

SAMA controls to reference: 2.1, 2.3, 4.3.1, 4.3.2, 4.3.3, 4.3.5, 5.1
NCA ECC controls to reference: 2-3-1, 2-3-2, 2-4-1, 2-4-2, 2-4-3"""

    logger.info(f"AI classify request: {algorithm}")

    try:
        client = get_client()
        response = client.chat.completions.create(
            model=config.GROQ_MODEL,
            extra_body=config.GROQ_EXTRA_BODY or None,
            max_tokens=config.GROQ_MAX_TOKENS,
            temperature=0.1,  # Low temp = consistent structured output
            messages=[
                {
                    "role": "system",
                    "content": "You are a post-quantum cryptography expert. "
                               "Always respond with valid JSON only. No markdown."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ]
        )

        raw = response.choices[0].message.content.strip()

        # Strip markdown fences if model adds them despite instructions
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        raw = raw.strip()

        result = json.loads(raw)
        logger.info(f"AI classified {algorithm} as {result.get('severity')} — "
                    f"quantum_vulnerable={result.get('quantum_vulnerable')}")
        return result

    except json.JSONDecodeError as e:
        logger.error(f"AI returned unparseable JSON for {algorithm}: {e}")
        return _fallback_classification(algorithm)
    except Exception as e:
        logger.error(f"AI classification failed for {algorithm}: {e}")
        return _fallback_classification(algorithm)


def generate_risk_narrative(findings: list[dict], target: str) -> str:
    """
    Generates the executive summary narrative for a PDF report.
    Takes classified findings and returns 2-3 paragraphs of plain-English
    risk explanation suitable for a bank CISO or board presentation.

    Args:
        findings: List of classified finding dicts
        target:   Domain that was scanned

    Returns:
        String narrative for the executive summary section of the PDF
    """
    critical = [f for f in findings if f.get("severity") == "CRITICAL"]
    high     = [f for f in findings if f.get("severity") == "HIGH"]

    prompt = f"""You are writing a cybersecurity risk executive summary for a Saudi Arabian 
financial institution's board of directors.

Target audited: {target}
Critical findings: {len(critical)}
High findings: {len(high)}
Total findings: {len(findings)}

Critical finding algorithms: {[f.get('algorithm', 'Unknown') for f in critical[:5]]}

Write 2-3 short paragraphs (plain English, no jargon) explaining:
1. What quantum-vulnerable encryption means for this institution today
2. The specific risk from the harvest-now-decrypt-later threat
3. The urgency of migration given SAMA regulatory expectations

Tone: professional, urgent but not alarmist. Suitable for a CISO presenting to their board.
Length: 150-200 words maximum.
Do not use bullet points. Plain paragraphs only."""

    logger.info(f"Generating risk narrative for {target}")

    try:
        client = get_client()
        response = client.chat.completions.create(
            model=config.GROQ_MODEL,
            extra_body=config.GROQ_EXTRA_BODY or None,
            max_tokens=900,  # headroom: reasoning tokens count against the limit
            temperature=0.4,
            messages=[{"role": "user", "content": prompt}]
        )
        return _to_pdf_safe(response.choices[0].message.content.strip())
    except Exception as e:
        logger.error(f"Risk narrative generation failed: {e}")
        return (
            f"This audit identified {len(critical)} critical and {len(high)} high-severity "
            f"cryptographic vulnerabilities on {target}. Immediate review and migration "
            f"planning is recommended to maintain SAMA compliance."
        )


def _fallback_classification(algorithm: str) -> dict:
    """
    Returns a safe fallback classification when AI call fails.
    Marks as UNKNOWN severity so it gets manual review rather than being dropped.
    """
    return {
        "quantum_vulnerable": True,   # Default to vulnerable = conservative/safe
        "severity": "HIGH",
        "reason": f"Algorithm '{algorithm}' could not be automatically classified. Manual review required.",
        "replacement": "Consult post-quantum cryptography specialist",
        "harvest_risk": "UNKNOWN",
        "timeline": "Unknown",
        "sama_controls": ["4.3.1"],
        "nca_controls": ["2-4-1"],
    }


_PDF_SAFE = str.maketrans({
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-",
    "‘": "'", "’": "'", "“": '"', "”": '"',
    " ": " ", " ": " ", " ": " ", "…": "...",
})


def _to_pdf_safe(text: str) -> str:
    """Replace typographic Unicode (non-breaking hyphens, curly quotes) that
    ReportLab's built-in fonts render as black boxes.

    Args:
        text: Model output.

    Returns:
        The same text using plain ASCII punctuation.
    """
    return text.translate(_PDF_SAFE)
