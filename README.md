# Quantum Vault

**Your encryption has an expiry date.** Quantum Vault scans any domain and shows which parts of its encryption a quantum computer will break, what replaces them, and the order to do the work in.

**Try it:** [qv.deltasense.net](https://qv.deltasense.net). Free, no sign-up, English and Arabic.

![Quantum Vault](marketing/linkedin-lock-en-1200x1500.png)

## Why

Encrypted traffic can be recorded today and decrypted once a large enough quantum computer exists ("harvest now, decrypt later"). NIST published the post-quantum standards in 2024 (FIPS 203, 204, 205), plans to deprecate RSA and elliptic-curve keys from 2030 (IR 8547), and in December 2026 the NSA urged an immediate move. Most organisations still don't know where they stand. This is a simple first look.

## What it does

1. Opens a TLS connection to the domain and reads the handshake and certificate chain (sslyze).
2. Classifies every algorithm: **breaks** (Shor: RSA, ECDH, ECDSA, X25519…), **weakened** (Grover: AES-128), **outdated** (TLS 1.0/1.1) or **quantum-safe**.
3. Names the replacement for each (ML-KEM-768, ML-DSA-65, AES-256).
4. Maps findings to security controls. Saudi frameworks are built in: SAMA Cybersecurity Framework and NCA Essential Cybersecurity Controls.
5. Builds a phased migration plan along its critical path, tailored when it recognises a core banking platform (Temenos T24, Oracle FLEXCUBE, Azentio iMAL).
6. Produces a PDF report with a QR code that anyone can use to verify the report is genuine.

### What it cannot see

Only what a domain shows the public internet. Not internal systems, databases, HSMs, service-to-service traffic, code or data at rest. Plans are indicative and need expert review. It is not a regulatory sign-off.

## How it is built

| Part | Stack |
|------|-------|
| Scanner and API | Python 3.11, FastAPI, sslyze, cryptography, ReportLab (`api.py`, `scanner/`, `analyzer/`, `mapper/`, `playbooks/`, `reporter/`) |
| AI narrative | Groq (`ai_client.py`), only for algorithms the local table doesn't know and for the report summary |
| Data | Firebase Auth (guest sessions included) and Firestore; PDFs in Google Cloud Storage with signed links |
| Web | Next.js, Tailwind, three.js (`dashboard/`) |
| Hosting | Google Cloud Run (API), Vercel (web) |

Public scans are protected by `utils/scan_guard.py`: public hostnames only (no IPs or private ranges), port 443 only, per-user and per-IP daily limits, and a cap on concurrent scans.

## Run it locally

```bash
# CLI: scan a domain and write a PDF
pip install -r requirements.txt
python audit.py --target example.com --report

# API
pip install -r requirements-api.txt
cp .env.example .env          # add your own keys; DEV_MODE=true skips Firebase locally
uvicorn api:app --reload

# Web
cd dashboard
npm install
cp .env.local.example .env.local   # Firebase web config + NEXT_PUBLIC_API_URL
npm run dev
```

Tests: `python -m pytest tests` and `python -m playbooks.test_playbook`.

Deployment notes are in [docs/deployment.md](docs/deployment.md).

## Credits

- Vault door model in the landing-page hero: ["Bank Vault Door"](https://sketchfab.com/3d-models/bank-vault-door-66ed0c4af0284ed09363a4c35ee7ba3d) by CommonSpence, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Baked to a point cloud by `marketing/assets/vault/sample_points.py`.
- Typefaces: Familjen Grotesk, IBM Plex Sans Arabic and Martian Mono (SIL Open Font License).

## About

Built by Khalid Majd, founder of [DeltaSense](https://deltasense.net), as an entrepreneur rather than a cryptographer, to test the idea in public. If you build in post-quantum security and want to collaborate, or are looking for a co-founder, [say hello on LinkedIn](https://www.linkedin.com/in/khalid-majd/).

Issues and pull requests are welcome.

## License

[Apache License 2.0](LICENSE). The vault model keeps its own CC BY 4.0 licence.
