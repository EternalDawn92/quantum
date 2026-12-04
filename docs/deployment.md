# Quantum Vault GCC — Deployment Guide

## Google Cloud Run — Backend Deploy

### Prerequisites

- Google account
- Google Cloud project created at console.cloud.google.com
- Billing enabled (required for Cloud Run — free tier covers typical usage)
- gcloud CLI installed: https://cloud.google.com/sdk/docs/install

### Steps

**1. Login and set project:**
```bash
gcloud auth login
gcloud config set project YOUR_PROJECT_ID
```

**2. Enable required APIs:**
```bash
gcloud services enable run.googleapis.com
gcloud services enable cloudbuild.googleapis.com
gcloud services enable containerregistry.googleapis.com
```

**3. Build and push container:**
```bash
gcloud builds submit --tag gcr.io/YOUR_PROJECT_ID/quantum-vault-api
```

**4. Deploy to Cloud Run:**
```bash
gcloud run deploy quantum-vault-api \
  --image gcr.io/YOUR_PROJECT_ID/quantum-vault-api \
  --platform managed \
  --region me-central1 \
  --allow-unauthenticated \
  --timeout 120 \
  --memory 1Gi \
  --set-env-vars "GROQ_API_KEY=xxx" \
  --set-env-vars "FIREBASE_CREDENTIALS_JSON=xxx" \
  --set-env-vars "OSS_ACCESS_KEY_ID=xxx" \
  --set-env-vars "OSS_ACCESS_SECRET_KEY=xxx" \
  --set-env-vars "OSS_BUCKET=quantumsa" \
  --set-env-vars "OSS_ENDPOINT=oss-me-central-1.aliyuncs.com" \
  --set-env-vars "OSS_REGION=me-central-1" \
  --set-env-vars "DEV_MODE=false" \
  --set-env-vars "ALLOWED_ORIGINS=https://your-vercel-url.vercel.app"
```

> **Note:** `FIREBASE_CREDENTIALS_JSON` value = contents of firebase-credentials.json as a single line.
> Get it with: `cat firebase-credentials.json | tr -d '\n'`

**5. Copy the Cloud Run URL from output:**
```
https://quantum-vault-api-xxxx-xx.a.run.app
```
This is your `NEXT_PUBLIC_API_URL` for Vercel.

**6. Test it:**
```bash
curl https://quantum-vault-api-xxxx-xx.a.run.app/health
```

---

## Vercel — Frontend Deploy

1. Go to vercel.com → New Project
2. Import your GitHub repository
3. Set **Root Directory** to: `dashboard`
4. **Framework Preset:** Next.js (auto-detected)
5. Add **Environment Variables**:
   - `NEXT_PUBLIC_FIREBASE_API_KEY`
   - `NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN`
   - `NEXT_PUBLIC_FIREBASE_PROJECT_ID`
   - `NEXT_PUBLIC_FIREBASE_APP_ID`
   - `NEXT_PUBLIC_API_URL` → your Cloud Run URL
6. Click **Deploy**
7. Copy your Vercel URL: `https://your-app.vercel.app`

---

## Post-Deploy Steps

**1. Firestore scan_hash index (Sprint 14):**
The `GET /verify/{hash}` endpoint queries by `scan_hash`. This is a single-field
query — Firestore's automatic single-field indexes cover it automatically.
No manual composite index required. Just ensure `scan_hash` is stored on save
(handled in `db/scans.py` `save_scan()`).

**2. Firebase authorized domains:**
Firebase Console → Authentication → Settings → Authorized domains
Add your Vercel URL (without `https://`)

**2. Update Cloud Run ALLOWED_ORIGINS:**
```bash
gcloud run services update quantum-vault-api \
  --set-env-vars "ALLOWED_ORIGINS=https://your-app.vercel.app"
```

**3. Smoke test production:**
- Open Vercel URL
- Login with your Firebase account
- Run a scan on `example.com`
- Verify findings appear
- Verify PDF generates and OSS URL is returned

---

## Free Tier Limits (Cloud Run)

| Resource | Free per month |
|----------|---------------|
| Requests | 2 million |
| Compute | 360,000 GB-seconds |
| CPU | 180,000 vCPU-seconds |

At current scale: **$0/month**. No spin-down — container stays warm.

---

## Local Docker Test

Build the image:
```bash
docker build -t quantum-vault-api .
```

Run it locally:
```bash
docker run -p 8080:8080 \
  -e PORT=8080 \
  -e GROQ_API_KEY=your_key \
  -e FIREBASE_CREDENTIALS_JSON="$(cat firebase-credentials.json)" \
  -e OSS_ACCESS_KEY_ID=your_key \
  -e OSS_ACCESS_SECRET_KEY=your_secret \
  -e OSS_BUCKET=quantumsa \
  -e OSS_ENDPOINT=oss-me-central-1.aliyuncs.com \
  -e OSS_REGION=me-central-1 \
  -e DEV_MODE=true \
  -e ALLOWED_ORIGINS=http://localhost:3000 \
  quantum-vault-api
```

Test:
```bash
curl http://localhost:8080/health
# → {"status":"ok","version":"1.0.0"}

curl -X POST http://localhost:8080/scan \
  -H "Authorization: Bearer dev-token" \
  -H "Content-Type: application/json" \
  -d '{"target":"example.com","generate_report":false}'
# → findings JSON
```
