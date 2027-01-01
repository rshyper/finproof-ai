# FinProof AI

**Privacy-Preserving Financial Verification with Explainable Income Reconciliation**

Pure-Python full-stack project built with **FastAPI**, **Streamlit** (zero HTML, CSS, or JavaScript), **Supabase** (PostgreSQL + Private Storage), **PyMuPDF + PaddleOCR**, **Pandas + NumPy**, **Scikit-learn + Gemini API**, and **JWT / AES-256-GCM / SHA-256 / Ed25519**.

---

## Architecture Overview

- **Three Strict Roles (JWT RBAC):**
  - `owner` (Document Owner): Uploads AES-256-GCM encrypted statements/slips/invoices, runs multi-source reconciliation, previews & toggles selective disclosure, approves & digitally signs redacted reports, revokes access anytime.
  - `verifier` (Landlord / Lender): Creates income verification requests, views owner-approved redacted reports, downloads signed PDFs, and runs Ed25519 signature / tamper detection checks.
  - `admin` (Administrator): Monitors system counts and verifies the append-only SHA-256 hash-chained audit log. **Strictly blocked (HTTP 403) from reading raw financial documents, decrypted files, or transaction rows.**
- **Reconciliation Engine (`backend/services/reconciler.py`):**
  - Removes exact/overlapping duplicate entries.
  - Pairs opposite debit/credit entries within 48 hours across accounts to exclude internal self-transfers (preventing double-counting).
  - Matches freelance invoices & salary slips to bank credits (corroborating without double-counting).
  - Calculates monthly averages, source breakdown, consistency score, and transaction-level lineage.
- **Cryptography (`backend/security.py` & `backend/services/signing.py`):**
  - Passwords hashed with `bcrypt`.
  - Uploaded files & generated report PDFs encrypted at rest with **AES-256-GCM** (random 96-bit nonce + AAD bound to owner ID and document ID).
  - Canonical JSON report payload hashed with **SHA-256** and signed with **Ed25519**.
  - Append-only **SHA-256 hash-chained audit log** serialized via PostgreSQL advisory lock RPC (`supabase/schema.sql`).

---

## 1. Local Setup (Windows PowerShell)

```powershell
cd D:\FinProof-AI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt -r requirements-frontend.txt
```

### Optional: Enable Full PaddleOCR for Scanned PDFs / Images
PaddlePaddle + PaddleOCR support Python 3.10–3.13 on Windows:

```powershell
pip install paddlepaddle -i https://www.paddlepaddle.org.cn/packages/stable/cpu/
pip install -r requirements-ocr.txt
```

---

## 2. Configure Supabase & Environment Variables

1. Create a new project in [Supabase](https://supabase.com/).
2. Open **SQL Editor**, paste the full contents of `supabase/schema.sql`, and click **Run**.
   - Creates all 7 tables, RLS policies, append-only audit log triggers, serialized `append_audit_log` RPC, and private storage bucket `finproof-documents`.
3. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
4. Generate fresh security keys and paste them into `.env`:
   ```powershell
   python scripts/generate_keys.py
   ```
5. Fill in `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, and optionally `GEMINI_API_KEY` (from Google AI Studio) in `.env`.

---

## 3. Generate Demo PDFs (₹65,000/month Rental Scenario)

```powershell
python scripts/generate_demo_data.py
```

This creates 4 realistic synthetic PDFs inside `demo_data/`:
- `hdfc_primary_6m.pdf` — ₹30k salary + ₹25k freelance + ₹10k business/mo, ₹20k outgoing self-transfer, overlapping duplicate, and personal spending debits (`Swiggy`, `Amazon`, `Netflix`) to redact.
- `icici_secondary_6m.pdf` — ₹20k incoming self-transfer within 24h (automatically paired & excluded).
- `salary_slip_dec2026.pdf` — Corroborates salary credit without double-counting.
- `freelance_invoices_6m.pdf` — 6 invoices (`INV-2026-01..06`) corroborating freelance credits without double-counting.

---

## 4. Provision an Admin Account (No Public Admin Signup)

Admin accounts are blocked from public self-registration. Provision one securely via CLI:

```powershell
.\.venv\Scripts\Activate.ps1
python scripts/create_admin.py
```

Then sign in using the dedicated **Admin Login** tab in Streamlit (`POST /api/auth/admin-login`).

---

## 5. Run Locally (Two PowerShell Terminals)

**Terminal 1 — FastAPI Backend:**
```powershell
.\.venv\Scripts\Activate.ps1
uvicorn backend.main:app --reload --port 8000
```
API docs: http://127.0.0.1:8000/docs

**Terminal 2 — Pure-Python Streamlit Frontend:**
```powershell
.\.venv\Scripts\Activate.ps1
streamlit run frontend/app.py
```
App UI: http://localhost:8501

---

## 5. Run Automated Tests

```powershell
pytest
```

Covers bcrypt/JWT, AES-256-GCM encryption & tamper failure, Ed25519 signature & tamper failure, SHA-256 hash-chain verification, exact ₹65,000/month reconciliation math, PyMuPDF permanent redaction zero-leak verification, Scikit-learn anomaly detection, and the full end-to-end 3-role API workflow.

---

## 6. Live Deployment

### Backend — Render
1. Push this repo to GitHub (confirm `.env` is ignored).
2. On [Render](https://render.com/), create a **Blueprint** or **Web Service** using `render.yaml`.
3. Set secret environment variables (`SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `JWT_SECRET`, `AES_MASTER_KEY`, `ED25519_PRIVATE_KEY`, `ED25519_PUBLIC_KEY`, `GEMINI_API_KEY`, `CORS_ORIGINS`).
4. Note that `ENABLE_PADDLE_OCR=false` is set on Render's free 512 MB tier so digital PDFs run reliably without OOM.

### Frontend — Streamlit Community Cloud
1. On [Streamlit Community Cloud](https://share.streamlit.io/), deploy this repo with:
   - **Main file path:** `frontend/app.py`
   - **Requirements:** `requirements-frontend.txt` (or root `requirements.txt`)
2. Add **Secrets**:
   ```toml
   API_BASE_URL = "https://your-render-service.onrender.com"
   ```
3. Update `CORS_ORIGINS` on Render to include your Streamlit Cloud URL.

---

## Out of Scope (Future Scope Only)
Per project constraints, W3C Verifiable Credentials, Zero-Knowledge Proofs, spaCy, ClamAV, and self-hosted MinIO are intentionally excluded.
