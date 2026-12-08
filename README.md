# TrustLens AI 🛡️

> **Think Before You Click.**

An AI-powered scam and phishing analysis platform. Paste a suspicious message, upload a screenshot, or submit a URL — TrustLens explains *why* it looks suspicious before you act on it.

---
### 🎥 Video Demo

[▶ Watch the demo](https://youtu.be/Q42ZLCTpc2k)

## ⚡ Quick Start

### Prerequisites

Make sure you have these installed:

| Tool | Version | Check with |
|---|---|---|
| Node.js | 18+ | `node --version` |
| Python | 3.11+ | `python3 --version` |
| npm | 9+ | `npm --version` |

---

## 🔑 Required API Keys (read this first)

TrustLens needs at least **one LLM key** to run the AI analysis. Everything else is optional.

### Step 1 — Copy the environment templates

```bash
# Backend secrets
cp backend/.env.example backend/.env

# Frontend config
cp frontend/.env.example frontend/.env
```

### Step 2 — Fill in your keys

Open **`backend/.env`** in any text editor and add your keys:

```env
# REQUIRED — pick one LLM provider:

# Option A: Groq (recommended — free tier, fast)
LLM_PROVIDER=groq
LLM_API_KEY=gsk_xxxxxxxxxxxxxxxxxxxx
LLM_MODEL=llama3-8b-8192

# Option B: IBM watsonx.ai
# LLM_PROVIDER=watsonx
# LLM_API_KEY=your_ibm_cloud_api_key
# WATSONX_PROJECT_ID=your_project_id
# LLM_MODEL=ibm/granite-3-8b-instruct

# Option C: OpenAI
# LLM_PROVIDER=openai
# LLM_API_KEY=sk-xxxxxxxxxxxxxxxxxxxx
# LLM_MODEL=gpt-4o-mini

# OPTIONAL — URL threat intelligence (analysis works without these):
GOOGLE_SAFE_BROWSING_API_KEY=AIzaxxxxxxxxxxxxxxxx
VIRUSTOTAL_API_KEY=xxxxxxxxxxxxxxxxxxxxxxxx
```

> ⚠️ **Never share or commit your `.env` file.** It is listed in `.gitignore` and will not be uploaded to GitHub.

### Where to get each key

| Key | Service | Sign-up link | Free? |
|---|---|---|---|
| `LLM_API_KEY` | **Groq** (recommended) | https://console.groq.com/keys | ✅ Free tier |
| `LLM_API_KEY` | **IBM watsonx.ai** | https://cloud.ibm.com/iam/apikeys | ✅ Lite plan |
| `WATSONX_PROJECT_ID` | IBM watsonx.ai | https://dataplatform.cloud.ibm.com → your project → Manage | ✅ |
| `LLM_API_KEY` | OpenAI | https://platform.openai.com/api-keys | ❌ Paid |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing | https://developers.google.com/safe-browsing/v4/get-started | ✅ Free |
| `VIRUSTOTAL_API_KEY` | VirusTotal | https://www.virustotal.com/gui/my-apikey | ✅ Free |

---

## 🚀 Running Locally

### Backend (FastAPI)

```bash
cd backend

# 1. Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Add your API keys (see above)
cp .env.example .env
# edit .env and fill in LLM_API_KEY

# 4. Start the server
uvicorn app.main:app --reload --port 8000
```

The API will be available at: http://localhost:8000
Interactive API docs: http://localhost:8000/docs

### Frontend (React + Vite)

```bash
cd frontend

# 1. Install dependencies
npm install

# 2. Start the dev server
npm run dev
```

Open: http://localhost:5173

> Both backend and frontend must be running at the same time for the app to work.

---

## 🧪 Running Tests

```bash
cd backend
source .venv/bin/activate
pytest tests/ -v
```

Tests do **not** require any API keys — they use mocked responses.

---

## 📁 Project Structure

```
trustlens/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI app, CORS
│   │   ├── core/
│   │   │   └── config.py    # All settings read from .env
│   │   └── api/
│   │       └── health.py    # GET /api/health
│   ├── tests/
│   ├── .env.example         # ← copy this to .env and fill in keys
│   └── requirements.txt
└── frontend/
    ├── src/
    │   └── components/      # React UI components
    ├── .env.example         # ← copy this to .env
    └── index.html
```

---

## 🔒 Security Notes

- `.env` files are blocked by `.gitignore` and will never be committed.
- The app never automatically opens or fetches suspicious URLs.
- All user-submitted content is treated as untrusted data.
- API keys are only read server-side and never sent to the browser.

---

## ⚠️ Disclaimer

TrustLens AI is a decision-support tool. It does **not** guarantee that any message is safe or malicious. Always verify suspicious communications through official channels.

---

## 🛠️ Built with IBM Bob

This project was developed using [IBM Bob](https://www.ibm.com/bob) as the primary AI development assistant for the IBM AI Builders Challenge.
