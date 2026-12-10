# CyberSafe

CyberSafe is a cybersecurity awareness platform for India. It teaches people to recognize phishing, digital arrest scams, and risky mobile app behavior, and gives reporting guidance. All checks use transparent rules; they are guidance, not a guarantee.

## Features

- Topic guides, a 10-question quiz, and India cybercrime reporting steps.
- Rule-based URL, message, and app permission checkers. Submitted URLs are parsed as text and are never fetched.
- Anonymous in-memory statistics that reset when the server restarts.
- Optional API-key-protected content editing endpoints.

## Setup and run

Use Python 3.10 or newer. From the project root, create an environment and install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
```

Start the backend in one terminal:

```powershell
cd backend
uvicorn main:app --reload
```

The API docs are at `http://127.0.0.1:8000/docs`. Start the frontend in another terminal from the project root:

```powershell
cd frontend
python -m http.server 5173
```

Open `http://localhost:5173`. To use a different API address, define `window.API_URL` before the page script. If the backend is unavailable, the page falls back to its built-in topic and quiz data.

Copy `backend/.env.example` to `backend/.env` and set `ALLOWED_ORIGINS` to a comma-separated list of trusted frontend origins. `ADMIN_API_KEY` enables the optional content write endpoints.

## Folder structure

```text
frontend/index.html
backend/main.py, rules.py, content_store.py, evaluate.py, requirements.txt, .env.example
backend/tests/
content/topics.json, quiz.json, report.json
```

## API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Health check |
| GET | `/api/topics`, `/api/quiz`, `/api/report` | Learning content |
| POST | `/api/check/url`, `/api/check/message`, `/api/check/app` | Rule-based assessments |
| POST | `/api/quiz/submit` | Score quiz answers |
| GET | `/api/stats` | In-memory anonymous counters since server start |
| POST/PUT/DELETE | `/api/admin/quiz` and `/api/admin/quiz/{index}` | Optional quiz editing |
| PUT | `/api/admin/topics/{key}` | Optional topic editing |

## Evaluation and tests

Run the development evaluation from the project root with `.venv/Scripts/python backend/evaluate.py dev`. The holdout set is intended for one final run; avoid tuning against it. Run API tests with `.venv/Scripts/python -m pytest backend/tests/test_api.py`.

## Privacy and limits

The API does not save submitted content, request bodies are not logged by application code, and stats contain only aggregate counters. A hosting provider may keep standard server logs. Rule checks can miss scams or flag ordinary content. No real URL reputation lookup, APK inspection, user account, or durable analytics is provided.

## Future scope

Possible future work includes machine learning, PostgreSQL, admin login, APK file analysis, Safe Browsing or VirusTotal, Hindi and Kannada support, OCR, and a digital arrest simulator.
