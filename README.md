# CyberSafe

CyberSafe is a cybersecurity awareness platform for India. It teaches people to recognize phishing, digital arrest scams, and risky mobile app behavior, and gives reporting guidance. All checks use transparent rules; they are guidance, not a guarantee.

## Features

- Topic guides, a 10-question quiz, and India cybercrime reporting steps.
- The browser URL checker uses a bundled local TF-IDF/logistic-regression classifier plus URL-shape rules. The backend `/api/check/url`, message checker, and app checker use the Python rules. Submitted URLs are never opened or sent to a third party.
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

Copy `backend/.env.example` to `backend/.env` and set `ALLOWED_ORIGINS` to a comma-separated list of trusted frontend origins. Generate `ADMIN_PASSWORD_HASH` locally with `.venv/Scripts/python backend/hash_admin_password.py`; the script asks for the password privately and prints only the Argon2 hash. Add the hash to `backend/.env` and never commit that file. Set `COOKIE_SECURE=true` only when serving both applications through HTTPS. The admin session cookie expires after 30 minutes.

## Student Firebase accounts

Enable **Email/Password** in Firebase Console under **Authentication > Sign-in method**.

Install the provisioning dependency and create or update the student accounts:

```powershell
pip install -r backend/requirements.txt
python backend/provision_students.py "D:\students.csv" "D:\community porject\cybersafe-ncet-firebase-adminsdk-fbsvc-31752cd39d.json"
```

The CSV is mapped as:

- `USN` becomes `<USN>@cybersafe-ncet.firebaseapp.com`
- `name` becomes the Firebase display name
- `password` becomes the Firebase account password

Keep the CSV and service-account JSON outside the Git repository. The provisioning script does not copy or print passwords or private keys. After provisioning, secure or delete the CSV and keep the service-account key off disk when possible.

## Folder structure

```text
frontend/index.html, assets/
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

The API does not save submitted content, request bodies are not logged by application code, and stats contain only aggregate counters. A hosting provider may keep standard server logs. The local URL model was trained on synthetic examples and can miss scams or flag ordinary content; its reported benchmark is self-reported and is not a real-world guarantee. No live URL reputation lookup, APK inspection, user account, or durable analytics is provided. The local model requires no API key or internet connection after the project files are downloaded.

## Future scope

Possible future work includes additional ML models, PostgreSQL, admin login, APK file analysis, Safe Browsing or VirusTotal, Hindi and Kannada support, OCR, and a digital arrest simulator.
