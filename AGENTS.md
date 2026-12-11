# Project rules

- Stack: Python 3.10+, FastAPI, Uvicorn, Pydantic, slowapi, pytest, httpx. Detection is rule-based except for the bundled browser-only URL classifier requested by the user. No database, user login, or external reputation APIs.
- Keep backend rules and keyword weights as constants in `backend/rules.py`.
- Never fetch or open submitted URLs. The URL classifier uses the URL string locally in the browser; it does not transmit submitted URLs. HTTPS must never lower a score; missing HTTPS adds only +5.
- Never store submissions or log request bodies. Do not add custom logging of user input.
- Do not change the frontend visual design. Edit `frontend/index.html` only for the requested API integration.
- Keep code simple, commented, and beginner-friendly.
- Checker response shape: `{"score": int 0-100, "label": "Safe"|"Suspicious"|"Malicious", "reasons": [str], "action": str}`. Labels: 0-29 Safe, 30-59 Suspicious, 60-100 Malicious.
