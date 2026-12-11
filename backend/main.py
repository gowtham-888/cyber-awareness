"""CyberSafe API. Request bodies are not persisted or logged."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json, os, re, secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from typing import Optional
from fastapi import FastAPI, Request, HTTPException, Depends, Cookie
from fastapi.responses import JSONResponse, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from dotenv import load_dotenv
from backend.rules import analyze_url, analyze_message, analyze_app
from backend.content_store import load_content, save_content

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
load_dotenv(Path(__file__).resolve().parent / ".env")
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="CyberSafe API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
origins = [x.strip() for x in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if x.strip() and x.strip() != "*"]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type", "X-CSRF-Token"])

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail":"Invalid request"})

def read_json(name): return load_content(name)
TOPICS, QUIZ, REPORT = read_json("topics.json"), read_json("quiz.json"), read_json("report.json")
started = datetime.now(timezone.utc).isoformat()
stats = {"checks_by_type": {k: 0 for k in ("url", "message", "app")}, "labels_by_type": {k: {l: 0 for l in ("Safe", "Suspicious", "Malicious")} for k in ("url", "message", "app")}, "quizzes_completed": 0, "quiz_score_total": 0}

class TextCheck(BaseModel): text: str = Field(min_length=1, max_length=2000)
class AppCheck(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    package: Optional[str] = Field(default="", max_length=200)
    permissions: list[str] = Field(default_factory=list, max_length=50)
    source: str = Field(default="unknown", max_length=30)
class QuizSubmit(BaseModel): answers: list[Optional[int]] = Field(max_length=100)
class QuizQuestion(BaseModel):
    q: str; a: list[str] = Field(min_length=4, max_length=4); correct: int = Field(ge=0, le=3); why: str
class Topic(BaseModel):
    label: str; icon: str; color: str; title: str; lead: str; what: str
    signs: list[str]; example: str; protect: list[str]
class AdminLogin(BaseModel):
    password: str = Field(min_length=1, max_length=200)

def count_check(kind, value):
    stats["checks_by_type"][kind] += 1
    stats["labels_by_type"][kind][value["label"]] += 1
    return value

@app.get("/api/health")
@limiter.limit("60/minute")
def health(request: Request): return {"status": "ok"}

@app.post("/api/check/url")
@limiter.limit("30/minute")
def check_url(body: TextCheck, request: Request): return count_check("url", analyze_url(body.text))

@app.post("/api/check/message")
@limiter.limit("30/minute")
def check_message(body: TextCheck, request: Request): return count_check("message", analyze_message(body.text))

@app.post("/api/check/app")
@limiter.limit("30/minute")
def check_app(body: AppCheck, request: Request): return count_check("app", analyze_app(body.name, body.package or "", body.permissions, body.source))

@app.get("/api/topics")
@limiter.limit("60/minute")
def topics(request: Request): return read_json("topics.json")

@app.get("/api/quiz")
@limiter.limit("60/minute")
def quiz(request: Request): return read_json("quiz.json")

@app.get("/api/report")
@limiter.limit("60/minute")
def report(request: Request): return REPORT

@app.post("/api/quiz/submit")
@limiter.limit("60/minute")
def submit_quiz(body: QuizSubmit, request: Request):
    current_quiz = read_json("quiz.json")
    if len(body.answers) != len(current_quiz): raise HTTPException(422, "Invalid quiz answers")
    review = []; score = 0
    for answer, question in zip(body.answers, current_quiz):
        correct = answer == question["correct"]
        score += int(correct); review.append({"correct": correct, "why": question["why"]})
    stats["quizzes_completed"] += 1; stats["quiz_score_total"] += score
    return {"score": score, "total": len(current_quiz), "review": review}

@app.get("/api/stats")
@limiter.limit("60/minute")
def get_stats(request: Request):
    completed = stats["quizzes_completed"]
    return {"checks_by_type": stats["checks_by_type"], "labels_by_type": stats["labels_by_type"], "quizzes_completed": completed,
            "average_quiz_score": round(stats["quiz_score_total"] / completed, 2) if completed else 0,
            "since_server_start": started}

SESSION_COOKIE = "cybersafe_admin_session"
CSRF_COOKIE = "cybersafe_admin_csrf"
SESSION_SECONDS = 30 * 60
admin_sessions = {}
failed_attempts = {}


def client_ip(request: Request):
    forwarded = request.headers.get("x-forwarded-for")
    return forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")


def require_admin(request: Request):
    token = request.cookies.get(SESSION_COOKIE, "")
    session = admin_sessions.get(token)
    now = datetime.now(timezone.utc)
    if not token or not session or session["expires"] <= now:
        if token:
            admin_sessions.pop(token, None)
        raise HTTPException(401, "Login required")
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        header_token = request.headers.get("x-csrf-token", "")
        cookie_token = request.cookies.get(CSRF_COOKIE, "")
        if not header_token or not cookie_token or not secrets.compare_digest(header_token, session["csrf"]) or not secrets.compare_digest(cookie_token, session["csrf"]):
            raise HTTPException(403, "Invalid CSRF token")
    return session


@app.post("/api/admin/login")
@limiter.limit("10/minute")
def admin_login(body: AdminLogin, request: Request, response: Response):
    ip = client_ip(request)
    now = datetime.now(timezone.utc)
    attempt = failed_attempts.get(ip)
    if attempt and attempt["locked_until"] > now:
        raise HTTPException(429, "Too many attempts")

    password_hash = os.getenv("ADMIN_PASSWORD_HASH", "").strip()
    if not password_hash:
        raise HTTPException(503, "Admin login disabled")
    try:
        valid = PasswordHasher().verify(password_hash, body.password)
    except VerifyMismatchError:
        valid = False
    except Exception:
        valid = False

    if not valid:
        count = (attempt["count"] + 1 if attempt else 1)
        failed_attempts[ip] = {
            "count": count,
            "locked_until": now + timedelta(minutes=15) if count >= 5 else now,
        }
        raise HTTPException(401, "Incorrect password")

    failed_attempts.pop(ip, None)
    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    admin_sessions[session_token] = {"expires": now + timedelta(seconds=SESSION_SECONDS), "csrf": csrf_token}
    secure_cookie = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(SESSION_COOKIE, session_token, max_age=SESSION_SECONDS, expires=SESSION_SECONDS, httponly=True, secure=secure_cookie, samesite="strict", path="/")
    response.set_cookie(CSRF_COOKIE, csrf_token, max_age=SESSION_SECONDS, expires=SESSION_SECONDS, httponly=False, secure=secure_cookie, samesite="strict", path="/")
    return {"ok": True, "csrfToken": csrf_token}


@app.post("/api/admin/logout")
@limiter.limit("30/minute")
def admin_logout(request: Request, response: Response):
    require_admin(request)
    token = request.cookies.get(SESSION_COOKIE, "")
    admin_sessions.pop(token, None)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return {"ok": True}


@app.get("/api/admin/session")
@limiter.limit("60/minute")
def admin_session(request: Request):
    require_admin(request)
    return {"authenticated": True}


@app.get("/api/admin/overview")
@limiter.limit("60/minute")
def admin_overview(request: Request):
    require_admin(request)
    return {"quizQuestions": len(read_json("quiz.json")), "awarenessArticles": len(read_json("topics.json"))}

def write_json(name, data): save_content(name, data)

def validate_example_tags(example):
    return re.sub(r"</?(?:strong|br)\s*/?>", "", example, flags=re.I).find("<") < 0 and re.search(r"<(?!/?(?:strong|br)\b)", example, re.I) is None

@app.post("/api/admin/quiz")
@limiter.limit("60/minute")
def add_question(body: QuizQuestion, request: Request):
    require_admin(request)
    data = read_json("quiz.json")
    data.append(body.model_dump())
    write_json("quiz.json", data)
    global QUIZ
    QUIZ = data
    return {"ok": True}

@app.put("/api/admin/quiz/{index}")
@limiter.limit("60/minute")
def update_question(index: int, body: QuizQuestion, request: Request):
    require_admin(request)
    data = read_json("quiz.json")
    if index < 0 or index >= len(data): raise HTTPException(404, "Question not found")
    data[index] = body.model_dump()
    write_json("quiz.json", data)
    global QUIZ
    QUIZ = data
    return {"ok": True}

@app.delete("/api/admin/quiz/{index}")
@limiter.limit("60/minute")
def delete_question(index: int, request: Request):
    require_admin(request)
    data = read_json("quiz.json")
    if index < 0 or index >= len(data): raise HTTPException(404, "Question not found")
    data.pop(index)
    write_json("quiz.json", data)
    global QUIZ
    QUIZ = data
    return {"ok": True}

@app.post("/api/admin/topics/{key}")
@limiter.limit("60/minute")
def add_topic(key: str, body: Topic, request: Request):
    global TOPICS
    require_admin(request)
    if not validate_example_tags(body.example):
        raise HTTPException(422, "Invalid example markup")
    data = read_json("topics.json")
    if key in data:
        raise HTTPException(409, "Article already exists")
    data[key] = body.model_dump()
    write_json("topics.json", data)
    TOPICS = data
    return {"ok": True}

@app.put("/api/admin/topics/{key}")
@limiter.limit("60/minute")
def update_topic(key: str, body: Topic, request: Request):
    global TOPICS
    require_admin(request)
    if key not in TOPICS: raise HTTPException(404, "Topic not found")
    if not validate_example_tags(body.example): raise HTTPException(422, "Invalid example markup")
    data = read_json("topics.json")
    data[key] = body.model_dump()
    write_json("topics.json", data)
    TOPICS = data
    return {"ok": True}

@app.delete("/api/admin/topics/{key}")
@limiter.limit("60/minute")
def delete_topic(key: str, request: Request):
    global TOPICS
    require_admin(request)
    data = read_json("topics.json")
    if key not in data:
        raise HTTPException(404, "Article not found")
    data.pop(key)
    write_json("topics.json", data)
    TOPICS = data
    return {"ok": True}

from fastapi.staticfiles import StaticFiles

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")