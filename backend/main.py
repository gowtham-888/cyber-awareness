"""CyberSafe API. Request bodies are not persisted or logged."""
from datetime import datetime, timezone
from pathlib import Path
import json, os, re, secrets
from typing import Optional
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from dotenv import load_dotenv
from rules import analyze_url, analyze_message, analyze_app
from content_store import load_content, save_content

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "content"
load_dotenv(Path(__file__).resolve().parent / ".env")
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="CyberSafe API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
origins = [x.strip() for x in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if x.strip() and x.strip() != "*"]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type", "X-Admin-Key"])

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
def topics(request: Request): return TOPICS

@app.get("/api/quiz")
@limiter.limit("60/minute")
def quiz(request: Request): return QUIZ

@app.get("/api/report")
@limiter.limit("60/minute")
def report(request: Request): return REPORT

@app.post("/api/quiz/submit")
@limiter.limit("60/minute")
def submit_quiz(body: QuizSubmit, request: Request):
    if len(body.answers) != len(QUIZ): raise HTTPException(422, "Invalid quiz answers")
    review = []; score = 0
    for answer, question in zip(body.answers, QUIZ):
        correct = answer == question["correct"]
        score += int(correct); review.append({"correct": correct, "why": question["why"]})
    stats["quizzes_completed"] += 1; stats["quiz_score_total"] += score
    return {"score": score, "total": len(QUIZ), "review": review}

@app.get("/api/stats")
@limiter.limit("60/minute")
def get_stats(request: Request):
    completed = stats["quizzes_completed"]
    return {"checks_by_type": stats["checks_by_type"], "labels_by_type": stats["labels_by_type"], "quizzes_completed": completed,
            "average_quiz_score": round(stats["quiz_score_total"] / completed, 2) if completed else 0,
            "since_server_start": started}

def require_admin(key):
    expected = os.getenv("ADMIN_API_KEY", "")
    if not expected: raise HTTPException(503, "Admin disabled")
    if not key or not secrets.compare_digest(key, expected): raise HTTPException(401, "Unauthorized")

def write_json(name, data): save_content(name, data)

def validate_example_tags(example):
    return re.sub(r"</?(?:strong|br)\s*/?>", "", example, flags=re.I).find("<") < 0 and re.search(r"<(?!/?(?:strong|br)\b)", example, re.I) is None

@app.post("/api/admin/quiz")
@limiter.limit("60/minute")
def add_question(body: QuizQuestion, request: Request, x_admin_key: str = Header(default="")):
    require_admin(x_admin_key); data = read_json("quiz.json"); data.append(body.model_dump()); write_json("quiz.json", data); return {"ok": True}

@app.put("/api/admin/quiz/{index}")
@limiter.limit("60/minute")
def update_question(index: int, body: QuizQuestion, request: Request, x_admin_key: str = Header(default="")):
    require_admin(x_admin_key); data = read_json("quiz.json")
    if index < 0 or index >= len(data): raise HTTPException(404, "Question not found")
    data[index] = body.model_dump(); write_json("quiz.json", data); return {"ok": True}

@app.delete("/api/admin/quiz/{index}")
@limiter.limit("60/minute")
def delete_question(index: int, request: Request, x_admin_key: str = Header(default="")):
    require_admin(x_admin_key); data = read_json("quiz.json")
    if index < 0 or index >= len(data): raise HTTPException(404, "Question not found")
    data.pop(index); write_json("quiz.json", data); return {"ok": True}

@app.put("/api/admin/topics/{key}")
@limiter.limit("60/minute")
def update_topic(key: str, body: Topic, request: Request, x_admin_key: str = Header(default="")):
    require_admin(x_admin_key)
    if key not in TOPICS: raise HTTPException(404, "Topic not found")
    if not validate_example_tags(body.example): raise HTTPException(422, "Invalid example markup")
    data = read_json("topics.json"); data[key] = body.model_dump(); write_json("topics.json", data); TOPICS[key] = data[key]
    return {"ok": True}
