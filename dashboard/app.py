"""
A-Jent (Autonomous Job Exploration and Navigation Tool) Dashboard Server
---------------------
Serves the local web dashboard at http://localhost:8765
Reads seen_jobs.json and log/cycle_stats.json — read-only, never modifies agent state.

Usage:
    python dashboard/app.py

Then open http://localhost:8765 in your browser.
"""
import json
import sys
import os
import hmac
import hashlib
import uuid
import calendar
import time
import secrets
import threading
from functools import wraps
from pathlib import Path
from datetime import datetime, timezone, timedelta
from flask import Flask, jsonify, send_from_directory, request, redirect, Response, stream_with_context, session, g
from flask_wtf.csrf import CSRFProtect, generate_csrf, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_limiter.errors import RateLimitExceeded

BASE_DIR = Path(os.path.dirname(os.path.abspath(__file__))).parent
SEEN_JOBS_FILE = BASE_DIR / "seen_jobs.json"
CYCLE_STATS_FILE = BASE_DIR / "log" / "cycle_stats.json"
LOG_FILE = BASE_DIR / "log" / "agent.log"
APPLIED_JOBS_FILE = BASE_DIR / "applied_jobs.json"
SUBSCRIPTIONS_FILE = BASE_DIR / "subscriptions.json"
DASHBOARD_DIR = Path(os.path.dirname(os.path.abspath(__file__)))

ALLOWED_RESUME_EXTS = {".pdf", ".docx", ".doc"}

# ── Cashfree / Subscription config ───────────────────────────────────────────
def _load_yaml_cfg() -> dict:
    cfg_file = BASE_DIR / "config.yaml"
    if not cfg_file.exists():
        return {}
    try:
        import yaml
        with open(cfg_file, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}

_cfg = _load_yaml_cfg()

def _gcfg(key, default):
    return os.environ.get(key.upper(), _cfg.get(key.lower(), default))

CASHFREE_APP_ID     = _gcfg("cashfree_app_id", "")
CASHFREE_SECRET     = _gcfg("cashfree_secret_key", "")
CASHFREE_ENV        = _gcfg("cashfree_env", "test")   # "test" or "prod"
SUBSCRIPTION_AMT    = int(_gcfg("subscription_amount", 75))
SUBSCRIPTION_REQ    = str(_gcfg("subscription_required", "true")).lower() == "true"

# Cashfree base URLs
_CF_BASE = (
    "https://sandbox.cashfree.com/pg"
    if CASHFREE_ENV == "test"
    else "https://api.cashfree.com/pg"
)
_CF_JS = (
    "https://sdk.cashfree.com/js/v3/cashfree.js"
    if CASHFREE_ENV == "test"
    else "https://sdk.cashfree.com/js/v3/cashfree.js"
)

app = Flask(__name__, static_folder=str(DASHBOARD_DIR), static_url_path="")

# ── Session & Security Configuration ──────────────────────────────────────────
def _get_secret_key() -> str:
    env_secret = os.environ.get("SECRET_KEY") or os.environ.get("FLASK_SECRET_KEY")
    if env_secret and env_secret.strip():
        return env_secret.strip()
    cfg_secret = _cfg.get("secret_key")
    if cfg_secret and str(cfg_secret).strip():
        return str(cfg_secret).strip()
    is_prod = (
        os.environ.get("FLASK_ENV") == "production"
        or os.environ.get("ENV") == "production"
        or str(os.environ.get("PRODUCTION", "false")).lower() == "true"
    )
    if is_prod:
        raise RuntimeError("SECRET_KEY environment variable is required in production.")

    secret_file = BASE_DIR / ".flask_secret"
    if secret_file.exists():
        try:
            stored = secret_file.read_text(encoding="utf-8").strip()
            if stored:
                return stored
        except Exception:
            pass
    generated = secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding="utf-8")
    except Exception:
        pass
    return generated

IS_PRODUCTION = (
    os.environ.get("FLASK_ENV") == "production"
    or os.environ.get("ENV") == "production"
    or str(os.environ.get("PRODUCTION", "false")).lower() == "true"
)

# ── Reverse Proxy / Client IP Handling ────────────────────────────────────────
# Do NOT blindly trust X-Forwarded-For headers from arbitrary clients.
# When running behind trusted reverse proxies (e.g. Nginx, Cloudflare, AWS ALB), set NUM_PROXIES
# to the number of upstream proxy hops.
NUM_PROXIES = int(os.environ.get("NUM_PROXIES") or os.environ.get("PROXY_FIX_NUM_PROXIES") or _gcfg("num_proxies", 0))
if NUM_PROXIES > 0:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=NUM_PROXIES,
        x_proto=NUM_PROXIES,
        x_host=NUM_PROXIES,
        x_prefix=NUM_PROXIES
    )

SESSION_COOKIE_SECURE_CFG = (
    str(os.environ.get("SESSION_COOKIE_SECURE", "true" if IS_PRODUCTION else "false")).lower() == "true"
)

# ── Rate Limiting Storage & Policy Configuration ──────────────────────────────
RATELIMIT_STORAGE_URI = (
    os.environ.get("RATELIMIT_STORAGE_URI")
    or _gcfg("ratelimit_storage_uri", "memory://")
)

app.config.update(
    SECRET_KEY=_get_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=SESSION_COOKIE_SECURE_CFG,
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    WTF_CSRF_TIME_LIMIT=None,
    WTF_CSRF_CHECK_DEFAULT=True,
    RATELIMIT_STORAGE_URI=RATELIMIT_STORAGE_URI,
    RATELIMIT_ENABLED=str(os.environ.get("RATELIMIT_ENABLED", "true")).lower() == "true",
    RATELIMIT_LOGIN_IP=os.environ.get("RATELIMIT_LOGIN_IP") or _gcfg("ratelimit_login_ip", "10/minute"),
    RATELIMIT_LOGIN_EMAIL=os.environ.get("RATELIMIT_LOGIN_EMAIL") or _gcfg("ratelimit_login_email", "5/minute"),
    RATELIMIT_REGISTER_IP=os.environ.get("RATELIMIT_REGISTER_IP") or _gcfg("ratelimit_register_ip", "5/hour"),
)

if RATELIMIT_STORAGE_URI.startswith("memory://") and IS_PRODUCTION:
    import logging
    logging.getLogger("werkzeug").warning(
        "[SECURITY WARNING] Rate limiter is using memory:// storage backend in production. "
        "For multi-worker deployments (e.g. Gunicorn/uWSGI), configure RATELIMIT_STORAGE_URI "
        "with a shared backend like Redis (e.g., redis://localhost:6379/0)."
    )

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    storage_uri=app.config["RATELIMIT_STORAGE_URI"],
    default_limits=[],
)

csrf = CSRFProtect(app)

@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    return jsonify({"error": f"CSRF validation failed: {e.description}"}), 400

@app.errorhandler(RateLimitExceeded)
def handle_rate_limit_exceeded(e):
    return jsonify({"error": "Too many requests. Please try again later."}), 429

@app.after_request
def inject_csrf_cookie(response):
    try:
        token = generate_csrf()
        response.set_cookie(
            "csrf_token",
            token,
            samesite="Lax",
            secure=app.config["SESSION_COOKIE_SECURE"],
            httponly=False,
            path="/",
        )
    except Exception:
        pass
    return response

@app.route("/api/csrf-token")
def api_csrf_token():
    return jsonify({"csrf_token": generate_csrf()})

import requests as _requests   # for Cashfree API calls

import sys
sys.path.insert(0, str(BASE_DIR))
import db
from a_jent import resume_parser
from a_jent import candidate_profiler
from a_jent import role_recommender
from a_jent import job_normalizer
from a_jent import explainable_matcher


# ── Backfill existing subscribers into users.json on startup ─────────────────

def _backfill_subscribers():
    """Sync any active subscriptions.json subscribers into users.json.

    This ensures subscribers who paid before the sync logic existed (or who
    subscribed before registering an account) are picked up by the agent
    immediately on the next cycle.
    """
    import hashlib as _hl
    if not SUBSCRIPTIONS_FILE.exists():
        return
    try:
        with open(SUBSCRIPTIONS_FILE, "r", encoding="utf-8") as f:
            subs = json.load(f)
    except Exception:
        return

    now = datetime.now(timezone.utc)
    users = db.load_users()

    for sub in subs.get("subscribers", []):
        if sub.get("status") != "active":
            continue
        email = (sub.get("email") or "").strip().lower()
        if not email:
            continue
        # Skip if already in users.json with active status
        existing = users.get(email, {})
        if existing.get("subscription_status") == "active":
            continue
        user_id = existing.get("user_id") or db.generate_user_id()
        plan = sub.get("plan", "monthly")
        user_doc = {
            **existing,
            "user_id": user_id,
            "email": email,
            "name": sub.get("name") or existing.get("name") or email.split("@")[0],
            "subscription_status": "active",
            "plan": plan,
            "subscribed_at": sub.get("subscribed_at", now.isoformat()),
        }
        if sub.get("order_id"):
            user_doc["order_id"] = sub["order_id"]
        if sub.get("payment_id"):
            user_doc["payment_id"] = sub["payment_id"]
        if "created_at" not in user_doc:
            user_doc["created_at"] = now.isoformat()
        db.save_user(user_doc)

_backfill_subscribers()


# -- Helpers ------------------------------------------------------------------

def load_seen(user_id: str = None) -> dict:
    return db.load_seen(user_id=user_id)


def load_cycle_stats() -> list:
    return db.load_cycle_stats()


def tail_log(n: int = 200) -> list:
    if not LOG_FILE.exists():
        return []
    try:
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        return [l.rstrip() for l in lines[-n:]]
    except Exception:
        return []


def find_resume():
    """Return info about the current resume file, or None."""
    for ext in ALLOWED_RESUME_EXTS:
        path = BASE_DIR / f"resume{ext}"
        if path.exists():
            stat = path.stat()
            return {
                "filename": path.name,
                "size_bytes": stat.st_size,
                "size_kb": round(stat.st_size / 1024, 1),
                "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                "path": str(path),
            }
    return None


# -- Subscription helpers ------------------------------------------------------

def load_subscriptions() -> dict:
    if not SUBSCRIPTIONS_FILE.exists():
        return {"subscribers": []}
    try:
        with open(SUBSCRIPTIONS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"subscribers": []}


def save_subscriptions(data: dict):
    with open(SUBSCRIPTIONS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def get_active_subscriber() -> dict | None:
    """Return the most recent active subscriber record, or None."""
    if not SUBSCRIPTION_REQ:
        return {"email": "dev-bypass", "status": "active", "plan": "dev"}
    data = load_subscriptions()
    now = datetime.now(timezone.utc)
    for sub in reversed(data.get("subscribers", [])):
        if sub.get("status") != "active":
            continue
        # Check monthly expiry: subscribed_at + 31 days
        try:
            sub_date = datetime.fromisoformat(sub["subscribed_at"])
            if now - sub_date <= timedelta(days=31):
                return sub
        except Exception:
            return sub  # if date parsing fails, treat as valid
    return None


def _cf_headers() -> dict:
    return {
        "x-client-id": CASHFREE_APP_ID,
        "x-client-secret": CASHFREE_SECRET,
        "x-api-version": "2023-08-01",
        "Content-Type": "application/json",
    }



# -- Authentication API Routes & Session Helpers -----------------------------

def get_current_user() -> dict | None:
    """Retrieve current authenticated user strictly from the validated Flask session."""
    if hasattr(g, "_authenticated_user"):
        return g._authenticated_user
    uid = session.get("user_id")
    if not uid:
        g._authenticated_user = None
        return None
    users = db.load_users()
    user = next((u for u in users.values() if u.get("user_id") == uid), None)
    g._authenticated_user = user
    return user


def _get_current_user_id() -> str | None:
    """Return user_id of current authenticated user strictly from session, or None."""
    user = get_current_user()
    return user["user_id"] if user else None


def _find_session_user() -> dict | None:
    """Backward-compatible helper: retrieve authenticated user only from session."""
    return get_current_user()


def _public_user(user: dict) -> dict:
    return {
        "user_id": user.get("user_id", ""),
        "email": user.get("email", ""),
        "name": user.get("name", ""),
        "plan": user.get("plan", ""),
        "subscription_status": user.get("subscription_status", ""),
    }


def login_required(f):
    """Decorator: ensure request is authenticated via validated session.

    Rejects unauthenticated requests without exposing data:
    - API/JSON requests return a 401 JSON error.
    - Browser page requests redirect to the login page ('/').
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/") or request.is_json or request.accept_mimetypes.best == "application/json":
                return jsonify({"error": "Authentication required. Please log in."}), 401
            return redirect("/")
        return f(*args, **kwargs)
    return decorated


# Reusable alias for protected routes
require_auth = login_required


# ── Rate Limiting Key Functions & Dynamic Limit Callables ─────────────────────

def _get_login_email_key() -> str:
    """Extract email for account-based rate limiting to prevent distributed brute-force attacks.
    Falls back to remote IP if email is absent, ensuring rate-limiting applies.
    """
    try:
        body = request.get_json(silent=True) or {}
        email = (body.get("email") or "").strip().lower()
        if email:
            return f"email:{email}"
    except Exception:
        pass
    return f"ip:{get_remote_address()}"


def _login_ip_limit():
    return app.config.get("RATELIMIT_LOGIN_IP", "10/minute")


def _login_email_limit():
    return app.config.get("RATELIMIT_LOGIN_EMAIL", "5/minute")


def _register_ip_limit():
    return app.config.get("RATELIMIT_REGISTER_IP", "5/hour")


@app.route("/api/auth/register", methods=["POST"])
@limiter.limit(_register_ip_limit, key_func=get_remote_address)
def api_auth_register():
    body = request.get_json(force=True) or {}
    email    = (body.get("email") or "").strip().lower()
    password = (body.get("password") or "").strip()
    name     = (body.get("name") or "").strip()
    
    if not email or "@" not in email:
        return jsonify({"error": "Valid email address required"}), 400
    if not password or len(password) < 4:
        return jsonify({"error": "Password must be at least 4 characters"}), 400

    user = db.create_user(email, password, name)
    if not user:
        return jsonify({"error": "Email is already registered. Please login instead."}), 400

    session.clear()
    session["user_id"] = user["user_id"]
    session.permanent = True

    return jsonify({"success": True, "authenticated": True, "user": _public_user(user)})


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit(_login_ip_limit, key_func=get_remote_address)
@limiter.limit(_login_email_limit, key_func=_get_login_email_key)
def api_auth_login():
    body = request.get_json(force=True) or {}
    email    = (body.get("email") or "").strip().lower()
    password = (body.get("password") or "").strip()

    user = db.authenticate_user(email, password)
    if not user:
        return jsonify({"error": "Invalid email or password"}), 401

    session.clear()
    session["user_id"] = user["user_id"]
    session.permanent = True

    return jsonify({"success": True, "authenticated": True, "user": _public_user(user)})


@app.route("/api/auth/me")
@login_required
def api_auth_me():
    user = get_current_user()
    profile = db.get_user_profile(user["user_id"])
    return jsonify({"authenticated": True, "user": _public_user(user), "profile": profile})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    session.clear()
    response = jsonify({"success": True, "authenticated": False})
    response.delete_cookie("a_jent_user_id", path="/")
    response.delete_cookie("jent_user_id", path="/")
    return response


# -- API Routes ---------------------------------------------------------------

@app.route("/api/jobs")
@require_auth
def api_jobs():
    uid = _get_current_user_id()
    seen = load_seen(user_id=uid)
    saved_jobs = db.load_saved(user_id=uid)
    applied_jobs = db.load_applied(user_id=uid)

    user = _find_session_user()
    user_prof = db.get_user_profile(uid) or {}
    target_role_prefs = user_prof.get("target_roles", [])

    # Resolve primary resume text
    primary_resume_text = ""
    resumes = user.get("resumes", []) if user else []
    primary = next((r for r in resumes if r.get("is_primary")), None)
    if primary:
        primary_resume_text = primary.get("resume_text", "")
    elif user:
        primary_resume_text = user.get("resume_text", "")

    # Profile candidate if resume text exists
    candidate_profile_obj = None
    role_recommendations = []
    if primary_resume_text and primary_resume_text.strip():
        candidate_profile_obj = candidate_profiler.profile_candidate(primary_resume_text)
        recs = role_recommender.recommend_roles(candidate_profile_obj, user_profile=target_role_prefs)
        role_recommendations = [r.to_dict() for r in recs]

    # Combine seen jobs and saved jobs (deduplicating equivalent listings)
    merged_jobs = {}
    dedup_keys = {}

    def _dedup_key(info):
        url = (info.get("url") or "").strip().lower()
        if url:
            # strip common tracking parameters
            url_clean = url.split("?")[0]
            return f"url:{url_clean}"
        t = re.sub(r'[^a-z0-9]', '', (info.get("title") or "").lower())
        c = re.sub(r'[^a-z0-9]', '', (info.get("company") or "").lower())
        return f"tc:{t}:{c}"

    # Process seen jobs first
    for jid, info in seen.items():
        if not isinstance(info, dict) or not info.get("title"):
            continue
        k = _dedup_key(info)
        if k in dedup_keys:
            continue
        dedup_keys[k] = jid
        merged_jobs[jid] = dict(info)
        merged_jobs[jid]["id"] = jid

    # Add any saved jobs that might not be in seen
    for jid, info in saved_jobs.items():
        if not isinstance(info, dict) or not info.get("title"):
            continue
        k = _dedup_key(info)
        if k in dedup_keys:
            existing_id = dedup_keys[k]
            merged_jobs[existing_id]["is_saved"] = True
            continue
        dedup_keys[k] = jid
        merged_jobs[jid] = dict(info)
        merged_jobs[jid]["id"] = jid
        merged_jobs[jid]["is_saved"] = True

    jobs = []
    for jid, info in merged_jobs.items():
        raw_job = {
            "id": jid,
            "title": info.get("title", ""),
            "company": info.get("company", ""),
            "url": info.get("url", ""),
            "source": info.get("source", ""),
            "location": info.get("location", ""),
            "description": info.get("description", info.get("title", "")),
            "score": info.get("score", 0.0),
            "found_at": info.get("found_at", ""),
        }

        job_prof = job_normalizer.normalize_job(raw_job)

        is_saved = jid in saved_jobs or info.get("is_saved", False)
        app_rec = applied_jobs.get(jid) or saved_jobs.get(jid, {})
        app_status = app_rec.get("status") if app_rec else ("interested" if is_saved else None)
        app_note = app_rec.get("note", "")
        applied_at = app_rec.get("applied_at", "")

        matched_skills = []
        missing_req_skills = []
        missing_pref_skills = []
        component_scores = {}
        match_tier = "MODERATE"
        explanation = ""

        # Explainable matching with resume if candidate profile exists
        if candidate_profile_obj and candidate_profile_obj.skills:
            m_res = explainable_matcher.match_candidate_to_job(candidate_profile_obj, job_prof)
            calc_score = round(m_res.score / 100.0, 3)
            match_tier = m_res.tier
            matched_skills = list(m_res.matched_required_skills + m_res.matched_preferred_skills)
            missing_req_skills = list(m_res.missing_required_skills)
            missing_pref_skills = list(m_res.missing_preferred_skills)
            component_scores = m_res.component_scores
            explanation = m_res.explanation
            final_score = calc_score
        else:
            final_score = float(info.get("score", 0.0))
            if final_score > 1.0:
                final_score = round(final_score / 100.0, 3)
            match_tier = "STRONG" if final_score >= 0.7 else ("MODERATE" if final_score >= 0.4 else "WEAK")
            explanation = "Upload a resume to see matched skills and detailed score explanation."

        role_family = role_recommender.infer_role_family_for_job(job_prof.title)

        job_item = {
            "id": jid,
            "title": raw_job["title"],
            "company": raw_job["company"],
            "url": raw_job["url"],
            "source": raw_job["source"],
            "location": job_prof.location or raw_job["location"] or "Remote",
            "work_mode": job_prof.work_mode or ("remote" if "remote" in raw_job["location"].lower() else "onsite"),
            "seniority": job_prof.seniority or "entry_level",
            "score": final_score,
            "match_tier": match_tier,
            "matched_skills": matched_skills,
            "missing_required_skills": missing_req_skills,
            "missing_preferred_skills": missing_pref_skills,
            "required_skills": job_prof.required_skills,
            "preferred_skills": job_prof.preferred_skills,
            "component_scores": component_scores,
            "explanation": explanation,
            "role_family": role_family,
            "found_at": raw_job["found_at"],
            "is_saved": is_saved,
            "application_status": app_status,
            "application_note": app_note,
            "applied_at": applied_at,
        }
        jobs.append(job_item)

    # Sort: strongest match first, then found_at
    jobs.sort(key=lambda j: (j["score"], j["found_at"]), reverse=True)

    # Filtering
    min_score = float(request.args.get("min_score", 0))
    source_filter = request.args.get("source", "").strip().lower()
    role_filter = request.args.get("role", "").strip().lower()
    saved_only = request.args.get("saved", "").strip().lower() in ("true", "1")
    status_filter = request.args.get("status", "").strip().lower()
    query_filter = request.args.get("query", "").strip().lower()
    remote_only = request.args.get("remote", "").strip().lower() in ("true", "1")

    if min_score > 0:
        jobs = [j for j in jobs if j["score"] >= min_score]
    if source_filter:
        jobs = [j for j in jobs if source_filter in j["source"].lower()]
    if role_filter:
        jobs = [j for j in jobs if role_filter in j["role_family"].lower() or role_filter in j["title"].lower()]
    if saved_only:
        jobs = [j for j in jobs if j["is_saved"]]
    if status_filter:
        jobs = [j for j in jobs if (j["application_status"] or "").lower() == status_filter]
    if remote_only:
        jobs = [j for j in jobs if "remote" in (j["work_mode"] or "").lower() or "remote" in (j["location"] or "").lower()]
    if query_filter:
        jobs = [
            j for j in jobs
            if query_filter in j["title"].lower()
            or query_filter in j["company"].lower()
            or any(query_filter in s.lower() for s in j["matched_skills"])
        ]

    return jsonify({
        "jobs": jobs,
        "total": len(jobs),
        "role_recommendations": role_recommendations,
        "candidate_skills": candidate_profile_obj.skills if candidate_profile_obj else [],
        "saved_count": len(saved_jobs),
        "applied_count": len(applied_jobs),
    })


@app.route("/api/saved-jobs")
@require_auth
def api_saved_jobs():
    uid = _get_current_user_id()
    saved_dict = db.load_saved(user_id=uid)
    jobs = []
    for jid, info in saved_dict.items():
        j = dict(info)
        j["id"] = j.get("id") or j.get("job_id") or jid
        j["job_id"] = j["id"]
        jobs.append(j)
    jobs.sort(key=lambda j: j.get("saved_at", ""), reverse=True)
    return jsonify({"saved_jobs": jobs, "total": len(jobs)})


@app.route("/api/save-job", methods=["POST"])
@require_auth
def api_save_job():
    uid = _get_current_user_id()
    body = request.get_json(force=True, silent=True) or {}
    job_id = body.get("job_id") or ""
    if not job_id:
        return jsonify({"error": "job_id is required"}), 400

    saved = body.get("saved")
    job = body.get("job") or body.get("job_data") or {}
    if not job:
        seen = load_seen(user_id=uid)
        if job_id in seen:
            job = dict(seen[job_id])
            job["id"] = job_id
        else:
            saved_jobs = db.load_saved(user_id=uid)
            if job_id in saved_jobs:
                job = dict(saved_jobs[job_id])
            else:
                job = {"id": job_id}

    is_saved = db.toggle_save_job(user_id=uid, job=job, saved=saved)
    saved_count = len(db.load_saved(user_id=uid))
    return jsonify({
        "success": True,
        "job_id": job_id,
        "saved": is_saved,
        "is_saved": is_saved,
        "saved_count": saved_count,
        "message": "Job saved to shortlist" if is_saved else "Job removed from shortlist",
    })


@app.route("/api/update-application-status", methods=["POST"])
@require_auth
def api_update_application_status():
    uid = _get_current_user_id()
    body = request.get_json(force=True, silent=True) or {}
    job_id = body.get("job_id") or ""
    status = (body.get("status") or "").strip().lower()
    note = body.get("note", "")
    applied_at = body.get("applied_at")

    if not job_id:
        return jsonify({"error": "job_id is required"}), 400

    valid_statuses = {"interested", "ready_to_apply", "applied", "interview", "offer", "rejected", "withdrawn"}
    if status not in valid_statuses:
        return jsonify({"error": f"Invalid status '{status}'. Must be one of: {sorted(list(valid_statuses))}"}), 400

    job = body.get("job") or body.get("job_data") or {}
    if not job:
        seen = load_seen(user_id=uid)
        if job_id in seen:
            job = dict(seen[job_id])
            job["id"] = job_id
        else:
            saved_jobs = db.load_saved(user_id=uid)
            if job_id in saved_jobs:
                job = dict(saved_jobs[job_id])
            else:
                applied_jobs = db.load_applied(user_id=uid)
                if job_id in applied_jobs:
                    job = dict(applied_jobs[job_id])
                else:
                    job = {"id": job_id}

    rec = db.update_application_status(
        user_id=uid,
        job_id=job_id,
        status=status,
        note=note,
        applied_at=applied_at,
        job_data=job,
    )
    return jsonify({
        "success": True,
        "job_id": job_id,
        "status": status,
        "application": rec,
        "message": f"Application status updated to '{status}'",
    })


@app.route("/api/stats")
@require_auth
def api_stats():
    uid = _get_current_user_id()
    seen = load_seen(user_id=uid)
    cycles = load_cycle_stats()

    total_seen = len(seen)
    total_matches = sum(
        1 for info in seen.values()
        if isinstance(info, dict) and info.get("score", 0) > 0 and info.get("title")
    )
    source_counts = {}
    for info in seen.values():
        if not isinstance(info, dict) or not info.get("source"):
            continue
        src = info["source"]
        source_counts[src] = source_counts.get(src, 0) + 1

    applied_jobs = db.load_applied(user_id=uid)
    saved_jobs = db.load_saved(user_id=uid)
    applied_count = len(applied_jobs)
    saved_count = len(saved_jobs)

    # Detailed status breakdown
    status_counts = {}
    for info in applied_jobs.values():
        s = info.get("status", "applied")
        status_counts[s] = status_counts.get(s, 0) + 1

    return jsonify({
        "total_seen": total_seen,
        "total_matches": total_matches,
        "total_applied": applied_count,
        "saved_count": saved_count,
        "status_counts": status_counts,
        "last_cycle": cycles[-1] if cycles else None,
        "source_breakdown": source_counts,
        "recent_cycles": cycles[-20:] if cycles else [],
    })



@app.route("/api/log")
@require_auth
def api_log():
    n = int(request.args.get("n", 150))
    return jsonify({"lines": tail_log(n)})


@app.route("/api/log/stream")
@require_auth
def api_log_stream():
    """Server-Sent Events stream for live log tailing."""
    def generate():
        last_size = 0
        last_line_count = 0
        # Send initial backlog (last 80 lines)
        initial = tail_log(80)
        for line in initial:
            yield f"data: {json.dumps({'line': line, 'initial': True})}\n\n"
        last_line_count = sum(1 for _ in open(LOG_FILE, 'r', encoding='utf-8', errors='replace')) if LOG_FILE.exists() else 0
        # Stream new lines as they appear
        while True:
            time.sleep(1.5)
            if not LOG_FILE.exists():
                continue
            try:
                with open(LOG_FILE, 'r', encoding='utf-8', errors='replace') as f:
                    lines = f.readlines()
                current_count = len(lines)
                if current_count > last_line_count:
                    new_lines = lines[last_line_count:]
                    for line in new_lines:
                        yield f"data: {json.dumps({'line': line.rstrip(), 'initial': False})}\n\n"
                    last_line_count = current_count
            except Exception:
                pass
    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
    )


@app.route("/api/subscribe-email", methods=["POST"])
def api_subscribe_email():
    """Save a free email subscription for notifications (no payment required)."""
    body = request.get_json(force=True) or {}
    email = (body.get("email") or "").strip().lower()
    name  = (body.get("name") or "").strip()
    if not email or "@" not in email:
        return jsonify({"error": "Valid email is required"}), 400
    subs = load_subscriptions()
    # Check if already registered
    for sub in subs.get("subscribers", []):
        if sub.get("email", "").lower() == email and sub.get("status") == "active":
            return jsonify({"success": True, "message": "Already registered", "email": email})
    # Mark old active subs as superseded
    for sub in subs.get("subscribers", []):
        if sub.get("status") == "active" and sub.get("plan") == "notify":
            sub["status"] = "superseded"
    subs.setdefault("subscribers", []).append({
        "email": email,
        "name": name,
        "subscribed_at": datetime.now(timezone.utc).isoformat(),
        "status": "active",
        "plan": "notify",
        "order_id": None,
        "payment_id": None,
        "amount": 0,
    })
    save_subscriptions(subs)

    # ── Sync into users.json so the agent emails this subscriber ──────────────
    import hashlib as _hl
    users = db.load_users()
    existing = users.get(email, {})
    user_id = existing.get("user_id") or db.generate_user_id()
    user_doc = {
        **existing,
        "user_id": user_id,
        "email": email,
        "name": name or existing.get("name") or email.split("@")[0],
        "subscription_status": "active",
        "plan": "notify",
    }
    if "created_at" not in user_doc:
        user_doc["created_at"] = datetime.now(timezone.utc).isoformat()
    db.save_user(user_doc)

    return jsonify({"success": True, "message": f"Email {email} registered for notifications", "email": email})


@app.route("/api/health")
def api_health():
    return jsonify({
        "status": "ok",
        "dashboard_version": "4.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "seen_jobs_exists": SEEN_JOBS_FILE.exists(),
        "log_exists": LOG_FILE.exists(),
        "mongodb_connected": db.is_mongodb_connected(),
    })


# -- Subscription API Routes --------------------------------------------------

@app.route("/api/subscription-status")
@login_required
def api_subscription_status():
    user = get_current_user()

    status = user.get("subscription_status", "inactive")
    plan = user.get("plan", "trial")
    subscribed_at_str = user.get("subscribed_at") or user.get("created_at")
    expires_at_str = user.get("subscription_expires_at")

    now = datetime.now(timezone.utc)
    days_left = 0
    if expires_at_str:
        try:
            exp_date = datetime.fromisoformat(expires_at_str)
            days_left = max(0, (exp_date - now).days)
        except Exception:
            days_left = 7
    elif subscribed_at_str:
        try:
            duration = 31 if plan == "monthly" else 7
            sub_date = datetime.fromisoformat(subscribed_at_str)
            exp_date = sub_date + timedelta(days=duration)
            days_left = max(0, (exp_date - now).days)
        except Exception:
            days_left = 7

    if not SUBSCRIPTION_REQ:
        is_active = True
    elif status in ("active", "trial", "dev"):
        if days_left > 0 or (expires_at_str and datetime.fromisoformat(expires_at_str) > now):
            is_active = True
        else:
            is_active = False
            user["subscription_status"] = "expired"
            db.save_user(user)
            status = "expired"
    else:
        is_active = False

    return jsonify({
        "authenticated": True,
        "user_id": user.get("user_id"),
        "email": user.get("email"),
        "name": user.get("name"),
        "active": is_active,
        "status": status,
        "subscription_status": status,
        "plan": plan,
        "subscribed_at": subscribed_at_str,
        "subscription_expires_at": expires_at_str,
        "days_left": days_left,
        "amount": SUBSCRIPTION_AMT,
        "subscription_required": SUBSCRIPTION_REQ,
    })


import base64

def verify_cashfree_signature(raw_body: bytes, headers: dict, secret_key: str) -> tuple[bool, str]:
    """Verify Cashfree webhook signature using HMAC-SHA256 of timestamp + raw request body.

    Algorithm documented by Cashfree:
    1. Extract x-webhook-timestamp and x-webhook-signature headers (case-insensitive).
    2. signed_payload = f"{timestamp}{raw_body.decode('utf-8')}".
    3. Compute HMAC-SHA256 digest with CASHFREE_SECRET.
    4. Base64 encode the binary digest.
    5. Compare computed signature with header using constant-time comparison.
    6. Verify timestamp within 300s window to protect against replay attacks.
    """
    if not secret_key:
        return False, "Missing Cashfree secret key"

    timestamp = None
    signature = None
    for k, v in headers.items():
        k_lower = k.lower()
        if k_lower == "x-webhook-timestamp":
            timestamp = v
        elif k_lower == "x-webhook-signature":
            signature = v

    if not timestamp or not signature:
        return False, "Missing x-webhook-timestamp or x-webhook-signature header"

    try:
        ts_val = float(timestamp)
        now_ts = time.time()
        if ts_val > 1e11:
            ts_val = ts_val / 1000.0
        if abs(now_ts - ts_val) > 300:
            return False, "Webhook timestamp expired or outside acceptable window"
    except (ValueError, TypeError):
        return False, "Malformed x-webhook-timestamp header"

    if isinstance(raw_body, bytes):
        try:
            body_str = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            return False, "Malformed UTF-8 request body"
    else:
        body_str = str(raw_body)

    signed_payload = f"{timestamp}{body_str}"
    computed_digest = hmac.new(
        secret_key.encode("utf-8"),
        signed_payload.encode("utf-8"),
        hashlib.sha256
    ).digest()
    expected_sig = base64.b64encode(computed_digest).decode("utf-8")

    if not hmac.compare_digest(expected_sig, signature):
        return False, "Signature mismatch"

    return True, "Valid signature"


def _is_simulation_allowed() -> bool:
    """Return True if simulated payments are explicitly allowed in the current environment."""
    if IS_PRODUCTION or CASHFREE_ENV == "prod":
        return False
    if app.config.get("TESTING"):
        return True
    if str(os.environ.get("ENABLE_SIMULATED_PAYMENTS", "false")).lower() == "true":
        return True
    if _gcfg("enable_simulated_payments", False) is True:
        return True
    if not CASHFREE_APP_ID or not CASHFREE_SECRET or "YOUR_CASHFREE" in CASHFREE_APP_ID:
        return True
    return False


ALLOWED_SUBSCRIPTION_PLANS = {"monthly", "trial", "notify", "dev"}


@app.route("/api/create-order", methods=["POST"])
@login_required
def api_create_order():
    """Create a Cashfree order or simulated activation for the authenticated session user."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request body"}), 400

    req_plan = body.get("plan", "monthly")
    if req_plan and req_plan not in ALLOWED_SUBSCRIPTION_PLANS:
        return jsonify({
            "error": f"Invalid plan requested: {req_plan}. Allowed plans: {', '.join(sorted(ALLOWED_SUBSCRIPTION_PLANS))}"
        }), 400

    customer_name = (user.get("name") or "").strip() or user["email"].split("@")[0]
    customer_email = user["email"].strip().lower()
    user_id = user["user_id"]

    order_id = f"a_jent_{user_id}_{uuid.uuid4().hex[:6]}"

    # Check for simulation request or fallback when gateway is not configured
    wants_simulate = bool(body.get("simulate")) or (
        (not CASHFREE_APP_ID or not CASHFREE_SECRET or "YOUR_CASHFREE" in CASHFREE_APP_ID)
        and _is_simulation_allowed()
    )

    if wants_simulate:
        if not _is_simulation_allowed():
            return jsonify({"error": "Simulated payment activation is not permitted in production mode."}), 403

        order_doc = {
            "order_id": order_id,
            "user_id": user_id,
            "email": customer_email,
            "name": customer_name,
            "expected_amount": SUBSCRIPTION_AMT,
            "currency": "INR",
            "plan": req_plan,
            "status": "PAID",
            "is_simulated": True,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        db.save_order(order_doc)

        _activate_subscription(
            email=customer_email,
            name=customer_name,
            order_id=order_id,
            payment_id=f"sim_{uuid.uuid4().hex[:8]}",
            amount=SUBSCRIPTION_AMT,
            user_id=user_id,
            plan=req_plan,
        )
        return jsonify({
            "success": True,
            "simulated": True,
            "message": f"Personalized subscription activated for {customer_email}!",
            "order_id": order_id,
            "plan": req_plan,
        })

    # Production check: fail safely if credentials are missing in production
    if not CASHFREE_APP_ID or not CASHFREE_SECRET or "YOUR_CASHFREE" in CASHFREE_APP_ID:
        return jsonify({"error": "Payment gateway credentials are not configured."}), 503

    raw_phone = (body.get("phone") or "").strip() or "9999999999"
    customer_phone = "".join(c for c in raw_phone if c.isdigit())
    if len(customer_phone) < 10:
        customer_phone = "9999999999"

    # Bind order in database BEFORE sending to Cashfree
    order_doc = {
        "order_id": order_id,
        "user_id": user_id,
        "email": customer_email,
        "name": customer_name,
        "expected_amount": SUBSCRIPTION_AMT,
        "currency": "INR",
        "plan": req_plan,
        "status": "PENDING",
        "is_simulated": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    db.save_order(order_doc)

    return_url = request.host_url.rstrip("/") + f"/api/payment-success?order_id={order_id}"

    payload = {
        "order_id": order_id,
        "order_amount": SUBSCRIPTION_AMT,
        "order_currency": "INR",
        "order_note": f"A-Jent Monthly Subscription for {customer_email}",
        "customer_details": {
            "customer_id": f"a_jent_{user_id}",
            "customer_name": customer_name,
            "customer_email": customer_email,
            "customer_phone": customer_phone,
        },
        "order_meta": {
            "return_url": return_url,
            "notify_url": request.host_url.rstrip("/") + "/api/payment-webhook",
        },
    }

    try:
        resp = _requests.post(
            f"{_CF_BASE}/orders",
            json=payload,
            headers=_cf_headers(),
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        return jsonify({
            "order_id": order_id,
            "payment_session_id": data.get("payment_session_id", ""),
            "cf_js": _CF_JS,
            "env": CASHFREE_ENV,
        })
    except Exception as e:
        import logging
        logging.getLogger("dashboard").warning("[Payment] Cashfree order creation error: %s", type(e).__name__)
        return jsonify({"error": "Payment order creation failed. Please try again later."}), 502


@app.route("/api/payment-success")
def api_payment_success():
    """Cashfree redirects here after payment. Verify order and activate subscription for bound user."""
    order_id = (request.args.get("order_id") or "").strip()
    if not order_id or not order_id.replace("_", "").replace("-", "").isalnum() or len(order_id) > 100:
        return redirect("/?sub=error&msg=Invalid+order+ID")

    order = db.get_order(order_id)
    if not order:
        return redirect("/?sub=error&msg=Order+not+found")

    bound_user_id = order.get("user_id")
    customer_email = order.get("email")
    customer_name = order.get("name")
    plan = order.get("plan", "monthly")
    expected_amount = float(order.get("expected_amount", SUBSCRIPTION_AMT))

    activated = False
    if order.get("is_simulated"):
        if _is_simulation_allowed():
            _activate_subscription(
                email=customer_email,
                name=customer_name,
                order_id=order_id,
                payment_id=f"sim_{uuid.uuid4().hex[:8]}",
                amount=expected_amount,
                user_id=bound_user_id,
                plan=plan,
            )
            activated = True
    elif CASHFREE_APP_ID and CASHFREE_SECRET and "YOUR_CASHFREE" not in CASHFREE_APP_ID:
        try:
            resp = _requests.get(
                f"{_CF_BASE}/orders/{order_id}",
                headers=_cf_headers(),
                timeout=15,
            )
            resp.raise_for_status()
            order_data = resp.json()
            status = order_data.get("order_status", "")
            currency = order_data.get("order_currency", "")
            amount = float(order_data.get("order_amount", 0))
            cust_id = order_data.get("customer_details", {}).get("customer_id", "")

            # Strict validations: status, customer ownership, amount, currency
            if (
                status == "PAID"
                and currency == "INR"
                and amount == expected_amount
                and (cust_id == f"a_jent_{bound_user_id}" or not cust_id)
            ):
                payments = order_data.get("order_payment_details", {})
                payment_id = str(payments.get("payment_id", order_id))
                _activate_subscription(
                    email=customer_email,
                    name=customer_name,
                    order_id=order_id,
                    payment_id=payment_id,
                    amount=amount,
                    user_id=bound_user_id,
                    plan=plan,
                )
                order["status"] = "PAID"
                db.save_order(order)
                activated = True
            else:
                import logging
                logging.getLogger("dashboard").warning(
                    "[Payment] Payment validation mismatch: status=%s, currency=%s, amount=%s, expected=%s",
                    status, currency, amount, expected_amount
                )
        except Exception as e:
            import logging
            logging.getLogger("dashboard").warning("[Payment] Cashfree payment-success error: %s", type(e).__name__)

    return redirect(f"/?sub={'success' if activated else 'pending'}")


@app.route("/api/verify-payment", methods=["POST"])
@login_required
def api_verify_payment():
    """Verify an order and activate subscription for the authenticated session user."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request body"}), 400

    order_id = (body.get("order_id") or "").strip()
    if not order_id:
        return jsonify({"error": "order_id required"}), 400

    if not order_id.replace("_", "").replace("-", "").isalnum() or len(order_id) > 100:
        return jsonify({"error": "Invalid order_id format"}), 400

    order = db.get_order(order_id)
    if not order:
        return jsonify({"error": "Order not found"}), 404

    # Enforce order ownership: cannot verify or activate orders belonging to another user!
    if order.get("user_id") != user["user_id"]:
        return jsonify({"error": "Order ownership mismatch. This order does not belong to your account."}), 403

    customer_email = user["email"].strip().lower()
    customer_name = (user.get("name") or "").strip() or customer_email.split("@")[0]
    user_id = user["user_id"]
    plan = order.get("plan", "monthly")
    expected_amount = float(order.get("expected_amount", SUBSCRIPTION_AMT))

    if order.get("is_simulated"):
        if not _is_simulation_allowed():
            return jsonify({"error": "Simulated payment verification is not permitted in production mode."}), 403
        _activate_subscription(
            email=customer_email,
            name=customer_name,
            order_id=order_id,
            payment_id=f"sim_{uuid.uuid4().hex[:8]}",
            amount=expected_amount,
            user_id=user_id,
            plan=plan,
        )
        order["status"] = "PAID"
        db.save_order(order)
        return jsonify({"success": True, "status": "PAID", "simulated": True})

    if not CASHFREE_APP_ID or not CASHFREE_SECRET or "YOUR_CASHFREE" in CASHFREE_APP_ID:
        return jsonify({"error": "Payment gateway credentials are not configured."}), 503

    try:
        resp = _requests.get(
            f"{_CF_BASE}/orders/{order_id}",
            headers=_cf_headers(),
            timeout=15,
        )
        resp.raise_for_status()
        order_data = resp.json()
        status = order_data.get("order_status", "")
        currency = order_data.get("order_currency", "")
        amount = float(order_data.get("order_amount", 0))
        cust_id = order_data.get("customer_details", {}).get("customer_id", "")

        # Strict validation
        if status != "PAID":
            return jsonify({"success": False, "status": status, "error": f"Order status is {status}"}), 400
        if currency != "INR":
            return jsonify({"success": False, "error": f"Invalid currency: {currency}. Expected INR."}), 400
        if amount != expected_amount:
            return jsonify({"success": False, "error": f"Order amount mismatch: {amount} != {expected_amount}"}), 400
        if cust_id and cust_id != f"a_jent_{user_id}":
            return jsonify({"success": False, "error": "Customer ID mismatch"}), 403

        payments = order_data.get("order_payment_details", {})
        payment_id = str(payments.get("payment_id", order_id))
        _activate_subscription(
            email=customer_email,
            name=customer_name,
            order_id=order_id,
            payment_id=payment_id,
            amount=amount,
            user_id=user_id,
            plan=plan,
        )
        order["status"] = "PAID"
        db.save_order(order)
        return jsonify({"success": True, "status": "PAID"})
    except Exception as e:
        import logging
        logging.getLogger("dashboard").warning("[Payment] Cashfree verify-payment error: %s", type(e).__name__)
        return jsonify({"error": "Payment verification failed. Please try again later."}), 502


@app.route("/api/payment-webhook", methods=["POST"])
@csrf.exempt
def api_payment_webhook():
    """Cashfree server-to-server payment notification. Verifies signature using raw body before processing."""
    raw_body = request.get_data()
    headers = request.headers

    valid_sig, sig_reason = verify_cashfree_signature(raw_body, headers, CASHFREE_SECRET)
    if not valid_sig:
        import logging
        logging.getLogger("dashboard").warning("[Payment] Webhook signature rejected: %s", sig_reason)
        return jsonify({"status": "error", "message": f"Webhook signature verification failed: {sig_reason}"}), 400

    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"status": "error", "message": "Invalid payload format"}), 400

        order_info = data.get("data", {}).get("order", {})
        payment_info = data.get("data", {}).get("payment", {})
        customer_info = data.get("data", {}).get("customer_details", {})

        payment_status = payment_info.get("payment_status", "")
        if payment_status != "SUCCESS":
            return jsonify({"status": "ok", "message": f"Ignored non-success status: {payment_status}"})

        order_id = str(order_info.get("order_id") or "")
        payment_id = str(payment_info.get("cf_payment_id") or order_id)
        currency = payment_info.get("payment_currency") or order_info.get("order_currency") or "INR"

        if currency != "INR":
            return jsonify({"status": "error", "message": f"Unsupported currency: {currency}"}), 400

        payment_amount = payment_info.get("payment_amount")
        amount = float(payment_amount) if payment_amount is not None else float(order_info.get("order_amount", SUBSCRIPTION_AMT))

        order = db.get_order(order_id)
        if order:
            bound_user_id = order.get("user_id")
            customer_email = order.get("email") or customer_info.get("customer_email", "").strip().lower()
            customer_name = order.get("name") or customer_info.get("customer_name", "")
            plan = order.get("plan", "monthly")
            expected_amount = float(order.get("expected_amount", SUBSCRIPTION_AMT))

            if amount != expected_amount:
                return jsonify({"status": "error", "message": f"Payment amount mismatch: {amount} != {expected_amount}"}), 400
        else:
            cust_id = customer_info.get("customer_id", "")
            bound_user_id = None
            if cust_id.startswith("a_jent_"):
                bound_user_id = cust_id[len("a_jent_"):]
            customer_email = customer_info.get("customer_email", "").strip().lower()
            customer_name = customer_info.get("customer_name", "")
            plan = "monthly"
            if amount != float(SUBSCRIPTION_AMT):
                return jsonify({"status": "error", "message": "Payment amount mismatch"}), 400

        if not customer_email:
            return jsonify({"status": "error", "message": "Customer email missing in webhook payload"}), 400

        _activate_subscription(
            email=customer_email,
            name=customer_name,
            order_id=order_id,
            payment_id=payment_id,
            amount=amount,
            user_id=bound_user_id,
            plan=plan,
        )
        if order:
            order["status"] = "PAID"
            db.save_order(order)

    except Exception as e:
        import logging
        logging.getLogger("dashboard").warning("[Payment] Webhook processing exception: %s", type(e).__name__)
        return jsonify({"status": "error", "message": "Webhook processing error"}), 400

    return jsonify({"status": "ok"})


def _activate_subscription(email, name, order_id, payment_id, amount, user_id=None, plan="monthly"):
    """Write subscriber record to subscriptions.json and sync into users.json/MongoDB.
    
    Ensures idempotency:
    - If order_id already exists in subscriptions.json, updates existing record.
    - If subscription for this order_id is already active, does NOT extend expiration.
    - Supersedes previous active records for the same email.
    - Validates plan name and calculates duration.
    - Preserves user account state and random user_id.
    """
    subs = load_subscriptions()
    email_clean = (email or "").strip().lower()
    if not email_clean:
        return None

    now = datetime.now(timezone.utc)
    plan_clean = plan if plan in ALLOWED_SUBSCRIPTION_PLANS else "monthly"
    duration_days = 31 if plan_clean == "monthly" else 7

    subscribers = subs.get("subscribers", [])
    
    # Check for existing record with same order_id for idempotency
    existing_sub = None
    if order_id:
        for s in subscribers:
            if s.get("order_id") == order_id:
                existing_sub = s
                break

    if existing_sub:
        existing_sub["status"] = "active"
        existing_sub["plan"] = plan_clean
        existing_sub["amount"] = amount
        existing_sub["payment_id"] = payment_id or existing_sub.get("payment_id")
        existing_sub["updated_at"] = now.isoformat()
    else:
        for s in subscribers:
            if s.get("email", "").lower() == email_clean and s.get("status") == "active":
                s["status"] = "superseded"
        subscribers.append({
            "email": email_clean,
            "name": name,
            "order_id": order_id,
            "payment_id": payment_id,
            "amount": amount,
            "subscribed_at": now.isoformat(),
            "status": "active",
            "plan": plan_clean,
        })

    subs["subscribers"] = subscribers
    save_subscriptions(subs)

    # ── Sync into users.json / MongoDB with personalized expiry ──────────────────
    users = db.load_users()
    existing = users.get(email_clean, {})
    uid = user_id or existing.get("user_id") or db.generate_user_id()

    # Idempotency check: if user already has an active subscription for this order, do NOT extend expiry
    if existing.get("order_id") == order_id and existing.get("subscription_expires_at"):
        exp_date_str = existing.get("subscription_expires_at")
        sub_date_str = existing.get("subscribed_at") or now.isoformat()
    else:
        sub_date_str = now.isoformat()
        exp_date_str = (now + timedelta(days=duration_days)).isoformat()

    user_doc = {
        **existing,
        "user_id": uid,
        "email": email_clean,
        "name": name or existing.get("name") or email_clean.split("@")[0],
        "subscription_status": "active",
        "plan": plan_clean,
        "subscribed_at": sub_date_str,
        "subscription_expires_at": exp_date_str,
        "order_id": order_id,
        "payment_id": payment_id,
    }
    if "created_at" not in user_doc:
        user_doc["created_at"] = now.isoformat()
    db.save_user(user_doc)
    return user_doc



def _extract_resume_status(path) -> dict:
    """Extract plain text and structured extraction status from a PDF or DOCX resume file."""
    return resume_parser.extract_resume_text_with_status(str(path))


def _extract_resume_text(path) -> str:
    """Extract plain text from a PDF or DOCX resume file."""
    res = _extract_resume_status(path)
    return res.get("text", "")



def _sync_primary_resume_to_base_dir(primary_resume: dict):
    """Ensure the primary resume file is placed at BASE_DIR / resume{ext} for system-wide fallback and auto-apply."""
    if not primary_resume:
        return
    file_path = primary_resume.get("file_path")
    if not file_path or not os.path.exists(file_path):
        return
    ext = Path(file_path).suffix.lower()
    if ext not in ALLOWED_RESUME_EXTS:
        ext = ".pdf"
    for old_ext in ALLOWED_RESUME_EXTS:
        old_p = BASE_DIR / f"resume{old_ext}"
        if old_p.exists():
            try:
                old_p.unlink()
            except Exception:
                pass
    dest_p = BASE_DIR / f"resume{ext}"
    try:
        import shutil
        shutil.copyfile(file_path, str(dest_p))
    except Exception as e:
        app.logger.warning(f"Could not copy primary resume to base dir: {e}")


def _ensure_user_resumes(user: dict) -> list:
    """Ensure user has a 'resumes' list and a primary resume. Backfills existing resume if needed."""
    if not user:
        return []
    resumes = user.get("resumes")
    if resumes is None:
        resumes = []
        user["resumes"] = resumes

    # Backward compatibility: if user has existing resume_text or resume_filename but empty resumes
    if not resumes and (user.get("resume_text") or user.get("resume_filename")):
        fn = user.get("resume_filename") or "resume.pdf"
        fpath = BASE_DIR / fn
        if not fpath.exists():
            for ext in ALLOWED_RESUME_EXTS:
                candidate = BASE_DIR / f"resume{ext}"
                if candidate.exists():
                    fpath = candidate
                    fn = candidate.name
                    break
        size_bytes = fpath.stat().st_size if fpath.exists() else len((user.get("resume_text") or "").encode("utf-8"))
        res_id = f"res_{uuid.uuid4().hex[:8]}"
        initial_entry = {
            "id": res_id,
            "filename": fn,
            "size_bytes": size_bytes,
            "size_kb": round(size_bytes / 1024, 1),
            "uploaded_at": user.get("resume_updated_at") or user.get("created_at") or datetime.now(timezone.utc).isoformat(),
            "resume_text": user.get("resume_text", ""),
            "is_primary": True,
            "file_path": str(fpath) if fpath.exists() else "",
        }
        resumes.append(initial_entry)
        user["primary_resume_id"] = res_id
        db.save_user(user)

    # Ensure strictly one resume is primary
    if resumes:
        primary_count = sum(1 for r in resumes if r.get("is_primary"))
        if primary_count == 0:
            resumes[0]["is_primary"] = True
            user["primary_resume_id"] = resumes[0]["id"]
            user["resume_filename"] = resumes[0]["filename"]
            user["resume_text"] = resumes[0].get("resume_text", "")
            user["resume_updated_at"] = resumes[0].get("uploaded_at") or datetime.now(timezone.utc).isoformat()
            db.save_user(user)
        elif primary_count > 1:
            primary_id = user.get("primary_resume_id")
            found = False
            for r in resumes:
                if not found and (r.get("id") == primary_id or primary_id is None):
                    r["is_primary"] = True
                    found = True
                else:
                    r["is_primary"] = False
            db.save_user(user)

    return resumes


@app.route("/api/resume-status")
@login_required
def api_resume_status():
    user = get_current_user()
    resumes = _ensure_user_resumes(user)
    primary = next((r for r in resumes if r.get("is_primary")), None)

    primary_info = None
    extraction_status = None
    extraction_error = None
    role_recommendations = []
    candidate_profile_dict = None

    if primary:
        resume_text = primary.get("resume_text", "")
        extraction_status = primary.get("extraction_status")
        extraction_error = primary.get("extraction_error")
        if not extraction_status:
            extraction_status = "ok" if resume_text.strip() else "empty"

        primary_info = {
            "id": primary["id"],
            "filename": primary["filename"],
            "size_bytes": primary.get("size_bytes", 0),
            "size_kb": primary.get("size_kb", 0),
            "modified": primary.get("uploaded_at"),
            "chars_extracted": len(resume_text),
            "extraction_status": extraction_status,
            "extraction_error": extraction_error,
            "is_primary": True,
        }

        if resume_text.strip():
            profile_obj = candidate_profiler.profile_candidate(resume_text)
            candidate_profile_dict = profile_obj.to_dict()
            uid = user.get("user_id") or user.get("email")
            user_prof = db.get_user_profile(uid) or {}
            target_prefs = user_prof.get("target_roles", [])
            recs = role_recommender.recommend_roles(profile_obj, user_profile=target_prefs)
            role_recommendations = [r.to_dict() for r in recs]

    resumes_summary = [
        {
            "id": r["id"],
            "filename": r["filename"],
            "size_bytes": r.get("size_bytes", 0),
            "size_kb": r.get("size_kb", 0),
            "uploaded_at": r.get("uploaded_at"),
            "is_primary": bool(r.get("is_primary")),
            "chars_extracted": len(r.get("resume_text", "")),
            "extraction_status": r.get("extraction_status", "ok" if r.get("resume_text", "").strip() else "empty"),
            "extraction_error": r.get("extraction_error"),
        }
        for r in resumes
    ]

    return jsonify({
        "authenticated": True,
        "resume": primary_info,
        "has_resume": primary_info is not None,
        "resumes": resumes_summary,
        "primary_resume_id": primary.get("id") if primary else None,
        "primary_resume_filename": primary.get("filename") if primary else None,
        "extraction_status": extraction_status,
        "extraction_error": extraction_error,
        "candidate_profile": candidate_profile_dict,
        "role_recommendations": role_recommendations,
    })


@app.route("/api/upload-resume", methods=["POST"])
@require_auth
def api_upload_resume():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400

    orig_filename = Path(f.filename).name
    ext = Path(orig_filename).suffix.lower()
    if ext not in ALLOWED_RESUME_EXTS:
        return jsonify({"error": f"Unsupported file type '{ext}'. Use PDF or DOCX."}), 400

    uid = _get_current_user_id()
    user = _find_session_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    res_id = f"res_{uuid.uuid4().hex[:8]}"
    user_resumes_dir = BASE_DIR / "uploads" / "resumes" / uid
    user_resumes_dir.mkdir(parents=True, exist_ok=True)

    saved_file_path = user_resumes_dir / f"{res_id}_{orig_filename}"
    f.save(str(saved_file_path))
    stat = saved_file_path.stat()

    status_info = _extract_resume_status(saved_file_path)
    resume_text = status_info.get("text", "")
    extraction_status = status_info.get("status", "ok" if resume_text else "empty")
    extraction_error = status_info.get("error")

    _ensure_user_resumes(user)
    resumes = user.get("resumes", [])

    # Mark all other resumes as non-primary
    for r in resumes:
        r["is_primary"] = False

    new_resume = {
        "id": res_id,
        "filename": orig_filename,
        "size_bytes": stat.st_size,
        "size_kb": round(stat.st_size / 1024, 1),
        "uploaded_at": datetime.now(timezone.utc).isoformat(),
        "resume_text": resume_text,
        "chars_extracted": len(resume_text),
        "extraction_status": extraction_status,
        "extraction_error": extraction_error,
        "is_primary": True,
        "file_path": str(saved_file_path),
    }
    # Prepend new resume to list so latest is on top
    resumes.insert(0, new_resume)
    user["resumes"] = resumes
    user["primary_resume_id"] = res_id
    user["resume_filename"] = orig_filename
    user["resume_text"] = resume_text
    user["resume_extraction_status"] = extraction_status
    user["resume_extraction_error"] = extraction_error
    user["resume_updated_at"] = new_resume["uploaded_at"]

    # Sync to BASE_DIR / resume{ext} for system-wide fallbacks and auto-apply
    _sync_primary_resume_to_base_dir(new_resume)

    db.save_user(user)

    # Compute candidate profile and role recommendations if text was extracted
    role_recommendations = []
    candidate_profile_dict = None
    if resume_text.strip():
        prof = candidate_profiler.profile_candidate(resume_text)
        candidate_profile_dict = prof.to_dict()
        user_prof = db.get_user_profile(uid) or {}
        target_prefs = user_prof.get("target_roles", [])
        recs = role_recommender.recommend_roles(prof, user_profile=target_prefs)
        role_recommendations = [r.to_dict() for r in recs]

    # Log to agent.log
    log_msg = f"[Primary Resume] User {user.get('email')} uploaded '{orig_filename}' and set it as Primary Resume (status: {extraction_status})."
    app.logger.info(log_msg)
    try:
        if LOG_FILE.exists():
            with open(LOG_FILE, "a", encoding="utf-8") as lf:
                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                lf.write(f"[{now_str}] [INFO] {log_msg}\n")
    except Exception:
        pass

    msg = f"Resume uploaded and set as Primary Resume. The AI Agent will use '{orig_filename}' for all job matching and actions." if extraction_status == "ok" else f"Resume uploaded, but text extraction had issues: {extraction_error or 'no readable text found'}."

    return jsonify({
        "success": True,
        "filename": orig_filename,
        "size_kb": round(stat.st_size / 1024, 1),
        "chars_extracted": len(resume_text),
        "extraction_status": extraction_status,
        "extraction_error": extraction_error,
        "role_recommendations": role_recommendations,
        "candidate_profile": candidate_profile_dict,
        "message": msg,
        "resume_id": res_id,
        "is_primary": True,
    })


@app.route("/api/set-primary-resume", methods=["POST"])
@require_auth
def api_set_primary_resume():
    user = _find_session_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    body = request.get_json(force=True) or {}
    target_id = (body.get("resume_id") or "").strip()
    target_filename = (body.get("filename") or "").strip()

    if not target_id and not target_filename:
        return jsonify({"error": "resume_id or filename is required."}), 400

    _ensure_user_resumes(user)
    resumes = user.get("resumes", [])
    if not resumes:
        return jsonify({"error": "No uploaded resumes found."}), 404

    target = None
    if target_id:
        target = next((r for r in resumes if r.get("id") == target_id), None)
    if not target and target_filename:
        target = next((r for r in resumes if r.get("filename") == target_filename), None)

    if not target:
        return jsonify({"error": "Specified resume not found."}), 404

    # Ensure strictly one resume is primary
    for r in resumes:
        r["is_primary"] = (r.get("id") == target["id"])

    user["primary_resume_id"] = target["id"]
    user["resume_filename"] = target["filename"]
    user["resume_text"] = target.get("resume_text", "")
    user["resume_extraction_status"] = target.get("extraction_status", "ok" if target.get("resume_text", "").strip() else "empty")
    user["resume_extraction_error"] = target.get("extraction_error")
    user["resume_updated_at"] = datetime.now(timezone.utc).isoformat()

    _sync_primary_resume_to_base_dir(target)
    db.save_user(user)

    # Recalculate role recommendations on primary resume switch
    role_recommendations = []
    candidate_profile_dict = None
    rt = target.get("resume_text", "")
    if rt.strip():
        prof = candidate_profiler.profile_candidate(rt)
        candidate_profile_dict = prof.to_dict()
        user_prof = db.get_user_profile(user.get("user_id") or user.get("email")) or {}
        target_prefs = user_prof.get("target_roles", [])
        recs = role_recommender.recommend_roles(prof, user_profile=target_prefs)
        role_recommendations = [r.to_dict() for r in recs]

    log_msg = f"[Primary Resume] Switched primary resume to '{target['filename']}' for {user.get('email')}."
    app.logger.info(log_msg)
    try:
        if LOG_FILE.exists():
            with open(LOG_FILE, "a", encoding="utf-8") as lf:
                now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                lf.write(f"[{now_str}] [INFO] {log_msg}\n")
    except Exception:
        pass

    return jsonify({
        "success": True,
        "message": f"Primary resume updated to '{target['filename']}'. The AI Agent will use this resume as its source of truth.",
        "primary_resume_id": target["id"],
        "primary_resume_filename": target["filename"],
        "role_recommendations": role_recommendations,
        "candidate_profile": candidate_profile_dict,
    })


@app.route("/api/retry-resume-extraction", methods=["POST"])
@require_auth
def api_retry_resume_extraction():
    user = _find_session_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    _ensure_user_resumes(user)
    resumes = user.get("resumes", [])
    primary = next((r for r in resumes if r.get("is_primary")), None)
    if not primary:
        return jsonify({"error": "No primary resume found to re-extract."}), 404

    fp = primary.get("file_path")
    if not fp or not os.path.exists(fp):
        for ext in ALLOWED_RESUME_EXTS:
            candidate = BASE_DIR / f"resume{ext}"
            if candidate.exists():
                fp = str(candidate)
                break

    if not fp or not os.path.exists(fp):
        return jsonify({"error": "Resume file does not exist on disk."}), 404

    status_info = _extract_resume_status(fp)
    resume_text = status_info.get("text", "")
    extraction_status = status_info.get("status", "ok" if resume_text else "empty")
    extraction_error = status_info.get("error")

    primary["resume_text"] = resume_text
    primary["chars_extracted"] = len(resume_text)
    primary["extraction_status"] = extraction_status
    primary["extraction_error"] = extraction_error
    primary["modified"] = datetime.now(timezone.utc).isoformat()

    user["resume_text"] = resume_text
    user["resume_extraction_status"] = extraction_status
    user["resume_extraction_error"] = extraction_error
    user["resume_updated_at"] = primary["modified"]

    db.save_user(user)

    role_recommendations = []
    candidate_profile_dict = None
    if resume_text.strip():
        prof = candidate_profiler.profile_candidate(resume_text)
        candidate_profile_dict = prof.to_dict()
        user_prof = db.get_user_profile(user.get("user_id") or user.get("email")) or {}
        target_prefs = user_prof.get("target_roles", [])
        recs = role_recommender.recommend_roles(prof, user_profile=target_prefs)
        role_recommendations = [r.to_dict() for r in recs]

    msg = f"Resume re-extracted successfully ({len(resume_text)} characters)." if extraction_status == "ok" else f"Re-extraction completed with status: {extraction_status}. {extraction_error or ''}"

    return jsonify({
        "success": True,
        "extraction_status": extraction_status,
        "extraction_error": extraction_error,
        "chars_extracted": len(resume_text),
        "role_recommendations": role_recommendations,
        "candidate_profile": candidate_profile_dict,
        "message": msg,
    })



@app.route("/api/delete-resume", methods=["POST"])
@require_auth
def api_delete_resume():
    user = _find_session_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    body = request.get_json(force=True) or {}
    target_id = (body.get("resume_id") or "").strip()
    if not target_id:
        return jsonify({"error": "resume_id required."}), 400

    _ensure_user_resumes(user)
    resumes = user.get("resumes", [])
    target = next((r for r in resumes if r.get("id") == target_id), None)
    if not target:
        return jsonify({"error": "Resume not found."}), 404

    was_primary = target.get("is_primary", False)
    user["resumes"] = [r for r in resumes if r.get("id") != target_id]

    fp = target.get("file_path")
    if fp and os.path.exists(fp):
        try:
            os.remove(fp)
        except Exception:
            pass

    if was_primary:
        if user["resumes"]:
            new_primary = user["resumes"][0]
            new_primary["is_primary"] = True
            user["primary_resume_id"] = new_primary["id"]
            user["resume_filename"] = new_primary["filename"]
            user["resume_text"] = new_primary.get("resume_text", "")
            user["resume_updated_at"] = datetime.now(timezone.utc).isoformat()
            _sync_primary_resume_to_base_dir(new_primary)
        else:
            user["primary_resume_id"] = None
            user["resume_filename"] = None
            user["resume_text"] = ""
            for ext in ALLOWED_RESUME_EXTS:
                old_p = BASE_DIR / f"resume{ext}"
                if old_p.exists():
                    try:
                        old_p.unlink()
                    except Exception:
                        pass

    db.save_user(user)

    log_msg = f"[Primary Resume] User {user.get('email')} removed resume '{target['filename']}'."
    app.logger.info(log_msg)

    return jsonify({
        "success": True,
        "message": f"Resume '{target['filename']}' deleted.",
        "primary_resume_id": user.get("primary_resume_id"),
        "primary_resume_filename": user.get("resume_filename"),
    })



@app.route("/api/applied-jobs")
@require_auth
def api_applied_jobs():
    try:
        uid = _get_current_user_id()
        data = db.load_applied(user_id=uid)
        jobs = []
        for jid, info in data.items():
            j = dict(info)
            j["id"] = j.get("id") or j.get("job_id") or jid
            j["job_id"] = j["id"]
            j["application_note"] = j.get("application_note") or j.get("note") or ""
            j["note"] = j["application_note"]
            jobs.append(j)
        jobs.sort(key=lambda j: j.get("applied_at", j.get("updated_at", "")), reverse=True)

        status_filter = request.args.get("status", "").strip().lower()
        if status_filter:
            jobs = [j for j in jobs if (j.get("status") or "").lower() == status_filter]

        status_counts = {}
        for info in data.values():
            s = (info.get("status") or "applied").lower()
            status_counts[s] = status_counts.get(s, 0) + 1

        in_progress = sum(1 for j in data.values() if j.get("status") in ("in_progress", "ready_to_apply"))
        submitted = sum(1 for j in data.values() if j.get("status") in ("submitted", "applied"))
        return jsonify({
            "jobs": jobs,
            "total": len(jobs),
            "status_counts": status_counts,
            "in_progress": in_progress,
            "submitted": submitted,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500



# ── Manual Job Search Trigger & Concurrency Control ──────────────────────────

_active_searches: set[str] = set()
_active_searches_lock = threading.Lock()


def _user_has_resume(user: dict) -> bool:
    """Check whether user has an uploaded/parsed primary resume or resume text."""
    if not user:
        return False
    resumes = _ensure_user_resumes(user)
    primary = next((r for r in resumes if r.get("is_primary")), None)
    if primary and (primary.get("resume_text") or primary.get("file_path")):
        return True
    return bool(user.get("resume_text"))


@app.route("/api/start-search", methods=["POST"])
@require_auth
def api_start_search():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required. Please log in."}), 401

    if not _user_has_resume(user):
        return jsonify({
            "success": False,
            "status": "error",
            "message": "Please upload a resume before starting a job search.",
            "error": "Please upload a resume before starting a job search.",
        }), 400

    uid = user.get("user_id") or user.get("email")
    with _active_searches_lock:
        if uid in _active_searches:
            return jsonify({
                "success": False,
                "status": "already_running",
                "message": "A job search is already running for your account.",
                "error": "A job search is already running for your account.",
            }), 409
        _active_searches.add(uid)

    def _execute_search():
        try:
            import job_search_agent
            dry_run = app.config.get("AGENT_DRY_RUN", False)
            job_search_agent.run_search_for_user(user, dry_run=dry_run)
        except Exception as e:
            app.logger.error(f"[StartSearch] Error running search for {uid}: {e}", exc_info=True)
        finally:
            with _active_searches_lock:
                _active_searches.discard(uid)

    if app.config.get("SYNCHRONOUS_SEARCH"):
        _execute_search()
    else:
        search_thread = threading.Thread(
            target=_execute_search,
            daemon=True,
            name=f"search-{uid}"
        )
        search_thread.start()

    return jsonify({
        "success": True,
        "status": "started",
        "message": "Job search started",
    }), 200


@app.route("/api/search-status")
@require_auth
def api_search_status():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required. Please log in."}), 401

    uid = user.get("user_id") or user.get("email")
    with _active_searches_lock:
        is_running = uid in _active_searches

    return jsonify({
        "running": is_running,
        "status": "running" if is_running else "idle",
    })


# ── Profile, Settings, Notifications & Coaching Endpoints (Task 2) ───────────

@app.route("/api/profile", methods=["GET", "POST"])
@login_required
def api_profile():
    """Retrieve or update the authenticated user's profile information."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    uid = user["user_id"]

    if request.method == "GET":
        profile = db.get_user_profile(uid) or {}
        merged = {
            "name": profile.get("name") or user.get("name") or "",
            "email": user.get("email") or "",
            "headline": profile.get("headline", ""),
            "target_roles": profile.get("target_roles", []),
            "skills": profile.get("skills", []),
            "experience_years": profile.get("experience_years", 0),
            "location": profile.get("location", ""),
            "github_url": profile.get("github_url", ""),
            "linkedin_url": profile.get("linkedin_url", ""),
            "portfolio_url": profile.get("portfolio_url", ""),
            "bio": profile.get("bio", ""),
            "updated_at": profile.get("updated_at"),
        }
        return jsonify({"success": True, "profile": merged})

    # POST: Update profile
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request body"}), 400

    name = str(body.get("name", "")).strip()[:100]
    headline = str(body.get("headline", "")).strip()[:150]
    location = str(body.get("location", "")).strip()[:100]
    github_url = str(body.get("github_url", "")).strip()[:200]
    linkedin_url = str(body.get("linkedin_url", "")).strip()[:200]
    portfolio_url = str(body.get("portfolio_url", "")).strip()[:200]
    bio = str(body.get("bio", "")).strip()[:1500]

    try:
        experience_years = float(body.get("experience_years", 0))
        if experience_years < 0 or experience_years > 50:
            experience_years = 0
    except (ValueError, TypeError):
        experience_years = 0

    # Skills parsing: accept list or comma-separated string
    raw_skills = body.get("skills", [])
    if isinstance(raw_skills, str):
        skills = [s.strip() for s in raw_skills.split(",") if s.strip()]
    elif isinstance(raw_skills, list):
        skills = [str(s).strip() for s in raw_skills if str(s).strip()]
    else:
        skills = []
    skills = skills[:50]

    # Target roles parsing
    raw_roles = body.get("target_roles", [])
    if isinstance(raw_roles, str):
        target_roles = [r.strip() for r in raw_roles.split(",") if r.strip()]
    elif isinstance(raw_roles, list):
        target_roles = [str(r).strip() for r in raw_roles if str(r).strip()]
    else:
        target_roles = []
    target_roles = target_roles[:20]

    profile_data = {
        "name": name or user.get("name") or "",
        "headline": headline,
        "target_roles": target_roles,
        "skills": skills,
        "experience_years": experience_years,
        "location": location,
        "github_url": github_url,
        "linkedin_url": linkedin_url,
        "portfolio_url": portfolio_url,
        "bio": bio,
    }

    db.save_user_profile(profile_data, user_id=uid)

    # Sync name into user record if provided
    if name and name != user.get("name"):
        user["name"] = name
        db.save_user(user)

    return jsonify({"success": True, "message": "Profile updated successfully", "profile": profile_data})


@app.route("/api/settings", methods=["GET", "POST"])
@login_required
def api_settings():
    """Retrieve or update genuinely supported application preferences."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    uid = user["user_id"]

    defaults = {
        "similarity_threshold": float(_gcfg("similarity_threshold", 0.08)),
        "prefer_remote": bool(_gcfg("prefer_remote", True)),
        "preferred_locations": list(_gcfg("preferred_locations", ["India", "Remote"])),
        "level_filters": list(_gcfg("level_filters", ["intern", "internship", "entry level", "junior"])),
        "check_interval_hours": int(_gcfg("check_interval_hours", 2)),
        "auto_apply_threshold": float(_gcfg("auto_apply_threshold", 0.25)),
        "auto_apply_enabled": bool(_gcfg("auto_apply_enabled", False)),
        "unstop_include_hackathons": bool(_gcfg("unstop_include_hackathons", True)),
        "cover_letter_template": str(_gcfg("cover_letter_template", "")),
    }

    if request.method == "GET":
        saved = db.get_user_settings(uid) or {}
        merged = {**defaults}
        for k in defaults:
            if k in saved:
                merged[k] = saved[k]
        return jsonify({"success": True, "settings": merged})

    # POST: Update settings
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request body"}), 400

    settings_data = {}

    # Similarity threshold (0.01 - 0.99)
    if "similarity_threshold" in body:
        try:
            th = float(body["similarity_threshold"])
            if 0.01 <= th <= 0.99:
                settings_data["similarity_threshold"] = round(th, 2)
        except (ValueError, TypeError):
            pass

    # Auto apply threshold (0.01 - 0.99)
    if "auto_apply_threshold" in body:
        try:
            ath = float(body["auto_apply_threshold"])
            if 0.01 <= ath <= 0.99:
                settings_data["auto_apply_threshold"] = round(ath, 2)
        except (ValueError, TypeError):
            pass

    # Check interval hours (1 - 48)
    if "check_interval_hours" in body:
        try:
            ci = int(body["check_interval_hours"])
            if 1 <= ci <= 48:
                settings_data["check_interval_hours"] = ci
        except (ValueError, TypeError):
            pass

    # Booleans
    if "prefer_remote" in body:
        settings_data["prefer_remote"] = bool(body["prefer_remote"])
    if "auto_apply_enabled" in body:
        settings_data["auto_apply_enabled"] = bool(body["auto_apply_enabled"])
    if "unstop_include_hackathons" in body:
        settings_data["unstop_include_hackathons"] = bool(body["unstop_include_hackathons"])

    # Lists
    if "preferred_locations" in body:
        locs = body["preferred_locations"]
        if isinstance(locs, str):
            locs = [l.strip() for l in locs.split(",") if l.strip()]
        if isinstance(locs, list):
            settings_data["preferred_locations"] = [str(l).strip() for l in locs if str(l).strip()][:30]

    if "level_filters" in body:
        levels = body["level_filters"]
        if isinstance(levels, str):
            levels = [lv.strip() for lv in levels.split(",") if lv.strip()]
        if isinstance(levels, list):
            settings_data["level_filters"] = [str(lv).strip().lower() for lv in levels if str(lv).strip()][:20]

    if "cover_letter_template" in body:
        settings_data["cover_letter_template"] = str(body["cover_letter_template"])[:2000]

    # Merge with existing settings and save
    existing = db.get_user_settings(uid) or {}
    updated = {**defaults, **existing, **settings_data}
    db.save_user_settings(updated, user_id=uid)

    return jsonify({"success": True, "message": "Settings saved successfully", "settings": updated})


@app.route("/api/notifications/status", methods=["GET"])
@login_required
def api_notifications_status():
    """Report actual configured notification delivery channels and verification state."""
    from a_jent import notifications

    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    sendgrid_configured = bool(notifications.SENDGRID_API_KEY and notifications.SENDGRID_API_KEY.startswith("SG."))
    gmail_configured = bool(notifications.GMAIL_ADDRESS and notifications.GMAIL_APP_PASSWORD)
    telegram_configured = bool(notifications.TELEGRAM_BOT_TOKEN and notifications.TELEGRAM_CHAT_ID)
    discord_configured = bool(notifications.DISCORD_WEBHOOK_URL and "discord.com" in notifications.DISCORD_WEBHOOK_URL)
    zapier_configured = bool(notifications.ZAPIER_WEBHOOK_URL and "hooks.zapier.com" in notifications.ZAPIER_WEBHOOK_URL)

    channels = [
        {
            "id": "sendgrid",
            "name": "SendGrid API",
            "type": "email",
            "configured": sendgrid_configured,
            "status": "Ready (Primary Gateway)" if sendgrid_configured else "Not Configured",
            "description": "Enterprise cloud email delivery with high inbox deliverability.",
            "requires": "SENDGRID_API_KEY in .env or config.yaml",
        },
        {
            "id": "gmail",
            "name": "Direct Gmail SMTP",
            "type": "email",
            "configured": gmail_configured,
            "status": "Ready (Fallback SMTP)" if gmail_configured else "Not Configured",
            "description": "Standard SMTP delivery via your Google Workspace or Gmail App Password.",
            "requires": "GMAIL_ADDRESS & GMAIL_APP_PASSWORD",
        },
        {
            "id": "telegram",
            "name": "Telegram Bot",
            "type": "mobile",
            "configured": telegram_configured,
            "status": "Ready (Instant Push)" if telegram_configured else "Not Configured",
            "description": "Instant messaging alerts sent directly to your Telegram chat or channel.",
            "requires": "TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID",
        },
        {
            "id": "discord",
            "name": "Discord Webhook",
            "type": "webhook",
            "configured": discord_configured,
            "status": "Ready (Channel Alerts)" if discord_configured else "Not Configured",
            "description": "Embed notifications formatted for developer servers and community channels.",
            "requires": "DISCORD_WEBHOOK_URL",
        },
        {
            "id": "zapier",
            "name": "Zapier Catch Hook",
            "type": "automation",
            "configured": zapier_configured,
            "status": "Ready (Catch Hook)" if zapier_configured else "Not Configured",
            "description": "Custom automations connecting jobs to Google Sheets, Notion, or Slack.",
            "requires": "ZAPIER_WEBHOOK_URL",
        },
    ]

    active_count = sum(1 for c in channels if c["configured"])

    return jsonify({
        "success": True,
        "channels": channels,
        "active_channel_count": active_count,
        "delivery_guarantee": "Strict verification: Delivery is only confirmed when external provider endpoints return HTTP 200/202.",
        "subscription_active": user.get("subscription_status") in ("active", "trial", "dev") or not SUBSCRIPTION_REQ,
    })


@app.route("/")
def index():
    return send_from_directory(str(DASHBOARD_DIR), "index.html")


# -- Main ---------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.environ.get("DASHBOARD_PORT", 8765))
    print(f"\n  A-Jent (Autonomous Job Exploration and Navigation Tool) Dashboard running at http://localhost:{port}")
    print(f"  Reading data from: {BASE_DIR}\n")
    app.run(host="127.0.0.1", port=port, debug=False)
