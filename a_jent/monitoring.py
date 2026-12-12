"""Structured health and lightweight operational counters."""
import logging, os
from datetime import datetime, timezone
log = logging.getLogger("a_jent.monitoring")
_COUNTERS = {"agent_requests": 0, "agent_errors": 0}
def record_request(): _COUNTERS["agent_requests"] += 1
def record_error(): _COUNTERS["agent_errors"] += 1
def health():
    return {"status":"ok", "timestamp":datetime.now(timezone.utc).isoformat(), "llama_configured":bool(os.getenv("LLAMA_API_BASE_URL") and os.getenv("LLAMA_API_KEY")), "counters":dict(_COUNTERS)}
