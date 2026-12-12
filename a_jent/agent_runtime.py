"""Hybrid planning, routing, orchestration, and specialist agent runtime."""
from __future__ import annotations
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any
from a_jent.llm_client import LlamaClient
from a_jent.agents import DiscoveryAgent, ResumeAgent, MatchingAgent, ExplanationAgent

log = logging.getLogger("a_jent.agents")

class TaskPlanner:
    def plan(self, message: str) -> dict:
        text = (message or "").lower()
        if any(k in text for k in ("resume", "cv", "my skills", "profile")):
            task = "resume"
        elif any(k in text for k in ("match", "fit", "suitable", "score", "recommend")):
            task = "matching"
        elif any(k in text for k in ("why", "explain", "reason", "requirements")):
            task = "explanation"
        elif any(k in text for k in ("find", "discover", "search", "jobs", "internship", "vacancy")):
            task = "discovery"
        else:
            task = "general"
        return {"task_id": str(uuid.uuid4()), "task": task, "created_at": datetime.now(timezone.utc).isoformat(), "input": message}

class AgentRouter:
    def __init__(self):
        self.agents = {"discovery": DiscoveryAgent(), "resume": ResumeAgent(), "matching": MatchingAgent(), "explanation": ExplanationAgent()}
    def dispatch(self, plan: dict, context: dict | None = None) -> dict:
        task = plan["task"]
        if task == "general":
            return {"agent": "orchestrator", "result": "I can help discover jobs, inspect your resume, match opportunities, and explain match results. Tell me which task you want to perform."}
        return {"agent": task, "result": self.agents[task].run(plan.get("input", ""), context or {})}

class HybridOrchestrator:
    """Deterministic Python agents for actions; Llama 3.3 for language and synthesis."""
    def __init__(self, llm=None, router=None):
        self.llm = llm or LlamaClient()
        self.planner = TaskPlanner()
        self.router = router or AgentRouter()
    def run(self, message: str, context: dict | None = None) -> dict:
        plan = self.planner.plan(message)
        routed = self.router.dispatch(plan, context)
        answer = routed["result"]
        if self.llm.configured and plan["task"] in ("general", "explanation"):
            try:
                answer = self.llm.chat([{"role":"system","content":"You are A-JENT, a job discovery and resume assistant. Use only supplied context; do not invent jobs or candidate facts."},{"role":"user","content":message + "\n\nContext:\n" + json.dumps(answer, default=str)[:12000]}])
            except Exception:
                log.exception("Llama synthesis failed; returning deterministic agent result")
        return {"task_id": plan["task_id"], "task": plan["task"], "agent": routed["agent"], "answer": answer, "created_at": plan["created_at"], "llm": self.llm.model if self.llm.configured else "disabled"}
