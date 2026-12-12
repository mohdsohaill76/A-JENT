"""Flask blueprint exposing the hybrid agent API."""
from flask import Blueprint, request, jsonify, session
from a_jent.agent_runtime import HybridOrchestrator
from a_jent.monitoring import record_request, record_error, health
_orchestrator = HybridOrchestrator()
def create_agent_blueprint(auth_required):
    bp = Blueprint("a_jent_agents", __name__)
    @bp.get("/api/agent/health")
    def agent_health(): return jsonify(health())
    @bp.post("/api/agent/chat")
    @auth_required
    def agent_chat():
        payload = request.get_json(silent=True) or {}
        message = str(payload.get("message") or "").strip()
        if not message: return jsonify({"error":{"code":"INVALID_INPUT","message":"message is required"}}), 400
        if len(message) > 8000: return jsonify({"error":{"code":"INPUT_TOO_LARGE","message":"message must be 8000 characters or fewer"}}), 413
        record_request()
        try:
            context = payload.get("context") if isinstance(payload.get("context"), dict) else {}
            context["user_id"] = session.get("user_id")
            return jsonify(_orchestrator.run(message, context))
        except Exception:
            record_error()
            import logging
            logging.getLogger(__name__).exception("Agent request failed")
            return jsonify({"error":{"code":"AGENT_EXECUTION_FAILED","message":"The agent could not complete this request."}}), 500
    return bp
