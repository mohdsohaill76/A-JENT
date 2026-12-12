"""Matching agent combines the existing TF-IDF matcher with candidate context."""
from a_jent import resume_parser, job_sources, job_matcher
class MatchingAgent:
    def run(self, message, context):
        resume_text = context.get("resume_text") or resume_parser.extract_resume_text(context.get("resume_path") or resume_parser.RESUME_PATH)
        if not resume_text:
            return {"matches": [], "message": "Upload a readable PDF or DOCX resume before matching."}
        jobs = context.get("jobs")
        if jobs is None:
            jobs, _ = job_sources.fetch_all_sources()
        ranked = job_matcher.rank_by_similarity(resume_text, list(jobs), similarity_threshold=context.get("similarity_threshold"))
        return {"count": len(ranked), "matches": ranked[:50]}
