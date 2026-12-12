"""Explanation agent returns evidence-grounded matching guidance."""
from a_jent import resume_parser, job_sources, job_matcher
class ExplanationAgent:
    def run(self, message, context):
        jobs = context.get("jobs")
        resume_text = context.get("resume_text") or resume_parser.extract_resume_text(context.get("resume_path") or resume_parser.RESUME_PATH)
        if not resume_text:
            return {"explanation": "Upload a readable resume so explanations can be grounded in your actual skills."}
        if jobs is None:
            jobs, _ = job_sources.fetch_all_sources()
        ranked = job_matcher.rank_by_similarity(resume_text, list(jobs), similarity_threshold=0.0)
        if not ranked:
            return {"explanation": "No job records were available to explain."}
        top = ranked[:10]
        return {"explanation": "Matches are ranked using TF-IDF cosine similarity against your resume text, with the existing title boost. Scores indicate text similarity, not a guarantee of selection.", "top_matches": [{"title":j.get("title"),"company":j.get("company"),"score":j.get("score"),"source":j.get("source"),"url":j.get("url")} for j in top]}
