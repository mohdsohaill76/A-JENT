"""Resume agent uses existing parser and candidate profiler."""
from a_jent import resume_parser, candidate_profiler
class ResumeAgent:
    def run(self, message, context):
        path = context.get("resume_path") or resume_parser.RESUME_PATH
        text = resume_parser.extract_resume_text(path)
        profile = candidate_profiler.profile_candidate(text) if text else None
        if hasattr(profile, "to_dict"):
            profile = profile.to_dict()
        return {"resume_available": bool(text), "resume_path": path if text else None, "profile": profile, "message": "Resume profile extracted." if text else "No readable resume found. Upload a PDF or DOCX resume first."}
