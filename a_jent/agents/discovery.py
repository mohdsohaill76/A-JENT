"""Discovery agent reuses the repository's compliant public job-source adapters."""
from a_jent import job_sources
class DiscoveryAgent:
    def run(self, message, context):
        jobs, counts = job_sources.fetch_all_sources()
        terms = [t for t in (context.get("keywords") or []) if isinstance(t, str)]
        query = (message + " " + " ".join(terms)).lower()
        if query.strip():
            tokens = [t for t in query.split() if len(t) > 2]
            jobs = [j for j in jobs if not tokens or any(t in (str(j.get("title",""))+" "+str(j.get("description",""))).lower() for t in tokens)]
        return {"count": len(jobs), "source_counts": counts, "jobs": jobs[:50]}
