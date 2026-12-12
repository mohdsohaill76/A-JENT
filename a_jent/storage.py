"""Optional vector and object storage adapters with local-safe defaults."""
import os
from pathlib import Path
class ObjectStorage:
    def __init__(self, root=None): self.root = Path(root or os.getenv("OBJECT_STORAGE_LOCAL_DIR", "data/objects"))
    def put(self, key, data: bytes):
        target = (self.root / key).resolve(); root = self.root.resolve()
        if root not in target.parents and target != root: raise ValueError("Invalid object key")
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(data); return str(target)
class ResumeVectorStore:
    def __init__(self, collection="resume_profiles"):
        self.collection = collection; self._client = None; self._collection = None
        try:
            import chromadb
            self._client = chromadb.PersistentClient(path=os.getenv("CHROMA_PERSIST_DIR", "data/chroma"))
            self._collection = self._client.get_or_create_collection(collection)
        except ImportError: pass
    @property
    def available(self): return self._collection is not None
    def upsert(self, user_id, text, metadata=None):
        if not self.available: return False
        self._collection.upsert(ids=[str(user_id)], documents=[text], metadatas=[metadata or {}]); return True
    def query(self, text, limit=5):
        if not self.available: return []
        return self._collection.query(query_texts=[text], n_results=limit)
