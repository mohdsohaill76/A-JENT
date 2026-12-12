"""OpenAI-compatible cloud client for Llama 3.3; safely degrades when unconfigured."""
import os
import requests

class LlamaClient:
    def __init__(self, base_url=None, api_key=None, model=None, timeout=None):
        self.base_url = (base_url or os.getenv("LLAMA_API_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.getenv("LLAMA_API_KEY", "")
        self.model = model or os.getenv("LLAMA_MODEL", "llama-3.3-70b-versatile")
        self.timeout = int(timeout or os.getenv("LLAMA_TIMEOUT_SECONDS", "45"))

    @property
    def configured(self):
        return bool(self.base_url and self.api_key)

    def chat(self, messages, temperature=0.2, max_tokens=900):
        if not self.configured:
            raise RuntimeError("Llama cloud API is not configured. Set LLAMA_API_BASE_URL and LLAMA_API_KEY.")
        url = self.base_url if self.base_url.endswith("/chat/completions") else self.base_url + "/chat/completions"
        response = requests.post(url, headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}, json={"model": self.model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}, timeout=self.timeout)
        response.raise_for_status()
        payload = response.json()
        return payload["choices"][0]["message"]["content"]
