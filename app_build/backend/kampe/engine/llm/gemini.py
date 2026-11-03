"""Gemini LLM Provider implementation.

IMPORTANT SECURITY & POLICY NOTICE:
The Gemini free tier is only for synthetic benchmark data, never real code.
API key is read strictly from GEMINI_API_KEY environment variable.
Key is never logged, printed, or exported.
"""

from typing import Optional
import httpx
from kampe.config import get_gemini_api_key, get_patch_model, get_triage_model
from kampe.engine.llm.base import LLMProvider


class GeminiProvider(LLMProvider):
    """Google Gemini API provider."""

    def __init__(self, model: Optional[str] = None) -> None:
        self.api_key = get_gemini_api_key()
        if not self.api_key:
            raise ValueError("GEMINI_API_KEY environment variable is not set.")
        self.model = model or get_patch_model() or "gemini-1.5-pro"

    @property
    def provider_name(self) -> str:
        return "gemini"

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        """Call Gemini generateContent REST API."""
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        contents = [{"parts": [{"text": prompt}]}]
        payload = {"contents": contents}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}

        with httpx.Client(timeout=30.0) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]
