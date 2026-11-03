"""Anthropic LLM Provider implementation.

SECURITY:
- API key read strictly from ANTHROPIC_API_KEY environment variable.
- Key is never logged, printed, or exported.
"""

from typing import Optional
import httpx
from kampe.config import get_anthropic_api_key, get_patch_model, get_triage_model
from kampe.engine.llm.base import LLMProvider


class AnthropicProvider(LLMProvider):
    """Anthropic Claude API provider."""

    def __init__(self, model: Optional[str] = None) -> None:
        self.api_key = get_anthropic_api_key()
        if not self.api_key:
            raise ValueError("ANTHROPIC_API_KEY environment variable is not set.")
        self.model = model or get_patch_model() or "claude-3-5-sonnet-20241022"

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        """Call Anthropic Messages API."""
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": self.model,
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            payload["system"] = system

        with httpx.Client(timeout=30.0) as client:
            resp = client.post("https://api.anthropic.com/v1/messages", headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["content"][0]["text"]
