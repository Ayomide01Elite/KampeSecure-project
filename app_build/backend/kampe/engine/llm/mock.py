"""Mock LLM Provider for offline, deterministic execution.

Zero external network calls, zero API costs.
Default provider for all tests and non-live evaluations.
"""

import json
from typing import Optional
from kampe.engine.llm.base import LLMProvider


class MockLLMProvider(LLMProvider):
    """Deterministic offline mock provider."""

    @property
    def provider_name(self) -> str:
        return "mock"

    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        """Return deterministic mocked completions based on prompt content."""
        prompt_lower = prompt.lower()

        # Triage request
        if "triage" in prompt_lower or "verdict" in prompt_lower:
            return json.dumps({
                "verdict": "true_positive",
                "confidence": 1.0,
                "reasoning": "Confirmed security finding requiring remediation."
            })

        # Fix planning / Patch request for credentials
        if "credential" in prompt_lower or "secret" in prompt_lower:
            return json.dumps({
                "strategy": "environment_variable_lookup",
                "env_var_name": "API_KEY",
                "explanation": "Replace raw credential literal with environment variable read."
            })

        # Fix planning / Patch request for CI/CD
        if "cicd" in prompt_lower or "workflow" in prompt_lower or "action" in prompt_lower:
            return json.dumps({
                "strategy": "workflow_hardening",
                "explanation": "Apply least-privilege permissions, pin action SHAs, and isolate untrusted context expressions."
            })

        # Fallback default response
        return "Mock LLM completion: success."
