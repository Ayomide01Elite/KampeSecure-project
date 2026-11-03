"""Factory for creating LLM providers according to flags and config."""

from typing import Optional
from kampe.config import get_llm_provider as get_configured_provider
from kampe.engine.llm.anthropic import AnthropicProvider
from kampe.engine.llm.base import LLMProvider
from kampe.engine.llm.gemini import GeminiProvider
from kampe.engine.llm.mock import MockLLMProvider


def get_llm_provider(
    live_llm: bool = False,
    provider_name: Optional[str] = None,
    model: Optional[str] = None,
) -> LLMProvider:
    """Return appropriate LLMProvider instance.

    CRITICAL SECURITY RULE:
    Unless live_llm is explicitly True, always returns MockLLMProvider.
    Zero external calls without explicit user opt-in.
    """
    if not live_llm:
        return MockLLMProvider()

    target_provider = (provider_name or get_configured_provider() or "mock").lower()

    if target_provider == "anthropic":
        return AnthropicProvider(model=model)
    elif target_provider == "gemini":
        return GeminiProvider(model=model)
    elif target_provider == "mock":
        return MockLLMProvider()
    else:
        raise ValueError(f"Unknown LLM provider: {target_provider}")
