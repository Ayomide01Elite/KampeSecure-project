"""Tests for LLM Providers and Factory."""

import pytest
from kampe.engine.llm.base import LLMProvider
from kampe.engine.llm.factory import get_llm_provider
from kampe.engine.llm.mock import MockLLMProvider
from kampe.engine.llm.anthropic import AnthropicProvider
from kampe.engine.llm.gemini import GeminiProvider


def test_mock_provider_defaults():
    provider = get_llm_provider(live_llm=False)
    assert isinstance(provider, MockLLMProvider)
    assert provider.provider_name == "mock"

    res = provider.generate("Please triage this finding")
    assert "true_positive" in res


def test_live_llm_flag_required_for_external_providers():
    # Even if environment specifies anthropic or gemini, live_llm=False forces MockLLMProvider
    provider = get_llm_provider(live_llm=False, provider_name="anthropic")
    assert isinstance(provider, MockLLMProvider)

    provider2 = get_llm_provider(live_llm=False, provider_name="gemini")
    assert isinstance(provider2, MockLLMProvider)


def test_external_providers_require_api_keys(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider()

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        GeminiProvider()
