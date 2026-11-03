"""Abstract base class for LLM providers."""

from abc import ABC, abstractmethod
from typing import Optional


class LLMProvider(ABC):
    """Abstract interface for LLM model interactions."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Name of the provider implementation."""
        pass

    @abstractmethod
    def generate(self, prompt: str, system: Optional[str] = None) -> str:
        """Generate text completion from prompt and optional system instruction.

        Args:
            prompt: User/task prompt text.
            system: Optional system instruction.

        Returns:
            String completion from model.
        """
        pass
