"""Secret Masking and Redaction Engine.

SECURITY REQUIREMENTS:
1. Sequential counter masks: Uses '[SECRET_1]', '[SECRET_2]', etc.
2. Hashes (SHA-256) are strictly forbidden because they leak entropy,
   length, and can be cracked with rainbow tables for known dictionaries.
3. Raw secrets must never appear in logs, console output, or LLM prompts.
4. Bidirectional mapping is maintained strictly in volatile memory.
"""

from typing import Dict, List, Optional, Tuple
import re


class SecretMasker:
    """Session-scoped secret masking and redaction registry."""

    def __init__(self) -> None:
        self._secret_to_mask: Dict[str, str] = {}
        self._mask_to_secret: Dict[str, str] = {}
        self._counter: int = 0

    def register_secret(self, secret: str) -> str:
        """Register a secret and return its sequential mask label (e.g. '[SECRET_1]').
        
        If the secret is already registered, returns the existing mask.
        """
        if not secret or not isinstance(secret, str):
            return ""
        
        secret_clean = secret.strip()
        if not secret_clean:
            return ""

        if secret_clean in self._secret_to_mask:
            return self._secret_to_mask[secret_clean]

        self._counter += 1
        mask = f"[SECRET_{self._counter}]"
        self._secret_to_mask[secret_clean] = mask
        self._mask_to_secret[mask] = secret_clean
        return mask

    def mask_text(self, text: str, secrets: Optional[List[str]] = None) -> str:
        """Replace all registered and supplied secrets with their [SECRET_N] masks.
        
        Longer secrets are replaced first to prevent partial substring collision.
        """
        if not text:
            return ""

        if secrets:
            for s in secrets:
                self.register_secret(s)

        if not self._secret_to_mask:
            return text

        # Sort secrets by length descending to avoid partial matches
        sorted_secrets = sorted(self._secret_to_mask.keys(), key=len, reverse=True)
        masked = text
        for s in sorted_secrets:
            mask = self._secret_to_mask[s]
            masked = masked.replace(s, mask)

        return masked

    def unmask_text(self, masked_text: str) -> str:
        """Restore original secrets from [SECRET_N] masks in volatile memory."""
        if not masked_text:
            return ""

        unmasked = masked_text
        for mask, secret in self._mask_to_secret.items():
            unmasked = unmasked.replace(mask, secret)

        return unmasked

    def redact_for_logs(self, text: str) -> str:
        """Redact all known secrets for safe console logging or error reporting."""
        if not text:
            return ""
        
        # Replace masks and raw secrets with safe indicator
        safe_text = self.mask_text(text)
        return safe_text

    def get_mask(self, secret: str) -> Optional[str]:
        """Get the mask for a secret if registered."""
        return self._secret_to_mask.get(secret.strip())

    def get_secret(self, mask: str) -> Optional[str]:
        """Get the secret for a mask if registered."""
        return self._mask_to_secret.get(mask.strip())

    def clear(self) -> None:
        """Clear the in-memory mask registry."""
        self._secret_to_mask.clear()
        self._mask_to_secret.clear()
        self._counter = 0

    @property
    def registered_count(self) -> int:
        """Return total number of uniquely masked secrets."""
        return len(self._secret_to_mask)
