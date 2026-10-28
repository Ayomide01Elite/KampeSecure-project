"""Tests for SecretMasker sequential counter masking."""

import re
from kampe.engine.masker import SecretMasker


def test_sequential_counter_masks():
    """Verify masks follow [SECRET_1], [SECRET_2], etc. pattern without hashes."""
    masker = SecretMasker()
    m1 = masker.register_secret("sk_live_1234567890abcdef")
    m2 = masker.register_secret("SG.deliberately_vulnerable_benchmark_token")
    m3 = masker.register_secret("AKIAIOSFODNN7EXAMPLE")

    assert m1 == "[SECRET_1]"
    assert m2 == "[SECRET_2]"
    assert m3 == "[SECRET_3]"

    # Verify no hash format (SHA-256 is 64 hex characters)
    for m in (m1, m2, m3):
        assert not re.match(r"^[a-f0-9]{32,64}$", m)
        assert m.startswith("[SECRET_")
        assert m.endswith("]")


def test_duplicate_secret_registration():
    """Verify duplicate registrations reuse the same sequential mask."""
    masker = SecretMasker()
    m1 = masker.register_secret("my_secret_token_12345")
    m2 = masker.register_secret("my_secret_token_12345")
    assert m1 == m2 == "[SECRET_1]"
    assert masker.registered_count == 1


def test_mask_text_and_unmask_text():
    """Verify bidirectional masking and unmasking."""
    masker = SecretMasker()
    secret_a = "sk_live_stripe_secret_key_12345"
    secret_b = "super_secret_jwt_key_98765"

    text = f"API_KEY = '{secret_a}'\nJWT = '{secret_b}'"
    masked = masker.mask_text(text, secrets=[secret_a, secret_b])

    assert secret_a not in masked
    assert secret_b not in masked
    assert "[SECRET_1]" in masked
    assert "[SECRET_2]" in masked

    unmasked = masker.unmask_text(masked)
    assert unmasked == text


def test_longer_secret_precedence():
    """Verify that longer substrings take precedence to avoid partial masking."""
    masker = SecretMasker()
    sub_secret = "secret"
    long_secret = "super_secret_key_with_secret_inside"

    masker.register_secret(sub_secret)
    masker.register_secret(long_secret)

    text = f"val = '{long_secret}'"
    masked = masker.mask_text(text)

    # Long secret mask must be applied cleanly without leaving '[SECRET_1]_key_with...'
    assert long_secret not in masked
    unmasked = masker.unmask_text(masked)
    assert unmasked == text


def test_redact_for_logs():
    """Verify logs do not contain raw secrets."""
    masker = SecretMasker()
    secret = "AKIAIOSFODNN7EXAMPLE9876543210abcdefg"
    masker.register_secret(secret)

    log_entry = f"Failed to authenticate using key: {secret}"
    redacted = masker.redact_for_logs(log_entry)

    assert secret not in redacted
    assert "[SECRET_1]" in redacted
