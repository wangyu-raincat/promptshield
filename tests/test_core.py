"""Unit tests for PromptShield core detection, overlap resolution, vault, and restoration."""

from core.detector import BaseDetector, EntityMatch
from core.engine import PromptShieldEngine


def test_detect_and_redact_all_pii_types() -> None:
    engine = PromptShieldEngine()
    text = (
        "Agreement with Dr. Alice Vance at Acme Cloud Inc. "
        "Email: alice.vance@acmecloud.io, Phone: +1 (415) 555-0192, "
        "SSN: 123-45-6789, Card: 4111 1111 1111 1111, "
        "Key: sk-proj-abc123def456ghi789jkl012, Amount: $45,000 USD."
    )
    res = engine.redact(text)

    assert "Dr. [PERSON_1]" in res.redacted_text
    assert "[ORG_1]" in res.redacted_text
    assert "[EMAIL_1]" in res.redacted_text
    assert "[PHONE_1]" in res.redacted_text
    assert "[SSN_1]" in res.redacted_text
    assert "[CREDIT_CARD_1]" in res.redacted_text
    assert "[API_KEY_1]" in res.redacted_text
    assert "[AMOUNT_1]" in res.redacted_text

    # Ensure raw sensitive strings are absent from redacted output
    for secret in [
        "Alice Vance",
        "Acme Cloud Inc.",
        "alice.vance@acmecloud.io",
        "(415) 555-0192",
        "123-45-6789",
        "4111 1111 1111 1111",
        "sk-proj-abc123def456ghi789jkl012",
        "$45,000 USD",
    ]:
        assert secret not in res.redacted_text

    # Round-trip restoration must be exact
    assert engine.restore(res.redacted_text) == text


def test_identical_entities_reuse_same_placeholder() -> None:
    engine = PromptShieldEngine()
    text = "Contact alice@example.com first, then CC alice@example.com and bob@example.com."
    res = engine.redact(text)

    assert res.redacted_text == "Contact [EMAIL_1] first, then CC [EMAIL_1] and [EMAIL_2]."
    assert len(engine.vault) == 2
    assert engine.restore(res.redacted_text) == text


def test_luhn_rejects_non_credit_card_numbers() -> None:
    engine = PromptShieldEngine()
    # 4111 1111 1111 1112 fails Luhn checksum
    text = "Reference code: 4111 1111 1111 1112."
    res = engine.redact(text)
    assert "[CREDIT_CARD_" not in res.redacted_text
    assert "4111 1111 1111 1112" in res.redacted_text


def test_overlapping_entities_resolved_by_priority_and_length() -> None:
    class OverlappingDetector(BaseDetector):
        def detect(self, text: str) -> list[EntityMatch]:
            return [
                EntityMatch(0, 10, "PERSON", text[0:10], 0.8, "mock"),
                EntityMatch(0, 20, "EMAIL", text[0:20], 0.99, "mock"),
                EntityMatch(5, 15, "ORG", text[5:15], 0.85, "mock"),
            ]

    engine = PromptShieldEngine(detectors=[OverlappingDetector()])
    sample = "alice.bob@company.io is the contact"
    res = engine.redact(sample)

    assert res.redacted_text == "[EMAIL_1] is the contact"
    assert len(res.entities) == 1
    assert engine.restore(res.redacted_text) == sample


def test_restore_preserves_unknown_brackets() -> None:
    engine = PromptShieldEngine()
    engine.redact("Email me at test@example.com")
    llm_reply = "See [1] and [TODO] for [EMAIL_1]."
    assert engine.restore(llm_reply) == "See [1] and [TODO] for test@example.com."


def test_redact_messages_handles_string_and_multipart() -> None:
    engine = PromptShieldEngine()
    messages = [
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user", "content": "My email is dev@acme.io."},
        {
            "role": "user",
            "content": [{"type": "text", "text": "Also my key is ghp_1234567890abcdef123456."}],
        },
    ]
    redacted, entities = engine.redact_messages(messages)
    assert len(entities) == 2
    assert redacted[1]["content"] == "My email is [EMAIL_1]."
    assert redacted[2]["content"][0]["text"] == "Also my key is [API_KEY_1]."
    # Original input must not be mutated
    assert messages[1]["content"] == "My email is dev@acme.io."
