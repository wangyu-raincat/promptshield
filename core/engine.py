"""Core PromptShieldEngine orchestrating detection, overlap resolution, redaction, and restoration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from .detector import BaseDetector, EntityMatch, RegexHeuristicDetector
from .vault import MappingVault

# Higher priority (lower rank number) wins when spans overlap
DEFAULT_ENTITY_PRIORITY: dict[str, int] = {
    "API_KEY": 1,
    "EMAIL": 2,
    "CREDIT_CARD": 3,
    "SSN": 4,
    "ID_NUMBER": 5,
    "PHONE": 6,
    "AMOUNT": 7,
    "ORG": 8,
    "PERSON": 9,
}


@dataclass(frozen=True)
class RedactedEntity:
    """Record of a single redacted span and its assigned placeholder."""

    entity_type: str
    original: str
    placeholder: str
    start: int
    end: int
    source: str = "regex"


@dataclass
class RedactionResult:
    """Result of redacting a text string."""

    redacted_text: str
    entities: list[RedactedEntity] = field(default_factory=list)
    mappings: dict[str, str] = field(default_factory=dict)


class PromptShieldEngine:
    """Reversible PII redaction and restoration engine."""

    def __init__(
        self,
        detectors: Sequence[BaseDetector] | None = None,
        vault: MappingVault | None = None,
        priority_map: dict[str, int] | None = None,
    ) -> None:
        self.detectors: list[BaseDetector] = (
            list(detectors) if detectors is not None else [RegexHeuristicDetector()]
        )
        self.vault: MappingVault = vault if vault is not None else MappingVault()
        self.priority_map: dict[str, int] = (
            priority_map if priority_map is not None else DEFAULT_ENTITY_PRIORITY
        )

    def _resolve_overlaps(self, matches: list[EntityMatch]) -> list[EntityMatch]:
        """Resolve overlapping entity spans deterministically by priority, length, and position."""
        if not matches:
            return []

        ranked = sorted(
            matches,
            key=lambda m: (
                self.priority_map.get(m.entity_type.upper(), 100),
                -(m.end - m.start),
                m.start,
            ),
        )

        accepted: list[EntityMatch] = []
        for cand in ranked:
            if cand.start >= cand.end:
                continue
            overlaps = any(
                not (cand.end <= existing.start or cand.start >= existing.end)
                for existing in accepted
            )
            if not overlaps:
                accepted.append(cand)

        accepted.sort(key=lambda m: m.start)
        return accepted

    def detect(self, text: str) -> list[EntityMatch]:
        """Run all configured detectors and return non-overlapping EntityMatch items."""
        raw: list[EntityMatch] = []
        for detector in self.detectors:
            raw.extend(detector.detect(text))
        return self._resolve_overlaps(raw)

    def redact(self, text: str) -> RedactionResult:
        """Detect PII in `text`, replace with reversible placeholders, and record in vault."""
        if not text:
            return RedactionResult(
                redacted_text=text, entities=[], mappings=self.vault.export_mappings()
            )

        matches = self.detect(text)
        if not matches:
            return RedactionResult(
                redacted_text=text, entities=[], mappings=self.vault.export_mappings()
            )

        parts: list[str] = []
        entities: list[RedactedEntity] = []
        cursor = 0

        for match in matches:
            if match.start > cursor:
                parts.append(text[cursor : match.start])
            placeholder = self.vault.get_or_create(match.entity_type, match.text)
            parts.append(placeholder)
            entities.append(
                RedactedEntity(
                    entity_type=match.entity_type,
                    original=match.text,
                    placeholder=placeholder,
                    start=match.start,
                    end=match.end,
                    source=match.source,
                )
            )
            cursor = match.end

        if cursor < len(text):
            parts.append(text[cursor:])

        return RedactionResult(
            redacted_text="".join(parts),
            entities=entities,
            mappings=self.vault.export_mappings(),
        )

    def restore(self, text: str) -> str:
        """Restore placeholders in `text` using the engine's vault."""
        return self.vault.restore(text)

    def redact_messages(
        self, messages: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[RedactedEntity]]:
        """Redact a list of OpenAI-format chat messages without mutating the input list."""
        redacted_messages: list[dict[str, Any]] = []
        all_entities: list[RedactedEntity] = []

        for msg in messages:
            new_msg = dict(msg)
            content = msg.get("content")
            if isinstance(content, str):
                res = self.redact(content)
                new_msg["content"] = res.redacted_text
                all_entities.extend(res.entities)
            elif isinstance(content, list):
                new_parts = []
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        p_copy = dict(part)
                        res = self.redact(str(part.get("text", "")))
                        p_copy["text"] = res.redacted_text
                        all_entities.extend(res.entities)
                        new_parts.append(p_copy)
                    else:
                        new_parts.append(part)
                new_msg["content"] = new_parts
            redacted_messages.append(new_msg)

        return redacted_messages, all_entities
