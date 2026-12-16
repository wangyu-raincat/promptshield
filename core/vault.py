"""Thread-safe bidirectional mapping vault for reversible PII redaction."""

from __future__ import annotations

import re
import threading
from collections import defaultdict

PLACEHOLDER_RE = re.compile(r"\[([A-Z][A-Z0-9_]*_\d+)\]")


class MappingVault:
    """Maintains bidirectional mappings between original entities and placeholders."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entity_to_placeholder: dict[tuple[str, str], str] = {}
        self._placeholder_to_entity: dict[str, str] = {}
        self._counters: dict[str, int] = defaultdict(int)

    def get_or_create(self, entity_type: str, original_text: str) -> str:
        """Return existing placeholder for (entity_type, original_text) or create a new one."""
        normalized_type = entity_type.upper().strip()
        key = (normalized_type, original_text)
        with self._lock:
            if key in self._entity_to_placeholder:
                return self._entity_to_placeholder[key]
            self._counters[normalized_type] += 1
            idx = self._counters[normalized_type]
            placeholder = f"[{normalized_type}_{idx}]"
            self._entity_to_placeholder[key] = placeholder
            self._placeholder_to_entity[placeholder] = original_text
            return placeholder

    def restore(self, text: str) -> str:
        """Replace all known `[TYPE_N]` placeholders in `text` with their original values."""
        if not text or "[" not in text:
            return text
        with self._lock:
            if not self._placeholder_to_entity:
                return text

            def _replace(match: re.Match[str]) -> str:
                token = match.group(0)
                return self._placeholder_to_entity.get(token, token)

            return PLACEHOLDER_RE.sub(_replace, text)

    def lookup_original(self, placeholder: str) -> str | None:
        """Look up the original text for a placeholder, or None if unknown."""
        with self._lock:
            return self._placeholder_to_entity.get(placeholder)

    def export_mappings(self) -> dict[str, str]:
        """Return a snapshot copy of `{placeholder: original_text}`."""
        with self._lock:
            return dict(self._placeholder_to_entity)

    def clear(self) -> None:
        """Reset all stored mappings and counters."""
        with self._lock:
            self._entity_to_placeholder.clear()
            self._placeholder_to_entity.clear()
            self._counters.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._placeholder_to_entity)
