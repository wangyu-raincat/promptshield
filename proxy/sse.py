"""SSE streaming buffer state machine for seamless placeholder restoration."""

from __future__ import annotations

from core.vault import MappingVault

_ALLOWED_INNER_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


class SSEBufferStateMachine:
    """Buffers `[` tokens across SSE delta chunks until `]` or non-placeholder confirmation.

    This ensures placeholders like `[PERSON_1]` split across multiple token chunks
    (e.g., `"[PER"`, `"SON_"`, `"1]"`) are restored cleanly without leaking raw tokens
    or stalling normal bracketed text like `"[Note: ...]"`.
    """

    MAX_PLACEHOLDER_LEN = 36

    def __init__(self, vault: MappingVault) -> None:
        self.vault = vault
        self.buffer: str = ""

    def feed(self, chunk: str) -> str:
        """Feed a delta text chunk and return the safely restorable output string."""
        if not chunk:
            return ""
        self.buffer += chunk
        out: list[str] = []

        while self.buffer:
            open_idx = self.buffer.find("[")
            if open_idx == -1:
                out.append(self.buffer)
                self.buffer = ""
                break

            if open_idx > 0:
                out.append(self.buffer[:open_idx])
                self.buffer = self.buffer[open_idx:]

            # Now self.buffer[0] == '['
            close_idx = self.buffer.find("]", 1)
            next_open = self.buffer.find("[", 1)

            if close_idx != -1 and (next_open == -1 or close_idx < next_open):
                candidate = self.buffer[: close_idx + 1]
                out.append(self.vault.restore(candidate))
                self.buffer = self.buffer[close_idx + 1 :]
                continue

            if next_open != -1:
                # Another '[' appeared before any ']', so the prefix up to next_open is not a placeholder
                out.append(self.buffer[:next_open])
                self.buffer = self.buffer[next_open:]
                continue

            # No ']' yet and no nested '['. Check if remaining buffer can still be a valid placeholder.
            if len(self.buffer) > self.MAX_PLACEHOLDER_LEN:
                out.append(self.buffer[0])
                self.buffer = self.buffer[1:]
                continue

            invalid_idx = -1
            for i in range(1, len(self.buffer)):
                if self.buffer[i] not in _ALLOWED_INNER_CHARS:
                    invalid_idx = i
                    break

            if invalid_idx != -1:
                # Confirmed not a placeholder (e.g., "[Note:" or "[a]")
                out.append(self.buffer[: invalid_idx + 1])
                self.buffer = self.buffer[invalid_idx + 1 :]
                continue

            # Valid placeholder prefix (e.g., "[", "[PER", "[PERSON_1"): keep buffered
            break

        return "".join(out)

    def flush(self) -> str:
        """Flush any remaining buffered characters at end-of-stream."""
        if not self.buffer:
            return ""
        remaining = self.vault.restore(self.buffer)
        self.buffer = ""
        return remaining
