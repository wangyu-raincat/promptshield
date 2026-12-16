"""PII & sensitive entity detectors with an extensible interface."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class EntityMatch:
    """Represents a detected sensitive entity span in text."""

    start: int
    end: int
    entity_type: str
    text: str
    confidence: float = 1.0
    source: str = "regex"


class BaseDetector(ABC):
    """Abstract base class for PII/entity detectors (Regex, Presidio, spaCy, etc.)."""

    @abstractmethod
    def detect(self, text: str) -> list[EntityMatch]:
        """Return a list of EntityMatch objects found in `text`."""


def _luhn_check(digits: str) -> bool:
    """Validate a digit sequence using the Luhn checksum algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# Common capitalized multi-word phrases that should NOT be tagged as PERSON
_NON_PERSON_PHRASES = {
    "united states",
    "new york",
    "san francisco",
    "los angeles",
    "united kingdom",
    "hong kong",
    "beijing china",
    "effective date",
    "payment terms",
    "confidential information",
    "service agreement",
    "master services",
    "non disclosure",
    "intellectual property",
    "governing law",
    "force majeure",
    "privacy policy",
    "terms conditions",
    "api key",
    "credit card",
    "social security",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "dear sir",
    "dear madam",
    "prompt shield",
    "promptshield",
    "openai",
    "anthropic",
    "claude",
    "chatgpt",
}

_NON_PERSON_FIRST_WORDS = {
    "The",
    "This",
    "That",
    "These",
    "Those",
    "Please",
    "Thank",
    "Thanks",
    "Hello",
    "Dear",
    "Section",
    "Article",
    "Exhibit",
    "Schedule",
    "Appendix",
    "Agreement",
    "Contract",
    "Company",
    "Client",
    "Vendor",
    "Provider",
    "Party",
    "Parties",
    "Total",
    "Amount",
    "Invoice",
    "Order",
    "Account",
    "Project",
    "Subject",
    "Date",
    "Time",
    "Note",
    "Summary",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
    "North",
    "South",
    "East",
    "West",
    "New",
    "San",
    "Los",
    "United",
    "Contact",
    "Email",
    "Call",
    "Meet",
    "Notify",
    "Send",
    "Ask",
    "Tell",
    "Verify",
    "Confirm",
    "Check",
    "Review",
    "Update",
}


class RegexHeuristicDetector(BaseDetector):
    """Zero-dependency offline PII detector using compiled regexes and heuristics."""

    # 1. API keys & secrets
    _API_KEY_PATTERNS = [
        re.compile(r"\bsk-proj-[A-Za-z0-9_-]{16,}\b"),
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
        re.compile(r"\bsk-(?:live|test)_[A-Za-z0-9]{16,}\b"),
        re.compile(r"\bpk-(?:live|test)_[A-Za-z0-9]{16,}\b"),
        re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    ]

    # 2. Email addresses
    _EMAIL_RE = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )

    # 3. Credit card candidates (validated via Luhn)
    _CC_CANDIDATE_RE = re.compile(
        r"(?<!\d)(?:\d{4}[-\s]?){3}\d{1,7}(?!\d)"
    )

    # 4. SSN & National / Tax IDs
    _SSN_RE = re.compile(
        r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
    )
    _CN_ID_RE = re.compile(
        r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b"
    )
    _LABELED_ID_RE = re.compile(
        r"(?i)(?:\b(?:SSN|Tax\s*ID|EIN|Passport(?:\s*No\.?)?|Driver'?s?\s*License)\s*[:#]\s*)([A-Z0-9-]{6,20})\b"
    )

    # 5. Phone numbers (US/Intl/CN)
    _PHONE_PATTERNS = [
        # +1 (555) 123-4567, (555) 123-4567, 555-123-4567, 555.123.4567
        re.compile(
            r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
        ),
        # +86 138-0013-8000 or +86 13800138000 or 13800138000
        re.compile(
            r"(?<!\d)(?:\+?86[-.\s]?)?1[3-9]\d{1}[-.\s]?\d{4}[-.\s]?\d{4}(?!\d)"
        ),
        # Generic international: +44 20 7946 0958
        re.compile(
            r"(?<!\d)\+\d{1,3}[-.\s]\d{2,4}[-.\s]\d{3,4}[-.\s]\d{3,4}(?!\d)"
        ),
    ]

    # 6. Monetary amounts
    _AMOUNT_RE = re.compile(
        r"(?:"
        r"[$€£¥]\s?\d+(?:,\d{3})*(?:\.\d{1,2})?(?:\s?(?:USD|EUR|GBP|CNY|RMB|million|billion|thousand|M|B|K)\b)?"
        r"|"
        r"\b\d+(?:,\d{3})*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|CNY|RMB)\b"
        r")"
    )

    # 7. Organization names with corporate suffixes
    _ORG_RE = re.compile(
        r"\b([A-Z][A-Za-z0-9&.'-]*(?:\s+[A-Z][A-Za-z0-9&.'-]*){0,4}\s+"
        r"(?:Inc\.?|LLC|L\.L\.C\.|Corp\.?|Corporation|Ltd\.?|Limited|GmbH|PLC|Co\.?))"
        r"(?=\s|,|\.|$|;|:|\))"
    )

    # 8. Person names (title-prefixed, role-labeled, or capitalized First Last)
    _TITLED_PERSON_RE = re.compile(
        r"\b(?:Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Prof\.?)\s+([A-Z][a-z]{1,20}(?:\s+[A-Z]\.?)?\s+[A-Z][a-z]{1,20})\b"
    )
    _LABELED_PERSON_RE = re.compile(
        r"(?:Name|Client|Customer|Employee|Candidate|Signer|Signed\s+by|Prepared\s+for|Prepared\s+by|Attn|From|To|Contact)\s*:\s*"
        r"([A-Z][a-z]{1,20}(?:\s+[A-Z]\.?)?(?:\s+[A-Z][a-z]{1,20}){1,2})"
    )
    _PROPER_NAME_RE = re.compile(
        r"(?=\b([A-Z][a-z]{1,18}(?:\s+[A-Z]\.)?\s+[A-Z][a-z]{1,18})\b)"
    )

    def detect(self, text: str) -> list[EntityMatch]:
        if not text:
            return []

        matches: list[EntityMatch] = []

        # API Keys
        for pat in self._API_KEY_PATTERNS:
            for m in pat.finditer(text):
                matches.append(
                    EntityMatch(m.start(), m.end(), "API_KEY", m.group(0), 0.99, "regex")
                )

        # Emails
        for m in self._EMAIL_RE.finditer(text):
            matches.append(
                EntityMatch(m.start(), m.end(), "EMAIL", m.group(0), 0.99, "regex")
            )

        # Credit Cards (Luhn validated)
        for m in self._CC_CANDIDATE_RE.finditer(text):
            digits = re.sub(r"[-\s]", "", m.group(0))
            if _luhn_check(digits):
                matches.append(
                    EntityMatch(
                        m.start(), m.end(), "CREDIT_CARD", m.group(0), 0.98, "regex+luhn"
                    )
                )

        # SSN & National IDs
        for m in self._SSN_RE.finditer(text):
            matches.append(
                EntityMatch(m.start(), m.end(), "SSN", m.group(0), 0.97, "regex")
            )
        for m in self._CN_ID_RE.finditer(text):
            matches.append(
                EntityMatch(m.start(), m.end(), "ID_NUMBER", m.group(0), 0.95, "regex")
            )
        for m in self._LABELED_ID_RE.finditer(text):
            matches.append(
                EntityMatch(
                    m.start(1), m.end(1), "ID_NUMBER", m.group(1), 0.92, "heuristic"
                )
            )

        # Phone Numbers
        for pat in self._PHONE_PATTERNS:
            for m in pat.finditer(text):
                matches.append(
                    EntityMatch(m.start(), m.end(), "PHONE", m.group(0), 0.93, "regex")
                )

        # Monetary Amounts
        for m in self._AMOUNT_RE.finditer(text):
            matches.append(
                EntityMatch(m.start(), m.end(), "AMOUNT", m.group(0), 0.95, "regex")
            )

        # Organizations
        for m in self._ORG_RE.finditer(text):
            org_text = m.group(1).strip()
            if org_text:
                matches.append(
                    EntityMatch(
                        m.start(1),
                        m.start(1) + len(org_text),
                        "ORG",
                        org_text,
                        0.85,
                        "heuristic",
                    )
                )

        # Person Names
        for m in self._TITLED_PERSON_RE.finditer(text):
            matches.append(
                EntityMatch(
                    m.start(1), m.end(1), "PERSON", m.group(1), 0.92, "heuristic"
                )
            )
        for m in self._LABELED_PERSON_RE.finditer(text):
            matches.append(
                EntityMatch(
                    m.start(1), m.end(1), "PERSON", m.group(1), 0.90, "heuristic"
                )
            )
        for m in self._PROPER_NAME_RE.finditer(text):
            candidate = m.group(1)
            first_word = candidate.split()[0]
            if (
                first_word in _NON_PERSON_FIRST_WORDS
                or candidate.lower() in _NON_PERSON_PHRASES
            ):
                continue
            matches.append(
                EntityMatch(
                    m.start(1), m.end(1), "PERSON", candidate, 0.75, "heuristic"
                )
            )

        return matches


class PresidioDetector(BaseDetector):
    """Optional Microsoft Presidio NER adapter (used only if presidio_analyzer is installed)."""

    def __init__(self, language: str = "en", entities: Iterable[str] | None = None):
        try:
            from presidio_analyzer import AnalyzerEngine  # type: ignore
        except ImportError as exc:
            raise ImportError(
                "presidio-analyzer is not installed. Use RegexHeuristicDetector for offline mode "
                "or install presidio-analyzer + spacy."
            ) from exc
        self._analyzer = AnalyzerEngine()
        self._language = language
        self._entities = list(entities) if entities else None

    def detect(self, text: str) -> list[EntityMatch]:
        results = self._analyzer.analyze(
            text=text, language=self._language, entities=self._entities
        )
        return [
            EntityMatch(
                start=r.start,
                end=r.end,
                entity_type=r.entity_type,
                text=text[r.start : r.end],
                confidence=float(r.score),
                source="presidio",
            )
            for r in results
        ]
