"""Secret redaction utilities to prevent leaking credentials into logs, DB, or reports."""
from __future__ import annotations

import re
from typing import Any, List, Tuple

REDACTED = "[REDACTED]"

# Patterns ordered from most specific to more general.
_SECRET_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    # Private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "-----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----",
    ),
    # AWS access keys
    (re.compile(r"\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), f"AKIA{REDACTED}"),
    # GitHub tokens
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), r"\1_" + REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), f"github_pat_{REDACTED}"),
    # Slack tokens
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), f"xox-{REDACTED}"),
    # Google API keys
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"), f"AIza{REDACTED}"),
    # OpenAI / Stripe / generic sk- keys
    (re.compile(r"\b(sk|pk)_(live|test)_[A-Za-z0-9]{16,}\b"), r"\1_\2_" + REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b"), f"sk-{REDACTED}"),
    # JWTs
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        f"jwt.{REDACTED}",
    ),
    # Bearer / Basic auth headers
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*['\"]?(?:bearer|basic)\s+)([^\s'\",;]+)"),
        r"\1" + REDACTED,
    ),
    # Generic credential key=value assignments (quoted or unquoted)
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|db[_-]?pass|jwt[_-]?secret)\b\s*[:=]\s*['\"]?)([^'\"\s,;}{]{4,})(['\"]?)"
        ),
        r"\1" + REDACTED + r"\3",
    ),
    # URL embedded credentials scheme://user:pass@host
    (
        re.compile(r"(?i)(https?://[^:@/\s]+:)([^@/\s]+)(@)"),
        r"\1" + REDACTED + r"\3",
    ),
]


def redact_text(value: str | None) -> str:
    """Redact potential secrets from a string."""
    if not value:
        return ""
    result = value
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_secret_value(secret: str | None, keep_prefix: int = 0) -> str:
    """Fully mask a known secret value (optionally preserving a tiny non-sensitive prefix)."""
    if not secret:
        return REDACTED
    if keep_prefix > 0 and len(secret) > keep_prefix + 4:
        return f"{secret[:keep_prefix]}...{REDACTED}"
    return REDACTED


def redact_obj(data: Any) -> Any:
    """Recursively redact secrets in dicts, lists, and strings."""
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, list):
        return [redact_obj(item) for item in data]
    if isinstance(data, dict):
        sensitive_keys = {
            "secret",
            "password",
            "passwd",
            "api_key",
            "apikey",
            "token",
            "access_token",
            "private_key",
            "client_secret",
            "match",
            "raw_secret",
        }
        cleaned: dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if key_lower in sensitive_keys and isinstance(v, str) and v:
                cleaned[k] = redact_secret_value(v)
            else:
                cleaned[k] = redact_obj(v)
        return cleaned
    return data
