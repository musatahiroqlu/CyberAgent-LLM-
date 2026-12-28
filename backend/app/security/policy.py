"""Security Policy Manager enforcing workspace boundaries, target allowlisting, and safe args."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterable, Optional, Set
from urllib.parse import urlparse

from app.core.config import settings


class SecurityPolicyError(ValueError):
    """Raised when an operation violates CyberAgent security policy."""


# Sensitive directory/file names that must never be accessed even if referenced.
_FORBIDDEN_PATH_TOKENS: Set[str] = {
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    "login data",
    "cookies",
    "web data",
    "wallet.dat",
    "ntuser.dat",
    "sam",
    "system32",
    "windows/system32",
    "appdata/local/google/chrome",
    "appdata/roaming/mozilla/firefox",
    "appdata/local/microsoft/edge",
    "credential",
    "id_rsa",
    "id_ed25519",
}

_LOCAL_HOSTNAMES: Set[str] = {"localhost", "127.0.0.1", "::1"}
_SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9._:/\-=,+@ ]+$")


class SecurityPolicyManager:
    """Centralized enforcement for paths, targets, approvals, and tool arguments."""

    def __init__(
        self,
        workspace_root: Optional[Path] = None,
        allow_external_targets: Optional[bool] = None,
        allowed_hosts: Optional[Iterable[str]] = None,
    ) -> None:
        self.workspace_root = (workspace_root or settings.workspace_dir).resolve()
        self.projects_root = (self.workspace_root / "projects").resolve()
        self.allow_external_targets = (
            settings.allow_external_targets
            if allow_external_targets is None
            else allow_external_targets
        )
        # Hosts permitted in addition to loopback, e.g. the single authorized external
        # target of an external scan. Narrower than allow_external_targets=True.
        self.allowed_hosts = {h.strip().lower().strip("[]") for h in (allowed_hosts or []) if h and h.strip()}

    def _check_forbidden_tokens(self, path_str: str) -> None:
        normalized = path_str.replace("\\", "/").lower()
        for token in _FORBIDDEN_PATH_TOKENS:
            # Match path segment or filename safely
            if f"/{token}/" in f"/{normalized}/" or normalized.endswith(f"/{token}"):
                raise SecurityPolicyError(
                    f"Access to sensitive path component '{token}' is prohibited by policy."
                )

    def validate_workspace_path(self, raw_path: str | Path, *, must_exist: bool = False) -> Path:
        """Ensure path resolves strictly inside the CyberAgent workspace."""
        if not raw_path or not str(raw_path).strip():
            raise SecurityPolicyError("Path cannot be empty.")

        candidate_str = str(raw_path).strip()
        if "\x00" in candidate_str:
            raise SecurityPolicyError("Null bytes are not allowed in paths.")

        self._check_forbidden_tokens(candidate_str)

        raw = Path(candidate_str)
        resolved = raw.resolve() if raw.is_absolute() else (self.workspace_root / raw).resolve()

        try:
            resolved.relative_to(self.workspace_root)
        except ValueError as exc:
            raise SecurityPolicyError(
                f"Path '{raw_path}' escapes the allowed workspace directory '{self.workspace_root}'."
            ) from exc

        self._check_forbidden_tokens(str(resolved))

        if must_exist and not resolved.exists():
            raise SecurityPolicyError(f"Path does not exist: '{resolved}'.")

        return resolved

    def validate_project_path(self, raw_path: str | Path, *, must_exist: bool = False) -> Path:
        """Ensure a project source directory is strictly inside agent_workspace/projects or workspace."""
        resolved = self.validate_workspace_path(raw_path, must_exist=must_exist)
        try:
            resolved.relative_to(self.projects_root)
        except ValueError as exc:
            raise SecurityPolicyError(
                f"Project source path must reside inside '{self.projects_root}'."
            ) from exc
        return resolved

    def validate_file_in_base(self, base_dir: Path, relative_file: str) -> Path:
        """Prevent path traversal when accessing a file inside a validated project directory."""
        if not relative_file or "\x00" in relative_file:
            raise SecurityPolicyError("Invalid relative file path.")

        base_resolved = self.validate_workspace_path(base_dir, must_exist=True)
        rel_path = Path(relative_file)
        if rel_path.is_absolute():
            candidate = rel_path.resolve()
        else:
            candidate = (base_resolved / rel_path).resolve()

        try:
            candidate.relative_to(base_resolved)
        except ValueError as exc:
            raise SecurityPolicyError(
                f"Path traversal detected: '{relative_file}' escapes '{base_resolved}'."
            ) from exc

        self._check_forbidden_tokens(str(candidate))
        return candidate

    def is_local_host(self, host: str) -> bool:
        """Return True if host is localhost, 127.0.0.1, ::1, or loopback IP."""
        clean = host.strip().lower().strip("[]")
        if clean in _LOCAL_HOSTNAMES:
            return True
        try:
            addr = ipaddress.ip_address(clean)
            return addr.is_loopback
        except ValueError:
            return False

    def validate_target_url(
        self,
        url: str,
        *,
        registered_hosts: Optional[Iterable[str]] = None,
        allow_external: Optional[bool] = None,
    ) -> str:
        """Validate a web target URL against the local-only target policy."""
        if not url or not url.strip():
            raise SecurityPolicyError("Target URL cannot be empty.")

        cleaned = url.strip()
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https"):
            raise SecurityPolicyError("Target URL must use http:// or https:// scheme.")
        if not parsed.hostname:
            raise SecurityPolicyError("Target URL is missing a valid hostname.")

        host = parsed.hostname.lower().strip("[]")
        allow_ext = self.allow_external_targets if allow_external is None else allow_external
        allowed_extra = {h.strip().lower().strip("[]") for h in (registered_hosts or [])} | self.allowed_hosts

        if not self.is_local_host(host) and host not in allowed_extra and not allow_ext:
            raise SecurityPolicyError(
                f"External target '{host}' is blocked by policy. "
                "Only localhost, 127.0.0.1, ::1, or explicitly authorized local targets are permitted."
            )

        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            raise SecurityPolicyError(f"Invalid port: {parsed.port}")

        return cleaned

    def validate_target_host(
        self,
        host: str,
        *,
        registered_hosts: Optional[Iterable[str]] = None,
        allow_external: Optional[bool] = None,
    ) -> str:
        """Validate a hostname or IP address for network assessment."""
        if not host or not host.strip():
            raise SecurityPolicyError("Target host cannot be empty.")

        cleaned = host.strip().lower().strip("[]")
        # Strip scheme if a user accidentally entered URL
        if "://" in cleaned:
            parsed = urlparse(cleaned)
            if not parsed.hostname:
                raise SecurityPolicyError(f"Invalid host: '{host}'")
            cleaned = parsed.hostname.lower().strip("[]")

        # Validate characters (no shell metacharacters)
        if not re.match(r"^[a-z0-9.\-:]+$", cleaned):
            raise SecurityPolicyError(f"Host contains disallowed characters: '{host}'")

        allow_ext = self.allow_external_targets if allow_external is None else allow_external
        allowed_extra = {h.strip().lower().strip("[]") for h in (registered_hosts or [])} | self.allowed_hosts

        if not self.is_local_host(cleaned) and cleaned not in allowed_extra and not allow_ext:
            raise SecurityPolicyError(
                f"External host '{cleaned}' is blocked by policy. "
                "Default policy permits localhost/127.0.0.1 only."
            )

        return cleaned

    def validate_port_spec(self, ports: str) -> str:
        """Validate an Nmap port specification such as '80,443,3000-3010'."""
        cleaned = ports.strip()
        if not re.match(r"^[0-9,\-]+$", cleaned):
            raise SecurityPolicyError(f"Invalid port specification: '{ports}'")
        for part in cleaned.split(","):
            if not part:
                raise SecurityPolicyError(f"Invalid empty port range in '{ports}'")
            if "-" in part:
                pieces = part.split("-")
                if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                    raise SecurityPolicyError(f"Invalid port range: '{part}'")
                start, end = int(pieces[0]), int(pieces[1])
                if not (1 <= start <= end <= 65535):
                    raise SecurityPolicyError(f"Port range out of bounds: '{part}'")
            else:
                num = int(part)
                if not (1 <= num <= 65535):
                    raise SecurityPolicyError(f"Port out of bounds: '{num}'")
        return cleaned

    def validate_safe_arg(self, arg: str) -> str:
        """Reject shell metacharacters from any validated CLI argument."""
        if not arg or any(ch in arg for ch in (";", "&", "|", "`", "$", "(", ")", "<", ">", "\n", "\r", "\x00")):
            raise SecurityPolicyError(f"Disallowed shell metacharacter in argument: '{arg}'")
        if not _SAFE_ARG_RE.match(arg):
            raise SecurityPolicyError(f"Argument contains unsupported characters: '{arg}'")
        return arg

    def enforce_approval(self, approved: bool, action: str) -> None:
        """Ensure explicit user approval is present for gated actions."""
        if not approved:
            raise SecurityPolicyError(
                f"Explicit user approval is required before performing: {action}."
            )
