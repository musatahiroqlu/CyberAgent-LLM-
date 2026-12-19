"""External target validation, SSRF protection, DNS rebinding guard, and scope enforcement."""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse


AUTHORIZATION_CONFIRMATION_TEXT = (
    "I confirm that I own this target or have explicit authorization from its owner "
    "to perform security assessments within the configured scope."
)
AUTHORIZATION_TEXT_VERSION = "v1"

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class ExternalTargetValidationError(ValueError):
    """Raised when an external target or scope configuration fails security validation."""


def is_prohibited_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is private, loopback, link-local, multicast, reserved, or unspecified."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_public_ip(raw_ip: str) -> str:
    """Parse and validate a public IPv4 or IPv6 address."""
    cleaned = raw_ip.strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ExternalTargetValidationError(f"Invalid IP address: '{raw_ip}'.") from exc

    if is_prohibited_ip(ip_obj):
        raise ExternalTargetValidationError(
            f"IP address '{ip_obj}' is prohibited (private, loopback, link-local, multicast, or reserved)."
        )
    return str(ip_obj)


def validate_domain(raw_domain: str, *, allow_wildcard: bool = False) -> str:
    """Validate and normalize a DNS domain name."""
    cleaned = raw_domain.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253:
        raise ExternalTargetValidationError("Domain name is empty or exceeds 253 characters.")
    if _CONTROL_CHARS_RE.search(cleaned) or ".." in cleaned:
        raise ExternalTargetValidationError("Domain name contains invalid characters.")
    if "://" in cleaned or "/" in cleaned or "@" in cleaned or ":" in cleaned:
        raise ExternalTargetValidationError("Domain must not include schemes, paths, ports, or credentials.")
    if cleaned in ("localhost", "localhost.localdomain") or cleaned.endswith(".local") or cleaned.endswith(".internal"):
        raise ExternalTargetValidationError(f"Internal/local domain '{cleaned}' is not allowed as an external target.")

    # Reject IP literals masquerading as domains
    try:
        ipaddress.ip_address(cleaned.strip("[]"))
        raise ExternalTargetValidationError("IP address provided where a domain was expected.")
    except ValueError:
        pass

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise ExternalTargetValidationError("Domain must contain at least one dot (e.g., example.com).")

    for idx, label in enumerate(labels):
        if allow_wildcard and idx == 0 and label == "*":
            continue
        if not _DOMAIN_LABEL_RE.match(label):
            raise ExternalTargetValidationError(f"Invalid domain label '{label}' in '{cleaned}'.")

    if labels[-1].isdigit():
        raise ExternalTargetValidationError("Top-level domain cannot be purely numeric.")

    return cleaned


def validate_external_url(raw_url: str) -> Tuple[str, str, str]:
    """Validate an external HTTP/HTTPS URL. Returns (normalized_url, hostname, path)."""
    cleaned = raw_url.strip()
    if not cleaned or _CONTROL_CHARS_RE.search(cleaned):
        raise ExternalTargetValidationError("URL is empty or contains control characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ExternalTargetValidationError("Only http:// and https:// URLs are supported.")
    if parsed.username is not None or parsed.password is not None:
        raise ExternalTargetValidationError("URLs with embedded credentials are not allowed.")
    if not parsed.hostname:
        raise ExternalTargetValidationError("URL is missing a valid hostname.")

    # Validate port if present
    try:
        port = parsed.port
    except ValueError as exc:
        raise ExternalTargetValidationError("URL contains a malformed port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ExternalTargetValidationError(f"URL port out of range: {port}.")

    raw_host = parsed.hostname.strip().lower()
    # Hostname can be a public IP or a valid domain
    try:
        ip_obj = ipaddress.ip_address(raw_host.strip("[]"))
        if is_prohibited_ip(ip_obj):
            raise ExternalTargetValidationError(
                f"URL host '{ip_obj}' is a prohibited internal/non-routable IP."
            )
        norm_host = f"[{ip_obj}]" if isinstance(ip_obj, ipaddress.IPv6Address) else str(ip_obj)
    except ValueError:
        norm_host = validate_domain(raw_host)

    path = parsed.path or "/"
    if ".." in path.split("/"):
        raise ExternalTargetValidationError("URL path must not contain path traversal segments ('..').")

    netloc = norm_host if port is None else f"{norm_host}:{port}"
    normalized_url = urlunparse((parsed.scheme.lower(), netloc, path, "", parsed.query, ""))
    return normalized_url, norm_host.strip("[]"), path


def detect_and_validate_target(raw_input: str) -> Dict[str, Any]:
    """Automatically detect target type (url | ip | domain), validate, and build default scope."""
    cleaned = (raw_input or "").strip()
    if not cleaned:
        raise ExternalTargetValidationError("Target input cannot be empty.")
    if _CONTROL_CHARS_RE.search(cleaned):
        raise ExternalTargetValidationError("Target input contains invalid control characters.")

    if "://" in cleaned:
        norm_url, host, path = validate_external_url(cleaned)
        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass
        default_scope = {
            "approved_hostnames": [] if is_ip else [host],
            "approved_ips": [host] if is_ip else [],
            "approved_ports": [],
            "approved_paths": [path] if path and path != "/" else [],
            "excluded_hostnames": [],
            "excluded_ips": [],
            "excluded_paths": [],
        }
        return {
            "target_type": "url",
            "normalized_target": norm_url,
            "default_scope": default_scope,
        }

    # Check if input is an IP address (with or without brackets)
    ip_candidate = cleaned.strip("[]")
    try:
        ipaddress.ip_address(ip_candidate)
        norm_ip = validate_public_ip(ip_candidate)
        return {
            "target_type": "ip",
            "normalized_target": norm_ip,
            "default_scope": {
                "approved_hostnames": [],
                "approved_ips": [norm_ip],
                "approved_ports": [],
                "approved_paths": [],
                "excluded_hostnames": [],
                "excluded_ips": [],
                "excluded_paths": [],
            },
        }
    except ValueError:
        pass

    # Otherwise treat as domain
    norm_domain = validate_domain(cleaned)
    return {
        "target_type": "domain",
        "normalized_target": norm_domain,
        "default_scope": {
            "approved_hostnames": [norm_domain],
            "approved_ips": [],
            "approved_ports": [],
            "approved_paths": [],
            "excluded_hostnames": [],
            "excluded_ips": [],
            "excluded_paths": [],
        },
    }


def resolve_and_validate_dns(hostname: str) -> List[str]:
    """DNS rebinding protection: resolve hostname and reject if any IP is prohibited."""
    clean_host = validate_domain(hostname)
    try:
        infos = socket.getaddrinfo(clean_host, None)
    except socket.gaierror as exc:
        raise ExternalTargetValidationError(f"DNS resolution failed for '{clean_host}': {exc}") from exc

    resolved_ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%")[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if is_prohibited_ip(ip_obj):
            raise ExternalTargetValidationError(
                f"DNS resolution for '{clean_host}' returned prohibited IP '{ip_obj}'."
            )
        if str(ip_obj) not in resolved_ips:
            resolved_ips.append(str(ip_obj))

    if not resolved_ips:
        raise ExternalTargetValidationError(f"DNS resolution returned no valid IPs for '{clean_host}'.")
    return resolved_ips


def validate_scope_config(scope: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize scope fields, returning warnings for broad scopes."""
    approved_hosts = [validate_domain(h, allow_wildcard=True) for h in scope.get("approved_hostnames", [])]
    excluded_hosts = [validate_domain(h, allow_wildcard=True) for h in scope.get("excluded_hostnames", [])]
    approved_ips = [validate_public_ip(ip) for ip in scope.get("approved_ips", [])]
    excluded_ips = [validate_public_ip(ip) for ip in scope.get("excluded_ips", [])]

    approved_ports: List[int] = []
    for p in scope.get("approved_ports", []):
        port_int = int(p)
        if not (1 <= port_int <= 65535):
            raise ExternalTargetValidationError(f"Invalid port in scope: {p}")
        if port_int not in approved_ports:
            approved_ports.append(port_int)

    def _clean_paths(raw_paths: List[str]) -> List[str]:
        out: List[str] = []
        for rp in raw_paths:
            p = rp.strip()
            if not p.startswith("/") or ".." in p.split("/") or _CONTROL_CHARS_RE.search(p):
                raise ExternalTargetValidationError(f"Invalid scope path: '{rp}'. Must start with '/' and not contain '..'.")
            if p not in out:
                out.append(p)
        return out

    approved_paths = _clean_paths(scope.get("approved_paths", []))
    excluded_paths = _clean_paths(scope.get("excluded_paths", []))

    warnings: List[str] = []
    if any(h.startswith("*.") for h in approved_hosts):
        warnings.append("Wildcard hostname scope is enabled. Ensure all matching subdomains are explicitly authorized.")

    return {
        "approved_hostnames": list(dict.fromkeys(approved_hosts)),
        "approved_ips": list(dict.fromkeys(approved_ips)),
        "approved_ports": sorted(approved_ports),
        "approved_paths": approved_paths,
        "excluded_hostnames": list(dict.fromkeys(excluded_hosts)),
        "excluded_ips": list(dict.fromkeys(excluded_ips)),
        "excluded_paths": excluded_paths,
        "warnings": warnings,
    }


def _host_matches(pattern: str, host: str) -> bool:
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]  # .example.com
        return host.endswith(suffix) and host != pattern[2:]
    return False


def is_asset_in_scope(
    *,
    hostname: Optional[str] = None,
    ip: Optional[str] = None,
    port: Optional[int] = None,
    path: Optional[str] = None,
    scope: Dict[str, Any],
) -> Tuple[bool, str]:
    """Enforce scope rules with exclusions always taking priority."""
    if hostname:
        h = hostname.strip().lower()
        for ex in scope.get("excluded_hostnames", []):
            if _host_matches(ex, h):
                return False, f"Hostname '{h}' is explicitly excluded by '{ex}'."
        approved_hosts = scope.get("approved_hostnames", [])
        if not any(_host_matches(ap, h) for ap in approved_hosts):
            return False, f"Hostname '{h}' is not in approved hostnames."

    if ip:
        clean_ip = str(ipaddress.ip_address(ip.strip().strip("[]")))
        if clean_ip in scope.get("excluded_ips", []):
            return False, f"IP '{clean_ip}' is explicitly excluded."
        if clean_ip not in scope.get("approved_ips", []):
            return False, f"IP '{clean_ip}' is not in approved IPs."

    if port is not None:
        approved_ports = scope.get("approved_ports", [])
        if approved_ports and port not in approved_ports:
            return False, f"Port {port} is not in approved ports."

    if path:
        for ex_p in scope.get("excluded_paths", []):
            if path.startswith(ex_p):
                return False, f"Path '{path}' is explicitly excluded by '{ex_p}'."
        approved_paths = scope.get("approved_paths", [])
        if approved_paths and not any(path.startswith(ap) for ap in approved_paths):
            return False, f"Path '{path}' is outside approved path prefixes."

    return True, "In scope."
