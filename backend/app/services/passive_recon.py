"""Stage 3: Passive Reconnaissance services (read-only, SSRF & scope enforced)."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx
from sqlalchemy.orm import Session

from app.models.entities import ExternalTarget, PassiveReconRun
from app.security.external_validator import (
    ExternalTargetValidationError,
    is_asset_in_scope,
    resolve_and_validate_dns,
)
from app.security.redactor import redact_text
from app.services.audit import record_audit_event

_MAX_RESPONSE_BYTES = 512 * 1024  # 512 KB cap
_HTTP_TIMEOUT = 10.0


class DNSService:
    """Read-only DNS intelligence (A/AAAA via socket + MX/NS/TXT/CNAME via DoH)."""

    @staticmethod
    def lookup(hostname: str) -> Dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        result: Dict[str, Any] = {
            "hostname": hostname,
            "timestamp": ts,
            "status": "completed",
            "records": {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
            "error": None,
        }
        try:
            validated_ips = resolve_and_validate_dns(hostname)
            for ip in validated_ips:
                if ":" in ip:
                    result["records"]["AAAA"].append(ip)
                else:
                    result["records"]["A"].append(ip)
        except ExternalTargetValidationError as exc:
            result["status"] = "blocked"
            result["error"] = str(exc)
            return result

        # Query MX, NS, TXT, CNAME via public Google DoH (read-only)
        with httpx.Client(timeout=6.0) as client:
            for rtype in ("MX", "NS", "TXT", "CNAME"):
                try:
                    resp = client.get(
                        "https://dns.google/resolve",
                        params={"name": hostname, "type": rtype},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        for ans in data.get("Answer") or []:
                            val = str(ans.get("data", "")).strip()
                            if val and val not in result["records"][rtype]:
                                result["records"][rtype].append(val)
                except Exception:
                    continue
        return result


class SubdomainDiscoveryService:
    """Passive subdomain discovery via Certificate Transparency (crt.sh)."""

    @staticmethod
    def discover(domain: str) -> List[Dict[str, Any]]:
        ts = datetime.now(timezone.utc).isoformat()
        seen: set[str] = set()
        items: List[Dict[str, Any]] = []
        try:
            with httpx.Client(timeout=12.0) as client:
                resp = client.get(
                    "https://crt.sh/",
                    params={"q": f"%.{domain}", "output": "json"},
                    headers={"User-Agent": "CyberAgent-PassiveRecon/1.0"},
                )
                if resp.status_code != 200:
                    return []
                raw = resp.content[:_MAX_RESPONSE_BYTES]
                entries = json.loads(raw.decode("utf-8", errors="replace"))
                if not isinstance(entries, list):
                    return []
                for entry in entries:
                    name_val = str(entry.get("name_value", ""))
                    for line in name_val.splitlines():
                        sub = line.strip().lower().lstrip("*.")
                        if not sub or sub == domain or not sub.endswith(f".{domain}"):
                            continue
                        if sub not in seen:
                            seen.add(sub)
                            items.append(
                                {
                                    "subdomain": sub,
                                    "source": "crt.sh",
                                    "discovered_at": ts,
                                    "verified": False,
                                    "in_approved_scope": False,
                                }
                            )
                            if len(items) >= 100:
                                return items
        except Exception:
            return items
        return items


class TLSService:
    """Read-only TLS certificate inspection (no cipher brute-forcing)."""

    @staticmethod
    def inspect(hostname: str, port: int = 443) -> Dict[str, Any]:
        try:
            resolved_ips = resolve_and_validate_dns(hostname)
        except ExternalTargetValidationError as exc:
            return {"available": False, "error": str(exc)}

        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((resolved_ips[0], port), timeout=8.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert() or {}
                    proto = ssock.version()
        except Exception as exc:
            return {"available": False, "error": f"TLS handshake failed: {exc}"}

        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")

        exp_warning: Optional[str] = None
        if not_after:
            try:
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                if days_left < 0:
                    exp_warning = f"Certificate expired {abs(days_left)} day(s) ago."
                elif days_left <= 30:
                    exp_warning = f"Certificate expires soon ({days_left} day(s) remaining)."
            except ValueError:
                pass

        return {
            "available": True,
            "protocol_version": proto,
            "subject": subject.get("commonName", hostname),
            "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown",
            "sans": sans[:50],
            "not_before": not_before,
            "not_after": not_after,
            "expiration_warning": exp_warning,
        }


_SECURITY_HEADERS_SPEC = [
    ("strict-transport-security", "Strict-Transport-Security", "Medium", "Enforces HTTPS connections (HSTS)."),
    ("content-security-policy", "Content-Security-Policy", "Medium", "Restricts script/resource origins to mitigate XSS."),
    ("x-content-type-options", "X-Content-Type-Options", "Low", "Prevents MIME-type sniffing (nosniff)."),
    ("x-frame-options", "X-Frame-Options", "Medium", "Mitigates clickjacking by restricting framing."),
    ("referrer-policy", "Referrer-Policy", "Low", "Controls referrer information sent on navigation."),
    ("permissions-policy", "Permissions-Policy", "Informational", "Restricts browser feature/API permissions."),
]


class HTTPAnalysisService:
    """Read-only HTTP header, security header, and public web metadata inspection."""

    @staticmethod
    def _safe_get(url: str) -> Optional[httpx.Response]:
        parsed = urlparse(url)
        if parsed.hostname:
            resolve_and_validate_dns(parsed.hostname)
        with httpx.Client(timeout=_HTTP_TIMEOUT, follow_redirects=False) as client:
            resp = client.get(url, headers={"User-Agent": "CyberAgent-PassiveRecon/1.0"})
            return resp

    @classmethod
    def analyze(cls, url: str) -> Dict[str, Any]:
        try:
            resp = cls._safe_get(url)
        except Exception as exc:
            return {"reachable": False, "error": str(exc), "security_headers": [], "headers": {}}

        headers_dict = {k: redact_text(v) for k, v in resp.headers.items()}
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}

        sec_eval: List[Dict[str, Any]] = []
        for key, label, missing_sev, desc in _SECURITY_HEADERS_SPEC:
            present = key in headers_lower
            sec_eval.append(
                {
                    "header": label,
                    "present": present,
                    "value": redact_text(headers_lower.get(key, "")) if present else None,
                    "severity": "Informational" if present else missing_sev,
                    "explanation": desc if present else f"Missing {label}. {desc}",
                }
            )

        body_preview = resp.content[:_MAX_RESPONSE_BYTES].decode("utf-8", errors="replace")
        return {
            "reachable": True,
            "url": url,
            "status_code": resp.status_code,
            "server": headers_lower.get("server"),
            "x_powered_by": headers_lower.get("x-powered-by"),
            "content_type": headers_lower.get("content-type"),
            "redirect_location": headers_lower.get("location"),
            "headers": headers_dict,
            "security_headers": sec_eval,
            "body_preview": body_preview[:8000],
        }

    @classmethod
    def fetch_public_web_info(cls, base_url: str) -> Dict[str, Any]:
        paths = {
            "robots_txt": "/robots.txt",
            "sitemap_xml": "/sitemap.xml",
            "security_txt": "/.well-known/security.txt",
            "openapi_json": "/openapi.json",
            "swagger_json": "/swagger.json",
        }
        out: Dict[str, Any] = {}
        for key, rel in paths.items():
            target_u = urljoin(base_url.rstrip("/") + "/", rel.lstrip("/"))
            try:
                r = cls._safe_get(target_u)
                if r and r.status_code == 200:
                    out[key] = {
                        "found": True,
                        "url": target_u,
                        "status_code": r.status_code,
                        "preview": redact_text(r.content[:4096].decode("utf-8", errors="replace")),
                    }
                else:
                    out[key] = {"found": False, "url": target_u, "status_code": r.status_code if r else None}
            except Exception:
                out[key] = {"found": False, "url": target_u, "status_code": None}
        return out


class TechnologyFingerprintService:
    """Distinguishes confirmed vs. inferred technologies from passive HTTP/HTML observations."""

    @staticmethod
    def fingerprint(http_data: Dict[str, Any]) -> List[Dict[str, str]]:
        if not http_data.get("reachable"):
            return []
        found: List[Dict[str, str]] = []
        server = http_data.get("server")
        if server:
            found.append({"name": server, "category": "Web Server", "confidence": "Confirmed", "evidence": f"Server: {server}"})
        powered = http_data.get("x_powered_by")
        if powered:
            found.append({"name": powered, "category": "Framework / Runtime", "confidence": "Confirmed", "evidence": f"X-Powered-By: {powered}"})

        body = (http_data.get("body_preview") or "").lower()
        if "wp-content" in body or "wordpress" in body:
            found.append({"name": "WordPress", "category": "CMS", "confidence": "Inferred", "evidence": "HTML references wp-content/wordpress"})
        if "__next" in body or "_next/static" in body:
            found.append({"name": "Next.js", "category": "Framework", "confidence": "Inferred", "evidence": "HTML references _next/static"})
        if "react" in body and "data-reactroot" in body:
            found.append({"name": "React", "category": "JavaScript Library", "confidence": "Inferred", "evidence": "HTML contains data-reactroot"})
        return found


class PassiveReconService:
    """Orchestrates read-only passive reconnaissance for approved external targets."""

    @staticmethod
    def run_for_target(db: Session, target: ExternalTarget) -> PassiveReconRun:
        # 1. Enforce Stage 2 Authorization
        if not target.authorization or target.authorization.authorization_status != "approved":
            raise ExternalTargetValidationError(
                "Target authorization must be 'approved' before running passive reconnaissance."
            )

        # 2. Determine hostname & URL within Stage 2 scope
        if target.target_type == "url":
            parsed = urlparse(target.normalized_target)
            hostname = parsed.hostname or ""
            http_url = target.normalized_target
        elif target.target_type == "domain":
            hostname = target.normalized_target
            http_url = f"https://{hostname}/"
        else:
            hostname = target.normalized_target
            http_url = f"http://{hostname}/"

        scope_dict = {
            "approved_hostnames": json.loads(target.scope.approved_hostnames_json or "[]") if target.scope else [],
            "approved_ips": json.loads(target.scope.approved_ips_json or "[]") if target.scope else [],
            "approved_ports": json.loads(target.scope.approved_ports_json or "[]") if target.scope else [],
            "approved_paths": json.loads(target.scope.approved_paths_json or "[]") if target.scope else [],
            "excluded_hostnames": json.loads(target.scope.excluded_hostnames_json or "[]") if target.scope else [],
            "excluded_ips": json.loads(target.scope.excluded_ips_json or "[]") if target.scope else [],
            "excluded_paths": json.loads(target.scope.excluded_paths_json or "[]") if target.scope else [],
        }

        if target.target_type == "ip":
            in_scope, reason = is_asset_in_scope(ip=hostname, scope=scope_dict)
        else:
            in_scope, reason = is_asset_in_scope(hostname=hostname, scope=scope_dict)
        if not in_scope:
            raise ExternalTargetValidationError(f"Target failed scope check: {reason}")

        run = PassiveReconRun(target_id=target.id, status="running")
        db.add(run)
        db.commit()
        db.refresh(run)

        t0 = time.monotonic()
        try:
            dns_data = DNSService.lookup(hostname) if target.target_type != "ip" else {"hostname": hostname, "status": "skipped_for_ip", "records": {}}
            subdomains = SubdomainDiscoveryService.discover(hostname) if target.target_type == "domain" else []
            tls_data = TLSService.inspect(hostname) if (target.target_type != "ip" and http_url.startswith("https://")) else {"available": False, "error": "Not applicable"}
            http_data = HTTPAnalysisService.analyze(http_url)
            tech_data = TechnologyFingerprintService.fingerprint(http_data)
            public_web = HTTPAnalysisService.fetch_public_web_info(http_url) if http_data.get("reachable") else {}

            # Strip raw body_preview before persisting
            http_data.pop("body_preview", None)

            run.status = "completed"
            run.completed_at = datetime.now(timezone.utc)
            run.duration_seconds = round(time.monotonic() - t0, 2)
            run.dns_json = json.dumps(dns_data, ensure_ascii=False)
            run.subdomains_json = json.dumps(subdomains, ensure_ascii=False)
            run.tls_json = json.dumps(tls_data, ensure_ascii=False)
            run.http_json = json.dumps(http_data, ensure_ascii=False)
            run.tech_json = json.dumps(tech_data, ensure_ascii=False)
            run.public_web_json = json.dumps(public_web, ensure_ascii=False)
            db.commit()
            db.refresh(run)

            record_audit_event(
                db,
                event_type="passive_recon_completed",
                target=target.normalized_target,
                status="success",
                details={"target_id": target.id, "run_id": run.id, "duration_seconds": run.duration_seconds},
            )
            return run
        except Exception as exc:
            run.status = "failed"
            run.completed_at = datetime.now(timezone.utc)
            run.duration_seconds = round(time.monotonic() - t0, 2)
            run.error_message = redact_text(str(exc))
            db.commit()
            db.refresh(run)
            return run
