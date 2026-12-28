"""Python Requests-based HTTP response and security header inspector."""
from __future__ import annotations

import time
from typing import Callable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from app.security.policy import SecurityPolicyError
from app.security.redactor import redact_text
from app.tools.base import BaseSecurityTool, NormalizedFinding, ToolExecutionResult, ToolInfo


_SECURITY_HEADERS = [
    (
        "Content-Security-Policy",
        "Medium",
        "CWE-693",
        "A05:2021 - Security Misconfiguration",
        "Define a strict Content-Security-Policy header to restrict script, style, and resource origins.",
    ),
    (
        "X-Content-Type-Options",
        "Low",
        "CWE-16",
        "A05:2021 - Security Misconfiguration",
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    ),
    (
        "X-Frame-Options",
        "Medium",
        "CWE-1021",
        "A05:2021 - Security Misconfiguration",
        "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) or CSP frame-ancestors to mitigate clickjacking.",
    ),
    (
        "Referrer-Policy",
        "Low",
        "CWE-200",
        "A05:2021 - Security Misconfiguration",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
    ),
    (
        "Permissions-Policy",
        "Informational",
        "CWE-16",
        "A05:2021 - Security Misconfiguration",
        "Configure a Permissions-Policy header to restrict unused browser APIs.",
    ),
]


class HttpInspectorTool(BaseSecurityTool):
    """Lightweight native HTTP/header analyzer built on Python requests."""

    name = "http_inspector"
    display_name = "HTTP Security Inspector"
    category = "web"
    requires_active_approval = False
    install_method = "Built-in via Python requests package."
    notes = "Performs safe local HTTP GET/OPTIONS inspection and checks security headers, cookies, CORS, and common disclosures."

    MAX_REDIRECTS = 5

    def _get_within_scope(
        self,
        session: requests.Session,
        url: str,
        *,
        timeout: float,
        log: Callable[[str], None],
    ) -> Tuple[requests.Response, List[str]]:
        """GET ``url`` following redirects only while each hop passes the target policy.

        requests' own allow_redirects would follow a redirect to any host, which for an
        external scan means probing something outside the authorized scope.
        """
        chain = [url]
        current = url
        resp = session.get(current, timeout=timeout, allow_redirects=False)
        log(f"GET {current} -> HTTP {resp.status_code} ({len(resp.content)} bytes)")
        for _ in range(self.MAX_REDIRECTS):
            location = resp.headers.get("Location")
            if not (resp.is_redirect and location):
                break
            nxt = urljoin(current, location)
            try:
                self.policy.validate_target_url(nxt)
            except SecurityPolicyError:
                log(f"Redirect to {nxt} leaves the authorized scope; not followed.")
                break
            chain.append(nxt)
            current = nxt
            resp = session.get(current, timeout=timeout, allow_redirects=False)
            log(f"GET {current} -> HTTP {resp.status_code} ({len(resp.content)} bytes)")
        return resp, chain

    def detect(self) -> ToolInfo:
        return ToolInfo(
            name=self.name,
            display_name=self.display_name,
            category=self.category,
            installed=True,
            version=getattr(requests, "__version__", "unknown"),
            executable_path="builtin://python-requests",
            status="available",
            install_method=self.install_method,
            notes=self.notes,
        )

    def run(
        self,
        *,
        target: str,
        intensity: str = "standard",
        timeout_seconds: int = 30,
        active_approved: bool = False,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> ToolExecutionResult:
        start = time.monotonic()
        logs: List[str] = []
        findings: List[NormalizedFinding] = []

        def log(msg: str) -> None:
            logs.append(msg)
            self._emit_log(log_cb, msg)

        try:
            url = self.policy.validate_target_url(target)
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"http_inspector {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        log(f"Inspecting HTTP response headers on {url}")
        session = requests.Session()
        session.headers.update({"User-Agent": "CyberAgent-Local-Inspector/1.0"})

        try:
            resp, chain = self._get_within_scope(session, url, timeout=min(timeout_seconds, 20), log=log)
        except requests.RequestException as exc:
            msg = f"Target unreachable ({url}): {exc}"
            log(msg)
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"GET {url}",
                log_output="\n".join(logs),
                error_message=msg,
                duration_seconds=time.monotonic() - start,
            )

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        final_url = chain[-1]

        # Plain-HTTP external endpoints should upgrade visitors to HTTPS.
        start_host = (urlparse(url).hostname or "").lower()
        if (
            url.lower().startswith("http://")
            and not self.policy.is_local_host(start_host)
            and not any(u.lower().startswith("https://") for u in chain[1:])
            and resp.status_code < 400
        ):
            findings.append(
                NormalizedFinding(
                    title="HTTP Endpoint Does Not Redirect to HTTPS",
                    severity="Medium",
                    confidence="High",
                    detection_tool=self.name,
                    rule_id="http.no-https-redirect",
                    affected_location=url,
                    evidence=f"Redirect chain: {' -> '.join(chain)} (final HTTP {resp.status_code})",
                    technical_explanation="The plain-HTTP endpoint serves content instead of redirecting to HTTPS.",
                    potential_impact="Traffic, cookies and credentials can be read or modified by anyone on the network path.",
                    recommended_remediation="Redirect all HTTP requests to HTTPS (301) and enable HSTS on the HTTPS site.",
                    cwe_id="CWE-319",
                    owasp_category="A02:2021 - Cryptographic Failures",
                )
            )

        # Check security headers
        for header, sev, cwe, owasp, remediation in _SECURITY_HEADERS:
            if header.lower() not in headers_lower:
                findings.append(
                    NormalizedFinding(
                        title=f"Missing Security Header: {header}",
                        severity=sev,
                        confidence="High",
                        detection_tool=self.name,
                        rule_id=f"http.missing-header.{header.lower()}",
                        affected_location=url,
                        evidence=f"Response status {resp.status_code} did not include '{header}'.",
                        technical_explanation=f"The HTTP response from {url} omitted the '{header}' security header.",
                        potential_impact="Increases exposure to browser-side security issues such as XSS, clickjacking, MIME sniffing, or data leakage.",
                        recommended_remediation=remediation,
                        cwe_id=cwe,
                        owasp_category=owasp,
                    )
                )

        # HSTS check for HTTPS endpoints
        if final_url.lower().startswith("https://") and "strict-transport-security" not in headers_lower:
            findings.append(
                NormalizedFinding(
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    severity="Medium",
                    confidence="High",
                    detection_tool=self.name,
                    rule_id="http.missing-header.hsts",
                    affected_location=url,
                    evidence=f"HTTPS endpoint {url} did not return Strict-Transport-Security.",
                    technical_explanation="Without HSTS, clients may attempt plaintext HTTP connections before redirecting.",
                    potential_impact="Susceptibility to protocol downgrade or interception on untrusted networks.",
                    recommended_remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                    cwe_id="CWE-319",
                    owasp_category="A02:2021 - Cryptographic Failures",
                )
            )

        # Server / X-Powered-By disclosure
        for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
            if leak_hdr in headers_lower and headers_lower[leak_hdr].strip():
                val = headers_lower[leak_hdr].strip()
                findings.append(
                    NormalizedFinding(
                        title=f"Technology Disclosure via {leak_hdr.title()} Header",
                        severity="Informational",
                        confidence="High",
                        detection_tool=self.name,
                        rule_id=f"http.header-disclosure.{leak_hdr}",
                        affected_location=url,
                        evidence=f"{leak_hdr.title()}: {redact_text(val)}",
                        technical_explanation="The server reveals implementation or framework details via HTTP response headers.",
                        potential_impact="Helps attackers fingerprint software versions for targeted reconnaissance.",
                        recommended_remediation=f"Remove or sanitize the '{leak_hdr.title()}' response header in production.",
                        cwe_id="CWE-200",
                        owasp_category="A05:2021 - Security Misconfiguration",
                    )
                )

        # Permissive CORS check
        acao = headers_lower.get("access-control-allow-origin", "").strip()
        acac = headers_lower.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*":
            sev = "High" if acac == "true" else "Medium"
            findings.append(
                NormalizedFinding(
                    title="Overly Permissive CORS Policy (Wildcard Origin)",
                    severity=sev,
                    confidence="High",
                    detection_tool=self.name,
                    rule_id="http.cors.wildcard",
                    affected_location=url,
                    evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac or 'absent'}",
                    technical_explanation="The endpoint allows cross-origin requests from any origin ('*').",
                    potential_impact="May allow unauthorized web origins to read sensitive API responses.",
                    recommended_remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins and avoid combining wildcards with credentials.",
                    cwe_id="CWE-942",
                    owasp_category="A05:2021 - Security Misconfiguration",
                )
            )

        # Cookie security flags
        for cookie in resp.cookies:
            missing_flags: List[str] = []
            if final_url.lower().startswith("https://") and not cookie.secure:
                missing_flags.append("Secure")
            rest_lower = {str(k).lower(): v for k, v in (cookie._rest or {}).items()}
            if "httponly" not in rest_lower:
                missing_flags.append("HttpOnly")
            if "samesite" not in rest_lower:
                missing_flags.append("SameSite")
            if missing_flags:
                findings.append(
                    NormalizedFinding(
                        title=f"Cookie '{cookie.name}' Missing Security Flags",
                        severity="Low",
                        confidence="High",
                        detection_tool=self.name,
                        rule_id=f"http.cookie.flags.{cookie.name}",
                        affected_location=url,
                        evidence=f"Cookie '{cookie.name}' missing: {', '.join(missing_flags)}",
                        technical_explanation="Cookies returned by the endpoint omit recommended browser hardening attributes.",
                        potential_impact="Increases risk of session cookie theft via XSS or CSRF.",
                        recommended_remediation="Set HttpOnly, SameSite=Lax/Strict, and Secure (on HTTPS) attributes on session cookies.",
                        cwe_id="CWE-614",
                        owasp_category="A05:2021 - Security Misconfiguration",
                    )
                )

        # In standard/deep mode, check benign public metadata paths
        if intensity in ("standard", "deep"):
            for rel_path in ("robots.txt", ".well-known/security.txt"):
                check_url = urljoin(url if url.endswith("/") else url + "/", rel_path)
                try:
                    r2 = session.get(check_url, timeout=8, allow_redirects=False)
                    log(f"GET {check_url} -> HTTP {r2.status_code}")
                    if rel_path == "robots.txt" and r2.status_code == 200 and "disallow" in r2.text.lower():
                        findings.append(
                            NormalizedFinding(
                                title="robots.txt Exposes Disallowed Application Paths",
                                severity="Informational",
                                confidence="Medium",
                                detection_tool=self.name,
                                rule_id="http.info.robots-txt",
                                affected_location=check_url,
                                evidence=redact_text(r2.text[:300]),
                                technical_explanation="robots.txt lists disallowed paths that may reveal sensitive routes.",
                                potential_impact="Provides route enumeration clues to unauthorized visitors.",
                                recommended_remediation="Avoid listing sensitive admin paths in robots.txt; rely on proper authentication and authorization.",
                                cwe_id="CWE-200",
                                owasp_category="A01:2021 - Broken Access Control",
                            )
                        )
                except requests.RequestException:
                    continue

        log(f"HTTP inspection finished: {len(findings)} finding(s).")
        return ToolExecutionResult(
            tool_name=self.name,
            success=True,
            command_summary=f"http_inspector GET {url} (intensity={intensity})",
            findings=findings,
            log_output="\n".join(logs),
            duration_seconds=time.monotonic() - start,
            metadata={"status_code": resp.status_code, "final_url": resp.url, "redirect_chain": chain},
        )
