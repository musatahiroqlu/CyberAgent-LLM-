"""Robust local Ollama API client with Pydantic validation, retries, and context limits."""
from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Type, TypeVar
from urllib.parse import urlparse, urlunparse

import httpx
from pydantic import BaseModel, ValidationError

from app.core.config import settings
from app.core.logging_utils import logger
from app.security.redactor import redact_text

T = TypeVar("T", bound=BaseModel)


class OllamaError(RuntimeError):
    """Raised when Ollama is unreachable, missing the model, or returns invalid output."""


def _prefer_ipv4_loopback(url: str) -> str:
    """Use 127.0.0.1 instead of "localhost".

    On Windows "localhost" resolves to ::1 first; Ollama listens on 127.0.0.1 only by
    default, so every request waited ~2s for the IPv6 attempt to fail before falling
    back. The dashboard polls Ollama status every 10s, so this cost was paid constantly.
    """
    parsed = urlparse(url)
    if (parsed.hostname or "").lower() != "localhost":
        return url
    netloc = "127.0.0.1" + (f":{parsed.port}" if parsed.port else "")
    return urlunparse(parsed._replace(netloc=netloc))


class OllamaClient:
    """Communicates exclusively with the configured local Ollama instance."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        max_retries: Optional[int] = None,
        max_context_chars: Optional[int] = None,
    ) -> None:
        self.base_url = _prefer_ipv4_loopback((base_url or settings.ollama_base_url).rstrip("/"))
        self.model = (model if model is not None else settings.ollama_default_model).strip()
        self.timeout_seconds = timeout_seconds or settings.ollama_timeout_seconds
        self.max_retries = max_retries if max_retries is not None else settings.ollama_max_retries
        self.max_context_chars = max_context_chars or settings.ollama_max_context_chars

    def _truncate(self, text: str) -> str:
        redacted = redact_text(text)
        if len(redacted) <= self.max_context_chars:
            return redacted
        return redacted[: self.max_context_chars] + "\n\n[...context truncated to respect local resource limits...]"

    @staticmethod
    def _parse_models(payload: Any) -> List[Dict[str, Any]]:
        """Parse /api/tags payload into normalized model metadata records."""
        if not isinstance(payload, dict):
            raise OllamaError("Malformed response from Ollama /api/tags (expected JSON object).")
        models_raw = payload.get("models")
        if models_raw is None:
            return []
        if not isinstance(models_raw, list):
            raise OllamaError("Malformed 'models' field in Ollama /api/tags response.")

        parsed: List[Dict[str, Any]] = []
        for item in models_raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            size_bytes = item.get("size")
            size_gb: Optional[float] = None
            resource_warning: Optional[str] = None
            if isinstance(size_bytes, (int, float)) and size_bytes >= 0:
                size_gb = round(float(size_bytes) / (1024 ** 3), 2)
                if size_gb > 7.5:
                    resource_warning = (
                        f"Large model ({size_gb} GB on disk) may exceed 8 GB VRAM / 12 GB RAM."
                    )
            details = item.get("details") if isinstance(item.get("details"), dict) else {}
            parsed.append(
                {
                    "name": name,
                    "size_bytes": int(size_bytes) if isinstance(size_bytes, (int, float)) else None,
                    "size_gb": size_gb,
                    "family": details.get("family"),
                    "parameter_size": details.get("parameter_size"),
                    "quantization_level": details.get("quantization_level"),
                    "modified_at": item.get("modified_at"),
                    "resource_warning": resource_warning,
                }
            )
        return parsed

    def list_models(self) -> List[Dict[str, Any]]:
        """Fetch installed models and metadata from Ollama GET /api/tags."""
        try:
            with httpx.Client(timeout=8.0) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                resp.raise_for_status()
                payload = resp.json()
        except httpx.TimeoutException as exc:
            raise OllamaError(f"Timed out connecting to Ollama at {self.base_url}: {exc}") from exc
        except httpx.HTTPError as exc:
            raise OllamaError(f"Cannot reach Ollama at {self.base_url}: {exc}") from exc
        except ValueError as exc:
            raise OllamaError(f"Malformed JSON from Ollama at {self.base_url}: {exc}") from exc

        return self._parse_models(payload)

    @staticmethod
    def model_matches(target_model: str, available_names: List[str]) -> bool:
        """Check whether target_model exists in available_names without silent fallback."""
        if not target_model:
            return False
        return target_model in available_names or any(
            m == f"{target_model}:latest" for m in available_names
        )

    def check_status(self) -> Dict[str, Any]:
        """Verify Ollama connectivity, installed models, and whether the selected model is available."""
        try:
            models = self.list_models()
            available = [m["name"] for m in models]
            if not available:
                return {
                    "connected": True,
                    "base_url": self.base_url,
                    "configured_model": self.model,
                    "model_available": False,
                    "available_models": [],
                    "models": [],
                    "error": "Ollama is connected, but no models are installed.",
                }
            if not self.model:
                return {
                    "connected": True,
                    "base_url": self.base_url,
                    "configured_model": "",
                    "model_available": False,
                    "available_models": available,
                    "models": models,
                    "error": "No Ollama model is currently selected. Choose an installed model in Settings.",
                }
            model_ok = self.model_matches(self.model, available)
            return {
                "connected": True,
                "base_url": self.base_url,
                "configured_model": self.model,
                "model_available": model_ok,
                "available_models": available,
                "models": models,
                "error": None
                if model_ok
                else f"Selected model '{self.model}' is not installed in Ollama.",
            }
        except Exception as exc:
            return {
                "connected": False,
                "base_url": self.base_url,
                "configured_model": self.model,
                "model_available": False,
                "available_models": [],
                "models": [],
                "error": str(exc),
            }

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        *,
        json_mode: bool = False,
        temperature: float = 0.2,
    ) -> str:
        """Send a generation request to local Ollama with retry and timeout handling."""
        if not self.model:
            raise OllamaError("No Ollama model is currently selected. Select a model in Settings.")
        safe_prompt = self._truncate(prompt)
        body: Dict[str, Any] = {
            "model": self.model,
            "prompt": safe_prompt,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_ctx": 4096,
            },
        }
        if system_prompt:
            body["system"] = redact_text(system_prompt)
        if json_mode:
            body["format"] = "json"

        last_err: Optional[Exception] = None
        for attempt in range(1, self.max_retries + 2):
            try:
                with httpx.Client(timeout=float(self.timeout_seconds)) as client:
                    resp = client.post(f"{self.base_url}/api/generate", json=body)
                    if resp.status_code == 404:
                        raise OllamaError(
                            f"Model '{self.model}' is not available in Ollama at {self.base_url}."
                        )
                    resp.raise_for_status()
                    data = resp.json()
                    text = data.get("response", "")
                    if not isinstance(text, str) or not text.strip():
                        raise OllamaError("Ollama returned an empty response.")
                    return text.strip()
            except OllamaError:
                raise
            except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPStatusError) as exc:
                last_err = exc
                logger.warning("Ollama attempt %s failed: %s", attempt, exc)
                if attempt <= self.max_retries:
                    time.sleep(min(2.0 * attempt, 5.0))
            except Exception as exc:
                last_err = exc
                break

        raise OllamaError(f"Ollama request failed after retries: {last_err}")

    @staticmethod
    def _extract_json_block(raw_text: str) -> Any:
        """Extract and parse a JSON object from possibly markdown-wrapped LLM output."""
        stripped = raw_text.strip()
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass

        # Look for fenced ```json ... ```
        fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", stripped, re.IGNORECASE)
        if fenced:
            try:
                return json.loads(fenced.group(1).strip())
            except json.JSONDecodeError:
                pass

        # Look for outermost {...}
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start != -1 and end > start:
            candidate = stripped[start : end + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass

        raise OllamaError(f"Model output did not contain valid JSON: {stripped[:240]}")

    def generate_structured(
        self,
        prompt: str,
        schema: Type[T],
        system_prompt: Optional[str] = None,
        *,
        temperature: float = 0.1,
    ) -> T:
        """Request JSON from Ollama and validate strictly against a Pydantic model."""
        schema_hint = json.dumps(schema.model_json_schema(), indent=2)
        enriched_system = (
            (system_prompt or "You are a defensive application security analyst.")
            + "\n\nRespond ONLY with valid JSON matching this schema:\n"
            + schema_hint
            + "\nDo not invent CVSS scores, CWE IDs, or evidence not present in the input."
        )

        last_err: Optional[Exception] = None
        for attempt in range(2):
            try:
                raw = self.generate(
                    prompt if attempt == 0 else prompt + "\n\nReturn strictly valid JSON only.",
                    system_prompt=enriched_system,
                    json_mode=True,
                    temperature=temperature,
                )
                parsed = self._extract_json_block(raw)
                return schema.model_validate(parsed)
            except (OllamaError, ValidationError, ValueError) as exc:
                last_err = exc
                logger.warning("Structured Ollama response validation failed (attempt %s): %s", attempt + 1, exc)

        raise OllamaError(f"Failed to obtain valid structured response from Ollama: {last_err}")
