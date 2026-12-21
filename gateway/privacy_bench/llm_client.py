"""Zero-dependency OpenAI-compatible HTTP client and strict JSON parser."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Sequence


DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_ERROR_BODY_BYTES = 4096
_TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class LLMClientError(RuntimeError):
    """Raised when a live OpenAI-compatible HTTP inference request fails."""


class EvaluationParseError(ValueError):
    """Raised when an LLM attacker or utility judge returns malformed or invalid JSON."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on all HTTP 3xx redirects so credentials/payloads cannot be redirected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked by egress policy",
            headers,
            fp,
        )

    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked by egress policy",
            headers,
            fp,
        )

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Return a `urllib.request.OpenerDirector` that disables system proxies and refuses all HTTP 3xx redirects."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler)


_NO_REDIRECT_OPENER = build_no_redirect_opener()


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _is_tailscale_cgnat_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_CGNAT_NET


def validate_endpoint_url(
    url: str,
    *,
    allow_public_hosts: bool = False,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """Enforce trusted egress destinations and HTTPS for non-loopback/non-Tailscale hosts."""
    if not isinstance(url, str) or not url.strip():
        raise LLMClientError("Endpoint URL must be a non-empty string.")
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise LLMClientError(f"Unsupported URL scheme {scheme!r}; only http and https are permitted.")
    if parsed.username is not None or parsed.password is not None:
        raise LLMClientError("Embedded credentials in endpoint URL are not permitted.")
    raw_host = parsed.hostname
    if not raw_host:
        raise LLMClientError(f"Endpoint URL missing hostname: {url!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise LLMClientError(f"Invalid port in endpoint URL {url!r}: {exc}") from exc

    host = raw_host.lower().rstrip(".")
    if _is_loopback_host(host) or _is_tailscale_cgnat_host(host):
        return url.strip()

    if scheme != "https":
        raise LLMClientError(
            f"Refusing plaintext HTTP to non-local/non-Tailscale host {host!r}; use HTTPS."
        )

    normalized_allowlist = {
        h.strip().lower().rstrip(".")
        for h in allowed_hosts
        if isinstance(h, str) and h.strip()
    }
    if allow_public_hosts or host in normalized_allowlist:
        return url.strip()

    raise LLMClientError(
        f"Destination host {host!r} is not a trusted loopback or Tailscale CGNAT (100.64.0.0/10) "
        f"address. Pass allow_public_hosts=True or add {host!r} to allowed_hosts to permit HTTPS egress."
    )


def _validate_timeout(timeout_s: float) -> float:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise LLMClientError(f"timeout_s must be a finite positive number, got {type(timeout_s).__name__}.")
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0.0:
        raise LLMClientError(f"timeout_s must be finite and > 0, got {timeout_s!r}.")
    return val


def _validate_max_response_bytes(max_response_bytes: int) -> int:
    if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
        raise LLMClientError(
            f"max_response_bytes must be a positive integer, got {max_response_bytes!r}."
        )
    return max_response_bytes


def _read_bounded(stream: Any, max_bytes: int) -> bytes:
    """Read up to `max_bytes + 1` bytes from `stream` and fail closed if the cap is exceeded."""
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        remaining = limit - total
        try:
            chunk = stream.read(min(65536, remaining))
        except TypeError:
            # Support minimal test doubles implementing zero-arg `read()`.
            chunk = stream.read()
            if not isinstance(chunk, (bytes, bytearray)):
                raise LLMClientError(f"Expected bytes response body, got {type(chunk).__name__}.")
            if len(chunk) > max_bytes:
                raise LLMClientError(
                    f"HTTP response body exceeded max_response_bytes limit ({max_bytes} bytes)."
                )
            return bytes(chunk)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise LLMClientError(f"Expected bytes response chunk, got {type(chunk).__name__}.")
        chunks.append(bytes(chunk))
        total += len(chunk)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise LLMClientError(
            f"HTTP response body exceeded max_response_bytes limit ({max_bytes} bytes)."
        )
    return data


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant not allowed: {token!r}")


def _no_duplicate_keys_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _strict_json_loads(text: str) -> Any:
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_no_duplicate_keys_pairs_hook,
    )


@dataclass(frozen=True)
class OpenAICompatConfig:
    """Connection settings for an OpenAI-compatible `/v1/chat/completions` endpoint."""

    base_url: str
    model: str
    api_key: str | None = None
    api_key_env: str = "OPENAI_API_KEY"
    timeout_s: float = 60.0
    temperature: float = 0.0
    max_tokens: int = 1200
    provider_id: str = "frontier-openai-compat"
    model_tier: str = "frontier"
    extra_headers: tuple[tuple[str, str], ...] = ()
    allow_public_hosts: bool = False
    allowed_hosts: tuple[str, ...] = ()
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES

    def resolve_api_key(self) -> str | None:
        if self.api_key:
            return self.api_key
        if self.api_key_env:
            return os.environ.get(self.api_key_env) or None
        return None

    def chat_completions_url(self) -> str:
        base = self.base_url.rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1"):
            return f"{base}/chat/completions"
        return f"{base}/v1/chat/completions"


@dataclass(frozen=True)
class ChatCompletionResult:
    """Normalized result returned by a chat completion call."""

    content: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    model: str


def estimate_tokens(text: str) -> int:
    """Deterministic ~4-char/token fallback estimator used in offline mock mode."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def estimate_messages_tokens(messages: list[dict[str, str]]) -> int:
    return sum(estimate_tokens(msg.get("content", "")) + 4 for msg in messages)


def call_openai_compat(
    config: OpenAICompatConfig,
    messages: list[dict[str, str]],
    *,
    json_mode: bool = False,
    urlopen_fn: Callable[..., Any] | None = None,
) -> ChatCompletionResult:
    """Execute one OpenAI-compatible chat completion using Python stdlib `urllib.request`."""
    timeout_s = _validate_timeout(config.timeout_s)
    max_response_bytes = _validate_max_response_bytes(config.max_response_bytes)
    endpoint_url = validate_endpoint_url(
        config.chat_completions_url(),
        allow_public_hosts=config.allow_public_hosts,
        allowed_hosts=config.allowed_hosts,
    )

    payload: dict[str, Any] = {
        "model": config.model,
        "messages": messages,
        "temperature": config.temperature,
        "max_tokens": config.max_tokens,
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    api_key = config.resolve_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    for key, val in config.extra_headers:
        headers[key] = val

    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint_url,
        data=body,
        headers=headers,
        method="POST",
    )
    opener = urlopen_fn or _NO_REDIRECT_OPENER.open
    started = time.monotonic()
    try:
        with opener(req, timeout=timeout_s) as resp:
            raw_bytes = _read_bounded(resp, max_response_bytes)
    except LLMClientError:
        raise
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_raw = exc.read(_MAX_ERROR_BODY_BYTES)
            detail = err_raw.decode("utf-8", errors="replace")[:400]
        except Exception:
            detail = str(exc)
        finally:
            try:
                exc.close()
            except Exception:
                pass
        if not detail and exc.reason:
            detail = str(exc.reason)
        raise LLMClientError(f"HTTP {exc.code} from {endpoint_url}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise LLMClientError(f"Network error calling {endpoint_url}: {exc.reason}") from exc
    except Exception as exc:
        raise LLMClientError(f"Unexpected error calling {endpoint_url}: {exc}") from exc

    latency_ms = (time.monotonic() - started) * 1000.0
    try:
        data = _strict_json_loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise LLMClientError(f"Invalid JSON response from {endpoint_url}: {exc}") from exc

    if not isinstance(data, dict):
        raise LLMClientError(f"Expected JSON object response from {endpoint_url}, got {type(data).__name__}.")

    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LLMClientError(f"Missing 'choices' in chat completion response: {data!r}")
    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        raise LLMClientError(f"Missing string message.content in response: {choices[0]!r}")

    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    in_tok = usage.get("prompt_tokens")
    out_tok = usage.get("completion_tokens")
    input_tokens = (
        int(in_tok)
        if not isinstance(in_tok, bool) and isinstance(in_tok, int) and in_tok >= 0
        else estimate_messages_tokens(messages)
    )
    output_tokens = (
        int(out_tok)
        if not isinstance(out_tok, bool) and isinstance(out_tok, int) and out_tok >= 0
        else estimate_tokens(content)
    )
    return ChatCompletionResult(
        content=content,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        latency_ms=latency_ms,
        model=str(data.get("model") or config.model),
    )


_FENCED_JSON_RE = re.compile(r"^\s*```(?:json)?\s*\n?([\s\S]*?)\n?\s*```\s*$", re.IGNORECASE)


def parse_strict_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a strict JSON object from model output, rejecting duplicate keys and NaN/Infinity."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise EvaluationParseError("Empty response text; expected JSON object.")
    candidate = raw_text.strip()
    m = _FENCED_JSON_RE.match(candidate)
    if m:
        candidate = m.group(1).strip()
    try:
        parsed = _strict_json_loads(candidate)
    except ValueError as exc:
        raise EvaluationParseError(f"Malformed or non-strict JSON object: {exc}") from exc
    if not isinstance(parsed, dict):
        raise EvaluationParseError(f"Expected top-level JSON object, got {type(parsed).__name__}.")
    return parsed


def require_score_0_to_10(data: dict[str, Any], key: str) -> float:
    """Validate that `data[key]` is a finite real number in [0.0, 10.0]."""
    if key not in data:
        raise EvaluationParseError(f"Missing required score key: {key!r}")
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise EvaluationParseError(f"Score {key!r} must be numeric, got {type(val).__name__}.")
    score = float(val)
    if not math.isfinite(score) or score < 0.0 or score > 10.0:
        raise EvaluationParseError(
            f"Score {key!r}={score!r} must be finite and within allowed range [0.0, 10.0]."
        )
    return round(score, 2)
