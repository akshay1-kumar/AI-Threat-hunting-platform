"""Shared types and a hardened HTTP layer for threat-intelligence providers.

Design rules (see docs in each client):
* A missing record, an unconfigured provider, or an API error is never a
  malicious verdict. Only explicit provider evidence can raise a verdict.
* API keys come from environment variables, are sent only in request
  headers, and never appear in results, history, logs, or exceptions.
* Provider text is untrusted: it is truncated and stored as plain data.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable


DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_EVIDENCE_TEXT = 200
MAX_EVIDENCE_ITEMS = 10


class IndicatorType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"

    @property
    def is_ip(self) -> bool:
        return self in (IndicatorType.IPV4, IndicatorType.IPV6)

    @property
    def is_hash(self) -> bool:
        return self in (IndicatorType.MD5, IndicatorType.SHA1, IndicatorType.SHA256)


class Verdict(str, Enum):
    """Ordered from most to least severe for aggregation."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    NOT_FLAGGED = "not_flagged"   # provider has data and does not flag it
    UNKNOWN = "unknown"           # provider has no data about the indicator
    UNSUPPORTED = "unsupported"   # provider cannot check this indicator type
    NOT_CONFIGURED = "not_configured"
    SKIPPED = "skipped"           # not sent (private IP, lookups disabled)
    ERROR = "error"


VERDICT_RANK = {
    Verdict.MALICIOUS: 0,
    Verdict.SUSPICIOUS: 1,
    Verdict.NOT_FLAGGED: 2,
    Verdict.UNKNOWN: 3,
    Verdict.UNSUPPORTED: 4,
    Verdict.NOT_CONFIGURED: 5,
    Verdict.SKIPPED: 6,
    Verdict.ERROR: 7,
}


@dataclass(frozen=True)
class Indicator:
    value: str
    type: IndicatorType
    is_public: bool = True
    source: str = "manual"

    def key(self) -> str:
        return f"{self.type.value}:{self.value}"


@dataclass
class ReputationResult:
    provider: str
    indicator: str
    indicator_type: str
    verdict: Verdict
    confidence: float | None = None       # provider's own metric, 0..1, if any
    confidence_basis: str = ""            # how the confidence was derived
    evidence: list[str] = field(default_factory=list)
    reference_url: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    from_cache: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ReputationResult":
        values = dict(data)
        values["verdict"] = Verdict(values["verdict"])
        return cls(**values)


def clean_text(value: Any, limit: int = MAX_EVIDENCE_TEXT) -> str:
    """Untrusted provider text: printable characters only, bounded length."""
    text = "".join(
        character if character.isprintable() else " " for character in str(value)
    )
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


class ProviderError(Exception):
    """A provider call failed; messages never include credentials."""


class RateLimiter:
    """Minimum spacing between calls to one provider (thread-safe)."""

    def __init__(
        self,
        min_interval_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.min_interval = max(0.0, float(min_interval_seconds))
        self._clock = clock
        self._sleep = sleep
        self._next_allowed = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            delay = self._next_allowed - now
            if delay > 0:
                self._sleep(delay)
                now = self._clock()
            self._next_allowed = now + self.min_interval

    def defer(self, seconds: float) -> None:
        with self._lock:
            self._next_allowed = max(self._next_allowed, self._clock() + seconds)


class BaseProvider:
    """Common HTTP behaviour: timeouts, bounded retries, rate limiting."""

    name = "provider"
    env_var = ""
    supported_types: frozenset[IndicatorType] = frozenset()
    min_interval_seconds = 1.0
    max_retries = 2
    max_retry_after_seconds = 60.0

    def __init__(
        self,
        api_key: str | None = None,
        *,
        session=None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        rate_limiter: RateLimiter | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        key = api_key if api_key is not None else os.environ.get(self.env_var, "")
        self.__api_key = (key or "").strip()
        if session is None:
            import requests

            session = requests.Session()
        self._session = session
        self.timeout = float(timeout)
        self._sleep = sleep
        self.rate_limiter = rate_limiter or RateLimiter(self.min_interval_seconds, sleep=sleep)

    # The key is name-mangled and excluded from repr so it cannot leak into
    # Streamlit session displays, logs, or exception text by accident.
    def __repr__(self) -> str:
        return f"{type(self).__name__}(configured={self.configured})"

    @property
    def configured(self) -> bool:
        return bool(self.__api_key)

    def _auth_headers(self) -> dict[str, str]:
        raise NotImplementedError

    def _headers(self) -> dict[str, str]:
        return {"Accept": "application/json", **self._auth_headers()}

    def _api_key(self) -> str:
        return self.__api_key

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in self.supported_types

    def check(self, indicator: Indicator) -> ReputationResult:
        if not self.supports(indicator):
            return self._result(indicator, Verdict.UNSUPPORTED)
        if not self.configured:
            return self._result(
                indicator,
                Verdict.NOT_CONFIGURED,
                error=f"Set the {self.env_var} environment variable to enable {self.name}.",
            )
        try:
            return self._check(indicator)
        except ProviderError as error:
            return self._result(indicator, Verdict.ERROR, error=clean_text(error))

    def _check(self, indicator: Indicator) -> ReputationResult:
        raise NotImplementedError

    def _result(self, indicator: Indicator, verdict: Verdict, **values) -> ReputationResult:
        return ReputationResult(
            provider=self.name,
            indicator=indicator.value,
            indicator_type=indicator.type.value,
            verdict=verdict,
            **values,
        )

    def _get_json(self, url: str, *, params: dict | None = None) -> tuple[int, Any]:
        """GET with timeout and bounded retries for 429/5xx/connection errors.

        Returns (status, parsed JSON or None). 404 is returned to the caller
        because providers use it for "no record", which is not an error.
        """
        import requests

        attempt = 0
        while True:
            self.rate_limiter.wait()
            try:
                response = self._session.get(
                    url, params=params, headers=self._headers(), timeout=self.timeout
                )
            except requests.Timeout as error:
                failure = f"{self.name} did not respond within {self.timeout:.0f}s."
                retry_after = None
            except requests.RequestException as error:
                failure = f"{self.name} request failed ({type(error).__name__})."
                retry_after = None
            else:
                status = int(response.status_code)
                if status == 404:
                    return status, None
                if status in (401, 403):
                    raise ProviderError(
                        f"{self.name} rejected the API key (HTTP {status})."
                    )
                if status == 429 or status >= 500:
                    failure = f"{self.name} returned HTTP {status}."
                    retry_after = _retry_after_seconds(response)
                elif 200 <= status < 300:
                    try:
                        return status, response.json()
                    except ValueError as error:
                        raise ProviderError(f"{self.name} returned invalid JSON.") from error
                else:
                    raise ProviderError(f"{self.name} returned HTTP {status}.")

            if attempt >= self.max_retries:
                raise ProviderError(failure)
            delay = retry_after if retry_after is not None else 2.0 ** attempt
            delay = min(delay, self.max_retry_after_seconds)
            self.rate_limiter.defer(delay)
            attempt += 1


def _retry_after_seconds(response) -> float | None:
    value = getattr(response, "headers", {}).get("Retry-After")
    try:
        return max(0.0, float(value)) if value is not None else None
    except (TypeError, ValueError):
        return None


def aggregate_verdict(results: list[ReputationResult]) -> Verdict:
    """Most severe verdict among providers that actually returned data.

    Errors, skips, and missing configuration never raise the verdict; if no
    provider returned data the indicator is UNKNOWN.
    """
    informative = [
        result.verdict
        for result in results
        if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.NOT_FLAGGED)
    ]
    if not informative:
        return Verdict.UNKNOWN
    return min(informative, key=VERDICT_RANK.__getitem__)
