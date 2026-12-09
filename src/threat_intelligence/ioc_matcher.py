"""Indicator-of-compromise parsing, extraction, and local watchlist matching.

Only well-formed indicators are accepted. Private, loopback, link-local, and
reserved IPs and internal-only domains are marked non-public so they are
never sent to external services.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from urllib.parse import urlsplit

import pandas as pd

from src.threat_intelligence.base import Indicator, IndicatorType


MAX_INDICATOR_LENGTH = 2048
INTERNAL_SUFFIXES = (
    ".local", ".localhost", ".internal", ".lan", ".home", ".corp",
    ".test", ".example", ".invalid", ".arpa", ".localdomain",
)
# Tokens that look like domains but are file names.
FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "ps1", "vbs", "js", "jar", "py", "sh", "csv",
    "txt", "log", "json", "xml", "html", "htm", "php", "asp", "aspx", "pdf",
    "doc", "docx", "xls", "xlsx", "zip", "rar", "gz", "tar", "png", "jpg",
    "jpeg", "gif", "bin", "dat", "tmp", "ini", "cfg", "conf", "md",
}

_URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>]+", re.IGNORECASE)
# A trailing "." is allowed (sentence end); a trailing ".<digit>" is not.
_IPV4_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6_PATTERN = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_HASH_PATTERN = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)
_HASH_TYPES = {32: IndicatorType.MD5, 40: IndicatorType.SHA1, 64: IndicatorType.SHA256}


def refang(text: str) -> str:
    """Undo common defanging: hxxp, [.], (.), {.}, [:], [at]."""
    value = str(text)
    value = re.sub(r"\bhxxp(s?)", r"http\1", value, flags=re.IGNORECASE)
    value = re.sub(r"\bfxp\b", "ftp", value, flags=re.IGNORECASE)
    value = re.sub(r"[\[\(\{]\s*\.\s*[\]\)\}]", ".", value)
    value = re.sub(r"[\[\(\{]\s*dot\s*[\]\)\}]", ".", value, flags=re.IGNORECASE)
    value = re.sub(r"\[\s*:\s*\]", ":", value)
    value = re.sub(r"\[\s*/\s*\]", "/", value)
    return value


def _is_public_domain(domain: str) -> bool:
    lowered = domain.lower().rstrip(".")
    return "." in lowered and not lowered.endswith(INTERNAL_SUFFIXES) and lowered != "localhost"


def _valid_domain(domain: str) -> bool:
    lowered = domain.lower().rstrip(".")
    if len(lowered) > 253 or not _DOMAIN_PATTERN.fullmatch(lowered):
        return False
    return lowered.rsplit(".", 1)[-1] not in FILE_EXTENSIONS


def parse_indicator(value: str, *, source: str = "manual") -> Indicator:
    """Validate one analyst-supplied indicator; raise ValueError if invalid."""
    text = refang(str(value).strip())
    if not text:
        raise ValueError("Enter an IP address, domain, URL, or file hash.")
    if len(text) > MAX_INDICATOR_LENGTH:
        raise ValueError(f"Indicators longer than {MAX_INDICATOR_LENGTH} characters are not accepted.")
    if any(character.isspace() for character in text) or not text.isprintable():
        raise ValueError("Indicators cannot contain spaces or control characters.")

    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        kind = IndicatorType.IPV4 if address.version == 4 else IndicatorType.IPV6
        return Indicator(str(address), kind, is_public=address.is_global, source=source)

    if len(text) in _HASH_TYPES and re.fullmatch(r"[A-Fa-f0-9]+", text):
        return Indicator(text.lower(), _HASH_TYPES[len(text)], source=source)

    if re.match(r"^(?:https?|ftp)://", text, flags=re.IGNORECASE):
        parts = urlsplit(text)
        host = parts.hostname or ""
        if not host:
            raise ValueError("The URL has no host name.")
        try:
            host_is_public = ipaddress.ip_address(host).is_global
        except ValueError:
            if not _valid_domain(host):
                raise ValueError("The URL host is not a valid domain or IP address.") from None
            host_is_public = _is_public_domain(host)
        return Indicator(text, IndicatorType.URL, is_public=host_is_public, source=source)

    if _valid_domain(text):
        domain = text.lower().rstrip(".")
        return Indicator(domain, IndicatorType.DOMAIN, is_public=_is_public_domain(domain), source=source)

    raise ValueError("Not a recognised IP address, domain, URL, or MD5/SHA-1/SHA-256 hash.")


def extract_indicators(text: str, *, source: str = "text") -> list[Indicator]:
    """Find all indicators in free text, de-duplicated in order of appearance."""
    content = refang(str(text))
    found: dict[str, Indicator] = {}

    def add(candidate: str) -> None:
        try:
            indicator = parse_indicator(candidate, source=source)
        except ValueError:
            return
        found.setdefault(indicator.key(), indicator)

    url_spans = []
    for match in _URL_PATTERN.finditer(content):
        add(match.group(0).rstrip(".,;)]}"))
        url_spans.append(match.span())

    def outside_urls(match) -> bool:
        return not any(start <= match.start() < end for start, end in url_spans)

    for pattern in (_IPV4_PATTERN, _IPV6_PATTERN, _HASH_PATTERN, _DOMAIN_PATTERN):
        for match in pattern.finditer(content):
            if outside_urls(match):
                candidate = match.group(0)
                if pattern is _IPV6_PATTERN and candidate.count(":") < 2:
                    continue
                add(candidate)
    return list(found.values())


def extract_from_dataframe(
    df: pd.DataFrame,
    *,
    max_unique_values_per_column: int = 5_000,
    max_indicators: int = 1_000,
) -> pd.DataFrame:
    """Extract indicators from text columns of an uploaded dataset.

    Scans distinct values only (bounded per column) so large uploads stay
    fast. Numeric columns are skipped: a bare number is not an indicator.
    """
    occurrences: dict[str, int] = defaultdict(int)
    columns: dict[str, set] = defaultdict(set)
    indicators: dict[str, Indicator] = {}

    for column in df.columns:
        series = df[column]
        if pd.api.types.is_numeric_dtype(series) or pd.api.types.is_bool_dtype(series):
            continue
        counts = series.dropna().astype(str).value_counts().head(max_unique_values_per_column)
        for value, count in counts.items():
            for indicator in extract_indicators(value, source=f"dataset:{column}"):
                key = indicator.key()
                indicators.setdefault(key, indicator)
                occurrences[key] += int(count)
                columns[key].add(str(column))

    rows = [
        {
            "indicator": indicator.value,
            "type": indicator.type.value,
            "public": indicator.is_public,
            "occurrences": occurrences[key],
            "columns": ", ".join(sorted(columns[key])),
        }
        for key, indicator in indicators.items()
    ]
    frame = pd.DataFrame(rows, columns=["indicator", "type", "public", "occurrences", "columns"])
    if frame.empty:
        return frame
    return (
        frame.sort_values(["public", "occurrences"], ascending=[False, False], kind="stable")
        .head(max_indicators)
        .reset_index(drop=True)
    )


def load_watchlist(values) -> dict[str, Indicator]:
    """Parse a local IOC list (one indicator per item); invalid lines are skipped."""
    watchlist = {}
    for value in values:
        text = str(value).strip()
        if not text or text.startswith("#"):
            continue
        try:
            indicator = parse_indicator(text, source="watchlist")
        except ValueError:
            continue
        watchlist[indicator.key()] = indicator
    return watchlist


def match_watchlist(indicators, watchlist: dict[str, Indicator]) -> list[Indicator]:
    """Exact matches against a local watchlist (URL hosts match domain entries)."""
    matches = []
    for indicator in indicators:
        if indicator.key() in watchlist:
            matches.append(indicator)
            continue
        if indicator.type == IndicatorType.URL:
            host = (urlsplit(indicator.value).hostname or "").lower()
            if f"{IndicatorType.DOMAIN.value}:{host}" in watchlist:
                matches.append(indicator)
    return matches
