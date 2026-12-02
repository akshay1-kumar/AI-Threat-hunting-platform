"""VirusTotal API v3 reputation for IPs, domains, URLs, and file hashes.

Verdict rules, using last_analysis_stats from VirusTotal's engines:
* malicious engines >= 3                           -> malicious
* 1-2 malicious engines, or any suspicious engine  -> suspicious
* engines reported and none malicious/suspicious   -> not_flagged
* HTTP 404 (VirusTotal has never seen it) or no engine results -> unknown
Confidence is the share of reporting engines that flagged it malicious.
"""

from __future__ import annotations

import base64

from src.threat_intelligence.base import (
    BaseProvider,
    Indicator,
    IndicatorType,
    ProviderError,
    ReputationResult,
    Verdict,
)


MALICIOUS_ENGINES = 3
_COLLECTIONS = {
    IndicatorType.IPV4: "ip_addresses",
    IndicatorType.IPV6: "ip_addresses",
    IndicatorType.DOMAIN: "domains",
    IndicatorType.URL: "urls",
    IndicatorType.MD5: "files",
    IndicatorType.SHA1: "files",
    IndicatorType.SHA256: "files",
}
_GUI_PATHS = {
    "ip_addresses": "ip-address", "domains": "domain", "urls": "url", "files": "file",
}


def url_identifier(url: str) -> str:
    """VirusTotal URL id: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


class VirusTotalClient(BaseProvider):
    name = "VirusTotal"
    env_var = "VIRUSTOTAL_API_KEY"
    supported_types = frozenset(_COLLECTIONS)
    # Public API: 4 requests/minute.
    min_interval_seconds = 15.0
    base_url = "https://www.virustotal.com/api/v3"

    def _auth_headers(self) -> dict[str, str]:
        return {"x-apikey": self._api_key()}

    def _check(self, indicator: Indicator) -> ReputationResult:
        collection = _COLLECTIONS[indicator.type]
        identifier = url_identifier(indicator.value) if indicator.type == IndicatorType.URL else indicator.value
        status, payload = self._get_json(f"{self.base_url}/{collection}/{identifier}")
        reference = f"https://www.virustotal.com/gui/{_GUI_PATHS[collection]}/{identifier}"
        if status == 404:
            return self._result(
                indicator, Verdict.UNKNOWN,
                evidence=["VirusTotal has no record of this indicator"],
                reference_url=reference,
            )

        attributes = ((payload or {}).get("data") or {}).get("attributes")
        if not isinstance(attributes, dict):
            raise ProviderError("VirusTotal returned an unexpected response.")
        stats = attributes.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        total = sum(int(value or 0) for value in stats.values() if isinstance(value, (int, float)))

        if total == 0:
            verdict = Verdict.UNKNOWN
        elif malicious >= MALICIOUS_ENGINES:
            verdict = Verdict.MALICIOUS
        elif malicious > 0 or suspicious > 0:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.NOT_FLAGGED

        evidence = [
            f"{malicious} of {total} engines flagged malicious, {suspicious} suspicious"
            if total else "No engine analysis results available"
        ]
        if isinstance(attributes.get("reputation"), (int, float)):
            evidence.append(f"Community reputation score: {attributes['reputation']}")
        return self._result(
            indicator,
            verdict,
            confidence=(malicious / total) if total else None,
            confidence_basis="Share of VirusTotal engines reporting malicious",
            evidence=evidence,
            reference_url=reference,
            details={"malicious": malicious, "suspicious": suspicious, "engines": total},
        )
