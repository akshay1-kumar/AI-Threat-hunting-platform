"""AbuseIPDB v2 IP reputation (https://docs.abuseipdb.com/#check-endpoint).

Verdict rules, using AbuseIPDB's own abuseConfidenceScore (0-100):
* score >= 75            -> malicious
* 25 <= score < 75       -> suspicious
* score < 25 with reports or whitelisted -> not_flagged
* no reports at all      -> unknown (absence of reports is not evidence)
"""

from __future__ import annotations

from src.threat_intelligence.base import (
    MAX_EVIDENCE_ITEMS,
    BaseProvider,
    Indicator,
    IndicatorType,
    ProviderError,
    ReputationResult,
    Verdict,
    clean_text,
)


MALICIOUS_SCORE = 75
SUSPICIOUS_SCORE = 25


class AbuseIPDBClient(BaseProvider):
    name = "AbuseIPDB"
    env_var = "ABUSEIPDB_API_KEY"
    supported_types = frozenset({IndicatorType.IPV4, IndicatorType.IPV6})
    # Free tier: 1,000 checks/day; spacing keeps bursts polite.
    min_interval_seconds = 1.0
    endpoint = "https://api.abuseipdb.com/api/v2/check"

    def _auth_headers(self) -> dict[str, str]:
        return {"Key": self._api_key()}

    def _check(self, indicator: Indicator) -> ReputationResult:
        _status, payload = self._get_json(
            self.endpoint,
            params={"ipAddress": indicator.value, "maxAgeInDays": 90},
        )
        data = (payload or {}).get("data")
        if not isinstance(data, dict):
            raise ProviderError("AbuseIPDB returned an unexpected response.")

        score = data.get("abuseConfidenceScore")
        reports = int(data.get("totalReports") or 0)
        whitelisted = bool(data.get("isWhitelisted"))
        if not isinstance(score, (int, float)):
            raise ProviderError("AbuseIPDB response has no confidence score.")

        if score >= MALICIOUS_SCORE:
            verdict = Verdict.MALICIOUS
        elif score >= SUSPICIOUS_SCORE:
            verdict = Verdict.SUSPICIOUS
        elif reports > 0 or whitelisted:
            verdict = Verdict.NOT_FLAGGED
        else:
            verdict = Verdict.UNKNOWN

        evidence = [f"Abuse confidence score {score}/100 from {reports:,} reports in 90 days"]
        if whitelisted:
            evidence.append("Listed on the AbuseIPDB whitelist")
        for name, label in (
            ("usageType", "Usage type"), ("isp", "ISP"),
            ("countryCode", "Country"), ("lastReportedAt", "Last reported"),
        ):
            if data.get(name):
                evidence.append(f"{label}: {clean_text(data[name])}")

        return self._result(
            indicator,
            verdict,
            confidence=float(score) / 100.0 if verdict != Verdict.UNKNOWN else None,
            confidence_basis="AbuseIPDB abuse confidence score",
            evidence=evidence[:MAX_EVIDENCE_ITEMS],
            reference_url=f"https://www.abuseipdb.com/check/{indicator.value}",
            details={"total_reports": reports, "abuse_confidence_score": score},
        )
