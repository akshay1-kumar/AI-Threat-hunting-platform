"""AlienVault OTX indicator lookups (DirectConnect API v1, /general section).

OTX returns community "pulses" that reference an indicator. A pulse is a
report that mentions it, not a maliciousness score, so:
* referenced by >= 1 pulse                  -> suspicious (evidence = pulse names)
* on an OTX validation/allow list, no pulses -> not_flagged
* no pulses                                  -> unknown
OTX alone never produces a malicious verdict, and no confidence number is
invented for it.
"""

from __future__ import annotations

from urllib.parse import quote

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


_SECTIONS = {
    IndicatorType.IPV4: "IPv4",
    IndicatorType.IPV6: "IPv6",
    IndicatorType.DOMAIN: "domain",
    IndicatorType.URL: "url",
    IndicatorType.MD5: "file",
    IndicatorType.SHA1: "file",
    IndicatorType.SHA256: "file",
}


class OTXClient(BaseProvider):
    name = "AlienVault OTX"
    env_var = "OTX_API_KEY"
    supported_types = frozenset(_SECTIONS)
    min_interval_seconds = 1.0
    base_url = "https://otx.alienvault.com/api/v1/indicators"

    def _auth_headers(self) -> dict[str, str]:
        return {"X-OTX-API-KEY": self._api_key()}

    def _check(self, indicator: Indicator) -> ReputationResult:
        section = _SECTIONS[indicator.type]
        value = quote(indicator.value, safe="")
        status, payload = self._get_json(f"{self.base_url}/{section}/{value}/general")
        reference = f"https://otx.alienvault.com/indicator/{section.lower()}/{value}"
        if status == 404:
            return self._result(indicator, Verdict.UNKNOWN, reference_url=reference,
                                evidence=["OTX has no record of this indicator"])
        if not isinstance(payload, dict):
            raise ProviderError("OTX returned an unexpected response.")

        pulse_info = payload.get("pulse_info") or {}
        pulse_count = int(pulse_info.get("count") or 0)
        pulses = pulse_info.get("pulses") or []
        validations = payload.get("validation") or []

        if pulse_count > 0:
            verdict = Verdict.SUSPICIOUS
        elif validations:
            verdict = Verdict.NOT_FLAGGED
        else:
            verdict = Verdict.UNKNOWN

        evidence = [f"Referenced by {pulse_count:,} OTX pulse(s)"]
        for pulse in pulses[: MAX_EVIDENCE_ITEMS - 1]:
            if isinstance(pulse, dict) and pulse.get("name"):
                evidence.append(f"Pulse: {clean_text(pulse['name'])}")
        for validation in validations[:2]:
            if isinstance(validation, dict) and validation.get("message"):
                evidence.append(f"Validation: {clean_text(validation['message'])}")

        return self._result(
            indicator,
            verdict,
            confidence=None,
            confidence_basis="OTX pulses are references, not a score",
            evidence=evidence[:MAX_EVIDENCE_ITEMS],
            reference_url=reference,
            details={"pulse_count": pulse_count},
        )
