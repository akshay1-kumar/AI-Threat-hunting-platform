"""Threat-intelligence enrichment: one place for the safety rules.

* Non-public indicators (private/reserved IPs, internal domains) are never
  sent to an external provider.
* External lookups happen only when ``allow_external`` is True; the
  dashboard keeps it off until the analyst turns it on.
* Cached results are reused within the TTL to respect provider quotas.
* Every request actually sent to a provider is written to the audit log.
* The aggregate verdict only rises on explicit provider or watchlist
  evidence; no data means "unknown".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from src.audit_log import DEFAULT_AUDIT_PATH, write_audit_event
from src.threat_intelligence.abuseipdb_client import AbuseIPDBClient
from src.threat_intelligence.base import (
    VERDICT_RANK,
    BaseProvider,
    Indicator,
    ReputationResult,
    Verdict,
    aggregate_verdict,
)
from src.threat_intelligence.cache import ThreatIntelStore
from src.threat_intelligence.ioc_matcher import match_watchlist
from src.threat_intelligence.otx_client import OTXClient
from src.threat_intelligence.virustotal_client import VirusTotalClient


WATCHLIST_PROVIDER = "Local watchlist"


@dataclass
class Enrichment:
    indicator: Indicator
    results: list[ReputationResult] = field(default_factory=list)

    @property
    def verdict(self) -> Verdict:
        return aggregate_verdict(self.results)

    def summary_row(self) -> dict:
        by_provider = {result.provider: result for result in self.results}
        row = {
            "indicator": self.indicator.value,
            "type": self.indicator.type.value,
            "public": self.indicator.is_public,
            "verdict": self.verdict.value,
        }
        for provider, result in by_provider.items():
            row[provider] = result.verdict.value + (" (cached)" if result.from_cache else "")
        return row


def summarize_history(rows: list[dict]) -> dict[str, int]:
    """Indicators checked, by aggregate verdict (latest answer per provider).

    Uses the same rule as live enrichment: the most severe verdict from a
    provider that returned data; otherwise "unknown".
    """
    latest: dict[tuple[str, str], str] = {}
    for row in rows:  # rows are newest first
        latest.setdefault((row["indicator"], row["provider"]), row["verdict"])
    by_indicator: dict[str, list[Verdict]] = {}
    for (indicator, _provider), verdict in latest.items():
        by_indicator.setdefault(indicator, []).append(Verdict(verdict))
    counts: dict[str, int] = {}
    for verdicts in by_indicator.values():
        informative = [
            verdict for verdict in verdicts
            if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.NOT_FLAGGED)
        ]
        verdict = min(informative, key=VERDICT_RANK.__getitem__) if informative else Verdict.UNKNOWN
        counts[verdict.value] = counts.get(verdict.value, 0) + 1
    return counts


def default_providers() -> list[BaseProvider]:
    return [AbuseIPDBClient(), VirusTotalClient(), OTXClient()]


class ThreatIntelService:
    def __init__(
        self,
        providers: list[BaseProvider] | None = None,
        *,
        store: ThreatIntelStore | None = None,
        watchlist: dict[str, Indicator] | None = None,
        audit_path: str | Path = DEFAULT_AUDIT_PATH,
    ) -> None:
        self.providers = providers if providers is not None else default_providers()
        self.store = store if store is not None else ThreatIntelStore()
        self.watchlist = watchlist or {}
        self.audit_path = audit_path

    def provider_status(self) -> list[dict]:
        return [
            {
                "provider": provider.name,
                "configured": provider.configured,
                "environment_variable": provider.env_var,
                "indicator_types": ", ".join(sorted(t.value for t in provider.supported_types)),
            }
            for provider in self.providers
        ]

    def enrich(self, indicator: Indicator, *, allow_external: bool) -> Enrichment:
        enrichment = Enrichment(indicator)

        if match_watchlist([indicator], self.watchlist):
            enrichment.results.append(ReputationResult(
                provider=WATCHLIST_PROVIDER,
                indicator=indicator.value,
                indicator_type=indicator.type.value,
                verdict=Verdict.SUSPICIOUS,
                evidence=["Matches an entry in the analyst-supplied local watchlist"],
                confidence_basis="Analyst watchlist match",
            ))

        for provider in self.providers:
            if not provider.supports(indicator):
                result = provider._result(indicator, Verdict.UNSUPPORTED)
            elif not indicator.is_public:
                result = provider._result(
                    indicator, Verdict.SKIPPED,
                    error="Private, reserved, or internal indicators are never sent to external services.",
                )
            elif not provider.configured:
                result = provider.check(indicator)  # returns NOT_CONFIGURED
            else:
                result = self.store.get(provider.name, indicator.key())
                if result is None:
                    if not allow_external:
                        result = provider._result(
                            indicator, Verdict.SKIPPED,
                            error="External lookups are turned off.",
                        )
                    else:
                        result = provider.check(indicator)
                        write_audit_event(
                            "threat_intel.external_lookup",
                            {
                                "provider": provider.name,
                                "indicator": indicator.value,
                                "indicator_type": indicator.type.value,
                                "verdict": result.verdict.value,
                                "error": result.error,
                            },
                            path=self.audit_path,
                        )
                        self.store.put(indicator.key(), result)
                # History records only real provider answers (fresh or cached).
                if result.verdict is not Verdict.SKIPPED:
                    self.store.record_history(result, source=indicator.source)
            enrichment.results.append(result)
        return enrichment

    def enrich_many(
        self,
        indicators: Iterable[Indicator],
        *,
        allow_external: bool,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> list[Enrichment]:
        items = list(indicators)
        enrichments = []
        for position, indicator in enumerate(items, start=1):
            enrichments.append(self.enrich(indicator, allow_external=allow_external))
            if progress_callback is not None:
                progress_callback(position, len(items))
        return enrichments
