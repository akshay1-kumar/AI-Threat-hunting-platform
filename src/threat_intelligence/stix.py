"""Export enriched indicators as a STIX 2.1 bundle (plain JSON, no extra deps).

Indicator types follow the evidence: "malicious-activity" only when a
provider returned a malicious verdict, "anomalous-activity" for suspicious,
and "unknown" otherwise. Object IDs are deterministic (UUIDv5 of the
pattern) so repeated exports of the same indicator do not create duplicates.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from src.threat_intelligence.base import Indicator, IndicatorType, ReputationResult, Verdict, aggregate_verdict


_NAMESPACE = uuid.UUID("6f1f2b2e-7c3a-4f55-9d55-0c1a51e9a4a1")
_PATTERN_PATHS = {
    IndicatorType.IPV4: "ipv4-addr:value",
    IndicatorType.IPV6: "ipv6-addr:value",
    IndicatorType.DOMAIN: "domain-name:value",
    IndicatorType.URL: "url:value",
    IndicatorType.MD5: "file:hashes.MD5",
    IndicatorType.SHA1: "file:hashes.'SHA-1'",
    IndicatorType.SHA256: "file:hashes.'SHA-256'",
}
_INDICATOR_TYPES = {
    Verdict.MALICIOUS: ["malicious-activity"],
    Verdict.SUSPICIOUS: ["anomalous-activity"],
}


def _timestamp(moment: datetime | None = None) -> str:
    moment = moment or datetime.now(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def stix_pattern(indicator: Indicator) -> str:
    escaped = indicator.value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{_PATTERN_PATHS[indicator.type]} = '{escaped}']"


def build_stix_bundle(
    enriched: list[tuple[Indicator, list[ReputationResult]]],
    *,
    producer_name: str = "AI Threat Hunting Platform",
    now: datetime | None = None,
) -> dict:
    created = _timestamp(now)
    identity_id = f"identity--{uuid.uuid5(_NAMESPACE, producer_name)}"
    objects = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": created,
        "modified": created,
        "name": producer_name,
        "identity_class": "system",
    }]
    for indicator, results in enriched:
        pattern = stix_pattern(indicator)
        verdict = aggregate_verdict(results)
        confidences = [
            result.confidence for result in results
            if result.confidence is not None and result.verdict == verdict
        ]
        sources = [
            f"{result.provider}: {result.verdict.value}"
            for result in results
            if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.NOT_FLAGGED, Verdict.UNKNOWN)
        ]
        stix_indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(_NAMESPACE, pattern)}",
            "created_by_ref": identity_id,
            "created": created,
            "modified": created,
            "name": indicator.value,
            "description": (
                f"Aggregated verdict: {verdict.value}. "
                + ("Sources: " + "; ".join(sources) + "." if sources else "No provider returned data.")
            ),
            "indicator_types": _INDICATOR_TYPES.get(verdict, ["unknown"]),
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": created,
        }
        if confidences:
            stix_indicator["confidence"] = int(round(max(confidences) * 100))
        objects.append(stix_indicator)
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
