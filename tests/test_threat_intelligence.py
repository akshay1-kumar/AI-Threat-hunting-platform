"""Threat-intelligence tests with recorded-style responses (no network calls)."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import requests

from src.audit_log import read_audit_events, write_audit_event
from src.threat_intelligence import (
    IndicatorType,
    ThreatIntelService,
    Verdict,
    build_stix_bundle,
    extract_from_dataframe,
    extract_indicators,
    load_watchlist,
    parse_indicator,
)
from src.threat_intelligence.abuseipdb_client import AbuseIPDBClient
from src.threat_intelligence.base import RateLimiter, ReputationResult, aggregate_verdict
from src.threat_intelligence.cache import ThreatIntelStore
from src.threat_intelligence.otx_client import OTXClient
from src.threat_intelligence.virustotal_client import VirusTotalClient, url_identifier


SECRET = "test-key-do-not-leak-123"


class FakeResponse:
    def __init__(self, status=200, payload=None, headers=None):
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    """Returns queued responses (or raises queued exceptions) and records calls."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append({"url": url, "params": params, "headers": headers, "timeout": timeout})
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def provider(cls, *responses, key=SECRET):
    session = FakeSession(*responses)
    client = cls(api_key=key, session=session, sleep=lambda _s: None,
                 rate_limiter=RateLimiter(0, sleep=lambda _s: None))
    return client, session


def abuse_payload(score, reports, whitelisted=False):
    return {"data": {"abuseConfidenceScore": score, "totalReports": reports,
                     "isWhitelisted": whitelisted, "countryCode": "NL", "isp": "Example ISP"}}


def vt_payload(malicious, suspicious=0, harmless=60, undetected=10):
    return {"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious,
        "harmless": harmless, "undetected": undetected, "timeout": 0}}}}


PUBLIC_IP = parse_indicator("8.8.8.8")


class IndicatorParsingTests(unittest.TestCase):
    def test_types_public_flags_and_refanging(self):
        cases = {
            "8.8.8.8": (IndicatorType.IPV4, True),
            "10.0.0.5": (IndicatorType.IPV4, False),
            "192.168.1.10": (IndicatorType.IPV4, False),
            "2001:4860:4860::8888": (IndicatorType.IPV6, True),
            "fe80::1": (IndicatorType.IPV6, False),
            "evil-example.com": (IndicatorType.DOMAIN, True),
            "fileserver.corp": (IndicatorType.DOMAIN, False),
            "hxxps://bad[.]example[.]org/x?a=1": (IndicatorType.URL, True),
            "http://10.1.2.3/admin": (IndicatorType.URL, False),
            "44d88612fea8a8f36de82e1278abb02f": (IndicatorType.MD5, True),
            "3395856ce81f2b7382dee72602f798b642f14140": (IndicatorType.SHA1, True),
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": (IndicatorType.SHA256, True),
            "1.2.3[.]4": (IndicatorType.IPV4, True),
        }
        for text, (kind, public) in cases.items():
            indicator = parse_indicator(text)
            self.assertEqual(indicator.type, kind, text)
            self.assertEqual(indicator.is_public, public, text)
        self.assertEqual(parse_indicator("hxxp://a[.]b.com").value, "http://a.b.com")

    def test_invalid_input_is_rejected(self):
        for text in ("", "not an indicator", "report.pdf", "999.1.1.1",
                     "a" * 3000, "bad\x00value", "http://"):
            with self.assertRaises(ValueError, msg=text):
                parse_indicator(text)

    def test_extract_from_text_and_dataframe(self):
        text = ("Beacon to hxxp://c2[.]bad-site.net/gate.php from 192.168.1.20 and 45.33.32.156; "
                "dropper 44d88612fea8a8f36de82e1278abb02f, log saved to results.csv at 08:31:01")
        values = {item.value for item in extract_indicators(text)}
        self.assertEqual(values, {"http://c2.bad-site.net/gate.php", "192.168.1.20",
                                  "45.33.32.156", "44d88612fea8a8f36de82e1278abb02f"})

        sentence_end = {item.value for item in extract_indicators("The C2 was 45.33.32.156. Then 1.2.3.4.5 appeared.")}
        self.assertEqual(sentence_end, {"45.33.32.156"})

        frame = pd.DataFrame({
            "Src IP": ["45.33.32.156", "45.33.32.156", "10.0.0.2"],
            "Flow ID": ["10.0.0.2-45.33.32.156-443-51000-6"] * 3,
            "Bytes": [1, 2, 3],
            "Label": ["BENIGN", "DDoS", "BENIGN"],
        })
        extracted = extract_from_dataframe(frame)
        self.assertEqual(extracted.iloc[0]["indicator"], "45.33.32.156")
        self.assertTrue(extracted.iloc[0]["public"])
        self.assertEqual(int(extracted.iloc[0]["occurrences"]), 5)
        self.assertEqual(set(extracted["indicator"]), {"45.33.32.156", "10.0.0.2"})

    def test_dataset_without_indicators_yields_empty_frame(self):
        frame = pd.DataFrame({"Dst Port": [80, 443], "Timestamp": ["14/02/2018 08:31:01"] * 2,
                              "Label": ["Benign", "FTP-BruteForce"]})
        self.assertTrue(extract_from_dataframe(frame).empty)


class ProviderVerdictTests(unittest.TestCase):
    def test_abuseipdb_thresholds_and_no_reports_is_unknown(self):
        expectations = [
            (abuse_payload(90, 120), Verdict.MALICIOUS),
            (abuse_payload(40, 5), Verdict.SUSPICIOUS),
            (abuse_payload(0, 3), Verdict.NOT_FLAGGED),
            (abuse_payload(0, 0), Verdict.UNKNOWN),
        ]
        for payload, verdict in expectations:
            client, session = provider(AbuseIPDBClient, FakeResponse(200, payload))
            result = client.check(PUBLIC_IP)
            self.assertEqual(result.verdict, verdict, payload)
            self.assertEqual(session.calls[0]["params"]["ipAddress"], "8.8.8.8")
            self.assertEqual(session.calls[0]["headers"]["Key"], SECRET)
            self.assertEqual(session.calls[0]["timeout"], 10.0)
        client, _ = provider(AbuseIPDBClient, FakeResponse(200, abuse_payload(0, 0)))
        self.assertIsNone(client.check(PUBLIC_IP).confidence)

    def test_virustotal_thresholds_404_and_url_ids(self):
        for payload, verdict in (
            (vt_payload(5), Verdict.MALICIOUS),
            (vt_payload(1), Verdict.SUSPICIOUS),
            (vt_payload(0, suspicious=1), Verdict.SUSPICIOUS),
            (vt_payload(0), Verdict.NOT_FLAGGED),
            (vt_payload(0, 0, 0, 0), Verdict.UNKNOWN),
        ):
            client, _ = provider(VirusTotalClient, FakeResponse(200, payload))
            self.assertEqual(client.check(PUBLIC_IP).verdict, verdict)

        client, session = provider(VirusTotalClient, FakeResponse(404))
        url = parse_indicator("https://example.org/a?b=1")
        result = client.check(url)
        self.assertEqual(result.verdict, Verdict.UNKNOWN)
        self.assertTrue(session.calls[0]["url"].endswith("/urls/" + url_identifier(url.value)))
        self.assertNotIn("=", url_identifier(url.value))

    def test_otx_pulses_are_suspicious_never_malicious(self):
        payload = {"pulse_info": {"count": 4, "pulses": [{"name": "Emotet C2 <b>list</b>\n"}]}}
        client, _ = provider(OTXClient, FakeResponse(200, payload))
        result = client.check(PUBLIC_IP)
        self.assertEqual(result.verdict, Verdict.SUSPICIOUS)
        self.assertIsNone(result.confidence)
        self.assertIn("Pulse: Emotet C2 <b>list</b>", result.evidence)

        client, _ = provider(OTXClient, FakeResponse(200, {"pulse_info": {"count": 0}}))
        self.assertEqual(client.check(PUBLIC_IP).verdict, Verdict.UNKNOWN)

    def test_unconfigured_and_unsupported_providers(self):
        client, session = provider(AbuseIPDBClient, key="")
        self.assertEqual(client.check(PUBLIC_IP).verdict, Verdict.NOT_CONFIGURED)
        self.assertEqual(client.check(parse_indicator("example.com")).verdict, Verdict.UNSUPPORTED)
        self.assertEqual(session.calls, [])


class HttpResilienceTests(unittest.TestCase):
    def test_rate_limit_retry_honours_retry_after_then_succeeds(self):
        client, session = provider(
            VirusTotalClient,
            FakeResponse(429, headers={"Retry-After": "7"}),
            FakeResponse(200, vt_payload(0)),
        )
        delays = []
        client.rate_limiter = RateLimiter(0, sleep=delays.append, clock=lambda: 0.0)
        result = client.check(PUBLIC_IP)
        self.assertEqual(result.verdict, Verdict.NOT_FLAGGED)
        self.assertEqual(len(session.calls), 2)
        self.assertEqual(delays, [7.0])

    def test_timeouts_and_server_errors_become_error_not_malicious(self):
        client, session = provider(
            AbuseIPDBClient, requests.Timeout(), requests.Timeout(), requests.Timeout()
        )
        result = client.check(PUBLIC_IP)
        self.assertEqual(result.verdict, Verdict.ERROR)
        self.assertEqual(len(session.calls), 3)
        self.assertEqual(aggregate_verdict([result]), Verdict.UNKNOWN)

        client, _ = provider(AbuseIPDBClient, FakeResponse(401))
        result = client.check(PUBLIC_IP)
        self.assertEqual(result.verdict, Verdict.ERROR)
        self.assertNotIn(SECRET, result.error)

    def test_api_key_never_appears_in_repr_results_or_errors(self):
        client, _ = provider(VirusTotalClient, FakeResponse(500), FakeResponse(500), FakeResponse(500))
        result = client.check(PUBLIC_IP)
        blob = repr(client) + json.dumps(result.to_dict())
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(SECRET, str(result.error))
        # No public attribute exposes the key (it is name-mangled and private).
        public_values = {name: value for name, value in vars(client).items() if not name.startswith("_")}
        self.assertNotIn(SECRET, str(public_values))


class ServiceSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit_path = Path(self.tmp.name) / "audit.jsonl"
        self.store = ThreatIntelStore(":memory:")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def service(self, *providers, watchlist=None):
        return ThreatIntelService(list(providers), store=self.store,
                                  watchlist=watchlist, audit_path=self.audit_path)

    def test_private_indicators_and_disabled_lookups_are_never_sent(self):
        client, session = provider(AbuseIPDBClient, FakeResponse(200, abuse_payload(90, 9)))
        service = self.service(client)

        private = service.enrich(parse_indicator("192.168.1.10"), allow_external=True)
        disabled = service.enrich(PUBLIC_IP, allow_external=False)
        self.assertEqual(session.calls, [])
        self.assertEqual(private.results[0].verdict, Verdict.SKIPPED)
        self.assertEqual(disabled.results[0].verdict, Verdict.SKIPPED)
        self.assertEqual(private.verdict, Verdict.UNKNOWN)
        self.assertEqual(read_audit_events(path=self.audit_path), [])

    def test_lookup_is_cached_audited_and_recorded_in_history(self):
        client, session = provider(AbuseIPDBClient, FakeResponse(200, abuse_payload(90, 9)))
        service = self.service(client)

        first = service.enrich(PUBLIC_IP, allow_external=True)
        second = service.enrich(PUBLIC_IP, allow_external=True)
        offline = service.enrich(PUBLIC_IP, allow_external=False)
        self.assertEqual(len(session.calls), 1)
        self.assertEqual(first.verdict, Verdict.MALICIOUS)
        self.assertTrue(second.results[0].from_cache)
        self.assertEqual(offline.verdict, Verdict.MALICIOUS)

        events = read_audit_events(path=self.audit_path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["details"]["indicator"], "8.8.8.8")
        self.assertNotIn(SECRET, self.audit_path.read_text(encoding="utf-8"))
        self.assertEqual(len(self.store.history()), 3)

    def test_cache_expires_and_errors_are_not_cached(self):
        error = ReputationResult("AbuseIPDB", "8.8.8.8", "ipv4", Verdict.ERROR, error="down")
        self.store.put(PUBLIC_IP.key(), error)
        self.assertIsNone(self.store.get("AbuseIPDB", PUBLIC_IP.key()))

        ok = ReputationResult("AbuseIPDB", "8.8.8.8", "ipv4", Verdict.NOT_FLAGGED)
        stored_at = datetime.now(timezone.utc) - timedelta(hours=25)
        self.store.put(PUBLIC_IP.key(), ok, now=stored_at)
        self.assertIsNone(self.store.get("AbuseIPDB", PUBLIC_IP.key()))

    def test_watchlist_matches_private_indicators_without_external_calls(self):
        client, session = provider(AbuseIPDBClient)
        watchlist = load_watchlist(["# known bad", "10.0.0.66", "bad-domain.example.net", "garbage"])
        self.assertEqual(len(watchlist), 2)
        service = self.service(client, watchlist=watchlist)

        hit = service.enrich(parse_indicator("10.0.0.66"), allow_external=True)
        url_hit = service.enrich(parse_indicator("http://bad-domain.example.net/x"), allow_external=False)
        self.assertEqual(hit.verdict, Verdict.SUSPICIOUS)
        self.assertEqual(url_hit.verdict, Verdict.SUSPICIOUS)
        self.assertEqual(session.calls, [])

    def test_aggregate_uses_most_severe_informative_verdict(self):
        results = [
            ReputationResult("A", "x", "ipv4", Verdict.NOT_FLAGGED),
            ReputationResult("B", "x", "ipv4", Verdict.SUSPICIOUS),
            ReputationResult("C", "x", "ipv4", Verdict.ERROR),
        ]
        self.assertEqual(aggregate_verdict(results), Verdict.SUSPICIOUS)
        self.assertEqual(aggregate_verdict(results[2:]), Verdict.UNKNOWN)


class StixAndAuditTests(unittest.TestCase):
    def test_stix_bundle_structure_and_evidence_based_types(self):
        ip = PUBLIC_IP
        sha1 = parse_indicator("3395856ce81f2b7382dee72602f798b642f14140")
        quoted = parse_indicator("http://example.org/it's")
        bundle = build_stix_bundle([
            (ip, [ReputationResult("AbuseIPDB", ip.value, "ipv4", Verdict.MALICIOUS, confidence=0.9)]),
            (sha1, [ReputationResult("OTX", sha1.value, "sha1", Verdict.UNKNOWN)]),
            (quoted, []),
        ])
        self.assertEqual(bundle["type"], "bundle")
        identity, ip_obj, hash_obj, url_obj = bundle["objects"]
        self.assertEqual(identity["type"], "identity")
        self.assertEqual(ip_obj["pattern"], "[ipv4-addr:value = '8.8.8.8']")
        self.assertEqual(ip_obj["indicator_types"], ["malicious-activity"])
        self.assertEqual(ip_obj["confidence"], 90)
        self.assertEqual(hash_obj["pattern"], "[file:hashes.'SHA-1' = '3395856ce81f2b7382dee72602f798b642f14140']")
        self.assertEqual(hash_obj["indicator_types"], ["unknown"])
        self.assertNotIn("confidence", hash_obj)
        self.assertIn("\\'", url_obj["pattern"])
        for obj in bundle["objects"]:
            self.assertEqual(obj["spec_version"], "2.1")
        again = build_stix_bundle([(ip, [])])
        self.assertEqual(again["objects"][1]["id"], ip_obj["id"])

    def test_audit_log_refuses_credential_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            with self.assertRaises(ValueError):
                write_audit_event("x", {"api_key": "secret"}, path=path)
            write_audit_event("x", {"indicator": "8.8.8.8"}, path=path)
            self.assertEqual(read_audit_events(path=path)[0]["details"]["indicator"], "8.8.8.8")


if __name__ == "__main__":
    unittest.main()
