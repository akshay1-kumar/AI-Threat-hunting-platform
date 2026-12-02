"""Evidence rules that link dataset attack labels to MITRE ATT&CK techniques.

Each rule says which normalized label maps to which technique, how confident
the link is, and why. Confidence is categorical, never a fabricated number:

* high   - the label names the technique's behaviour directly
           (e.g. "SSH-Bruteforce" is password guessing, T1110.001).
* medium - the label is a broad category that usually, but not always,
           corresponds to the technique (e.g. UNSW-NB15 "Exploits").

Labels whose meaning is too broad or ambiguous (UNSW "Generic", "Analysis",
"Backdoor", "Shellcode", CIC "Infiltration") are listed in UNMAPPED_LABELS
with the reason, so they are shown as "no evidence-based mapping" instead of
being forced into a technique.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LabelRule:
    technique_id: str
    confidence: str  # "high" | "medium"
    rationale: str


def _rule(technique_id, confidence, rationale):
    return LabelRule(technique_id, confidence, rationale)


_PASSWORD_GUESSING = _rule(
    "T1110.001", "high",
    "Repeated authentication attempts against a login service (brute-force password guessing).",
)
_HTTP_FLOOD = _rule(
    "T1499.002", "high",
    "Application-layer (HTTP) request flood exhausting a web service.",
)
_NETWORK_FLOOD = _rule(
    "T1498.001", "high",
    "Volumetric network flood aimed at saturating bandwidth or network resources.",
)
_WEB_EXPLOIT = _rule(
    "T1190", "high",
    "Injection attack against a public-facing web application.",
)

# Keys are labels normalized with normalize_attack_label().
LABEL_RULES: dict[str, LabelRule] = {
    # Credential access (CIC-IDS2017 / CIC-IDS2018)
    "ftp-patator": _PASSWORD_GUESSING,
    "ssh-patator": _PASSWORD_GUESSING,
    "ftp-bruteforce": _PASSWORD_GUESSING,
    "ssh-bruteforce": _PASSWORD_GUESSING,
    "web attack-brute force": _PASSWORD_GUESSING,
    "web attacks-brute force": _PASSWORD_GUESSING,
    "web attack � brute force": _PASSWORD_GUESSING,
    "brute force-web": _PASSWORD_GUESSING,
    # Denial of service
    "dos hulk": _HTTP_FLOOD,
    "dos goldeneye": _HTTP_FLOOD,
    "dos slowloris": _HTTP_FLOOD,
    "dos slowhttptest": _HTTP_FLOOD,
    "dos attacks-hulk": _HTTP_FLOOD,
    "dos attacks-goldeneye": _HTTP_FLOOD,
    "dos attacks-slowloris": _HTTP_FLOOD,
    "dos attacks-slowhttptest": _HTTP_FLOOD,
    "ddos attacks-loic-http": _HTTP_FLOOD,
    "ddos attack-hoic": _HTTP_FLOOD,
    "ddos attack-loic-udp": _NETWORK_FLOOD,
    "ddos attacks-loic-udp": _NETWORK_FLOOD,
    "ddos": _rule(
        "T1498", "medium",
        "Distributed denial of service; the label does not say whether it is a network or application flood.",
    ),
    "dos": _rule(
        "T1499", "medium",
        "Denial-of-service category; the specific flood type is not given by the label.",
    ),
    # Initial access via web applications
    "web attack-sql injection": _WEB_EXPLOIT,
    "web attacks-sql injection": _WEB_EXPLOIT,
    "web attack � sql injection": _WEB_EXPLOIT,
    "sql injection": _WEB_EXPLOIT,
    "web attack-xss": _rule("T1190", "medium", "Cross-site scripting against a public-facing web application."),
    "web attacks-xss": _rule("T1190", "medium", "Cross-site scripting against a public-facing web application."),
    "web attack � xss": _rule("T1190", "medium", "Cross-site scripting against a public-facing web application."),
    "brute force-xss": _rule("T1190", "medium", "Cross-site scripting against a public-facing web application."),
    "heartbleed": _rule("T1190", "high", "Exploitation of the OpenSSL Heartbleed flaw in an exposed TLS service."),
    "exploits": _rule(
        "T1190", "medium",
        "UNSW-NB15 'Exploits' covers known-vulnerability exploitation, most often of exposed services.",
    ),
    # Discovery / reconnaissance
    "portscan": _rule("T1046", "high", "Scanning for listening network services."),
    "port scan": _rule("T1046", "high", "Scanning for listening network services."),
    "reconnaissance": _rule(
        "T1046", "medium",
        "UNSW-NB15 reconnaissance traffic is predominantly service and host probing.",
    ),
    "fuzzers": _rule(
        "T1595.002", "medium",
        "Fuzzing exposed services with malformed input to find vulnerabilities.",
    ),
    # Lateral movement
    "worms": _rule(
        "T1210", "medium",
        "Self-propagating code spreading by exploiting remote services.",
    ),
    # Command and control
    "bot": _rule(
        "T1071", "medium",
        "Botnet traffic between infected hosts and a controller over an application protocol.",
    ),
}

UNMAPPED_LABELS: dict[str, str] = {
    "generic": "UNSW-NB15 'Generic' denotes attacks on block ciphers in general; no single ATT&CK technique fits.",
    "analysis": "UNSW-NB15 'Analysis' mixes port scans, spam, and HTML file penetration; too broad to map.",
    "backdoor": "A backdoor label does not identify how access was gained or used.",
    "shellcode": "Shellcode delivery alone does not identify the exploited technique.",
    "infiltration": "CIC 'Infiltration' covers a multi-step scenario (malicious download, then internal scanning).",
    "infilteration": "CIC 'Infiltration' covers a multi-step scenario (malicious download, then internal scanning).",
}

BENIGN_LABELS = {"benign", "normal", "normal traffic", "0", "0.0"}

# Techniques the behavioural rules in attack_mapper can raise.
HEURISTIC_TECHNIQUES = {"T1046", "T1110"}


def normalize_attack_label(value) -> str:
    text = " ".join(str(value).strip().lower().replace("–", "-").replace("—", "-").split())
    return text.replace(" - ", "-").replace(" -", "-").replace("- ", "-")


def techniques_used() -> set[str]:
    """All technique IDs the rules can emit (used to fetch D3FEND mappings)."""
    return {rule.technique_id for rule in LABEL_RULES.values()} | HEURISTIC_TECHNIQUES
