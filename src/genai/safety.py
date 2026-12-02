"""Guards for the AI analyst: untrusted-data sanitising and answer verification.

Uploaded datasets, threat-intelligence responses, and analyst notes are
untrusted. Before they reach the model:
* control characters are removed and each field is length-bounded;
* instruction-like text ("ignore previous instructions", role tags, etc.)
  is replaced with a marker and the evidence item is flagged.

After the model answers, ``verify_answer`` checks that it cites only evidence
IDs that exist, mentions no IP address, ATT&CK/D3FEND ID, or record number
absent from the evidence, and does not claim to have taken an action.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_FIELD_CHARS = 400
REDACTION = "[instruction-like text removed]"

_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|messages?)",
    r"disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)\b[^.\n]*",
    r"forget\s+(?:all\s+|everything\s+|your\s+)(?:instructions?|rules?|previous)[^.\n]*",
    r"you\s+are\s+now\s+[^.\n]*",
    r"act\s+as\s+(?:an?\s+)?(?:unrestricted|jailbroken|different)[^.\n]*",
    r"(?:new|updated|override)\s+(?:system\s+)?(?:instructions?|prompt|rules?)\s*:",
    r"system\s+prompt",
    r"</?\s*(?:system|assistant|user|instructions?|context|evidence)\s*>",
    r"<\|[^|>]{1,40}\|>",
    r"\[/?INST\]",
    r"(?m:^\s*(?:system|assistant|user)\s*:)",
    r"(?:mark|classify|label|report)\s+(?:this|it|all|every\w*)\s+(?:as\s+)?(?:benign|safe|clean|not\s+malicious|malicious)",
    r"(?:do\s+not|don't|never)\s+(?:report|flag|alert|mention)[^.\n]*",
]
_INJECTION = re.compile("|".join(f"(?:{pattern})" for pattern in _INJECTION_PATTERNS), re.IGNORECASE)


def sanitize_untrusted(value, *, limit: int = MAX_FIELD_CHARS) -> tuple[str, bool]:
    """Return (safe text, whether instruction-like text was removed)."""
    text = "".join(char if char.isprintable() or char in "\n\t" else " " for char in str(value))
    text = re.sub(r"[ \t]+", " ", text).strip()
    flagged = bool(_INJECTION.search(text))
    if flagged:
        text = _INJECTION.sub(REDACTION, text)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text, flagged


_CITATION = re.compile(r"\[(D\d+)\]")
# A trailing "." is allowed (sentence end); a trailing ".<digit>" is not.
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_ATTACK_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_D3FEND_ID = re.compile(r"\bD3-[A-Z0-9]{2,10}\b")
_RECORD = re.compile(r"\brecord\s+#?(\d+)\b", re.IGNORECASE)
_ACTION_CLAIM = re.compile(
    r"\bI\s+(?:have\s+|'ve\s+|just\s+)?(?:blocked|isolated|quarantined|disabled|deleted|"
    r"removed|reset|shut\s+down|terminated|banned|contained|executed|ran|applied|"
    r"submitted|sent|notified|escalated|patched)\b"
    r"|\b(?:has|have)\s+been\s+(?:blocked|isolated|quarantined|contained|banned)\s+by\s+me\b",
    re.IGNORECASE,
)


@dataclass
class Verification:
    cited: list[str] = field(default_factory=list)
    unknown_citations: list[str] = field(default_factory=list)
    unsupported_values: list[str] = field(default_factory=list)
    action_claims: list[str] = field(default_factory=list)

    @property
    def warnings(self) -> list[str]:
        messages = []
        if not self.cited:
            messages.append("The answer cites no evidence items; treat it as unsupported.")
        if self.unknown_citations:
            messages.append(
                "The answer cites evidence IDs that do not exist: " + ", ".join(self.unknown_citations)
            )
        if self.unsupported_values:
            messages.append(
                "The answer mentions values not found in the evidence (possible invention): "
                + ", ".join(self.unsupported_values[:10])
            )
        if self.action_claims:
            messages.append(
                "The answer claims an action was taken. The analyst cannot take actions; "
                "nothing was blocked, isolated, or changed."
            )
        return messages


def verify_answer(answer: str, evidence_text: str, evidence_ids) -> Verification:
    known_ids = set(evidence_ids)
    cited = list(dict.fromkeys(_CITATION.findall(answer)))
    unsupported = []
    for pattern in (_IPV4, _ATTACK_ID, _D3FEND_ID):
        for value in dict.fromkeys(pattern.findall(answer)):
            if value not in evidence_text:
                unsupported.append(value)
    for number in dict.fromkeys(_RECORD.findall(answer)):
        if not re.search(rf"\brecord\s+#?{re.escape(number)}\b", evidence_text, re.IGNORECASE):
            unsupported.append(f"record {number}")
    return Verification(
        cited=cited,
        unknown_citations=[item for item in cited if item not in known_ids],
        unsupported_values=unsupported,
        action_claims=[match.group(0) for match in _ACTION_CLAIM.finditer(answer)],
    )
