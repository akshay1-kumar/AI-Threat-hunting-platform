"""Read-only access to the bundled MITRE ATT&CK and D3FEND extracts.

The extracts are built from official MITRE data by scripts/fetch_mitre_data.py;
versions and checksums are recorded in assets/mitre/MANIFEST.json.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


MITRE_DIR = Path(__file__).resolve().parents[2] / "assets" / "mitre"
ATTRIBUTION = (
    "MITRE ATT&CK® and MITRE D3FEND™ content © The MITRE Corporation. "
    "ATT&CK is reproduced and distributed with the permission of The MITRE "
    "Corporation; D3FEND is released under the MIT License."
)


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    is_subtechnique: bool
    parent: str | None
    description: str
    url: str | None


@dataclass(frozen=True)
class Tactic:
    id: str
    shortname: str
    name: str
    description: str
    url: str | None


class MitreKnowledgeBase:
    def __init__(self, attack: dict, d3fend: dict, manifest: dict | None = None) -> None:
        self.attack_version = attack["version"]
        self.d3fend_version = d3fend["version"]
        self.manifest = manifest or {}
        self.tactics = [Tactic(**tactic) for tactic in attack["tactics"]]
        self.tactic_by_shortname = {tactic.shortname: tactic for tactic in self.tactics}
        self.techniques = {
            item["id"]: Technique(
                id=item["id"],
                name=item["name"],
                tactics=tuple(item["tactics"]),
                is_subtechnique=item["is_subtechnique"],
                parent=item["parent"],
                description=item["description"],
                url=item["url"],
            )
            for item in attack["techniques"]
        }
        self.d3fend_mappings: dict[str, list[dict]] = d3fend["attack_to_d3fend"]
        self.d3fend_techniques: dict[str, dict] = d3fend["techniques"]

    def technique(self, technique_id: str) -> Technique | None:
        return self.techniques.get(technique_id)

    def display_name(self, technique_id: str) -> str:
        technique = self.technique(technique_id)
        if technique is None:
            return technique_id
        if technique.parent and technique.parent in self.techniques:
            return f"{self.techniques[technique.parent].name}: {technique.name}"
        return technique.name

    def tactic_names(self, technique_id: str) -> list[str]:
        technique = self.technique(technique_id)
        if technique is None:
            return []
        return [
            self.tactic_by_shortname[name].name
            for name in technique.tactics
            if name in self.tactic_by_shortname
        ]

    def top_level_techniques_by_tactic(self) -> dict[str, list[Technique]]:
        grouped: dict[str, list[Technique]] = {tactic.shortname: [] for tactic in self.tactics}
        for technique in self.techniques.values():
            if technique.is_subtechnique:
                continue
            for tactic in technique.tactics:
                if tactic in grouped:
                    grouped[tactic].append(technique)
        for techniques in grouped.values():
            techniques.sort(key=lambda technique: technique.name)
        return grouped


@lru_cache(maxsize=1)
def load_knowledge_base(directory: str | None = None) -> MitreKnowledgeBase:
    base = Path(directory) if directory else MITRE_DIR
    attack_path = base / "attack_enterprise.json"
    d3fend_path = base / "d3fend_countermeasures.json"
    if not attack_path.exists() or not d3fend_path.exists():
        raise FileNotFoundError(
            "MITRE data is missing. Run: python -m scripts.fetch_mitre_data"
        )
    manifest_path = base / "MANIFEST.json"
    return MitreKnowledgeBase(
        json.loads(attack_path.read_text(encoding="utf-8")),
        json.loads(d3fend_path.read_text(encoding="utf-8")),
        json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None,
    )
