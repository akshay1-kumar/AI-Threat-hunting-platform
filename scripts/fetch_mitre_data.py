"""Download official MITRE ATT&CK / D3FEND data and build compact app files.

Usage (from the project root):
    python -m scripts.fetch_mitre_data                 # latest ATT&CK release
    python -m scripts.fetch_mitre_data --attack-version 20.1

Raw downloads go to assets/mitre/raw/ (gitignored). The committed outputs are
small extracts with provenance in assets/mitre/MANIFEST.json:
    assets/mitre/attack_enterprise.json      tactics + techniques
    assets/mitre/d3fend_countermeasures.json ATT&CK -> D3FEND mappings
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.mitre.label_mappings import techniques_used  # noqa: E402

MITRE_DIR = PROJECT_ROOT / "assets" / "mitre"
RAW_DIR = MITRE_DIR / "raw"
ATTACK_INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
D3FEND_ONTOLOGY_URL = "https://d3fend.mitre.org/ontologies/d3fend.json"
D3FEND_API_URL = "https://d3fend.mitre.org/api/offensive-technique/attack/{technique}.json"
TIMEOUT = 120
MAX_KB_ARTICLE = 1500
_CITATION = re.compile(r"\s*\(Citation:[^)]*\)")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with requests.get(url, stream=True, timeout=TIMEOUT) as response:
        response.raise_for_status()
        temporary = destination.with_suffix(destination.suffix + ".part")
        with temporary.open("wb") as handle:
            for chunk in response.iter_content(1 << 20):
                handle.write(chunk)
    temporary.replace(destination)
    print(f"downloaded {destination.relative_to(PROJECT_ROOT)} ({destination.stat().st_size:,} bytes)")
    return destination


def clean_description(text: str) -> str:
    return _CITATION.sub("", text or "").strip()


def mitre_reference(obj: dict) -> dict:
    for reference in obj.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference
    return {}


def extract_attack(bundle_path: Path, version: str, modified: str) -> dict:
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    objects = [
        obj for obj in bundle["objects"]
        if not obj.get("revoked") and not obj.get("x_mitre_deprecated")
    ]
    tactics_by_ref = {obj["id"]: obj for obj in objects if obj["type"] == "x-mitre-tactic"}
    matrix = next(obj for obj in objects if obj["type"] == "x-mitre-matrix")
    tactics = []
    for reference in matrix["tactic_refs"]:
        tactic = tactics_by_ref[reference]
        external = mitre_reference(tactic)
        tactics.append({
            "id": external["external_id"],
            "shortname": tactic["x_mitre_shortname"],
            "name": tactic["name"],
            "description": clean_description(tactic.get("description", "")),
            "url": external.get("url"),
        })

    techniques = []
    for obj in objects:
        if obj["type"] != "attack-pattern":
            continue
        external = mitre_reference(obj)
        if not external.get("external_id"):
            continue
        technique_id = external["external_id"]
        techniques.append({
            "id": technique_id,
            "name": obj["name"],
            "tactics": [
                phase["phase_name"] for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ],
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "parent": technique_id.split(".")[0] if "." in technique_id else None,
            "platforms": obj.get("x_mitre_platforms", []),
            "description": clean_description(obj.get("description", "")),
            "url": external.get("url"),
        })
    techniques.sort(key=lambda item: item["id"])
    return {
        "framework": "MITRE ATT&CK Enterprise",
        "version": version,
        "modified": modified,
        "tactics": tactics,
        "techniques": techniques,
    }


def iri_name(iri: str) -> str:
    return iri.rsplit("#", 1)[-1]


def extract_d3fend(ontology_path: Path, api_files: dict[str, Path]) -> dict:
    ontology = json.loads(ontology_path.read_text(encoding="utf-8"))
    graph = ontology["@graph"]
    header = next(node for node in graph if node.get("@type") == "owl:Ontology")
    nodes = {node["@id"]: node for node in graph if "@id" in node}

    mappings: dict[str, list[dict]] = {}
    referenced: set[str] = set()
    for technique_id, path in sorted(api_files.items()):
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows: dict[str, dict] = {}
        for binding in payload["off_to_def"]["results"]["bindings"]:
            value = {name: item.get("value") for name, item in binding.items()}
            if not value.get("def_tech_id"):
                continue
            entry = rows.setdefault(value["def_tech_id"], {
                "d3fend_id": value["def_tech_id"],
                "name": value.get("def_tech_label"),
                "tactic": value.get("def_tactic_label"),
                "parent": value.get("def_tech_parent_label"),
                "ontology_id": "d3f:" + iri_name(value["def_tech"]),
                "relationships": [],
            })
            relationship = (
                f"{value.get('def_tech_label')} {value.get('def_artifact_rel_label')} "
                f"{value.get('def_artifact_label')}; {value.get('off_tech_label')} "
                f"{value.get('off_artifact_rel_label')} {value.get('off_artifact_label')}"
            )
            if relationship not in entry["relationships"] and len(entry["relationships"]) < 4:
                entry["relationships"].append(relationship)
            referenced.add(entry["ontology_id"])
        mappings[technique_id] = sorted(rows.values(), key=lambda row: (row["tactic"] or "", row["d3fend_id"]))

    techniques = {}
    for ontology_id in sorted(referenced):
        node = nodes.get(ontology_id, {})
        article = node.get("d3f:kb-article", "") or ""
        techniques[ontology_id] = {
            "d3fend_id": node.get("d3f:d3fend-id"),
            "name": node.get("rdfs:label"),
            "definition": node.get("d3f:definition", ""),
            "guidance": article if len(article) <= MAX_KB_ARTICLE else article[: MAX_KB_ARTICLE - 1] + "…",
            "url": f"https://d3fend.mitre.org/technique/{ontology_id}/",
        }
    version_iri = (header.get("owl:versionIRI") or {}).get("@id", "")
    match = re.search(r"/(\d+\.\d+\.\d+)/", version_iri)
    return {
        "framework": "MITRE D3FEND",
        "version": match.group(1) if match else version_iri,
        "release_date": (header.get("d3f:release-date") or {}).get("@value"),
        "license": header.get("dcterms:license"),
        "attack_to_d3fend": mappings,
        "techniques": techniques,
    }


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--attack-version", help="ATT&CK Enterprise version, e.g. 20.1 (default: latest)")
    parser.add_argument("--offline", action="store_true", help="Rebuild extracts from existing raw files")
    args = parser.parse_args(argv)

    index_path = RAW_DIR / "index.json"
    if not args.offline:
        download(ATTACK_INDEX_URL, index_path)
    index = json.loads(index_path.read_text(encoding="utf-8"))
    collection = next(item for item in index["collections"] if item["name"] == "Enterprise ATT&CK")
    versions = collection["versions"]
    release = versions[0] if not args.attack_version else next(
        item for item in versions if item["version"] == args.attack_version
    )
    attack_path = RAW_DIR / f"enterprise-attack-{release['version']}.json"
    if not args.offline:
        download(release["url"], attack_path)

    ontology_path = RAW_DIR / "d3fend.json"
    if not args.offline:
        download(D3FEND_ONTOLOGY_URL, ontology_path)

    technique_ids = sorted(techniques_used())
    api_files = {}
    for technique_id in technique_ids:
        path = RAW_DIR / "d3fend_api" / f"{technique_id}.json"
        if not args.offline:
            download(D3FEND_API_URL.format(technique=technique_id), path)
        api_files[technique_id] = path

    attack = extract_attack(attack_path, release["version"], release["modified"])
    d3fend = extract_d3fend(ontology_path, api_files)
    (MITRE_DIR / "attack_enterprise.json").write_text(json.dumps(attack, indent=1), encoding="utf-8")
    (MITRE_DIR / "d3fend_countermeasures.json").write_text(json.dumps(d3fend, indent=1), encoding="utf-8")

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "attack": {
            "version": release["version"],
            "modified": release["modified"],
            "source_url": release["url"],
            "sha256": sha256(attack_path),
            "techniques": len(attack["techniques"]),
            "tactics": len(attack["tactics"]),
        },
        "d3fend": {
            "version": d3fend["version"],
            "release_date": d3fend["release_date"],
            "license": d3fend["license"],
            "ontology_url": D3FEND_ONTOLOGY_URL,
            "ontology_sha256": sha256(ontology_path),
            "api_mappings": {
                technique: {
                    "url": D3FEND_API_URL.format(technique=technique),
                    "sha256": sha256(path),
                }
                for technique, path in api_files.items()
            },
        },
        "outputs": {
            name: sha256(MITRE_DIR / name)
            for name in ("attack_enterprise.json", "d3fend_countermeasures.json")
        },
    }
    (MITRE_DIR / "MANIFEST.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(
        f"ATT&CK {release['version']}: {len(attack['techniques'])} techniques, "
        f"{len(attack['tactics'])} tactics; D3FEND {d3fend['version']}: "
        f"{len(d3fend['techniques'])} countermeasures for {len(api_files)} techniques."
    )


if __name__ == "__main__":
    main()
