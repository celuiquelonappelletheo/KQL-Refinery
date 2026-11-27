"""Graphe du registre : une règle, une liste, une watchlist. Pas une valeur par nœud."""

from __future__ import annotations

from sentinel_audit.model import Finding

_PARC = "(parc)"
_LISTS = {
    "blacklist": "Liste noire",
    "perimetre": "Périmètre",
    "exclusion_logique": "Exclusion",
    "connu_bon": "Connu bon",
    "whitelist_resultat": "Exception",
    "source_externe": "Flux",
    "indetermine": "Indéterminé",
    "non_parse": "Illisible",
    "fonction_absente": "Fonction absente",
}


def build_view(findings: list[Finding], watchlists: set[str]) -> dict:
    names = {name.lower(): name for name in watchlists}
    for finding in findings:
        if finding.composant.startswith("watchlist_"):
            names.setdefault(finding.detail.lower(), finding.detail)

    rules: dict[str, dict] = {}
    lists: dict[str, dict] = {}
    folders: dict[str, dict] = {}
    edges: set[tuple[str, str]] = set()
    rows: list[dict] = []

    for finding in findings:
        rows.append(_row(finding))
        if finding.regle == _PARC:
            continue
        rule_id = _rule_id(finding.regle)
        rules.setdefault(rule_id, {"id": rule_id, "kind": "regle", "label": finding.regle})
        key = finding.detail.lower()
        if key in names:
            folder_id = _watch_id(key)
            folders.setdefault(folder_id, {"id": folder_id, "kind": "watchlist", "label": names[key]})
            edges.add((rule_id, folder_id))
            continue
        if finding.composant not in _LISTS:
            continue
        list_id = f"liste:{finding.regle}:{finding.composant}"
        lists.setdefault(
            list_id,
            {
                "id": list_id,
                "kind": "liste",
                "label": _LISTS[finding.composant],
                "composant": finding.composant,
                "regle": finding.regle,
            },
        )
        edges.add((rule_id, list_id))

    for key, label in names.items():
        folders.setdefault(_watch_id(key), {"id": _watch_id(key), "kind": "watchlist", "label": label})

    cited = {target for _source, target in edges if target.startswith("watch:")}
    statut = _statuts(findings)
    for key, node in folders.items():
        bare = key.removeprefix("watch:")
        node["statut"] = statut.get(bare) or ("citee" if key in cited else "orpheline")

    nodes = [*_sorted(rules), *_sorted(lists), *_sorted(folders)]
    return {
        "nodes": nodes,
        "edges": [{"source": source, "target": target} for source, target in sorted(edges)],
        "rows": rows,
    }


def rows_for(view: dict, node_id: str | None) -> list[dict]:
    if not node_id:
        return [row for row in view["rows"] if row["regle"] != _PARC]
    node = next(item for item in view["nodes"] if item["id"] == node_id)
    if node["kind"] == "regle":
        return [row for row in view["rows"] if row["regle"] == node["label"]]
    if node["kind"] == "liste":
        return [
            row
            for row in view["rows"]
            if row["regle"] == node["regle"] and row["composant"] == node["composant"]
        ]
    return [row for row in view["rows"] if row["detail"].lower() == node["label"].lower()]


def _statuts(findings: list[Finding]) -> dict[str, str]:
    found: dict[str, str] = {}
    rank = {"absente": 3, "partagee": 2, "orpheline": 1}
    for finding in findings:
        if finding.composant == "watchlist_absente":
            kind = "absente"
        elif finding.composant == "watchlist_partagee":
            kind = "partagee"
        elif finding.composant == "watchlist_orpheline":
            kind = "orpheline"
        else:
            continue
        key = finding.detail.lower()
        if rank[kind] > rank.get(found.get(key, ""), 0):
            found[key] = kind
    return found


def _row(finding: Finding) -> dict:
    return {
        "regle": finding.regle,
        "composant": finding.composant,
        "detail": finding.detail,
        "extrait": finding.extrait,
    }


def _rule_id(name: str) -> str:
    return "regle:" + name


def _watch_id(key: str) -> str:
    return "watch:" + key


def _sorted(nodes: dict[str, dict]) -> list[dict]:
    return [nodes[key] for key in sorted(nodes)]
