from __future__ import annotations

from collections import defaultdict

from sentinel_audit.classify import findings_for_rule
from sentinel_audit.model import Finding, Rule
from sentinel_audit.parse import parse_query

_PARC = "(parc)"


def audit(rules: list[Rule], watchlists: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    used_by: dict[str, list[str]] = defaultdict(list)
    known = {name.lower(): name for name in watchlists}

    for rule in rules:
        ir = parse_query(rule.query)
        findings.extend(findings_for_rule(rule, ir))
        for ref in ir.watchlist_refs:
            used_by[ref.lower()].append(rule.name)

    for key, regles in sorted(used_by.items()):
        unique_rules = list(dict.fromkeys(regles))
        if len(unique_rules) >= 2:
            findings.append(
                Finding(
                    regle=_PARC,
                    active=True,
                    composant="watchlist_partagee",
                    detail=known.get(key, unique_rules and key),
                    extrait="règles: " + " | ".join(unique_rules),
                )
            )
        if key not in known:
            findings.append(
                Finding(
                    regle=_PARC,
                    active=True,
                    composant="watchlist_absente",
                    detail=key,
                    extrait="citée par: " + " | ".join(unique_rules),
                )
            )

    for name in sorted(watchlists, key=str.lower):
        if name.lower() not in used_by:
            findings.append(
                Finding(
                    regle=_PARC,
                    active=True,
                    composant="watchlist_orpheline",
                    detail=name,
                    extrait="aucune règle ne la cite",
                )
            )

    findings.sort(key=lambda row: (row.regle != _PARC, row.regle.lower(), row.composant, row.detail.lower()))
    return findings
