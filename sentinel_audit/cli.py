from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from sentinel_audit.audit import audit
from sentinel_audit.load import load_rules, load_watchlists

_FIELDS = ("regle", "active", "composant", "detail", "extrait")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit de règles Sentinel à partir de deux exports JSON."
    )
    parser.add_argument("rules", help="alertRules JSON (réponse API ou liste simplifiée)")
    parser.add_argument("watchlists", help="watchlists JSON (noms ou réponse API)")
    parser.add_argument("-o", "--output", default="-", help="CSV de sortie, ou - pour stdout")
    args = parser.parse_args(argv)

    rules = load_rules(args.rules)
    watchlists = load_watchlists(args.watchlists)
    rows = audit(rules, watchlists)
    _write(rows, args.output)
    print(
        f"{len(rules)} règles, {len(watchlists)} watchlists, {len(rows)} lignes",
        file=sys.stderr,
    )
    return 0


def _write(rows, output: str) -> None:
    if output == "-":
        _dump(rows, sys.stdout)
        return
    path = Path(output)
    with path.open("w", encoding="utf-8", newline="") as handle:
        _dump(rows, handle)


def _dump(rows, handle) -> None:
    writer = csv.DictWriter(handle, fieldnames=_FIELDS)
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {
                "regle": row.regle,
                "active": "oui" if row.active else "non",
                "composant": row.composant,
                "detail": row.detail,
                "extrait": row.extrait,
            }
        )
