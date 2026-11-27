from __future__ import annotations

import json
from pathlib import Path

from sentinel_audit.model import Rule

_KEEP_KINDS = {"Scheduled", "NRT"}


def _read_json(path: Path):
    text = path.read_text(encoding="utf-8-sig")
    return json.loads(text)


def _items(data):
    if isinstance(data, dict) and isinstance(data.get("value"), list):
        return data["value"]
    if isinstance(data, list):
        return data
    raise ValueError("JSON attendu : une liste, ou un objet avec une clé 'value'")


def load_rules(path: str | Path) -> list[Rule]:
    raw = _items(_read_json(Path(path)))
    rules: list[Rule] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        props = item.get("properties") if isinstance(item.get("properties"), dict) else item
        kind = item.get("kind") or props.get("kind")
        if kind and kind not in _KEEP_KINDS:
            continue
        query = props.get("query") or ""
        if not str(query).strip():
            continue
        name = props.get("displayName") or item.get("name") or "(sans nom)"
        enabled = props.get("enabled", True)
        rules.append(Rule(name=str(name), enabled=bool(enabled), query=str(query)))
    return rules


def load_watchlists(path: str | Path) -> set[str]:
    raw = _items(_read_json(Path(path)))
    names: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            names.add(item.strip())
            continue
        if not isinstance(item, dict):
            continue
        props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
        alias = props.get("watchlistAlias") or props.get("displayName")
        if isinstance(alias, str) and alias.strip():
            names.add(alias.strip())
            continue
        if not props:
            for key in ("name", "alias", "watchlist"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    names.add(value.strip())
                    break
    return {n for n in names if n}
