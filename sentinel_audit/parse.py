"""IR produite par le parseur Microsoft Kusto.Language, pas par une lecture du texte."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path

from sentinel_audit.model import Predicate, RuleIR

_ROOT = Path(__file__).resolve().parents[1]
_DLL = _ROOT / "kusto-parser" / "kusto-parser" / "bin" / "Debug" / "net8.0" / "kusto-parser.dll"
_DOTNET = os.environ.get("DOTNET_ROOT", "/opt/dotnet")
_LOCK = threading.Lock()
_ENGINE: subprocess.Popen[str] | None = None


def parse_query(query: str) -> RuleIR:
    if not query or not query.strip():
        return RuleIR(parsed=False, error="requête vide")
    with _LOCK:
        raw = _ask(query)
    return _to_ir(raw)


def _ask(query: str) -> dict:
    global _ENGINE
    if _ENGINE is None or _ENGINE.poll() is not None:
        _ENGINE = _start()
    assert _ENGINE.stdin is not None and _ENGINE.stdout is not None
    _ENGINE.stdin.write(json.dumps({"q": query}, ensure_ascii=False) + "\n")
    _ENGINE.stdin.flush()
    line = _ENGINE.stdout.readline()
    if not line:
        _ENGINE.kill()
        _ENGINE = None
        raise RuntimeError("le parseur Kusto s'est arrêté")
    return json.loads(line)


def _start() -> subprocess.Popen[str]:
    if not _DLL.is_file():
        raise RuntimeError(f"parseur Kusto absent : {_DLL}")
    env = os.environ.copy()
    env["DOTNET_ROOT"] = _DOTNET
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    return subprocess.Popen(
        [str(Path(_DOTNET) / "dotnet"), str(_DLL)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=env,
    )


def _to_ir(raw: dict) -> RuleIR:
    if not raw.get("parsed"):
        return RuleIR(parsed=False, error=raw.get("error") or "illisible")
    predicates = [
        Predicate(
            op=item["op"],
            column=item.get("column"),
            literals=list(item.get("literals") or []),
            watchlists=list(item.get("watchlists") or []),
            phase=item["phase"],
            snippet=item.get("snippet") or "",
            other_before=bool(item["otherBefore"]) if "otherBefore" in item else bool(raw.get("otherLogicBefore")),
        )
        for item in raw.get("predicates") or []
    ]
    return RuleIR(
        predicates=predicates,
        watchlist_refs=list(raw.get("watchlistRefs") or []),
        parsed=True,
        other_logic_before=bool(raw.get("otherLogicBefore")),
        fragment_errors=list(raw.get("fragmentErrors") or []),
    )
