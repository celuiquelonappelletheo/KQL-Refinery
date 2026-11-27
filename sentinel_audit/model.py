from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Rule:
    name: str
    enabled: bool
    query: str


@dataclass
class Predicate:
    op: str  # "in" (liste positive) ou "not_in"
    column: str | None
    literals: list[str]
    watchlists: list[str]
    phase: str  # "avant" le summarize, ou "apres"
    snippet: str
    other_before: bool = False


@dataclass
class RuleIR:
    predicates: list[Predicate] = field(default_factory=list)
    watchlist_refs: list[str] = field(default_factory=list)
    parsed: bool = True
    error: str | None = None
    other_logic_before: bool = False
    fragment_errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    regle: str
    active: bool
    composant: str
    detail: str
    extrait: str
