"""Range chaque prédicat dans un composant du modèle de règle.

Le seul critère est la forme de la valeur. Le nom de la colonne n'entre pas
en ligne de compte : on ne connaît pas le schéma du client.
"""

from __future__ import annotations

import re

from sentinel_audit.model import Finding, Predicate, Rule, RuleIR

_HASH = re.compile(r"(?i)^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")
_SID = re.compile(r"(?i)^S-1-\d+(-\d+)+$")
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_CIDR = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$")
_DOMAIN = re.compile(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+$")
_INTERNAL_DOMAIN = (".local", ".lan", ".internal", ".corp", ".localdomain")
_GTLD = {
    "com", "net", "org", "info", "biz", "io", "gov", "edu", "mil", "int",
    "name", "pro", "xyz", "online", "site", "tech", "cloud", "app", "dev",
    "ai", "top", "shop", "blog", "email", "live", "news", "world", "group",
    "company", "network", "systems", "security", "services", "support",
    "store", "digital", "software", "solutions", "zip", "local", "lan",
    "internal", "corp", "localdomain",
}
_FILE_EXT = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".js", ".vbs", ".scr", ".sys", ".msi", ".lnk")
_PLACEHOLDER_EMAIL = ("@email.com", "@domain.com")
_BUILTIN_SID = re.compile(r"(?i)^S-1-5-32-\d+$|^S-1-5-(?:18|19|20)$|^S-1-1-0$|^S-1-5-(?:7|11)$")
_ENTITY = {"indicator", "perimeter", "account"}


def findings_for_rule(rule: Rule, ir: RuleIR) -> list[Finding]:
    if not ir.parsed:
        return [
            Finding(
                regle=rule.name,
                active=rule.enabled,
                composant="non_parse",
                detail=ir.error or "illisible",
                extrait="",
            )
        ]

    rows: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for error in ir.fragment_errors:
        rows.append(
            Finding(
                regle=rule.name,
                active=rule.enabled,
                composant="non_parse",
                detail=error,
                extrait="",
            )
        )
    for predicate in ir.predicates:
        if predicate.op in {"external", "missing_fn"}:
            composant = "source_externe" if predicate.op == "external" else "fonction_absente"
            details = list(predicate.literals) + list(predicate.watchlists)
        else:
            composant = _composant(predicate)
            if composant is None:
                continue
            details = [detail for detail, _shape_name in _entities(predicate)]
            details.extend(predicate.watchlists)
        for detail in details:
            key = (composant, detail)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                Finding(
                    regle=rule.name,
                    active=rule.enabled,
                    composant=composant,
                    detail=detail,
                    extrait=predicate.snippet,
                )
            )
    return rows


def _composant(predicate: Predicate) -> str | None:
    entities = _entities(predicate)
    if not entities and not predicate.watchlists:
        return None
    if predicate.op == "not_in":
        if predicate.phase == "apres":
            return "whitelist_resultat"
        if not predicate.other_before:
            return "connu_bon"
        return "exclusion_logique"
    if not entities and predicate.watchlists:
        return "indetermine"
    shapes = [shape for _detail, shape in entities]
    if shapes and all(shape == "indicator" for shape in shapes):
        return "blacklist"
    if shapes and all(shape == "perimeter" for shape in shapes):
        return "perimetre"
    if shapes:
        return "indetermine"
    return None


def _entities(predicate: Predicate) -> list[tuple[str, str]]:
    kept: list[tuple[str, str]] = []
    for literal in predicate.literals:
        canonical, shape = _classify_value(literal)
        if shape in _ENTITY:
            kept.append((canonical, shape))
    return kept


def _classify_value(literal: str) -> tuple[str, str]:
    value = literal.strip().strip("'\"").strip()
    prefixed = re.fullmatch(
        r"(?i)(?:sha256|sha1|md5|sha-256|sha-1)\s*[:=]\s*([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})",
        value,
    )
    if prefixed and _HASH.match(prefixed.group(1)):
        return prefixed.group(1).lower(), "indicator"
    if _HASH.match(value):
        return value.lower(), "indicator"
    if _SID.match(value):
        if _BUILTIN_SID.match(value):
            return value, "text"
        return value, "account"
    if value.lower().endswith(_PLACEHOLDER_EMAIL):
        return value, "text"
    if "@" in value and "." in value.split("@", 1)[-1] and " " not in value and "://" not in value.lower():
        return value, "account"
    host = _url_host(value)
    if host is not None:
        return _classify_value(host)
    if value.lower().endswith(_FILE_EXT):
        return value, "text"
    ip = value.split("/", 1)[0] if _CIDR.match(value) else value
    if _IPV4.match(ip) and _octets_ok(ip):
        if ip == "0.0.0.0":
            return value, "text"
        return value, "perimeter" if _private_ip(ip) else "indicator"
    if _is_ipv6(value):
        return value, "perimeter" if _private_ipv6(value) else "indicator"
    if _is_domain(value):
        lowered = value.lower()
        kind = "perimeter" if lowered.endswith(_INTERNAL_DOMAIN) else "indicator"
        return lowered, kind
    return value, "text"


def _url_host(value: str) -> str | None:
    if "://" not in value:
        return None
    rest = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", value)
    rest = rest.split("/")[0].split("?")[0].split("#")[0]
    if "@" in rest:
        rest = rest.rsplit("@", 1)[-1]
    if rest.startswith("[") and "]" in rest:
        return rest[1 : rest.index("]")]
    if rest.count(":") == 1:
        return rest.split(":", 1)[0]
    return rest or None


def _is_domain(value: str) -> bool:
    lowered = value.lower()
    if not _DOMAIN.match(lowered) or "_" in lowered:
        return False
    tld = lowered.rsplit(".", 1)[-1]
    if not re.fullmatch(r"[a-z]{2,24}", tld):
        return False
    return len(tld) == 2 or tld in _GTLD


def _is_ipv6(value: str) -> bool:
    if value.count("::") > 1 or not re.fullmatch(r"(?i)[0-9a-f:]+", value):
        return False
    if value.count(":") < 2:
        return False
    halves = value.split("::")
    groups: list[list[str]] = []
    for half in halves:
        parts = [] if half == "" else half.split(":")
        if any(len(part) == 0 or len(part) > 4 for part in parts):
            return False
        groups.append(parts)
    count = sum(len(part) for part in groups)
    if len(halves) == 1:
        return count == 8
    return count < 8


def _private_ipv6(value: str) -> bool:
    lowered = value.lower()
    if lowered == "::1" or lowered.startswith("fe80:"):
        return True
    head = lowered.split(":", 1)[0]
    if not head:
        return False
    try:
        first = int(head, 16)
    except ValueError:
        return False
    return 0xFC00 <= first <= 0xFDFF


def _octets_ok(ip: str) -> bool:
    return all(0 <= int(part) <= 255 for part in ip.split("."))


def _private_ip(ip: str) -> bool:
    a, b, _c, _d = (int(part) for part in ip.split("."))
    if a == 10 or a == 127 or a == 0:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    return False
