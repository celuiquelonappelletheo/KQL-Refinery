import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel_audit.audit import audit
from sentinel_audit.graph import build_view, rows_for
from sentinel_audit.load import load_rules, load_watchlists
from sentinel_audit.model import Finding, Rule

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def _finding(regle, composant, detail):
    return Finding(regle=regle, active=True, composant=composant, detail=detail, extrait="")


class GraphTests(unittest.TestCase):
    def test_many_values_stay_one_list_node(self):
        findings = [
            _finding("Chasse", "blacklist", f"1.2.3.{index}")
            for index in range(95)
        ]
        view = build_view(findings, set())
        lists = [node for node in view["nodes"] if node["kind"] == "liste"]
        self.assertEqual(len(lists), 1)
        self.assertEqual(len(rows_for(view, lists[0]["id"])), 95)
        self.assertEqual(len(view["edges"]), 1)

    def test_watchlist_is_not_also_a_list(self):
        findings = [
            _finding("VPN", "connu_bon", "ClientsVPN"),
            _finding("(parc)", "watchlist_orpheline", "ListeOubliee"),
        ]
        view = build_view(findings, {"ClientsVPN", "ListeOubliee"})
        self.assertEqual([node["kind"] for node in view["nodes"] if node["label"] == "ClientsVPN"], ["watchlist"])
        self.assertFalse(any(node["kind"] == "liste" for node in view["nodes"]))
        orphan = next(node for node in view["nodes"] if node["label"] == "ListeOubliee")
        self.assertEqual(orphan["statut"], "orpheline")
        self.assertFalse(any(edge["target"] == orphan["id"] for edge in view["edges"]))

    def test_examples_round_trip(self):
        rules = load_rules(EXAMPLES / "rules.json")
        names = load_watchlists(EXAMPLES / "watchlists.json")
        view = build_view(audit(rules, names), names)
        by_kind = {}
        for node in view["nodes"]:
            by_kind[node["kind"]] = by_kind.get(node["kind"], 0) + 1
        self.assertEqual(by_kind["regle"], 4)
        self.assertEqual(by_kind["watchlist"], 3)
        self.assertGreaterEqual(by_kind["liste"], 2)
        black = next(node for node in view["nodes"] if node.get("composant") == "blacklist")
        details = [row["detail"] for row in rows_for(view, black["id"])]
        self.assertEqual(sorted(details), ["1.2.3.4", "8.8.8.8"])

    def test_rule_click_hides_other_rules(self):
        rule = Rule("VPN vers indicateur", True, "CommonSecurityLog | where DestinationIP in ('8.8.8.8', '1.2.3.4')")
        other = Rule("Client VPN hors socle", True, "T | where TimeGenerated > ago(1d) | where FileName !in (_GetWatchlist('ClientsVPN'))")
        names = {"ClientsVPN"}
        view = build_view(audit([rule, other], names), names)
        node = next(item for item in view["nodes"] if item["label"] == "VPN vers indicateur")
        rows = rows_for(view, node["id"])
        self.assertTrue(rows)
        self.assertTrue(all(row["regle"] == "VPN vers indicateur" for row in rows))


if __name__ == "__main__":
    unittest.main()
