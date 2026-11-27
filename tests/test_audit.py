import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel_audit.audit import audit
from sentinel_audit.classify import findings_for_rule
from sentinel_audit.load import load_rules, load_watchlists
from sentinel_audit.model import Rule
from sentinel_audit.parse import parse_query

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def _rows(query: str, name: str = "r"):
    rule = Rule(name=name, enabled=True, query=query)
    return findings_for_rule(rule, parse_query(query))


def _as_set(rows):
    return {(row.composant, row.detail) for row in rows}


class ParseTests(unittest.TestCase):
    def test_eventid_is_not_a_list(self):
        self.assertEqual(_rows("SigninLogs\n| where EventID == 4624\n"), [])

    def test_comment_is_ignored(self):
        rows = _rows("SigninLogs\n// | where IPAddress !in ('9.9.9.9')\n| where ResultType == 0\n")
        self.assertEqual(rows, [])

    def test_unbalanced_is_flagged(self):
        rows = _rows("SigninLogs | where IPAddress !in ('1.1.1.1'")
        self.assertEqual(rows[0].composant, "non_parse")

    def test_let_function_body_is_audited(self):
        query = (
            "let Suspicious = (T: (IP: string)) {\n"
            "  T | where IP in ('1.2.3.4', '9.9.9.9')\n"
            "};\n"
            "Suspicious(SigninLogs)\n"
        )
        self.assertEqual(
            _as_set(_rows(query)),
            {("blacklist", "1.2.3.4"), ("blacklist", "9.9.9.9")},
        )
        query = (
            "let Allow = _GetWatchlist('ExceptionsVPN');\n"
            "SigninLogs\n| where IPAddress !in (Allow)\n| where ResultType == 0\n"
        )
        ir = parse_query(query)
        self.assertEqual(ir.watchlist_refs, ["ExceptionsVPN"])
        self.assertIn(("exclusion_logique", "ExceptionsVPN"), _as_set(_rows(query)))

    def test_extend_literal_is_resolved(self):
        query = "T\n| extend ip = '1.2.3.4'\n| where RemoteIP == ip\n"
        self.assertEqual(_as_set(_rows(query)), {("blacklist", "1.2.3.4")})
        self.assertEqual(_rows("T\n| where RemoteIP == ip\n| extend ip = '1.2.3.4'\n"), [])

    def test_datatable_externaldata_and_threat_intel(self):
        listed = _as_set(_rows("T | where IP in (datatable(ip: string) ['8.8.8.8', '1.2.3.4'])"))
        self.assertEqual(listed, {("blacklist", "8.8.8.8"), ("blacklist", "1.2.3.4")})
        external = _as_set(_rows('externaldata(ip: string) [@"https://example.com/iocs.csv"] | project ip'))
        self.assertIn(("source_externe", "https://example.com/iocs.csv"), external)
        intel = _as_set(
            _rows("T | join kind=inner (ThreatIntelligenceIndicator) on $left.RemoteIP == $right.NetworkIP")
        )
        self.assertIn(("source_externe", "ThreatIntelligenceIndicator"), intel)

    def test_pasted_queries_keep_the_ioc(self):
        pasted = "T | where RemoteIP in ('8.8.8.8')\nT | where FileName has 'powershell'\n"
        self.assertEqual(_as_set(_rows(pasted)), {("blacklist", "8.8.8.8")})
        separated = "T | where RemoteIP in ('1.2.3.4');\nT | where RemoteUrl in ('evil.com')\n"
        self.assertEqual(
            _as_set(_rows(separated)),
            {("blacklist", "1.2.3.4"), ("blacklist", "evil.com")},
        )

    def test_saved_function_without_body_is_reported(self):
        rows = _as_set(_rows("SigninLogs | where MaRegle(RemoteIP)"))
        self.assertIn(("fonction_absente", "MaRegle"), rows)
        self.assertNotIn(("fonction_absente", "_GetWatchlist"), _as_set(_rows("T | where IP in (_GetWatchlist('MaliciousIPs'))")))
        self.assertFalse(any(detail == "Suspicious" for _c, detail in _as_set(_rows(
            "let Suspicious = (T: (IP: string)) { T | where IP in ('1.2.3.4') };\nSuspicious(SigninLogs)"
        ))))

    def test_externaldata_inside_a_let_is_a_feed(self):
        query = (
            "let iocs = externaldata(IoC:string) [@\"https://example.com/iocs.csv\"] with (format=\"csv\");\n"
            "CommonSecurityLog | where SourceIP in (iocs)\n"
        )
        self.assertEqual(_as_set(_rows(query)), {("source_externe", "https://example.com/iocs.csv")})

    def test_loopback_inside_a_nested_let(self):
        query = (
            "let aadFunc = (tableName:string) {\n"
            "  let bad = table(tableName) | where ResultType == 0 | where IPAddress !in ('127.0.0.1', '::1');\n"
            "  bad\n"
            "};\n"
            "aadFunc('SigninLogs')\n"
        )
        self.assertEqual(
            _as_set(_rows(query)),
            {("exclusion_logique", "127.0.0.1"), ("exclusion_logique", "::1")},
        )

    def test_parser_and_enrichment_are_not_missing_functions(self):
        self.assertEqual(_rows("T | where _Im_WebSession(url_has_any='x')"), [])
        self.assertEqual(_rows("DeviceProcessEvents | invoke FileProfile(SHA256, 1000)"), [])

    def test_builtin_sid_and_placeholder_email_are_not_lists(self):
        self.assertEqual(_rows("SecurityEvent | where TargetSid == 'S-1-5-32-544'"), [])
        self.assertEqual(_rows("T | where User in ('vip1@email.com', 'user@domain.com')"), [])
        self.assertEqual(_rows("T | where Scope in ('eas.accessasuser.all', 'ews.accessasuser.all')"), [])
        self.assertEqual(
            _as_set(_rows("T | where Account !in ('S-1-5-21-1-2-3-1001') | where ResultType == 0")),
            {("exclusion_logique", "S-1-5-21-1-2-3-1001")},
        )


class ComponentTests(unittest.TestCase):
    def test_connu_bon_when_the_list_is_the_detection(self):
        rows = _rows(
            "DeviceProcessEvents\n| where TimeGenerated > ago(1d)\n"
            "| where FileName !in (_GetWatchlist('ClientsVPN'))\n"
        )
        self.assertEqual(_as_set(rows), {("connu_bon", "ClientsVPN")})

    def test_exclusion_before_summarize_and_whitelist_after(self):
        query = (
            "SigninLogs\n| where ResultType == 0\n| where IPAddress !in ('10.1.1.8')\n"
            "| summarize Attempts = count() by UserPrincipalName\n| where Attempts > 5\n"
            "| where UserPrincipalName !in ('svc_backup@contoso.com')\n"
        )
        self.assertEqual(
            _as_set(_rows(query)),
            {
                ("exclusion_logique", "10.1.1.8"),
                ("whitelist_resultat", "svc_backup@contoso.com"),
            },
        )

    def test_perimeter_and_blacklist(self):
        query = (
            "CommonSecurityLog\n| where DeviceName in ('vpn-1', 'vpn-2')\n"
            "| where DestinationIP in ('8.8.8.8', '1.2.3.4')\n| where Activity has 'deny'\n"
        )
        self.assertEqual(
            _as_set(_rows(query)),
            {("blacklist", "8.8.8.8"), ("blacklist", "1.2.3.4")},
        )

    def test_column_name_is_not_a_criterion(self):
        on_device = _as_set(_rows("T\n| where DeviceName in ('vpn-1', 'srv01.corp.local')\n"))
        on_other = _as_set(_rows("T\n| where Whatever in ('vpn-1', 'srv01.corp.local')\n"))
        self.assertEqual(on_device, on_other)
        self.assertEqual(on_device, {("perimetre", "srv01.corp.local")})

    def test_watchlist_name_is_not_a_verdict(self):
        rows = _rows("T\n| where IPAddress in (_GetWatchlist('MaliciousIPs'))\n")
        self.assertEqual(_as_set(rows), {("indetermine", "MaliciousIPs")})

    def test_behavior_has_any_is_not_a_blacklist(self):
        query = "DeviceProcessEvents\n| where FileName has_any ('powershell.exe', 'cmd.exe')\n"
        self.assertEqual(_rows(query), [])

    def test_private_ip_list_is_perimeter(self):
        query = "CommonSecurityLog\n| where SourceIP in ('10.0.0.1', '192.168.1.4')\n"
        self.assertEqual(
            _as_set(_rows(query)),
            {("perimetre", "10.0.0.1"), ("perimetre", "192.168.1.4")},
        )

    def test_detection_words_are_not_lists(self):
        self.assertEqual(_rows("W3CIISLog\n| where scStatusFull == '401.0'\n"), [])
        self.assertEqual(_rows("SigninLogs\n| where ObjectServer == 'DS'\n"), [])
        self.assertEqual(
            _rows("CommonSecurityLog\n| summarize count() by DeviceAction\n| where DeviceAction != 'Block'\n"),
            [],
        )
        self.assertEqual(
            _rows('DeviceProcessEvents\n| where Toggle !in~ ("/failure:disable")\n'),
            [],
        )
        self.assertEqual(
            _rows("AuditLogs\n| where displayName =~ 'Application.DisplayName'\n"),
            [],
        )
        self.assertEqual(
            _rows('CommonSecurityLog\n| where HttpUserAgentOriginal has_any ("get-minimal", "n-stealth")\n'),
            [],
        )
        self.assertEqual(_rows('Event\n| where Source == "Microsoft-Windows-Sysmon"\n'), [])
        self.assertEqual(_rows("CommonSecurityLog\n| where SourceIP != '0.0.0.0'\n"), [])

    def test_real_domain_and_hash_stay(self):
        query = (
            "DeviceNetworkEvents\n| where RemoteUrl in ('evil.com')\n"
            "| where SHA256 == '010e32be0f86545e116a8bc3381a8428933eb8789f32c261c81fd5e7857d4a77'\n"
        )
        self.assertEqual(
            _as_set(_rows(query)),
            {
                ("blacklist", "evil.com"),
                ("blacklist", "010e32be0f86545e116a8bc3381a8428933eb8789f32c261c81fd5e7857d4a77"),
            },
        )

    def test_url_prefixed_hash_and_uppercase_domain(self):
        query = (
            "DeviceNetworkEvents\n"
            "| where RemoteUrl in ('https://Evil.COM/payload', 'http://8.8.8.8/a')\n"
            "| where SHA256 == 'SHA256:010e32be0f86545e116a8bc3381a8428933eb8789f32c261c81fd5e7857d4a77'\n"
        )
        self.assertEqual(
            _as_set(_rows(query)),
            {
                ("blacklist", "evil.com"),
                ("blacklist", "8.8.8.8"),
                ("blacklist", "010e32be0f86545e116a8bc3381a8428933eb8789f32c261c81fd5e7857d4a77"),
            },
        )

    def test_same_value_once(self):
        query = (
            "CommonSecurityLog\n| where DestinationIP in ('8.8.8.8')\n"
            "| where DestinationIP in ('8.8.8.8', '1.2.3.4')\n"
        )
        rows = _rows(query)
        self.assertEqual([row.detail for row in rows if row.detail == "8.8.8.8"], ["8.8.8.8"])


class AuditTests(unittest.TestCase):
    def test_examples_cross_watchlists(self):
        rules = load_rules(EXAMPLES / "rules.json")
        names = load_watchlists(EXAMPLES / "watchlists.json")
        self.assertEqual(len(rules), 4)
        rows = {(row.composant, row.detail) for row in audit(rules, names)}
        self.assertIn(("connu_bon", "ClientsVPN"), rows)
        self.assertIn(("exclusion_logique", "ExceptionsVPN"), rows)
        self.assertIn(("whitelist_resultat", "svc_backup@contoso.com"), rows)
        self.assertIn(("watchlist_orpheline", "ListeOubliee"), rows)
        self.assertNotIn(("blacklist", "9.9.9.9"), rows)
        self.assertTrue(all(detail != "Fusion ignoree" for _c, detail in rows))


if __name__ == "__main__":
    unittest.main()
