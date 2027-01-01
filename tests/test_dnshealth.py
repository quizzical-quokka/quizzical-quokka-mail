"""Offline DNS and per-domain panel tests. No external lookups in this suite."""

import copy
import json
import re
import unittest
from unittest.mock import Mock, patch

import dns.resolver
import dns.rrset
from test_maildesk import example

import control
import dnshealth as health
from panel import create_app

HOST = "mail.example.org"
DOMAIN = "example.org"
IP = "93.184.216.34"
KEY = {"selector": "mdtest", "public": "ABCD"}


def lookup(name, kind):
    return {
        (DOMAIN, "MX"): ("10 MAIL.EXAMPLE.ORG.",),
        (DOMAIN, "TXT"): ("v=spf1 mx -all",),
        ("mdtest._domainkey.example.org", "TXT"): ("v=DKIM1; k=rsa; p=ABCD",),
        ("_dmarc.example.org", "TXT"): (health.DMARC + "; rua=mailto:sender@example.org",),
        (HOST, "A"): (IP,),
        ("34.216.184.93.in-addr.arpa", "PTR"): (HOST + ".",),
    }.get((name.lower().rstrip("."), kind), ())


class PolicyTests(unittest.TestCase):
    def test_only_three_dmarc_tags_matter(self):
        for policy in [
            "v=DMARC1; p=reject; adkim=s; aspf=s",
            "v=DMARC1; p=reject; rua=mailto:a@domain.net; aspf=s; adkim=s; sp=none; pct=12;",
            "v=DMARC1; p = reject ; fo=0:1; rf=afrf; adkim = s ; aspf= s; extra=something",
        ]:
            row = health.check_dmarc(["irrelevant TXT", policy])
            self.assertEqual(row["status"], "green", policy)
            self.assertEqual(row["recommended"], policy)

    def test_policy_requirements_are_independent(self):
        for policy in [
            "v=DMARC1; sp=reject; aspf=s; adkim=s",
            "v=DMARC1; p=reject; adkim=s",
            "v=DMARC1; p=reject; aspf=s; adkim=r",
            "v=DMARC1; p=reject; aspf=r; adkim=s",
            "v=DMARC1; p=quarantine; aspf=s; adkim=s",
            "v=DMARC1; p=reject; aspf=strict; adkim=s",
            "v=DMARC1; p=none; p=reject; aspf=s; adkim=s",
            "v=DMARC10; p=reject; aspf=s; adkim=s",
        ]:
            self.assertEqual(health.check_dmarc([policy])["status"], "red", policy)
        self.assertEqual(health.check_dmarc([])["status"], "red")
        self.assertEqual(
            health.check_dmarc([health.DMARC, health.DMARC + "; sp=none"])["status"], "red"
        )

    def test_recommendations_keep_domain_options(self):
        original = "v=DMARC1; p=none; rua=mailto:Stats@domain.test; pct=50; adkim=r"
        row = health.check_dmarc([original])
        self.assertEqual(
            row["recommended"], health.DMARC + "; rua=mailto:Stats@domain.test; pct=50"
        )
        self.assertEqual(row["current"], original)

    def test_mx_and_priority(self):
        for records, status in [
            ([], "red"),
            (["0 ."], "red"),
            (["10 other.example.org."], "red"),
            (["20 mail.example.org."], "orange"),
            (["5 mail.example.net.", "10 mail.example.org."], "red"),
            (["10 mail.example.org.", "10 mx.example.org."], "orange"),
            (["10 mail.example.org.", "20 backup.example.net."], "green"),
        ]:
            self.assertEqual(health.check_mx(records, HOST)["status"], status)

    def test_ipv4_ipv6_ptr_and_absence(self):
        ips = [IP, "2001:db8::5"]
        self.assertEqual(health.check_address(["2001:db8:0:0::5"], ips, 6)["status"], "green")
        self.assertEqual(health.check_address([], ips, 6)["status"], "red")
        self.assertEqual(health.check_address([], [IP], 6)["status"], "green")
        self.assertEqual(health.check_address([IP], [], 4)["status"], "orange")
        self.assertEqual(health.check_address([IP, "192.0.2.2"], ips, 4)["status"], "red")
        self.assertEqual(health.check_ptr(ips, HOST, lookup)["status"], "red")
        self.assertEqual(health.check_ptr([IP], HOST, lookup)["status"], "green")

    def test_resolver_caches_distinct_results_per_click(self):
        with patch("dnshealth.dns.resolver.Resolver") as new:
            resolver = new.return_value.resolve
            resolver.side_effect = [
                dns.rrset.from_text(DOMAIN, 300, "IN", "TXT", '"v=DMARC1; " "p=reject"'),
                dns.resolver.NXDOMAIN(),
                dns.resolver.NoAnswer(),
                dns.resolver.NoNameservers(),
            ]
            resolve = health.resolver()
            self.assertEqual(resolve(DOMAIN, "TXT"), ("v=DMARC1; p=reject",))
            self.assertEqual(resolve(DOMAIN.upper() + ".", "TXT"), ("v=DMARC1; p=reject",))
            self.assertEqual(resolve(DOMAIN, "MX"), ())
            self.assertEqual(resolve(DOMAIN, "AAAA"), ())
            with self.assertRaises(TimeoutError):
                resolve(HOST, "A")
            self.assertEqual(resolver.call_count, 4)

    def test_seven_results_and_timeout(self):
        resolver = Mock(wraps=lookup)
        rows = health.checks(DOMAIN, HOST, KEY, [IP], resolver)
        self.assertEqual(
            [row["name"] for row in rows],
            ["MX", "SPF", "DKIM", "DMARC", "A", "AAAA", "PTR"],
        )
        self.assertEqual(
            {call.args for call in resolver.call_args_list},
            {
                (DOMAIN, "MX"),
                (DOMAIN, "TXT"),
                ("mdtest._domainkey.example.org", "TXT"),
                ("_dmarc.example.org", "TXT"),
                (HOST, "A"),
                (HOST, "AAAA"),
                ("34.216.184.93.in-addr.arpa", "PTR"),
            },
        )
        self.assertTrue(all(r["status"] == "green" for r in rows), rows)
        self.assertTrue(all(r["status"] == "grey" for r in health.checks(DOMAIN, HOST, KEY, [IP])))

        def failed(*args):
            raise TimeoutError

        self.assertTrue(
            all(r["status"] == "orange" for r in health.checks(DOMAIN, HOST, KEY, [IP], failed))
        )


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.state = example()
        self.state["server_ips"] = [IP]
        self.state["domains"]["example.net"] = copy.deepcopy(self.state["domains"][DOMAIN])

    def test_boundaries(self):
        for ips in [
            "127.0.0.1",
            "10.0.0.1",
            "::1",
            "not-an-ip",
            "224.0.0.1",
            "fe80::2%eth0",
            " ".join([IP] * 9),
        ]:
            with self.assertRaises(control.Invalid):
                control.change(self.state, {"action": "dns_ips", "ips": ips})
        with patch("control.dns_check") as run:
            with self.assertRaises(control.Invalid):
                control.change(self.state, {"action": "dns_check", "domain": "unmanaged.example"})
            run.assert_not_called()

    def test_worker_does_not_receive_secrets(self):
        with patch("control.subprocess.run") as run:
            run.return_value.stdout = b"[]"
            control.dns_check(DOMAIN, HOST, dict(KEY, secret="keep private"), [IP])
            kwargs = run.call_args.kwargs
            self.assertEqual(kwargs["user"], "nobody")
            self.assertEqual(kwargs["extra_groups"], ())
            self.assertNotIn(b"private", kwargs["input"])
            self.assertEqual(json.loads(kwargs["input"])["key"], KEY)

    def panel_client(self):
        def backend(fields):
            if fields["action"] == "status":
                return dict(
                    copy.deepcopy(control.public(self.state)),
                    services={},
                    certificate=None,
                    ips=self.state["server_ips"],
                    manual_ips=self.state["server_ips"],
                )
            _, event = control.change(self.state, fields)
            return {"message": event}

        app = create_app({"secret": "dummy"}, backend)
        app.config.update(TESTING=True, PREFERRED_URL_SCHEME="https", SERVER_NAME=HOST)
        client = app.test_client()
        self.assertEqual(client.get("/admin/dns").status_code, 303)
        with client.session_transaction("/admin/") as session:
            session.update(admin=True, csrf="test-csrf")
        return client

    def test_legacy_report_ignores_removed_check(self):
        rows = health.checks(DOMAIN, HOST, KEY, [IP], lookup)
        rows.append(
            {
                "name": "Blocklists",
                "status": "red",
                "owner": "IP reputation",
                "current": "SpamCop listed",
                "recommended": "No listings",
                "detail": "Legacy listing",
            }
        )
        self.state["domains"][DOMAIN]["health"] = {
            "checked": "2026-01-01 12:00 UTC",
            "ips": [IP],
            "rows": rows,
        }
        with patch("control.dns_check") as run:
            html = self.panel_client().get("/admin/dns").text
            run.assert_not_called()
        self.assertIn("7 of 7 passed", html)
        self.assertIn("2026-01-01 12:00 UTC", html)
        self.assertNotIn("Blocklists", html)
        self.assertNotIn("SpamCop", html)
        self.assertNotIn("Spamhaus", html)
        self.assertNotIn("Legacy listing", html)
        self.assertNotIn("badge red", html)

    def test_panel_action_and_isolation(self):
        def fixture(domain, host, key, ips):
            return health.checks(domain, host, key, ips, lookup)

        client = self.panel_client()
        with patch("control.dns_check", side_effect=fixture) as run:
            html = client.get("/admin/dns").text
            self.assertEqual(html.count("Recheck DNS for"), 2)
            self.assertIn("Quizzical Quokka Mail", html)
            run.assert_not_called()
            fields = {"action": "dns_check", "domain": DOMAIN}
            self.assertEqual(client.post("/admin/apply", data=fields).status_code, 400)
            fields["csrf"] = re.search(r'name="csrf" value="([^"]+)"', html)[1]
            page = client.post("/admin/apply", data=fields, follow_redirects=True)
            self.assertIn("domain=example.org", page.request.url)
            self.assertIn("rua=mailto:sender@example.org", page.text)
            self.assertIn("Current value", page.text)
            self.assertIn("Recommended value", page.text)
            self.assertIn("7 of 7 passed", page.text)
            run.assert_called_once()
        self.assertNotIn("health", self.state["domains"]["example.net"])
        self.assertIn("health", self.state["domains"][DOMAIN])
        control.change(self.state, {"action": "dns_ips", "ips": ""})
        self.assertNotIn("health", self.state["domains"][DOMAIN])


if __name__ == "__main__":
    unittest.main()
