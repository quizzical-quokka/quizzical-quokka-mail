"""SPF fixtures use reserved addresses and never query a public resolver."""

import unittest
from unittest.mock import patch

from spfcheck import check_spf

DOMAIN = "example.org"
HOST = "mail.example.org"
V4 = "192.0.2.42"
V6 = "2001:db8::23"


class TestSPF(unittest.TestCase):
    def setUp(self):
        self.records = {
            (DOMAIN, "MX"): ("10 mail.example.org.",),
            (HOST, "A"): (V4,),
            (HOST, "AAAA"): (V6,),
            (DOMAIN, "TXT"): ("v=spf1 mx -all",),
        }
        native = patch("spf.DNSLookup", side_effect=AssertionError("unexpected direct DNS lookup"))
        native.start()
        self.addCleanup(native.stop)

    def lookup(self, name, rrtype):
        answer = self.records.get((name, rrtype), ())
        if answer is None:
            raise TimeoutError
        return answer

    def check(self, record=None, ips=(V4, V6)):
        if record is not None:
            self.records[DOMAIN, "TXT"] = (record,)
        return check_spf(DOMAIN, HOST, ips, self.lookup)

    def test_both_address_families(self):
        for policy in [
            "v=spf1 mx -all",
            "V=SPF1 A:mail.example.org -ALL",
            "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/48 ~all",
            "v=spf1 mx:example.org/24//64 -all",
            "v=spf1 -ip4:192.0.2.43 a:mail.%{d} -all",
        ]:
            with self.subTest(policy=policy):
                result = self.check(policy)
                self.assertEqual(result["status"], "green", result)
                self.assertEqual(result["current"], policy)
                self.assertIn(V4, result["detail"])
                self.assertIn(V6, result["detail"])

    def test_unrelated_txt_and_duplicates(self):
        self.records[DOMAIN, "TXT"] = ("other", "v=spf10 a")
        self.assertEqual(self.check()["status"], "red")
        self.records[DOMAIN, "TXT"] += ("v=spf1 mx ~all",)
        self.assertEqual(self.check()["status"], "green")
        self.records[DOMAIN, "TXT"] += ("V=SpF1 -all",)
        result = self.check()
        self.assertEqual(result["status"], "red")
        self.assertIn("V=SpF1 -all", result["current"])
        self.assertIn("v=spf1 mx ~all", result["current"])

    def test_only_one_address_authorized(self):
        for policy in ["v=spf1 ip4:192.0.2.42 -all", "v=spf1 -ip6:2001:db8::/32 mx ~all"]:
            result = self.check(policy)
            self.assertEqual(result["status"], "red")
            self.assertIn(V6, result["detail"])

    def test_invalid_or_unsafe(self):
        for policy in [
            "v=spf1 ip4:192.0.2.42/33 mx -all",
            "v=spf1 mx ip6:2001:db8::/129 -all",
            "v=spf1 ip4:192.0.2.999 -all",
            "v=spf1 mx junk -all",
            "v=spf1 mx include:bad..org -all",
            "v=spf1 ip4:0.0.0.0/0 mx -all",
            "v=spf1 mx\t-all",
            "v=spf1 mx +all",
            "v=spf1 all",
            "v=spf1 redirect=example.org",
            "v=spf1 -all mx",
            "v=spf1 include:_spf.example.org -all",
        ]:
            with self.subTest(policy=policy):
                self.assertEqual(self.check(policy)["status"], "red")

    def test_recursive_provider_include_and_redirect(self):
        self.records["_spf.example.org", "TXT"] = ("v=spf1 REDIRECT=outgoing.example.net",)
        self.records["outgoing.example.net", "TXT"] = ("v=spf1 mx:example.org -all",)
        result = self.check("v=spf1 include:_spf.example.org -all")
        self.assertEqual(result["status"], "green", result)
        self.records["outgoing.example.net", "TXT"] = ("v=spf1 include:_spf.example.org -all",)
        self.assertEqual(self.check()["status"], "red")

    def test_unresolved_and_transient(self):
        self.assertEqual(self.check("v=spf1 broken -all", ips=())["status"], "red")
        self.records[DOMAIN, "TXT"] = ("v=spf1 mx -all",)
        self.assertEqual(self.check(ips=())["status"], "orange")
        self.records[HOST, "AAAA"] = None
        self.assertEqual(self.check()["status"], "orange")
        self.records[DOMAIN, "TXT"] = None
        self.assertEqual(self.check()["status"], "orange")

    def test_limits(self):
        self.assertEqual(
            self.check("v=spf1 " + "a:bad.example.org " * 3 + "mx -all")["status"], "red"
        )
        self.records[DOMAIN, "A"] = ("192.0.2.88",)
        self.assertEqual(self.check("v=spf1 " + "a " * 10 + "mx -all", (V4,))["status"], "red")
