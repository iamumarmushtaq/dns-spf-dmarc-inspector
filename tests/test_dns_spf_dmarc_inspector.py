import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import dns_spf_dmarc_inspector as dsi

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def recs(**names):
    return {name.replace("__", "."): [{"value": v, "chunks": [v], "line": 0}] for name, v in names.items()}


def codes(part):
    return {f["code"] for f in part["findings"]}


class SpfTests(unittest.TestCase):
    def test_dangerous_all_and_bad_terms(self):
        r = dsi.check_spf("example.com", {"example.com": [{"value": "v=spf1 ip4:300.1.1.1 inclde:x.example +all",
                                                           "chunks": ["x"], "line": 1}]})
        self.assertEqual(codes(r), {"bad-ip", "unknown-mechanism", "plus-all"})
        r = dsi.check_spf("example.com", {"example.com": [{"value": "v=spf1 mx ?all", "chunks": ["x"], "line": 1}]})
        self.assertIn("neutral-all", codes(r))
        r = dsi.check_spf("example.com", {"example.com": [{"value": "v=spf1 mx", "chunks": ["x"], "line": 1}]})
        self.assertIn("no-all", codes(r))

    def test_lookup_limit_follows_includes_in_input(self):
        many = " ".join(f"include:s{i}.example.net" for i in range(4))
        records = {"example.com": [{"value": f"v=spf1 a mx {many} -all", "chunks": ["x"], "line": 1}]}
        for i in range(4):
            records[f"s{i}.example.net"] = [{"value": "v=spf1 a mx -all", "chunks": ["x"], "line": 1}]
        r = dsi.check_spf("example.com", records)
        self.assertEqual(r["lookups"]["count"], 14)
        self.assertEqual(r["lookups"]["resolved_includes"], 4)
        self.assertIn("too-many-lookups", codes(r))

    def test_zone_parser_joins_chunks(self):
        rec = dsi.parse_zone('example.com. 300 IN TXT "v=spf1 " "ip4:192.0.2.1 -all"\n; comment\n')
        self.assertEqual(rec["example.com"][0]["value"], "v=spf1 ip4:192.0.2.1 -all")
        with self.assertRaises(dsi.InputError):
            dsi.parse_zone("example.com TXT no-quotes\n")


class DmarcDkimTests(unittest.TestCase):
    def test_dmarc_policy_checks(self):
        r = dsi.check_dmarc("example.com", recs(_dmarc__example__com="v=DMARC1; p=none"))
        self.assertEqual(codes(r), {"monitor-only", "no-rua"})
        r = dsi.check_dmarc("example.com", recs(_dmarc__example__com="v=DMARC1; pct=50; rua=foo@x"))
        self.assertEqual(codes(r), {"no-policy", "bad-uri"})
        r = dsi.check_dmarc("example.com", recs(example__com="v=DMARC1; p=reject"))
        self.assertEqual(codes(r), {"wrong-name"})

    def test_dkim_key_sizes(self):
        with open(os.path.join(EX, "records.json")) as fh:
            weak = json.load(fh)["dkim"]["default"]
        r = dsi.check_dkim("default._domainkey.example.net", {"value": weak})
        self.assertEqual((r["key_type"], r["key_bits"]), ("rsa", 1024))
        self.assertEqual(codes(r), {"short-key", "sha1-only"})
        self.assertIn("revoked", codes(dsi.check_dkim("x._domainkey.example.com", {"value": "v=DKIM1; p="})))
        self.assertIn("testing-mode", codes(dsi.check_dkim("x._domainkey.example.com", {"value": "v=DKIM1; t=y; p=" + "A" * 8})))

    def test_example_fixture_grades(self):
        with open(os.path.join(EX, "zone.txt")) as fh:
            reports = dsi.inspect(dsi.load(fh.read()))
        self.assertEqual([(r["domain"], r["overall"]) for r in reports], [("example.com", "D"), ("example.org", "A")])
        com = reports[0]
        self.assertEqual(com["spf"]["lookups"]["count"], 6)
        bits = {d["selector"]: d["key_bits"] for d in com["dkim"]}
        self.assertEqual(bits, {"legacy": 1024, "old2019": None, "s2025": 2048})


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(dsi.main([os.path.join(EX, "zone.txt")]), 1)
            self.assertEqual(dsi.main([os.path.join(EX, "zone.txt"), "--domain", "example.org"]), 0)
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "r.json")
                with open(path, "w") as fh:
                    json.dump({"domain": "example.com", "spf": "v=spf1 -all",
                               "dmarc": "v=DMARC1; p=reject; rua=mailto:d@example.com"}, fh)
                self.assertEqual(dsi.main([path, "--json"]), 0)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(dsi.main([os.path.join(EX, "missing.txt")]), 2)
            self.assertEqual(dsi.main([]), 2)


if __name__ == "__main__":
    unittest.main()
