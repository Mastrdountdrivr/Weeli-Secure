import unittest
from reputation import investigate, DNS, SECURITY, WEB_RISK

class ReputationTests(unittest.TestCase):
    def reader(self,blocked=False,missing=False,fail=False,match=False):
        def query(endpoint,params,accept="application/json",key=None):
            if fail: raise OSError("offline")
            if endpoint==WEB_RISK:
                return {"threat":{"threatTypes":["SOCIAL_ENGINEERING"]}} if match and dict(params)["uri"].startswith("https:") else {}
            if missing: return {"Status":3}
            if params["type"]=="AAAA": return {"Status":0,"Answer":[]}
            return {"Status":0,"Answer":[{"type":1,"data":"0.0.0.0" if blocked and endpoint==SECURITY else "8.8.8.8"}]}
        return query
    def test_resolved(self):
        self.assertEqual(investigate("example.com",reader=self.reader()),{"dns":"resolved","reputation":"clear","urlReputation":"not_requested"})
    def test_blocked(self):
        self.assertEqual(investigate("example.com",reader=self.reader(blocked=True))["reputation"],"flagged")
    def test_nonexistent(self):
        self.assertEqual(investigate("example.com",reader=self.reader(missing=True))["dns"],"not_found")
    def test_outage(self):
        self.assertEqual(investigate("example.com",reader=self.reader(fail=True))["reputation"],"unavailable")
    def test_invalid(self):
        for host in ("127.0.0.1","[::1]","localhost","evil.com/anything","evil.com?x=y","x.local"):
            self.assertEqual(investigate(host,reader=self.reader())["dns"],"not_applicable")
    def test_full_lookup_unconfigured(self):
        self.assertEqual(investigate("example.com","https://example.com/path",reader=self.reader(),key="")["urlReputation"],"not_configured")
    def test_both_schemes(self):
        for uri in ("http://example.com/path","https://example.com/path"):
            self.assertEqual(investigate("example.com",uri,reader=self.reader(match=True),key="test")["urlReputation"],"flagged")
    def test_full_no_match(self):
        self.assertEqual(investigate("example.com","https://example.com/path",reader=self.reader(),key="test")["urlReputation"],"clear")
    def test_other_host_rejected(self):
        self.assertEqual(investigate("example.com","https://other.example/path",reader=self.reader(),key="test")["urlReputation"],"unavailable")
    def test_reserved_invalid(self):
        self.assertEqual(investigate("example.invalid",reader=self.reader(fail=True))["dns"],"not_found")
