import unittest
from backend.policy import compile_rule

class Policy(unittest.TestCase):
    def rule(self, **kw):
        return compile_rule(dict(dict(direction="output", target="host", ip="::1", port="", proto="both"), **kw))

    def test_scopes(self):
        self.assertIn("ip6 daddr ::1", self.rule())
        self.assertIn("ip saddr 192.0.2.1", self.rule(ip="192.0.2.1", direction="input"))
        self.assertIn("th dport 443", self.rule(port="443"))
        self.assertIn("timeout 5m", self.rule())
        self.assertIn("tcp sport 22 return", self.rule())

    def test_reject(self):
        for args in [dict(ip=""),dict(port="22"),dict(port="65536"),dict(ip="::1%bad"),dict(ip="a;"),dict(proto="all"),dict(direction="forward"),dict(port="-1")]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.rule(**args)
