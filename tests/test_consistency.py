"""Pruebas retrospectivas aisladas. Sin sockets ni escrituras de sistema."""
import io
import json
import sqlite3
import sys
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import web


def rule(port="443", proto="tcp", direction="input"):
    return dict(target="host", direction=direction, port=port, ip="", proto=proto)


class Regression(unittest.TestCase):
    def setUp(self):
        self.log = Mock()
        self.agent = Mock()
        ctx = patch.multiple(web, DEMO=False, journal=self.log, agent=self.agent, cache={},
                             access=Mock(authorized=Mock(return_value=True)))
        ctx.start()
        self.addCleanup(ctx.stop)

    def simulate(self, r, app="service", interface="eth0"):
        data = web.demo({"op": "state"})
        address = "192.0.2.33"
        data["inventory"]["interfaces"] = [(interface, "", address, "")]
        lp, rp = (r["port"], "53000") if r["direction"] == "input" else ("53000", r["port"])
        row = dict(data["rows"][0], target="host", app=app, proto=r["proto"],
                   direction=r["direction"], lp=lp, rp=rp,
                   local=address+":"+lp, remote="203.0.113.17:"+rp)
        self.agent.return_value = dict(data, rows=[row], total=1, enabled=False)
        web.cache.clear()
        self.agent.reset_mock()
        result = web.action(dict(op="preview", rule=r))
        self.agent.assert_called_once_with({"op": "state"})
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["protected"], int(result["matches"][0][-1] == "Protegido"))
        return result["protected"]

    def test_management_ports(self):
        for direction in ("input", "output"):
            for port in ("22", "8940", "8941", "41641"):
                with self.subTest(port=port, direction=direction):
                    proto = "udp" if port == "41641" else "tcp"
                    self.assertEqual(self.simulate(rule(port, proto, direction)), 1)

    def test_interface(self):
        self.assertEqual(self.simulate(rule(), interface="tailscale0"), 1)
        self.assertEqual(self.simulate(rule()), 0)

    def test_name_is_not_a_policy_exclusion(self):
        # La política compilada no excluye por nombre de proceso.
        self.assertEqual(self.simulate(rule(), app="netguard-report"), 0)

    def test_interface_prefix_is_not_a_policy_exclusion(self):
        self.assertEqual(self.simulate(rule(), interface="localnet0"), 0)

    def test_journal_failure_after_write(self):
        for op in ("apply", "clear"):
            with self.subTest(op=op):
                req = dict(op=op)
                if op == "apply":
                    req["rule"] = rule()
                payload = json.dumps(req).encode()
                handler = Mock(path="/api", headers=Message(), rfile=io.BytesIO(payload))
                for key, value in (("Host", web.HOST), ("Origin", "http://"+web.HOST),
                                   ("Content-Type", "application/json"), ("Content-Length", str(len(payload)))):
                    handler.headers[key] = value
                self.log.log.side_effect = sqlite3.OperationalError("journal unavailable")
                self.agent.reset_mock()
                self.agent.return_value = dict(active=req.get("rule"))
                web.Handler.do_POST(handler)
                handler.reply.assert_called_once()
                if self.agent.called:
                    self.agent.assert_called_once_with(req)
                    code, body = handler.reply.call_args.args
                    self.assertNotEqual(code, 400, f"{op} aceptado por agente simulado, respuesta {body!r}")


    def test_management_hint_is_not_an_exemption(self):
        self.assertEqual(self.simulate(rule("2222"), app="sshd"), 0)
        self.agent.reset_mock()
        with self.assertRaises(ValueError):
            web.action(dict(op="apply",rule=rule("2222")))
        self.agent.assert_called_once_with({"op":"state"})

    def test_protected_apply_rechecked(self):
        self.simulate(rule(), interface="tailscale0")
        with self.assertRaises(ValueError):
            web.action(dict(op="apply",rule=rule()))
        self.assertEqual([call.args[0]["op"] for call in self.agent.call_args_list],["state","state"])

    def test_state_without_journal(self):
        self.agent.return_value = web.demo({"op":"state"})
        self.log.capture.side_effect = sqlite3.OperationalError("locked")
        result = web.action(dict(op="state"))
        self.assertEqual((result["events"], result["history"]), ([], []))
        self.assertTrue(result["warnings"])

    def test_result_survives_log_failure(self):
        for op in ("clear", "apply"):
            with self.subTest(op=op):
                self.agent.reset_mock()
                self.log.log.side_effect = [None, sqlite3.OperationalError("locked")]
                active = {"rule":rule()} if op=="apply" else None
                data = web.demo({"op":"state"})
                data.update(rows=[],total=0)
                self.agent.side_effect = ([data] if active else []) + [dict(active=active)]
                result=web.action(dict(op=op,rule=rule()))
                self.assertEqual(result["active"],active)
                self.assertTrue(result["auditWarning"])
                self.assertEqual(sum(c.args[0]["op"]==op for c in self.agent.call_args_list),1)

if __name__ == "__main__":
    unittest.main()
