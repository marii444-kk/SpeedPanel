"""Offline checks for SpeedPanel. No SSH connection or root privileges needed."""
import unittest
import speedpanel as app

worker = {"__name__": "test_worker"}
exec(compile(app.AGENT, "worker.py", "exec"), worker)


class SpeedPanelTests(unittest.TestCase):
    def test_rate_range(self):
        for text, expected in [("1", 1000), ("2.5", 2500), ("100", 100000),
                               ("0.999", None), ("100.1", None), ("nan", None)]:
            self.assertEqual(app.kilobits(text), expected)

    def test_public_defaults(self):
        self.assertEqual(app.HOST, "")
        self.assertEqual(app.server_ip("192.0.2.10"), "192.0.2.10")
        with self.assertRaises(ValueError):
            app.server_ip("example.org")

    def test_shared_ip(self):
        peers = {}
        live = {(443, "198.51.100.2", 50001): "21", (443, "198.51.100.2", 50002): "22"}
        events = [worker["parse"](f"from tcp:198.51.100.2:{port} accepted tcp:example.org:443 [inbound-443 -> direct] email: {name}")
                  for port, name in [(50001, "alice"), (50002, "bob")]]
        tags = {"inbound-443": 443}
        worker["associate"](peers, live, events, tags)
        alice = worker["uid"](443, "alice")
        selected = {(ip, p) for (_, ip, p), (_, user) in peers.items() if user == alice}
        self.assertEqual(selected, {("198.51.100.2", 50001)})
        live[443, "198.51.100.2", 50001] = "23"
        worker["associate"](peers, live, [], tags)
        self.assertNotIn((443, "198.51.100.2", 50001), peers)

    def test_script_syntax(self):
        compile(app.REMOTE, "remote.py", "exec")

    def test_rejected_connection(self):
        self.assertIsNone(worker["parse"]("from 192.0.2.2:50001 rejected tcp:example.org:443"))


if __name__ == "__main__":
    unittest.main()
