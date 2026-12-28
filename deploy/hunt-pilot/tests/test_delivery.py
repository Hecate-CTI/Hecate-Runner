"""Offline acceptance tests. No network or scheduler calls."""

import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pilot as p
import schedule as timer


class Deployment(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.site = Path(t.name)
        self.now = datetime.now(UTC)
        self.cfg = {
            "engagement": "demo-5",
            "authorization": "ref-41",
            "endpoint": "https://localhost:9200",
            "from": (self.now - timedelta(hours=2)).isoformat(),
            "until": (self.now + timedelta(days=1)).isoformat(),
            "delay_minutes": 2,
            "window_minutes": 60,
            "hunts": {"WIN-01": {"index": "windata", "host.id": ["w1"]}},
        }
        self.target = self.cfg["hunts"]["WIN-01"]

    def plan(self):
        p.write(self.site / "scope.json", self.cfg)
        return p.plan(self.site)

    def test_manifest(self):
        self.assertEqual(len(p.verify()), 64)
        self.assertEqual(len(p.load(p.ROOT / "catalog.json")), 19)

    def test_changed_scope_changes_approval(self):
        _, token = self.plan()
        self.target["host.id"].append("w2")
        self.assertNotEqual(token, self.plan()[1])

    def test_scope_must_be_explicit(self):
        for idx in ("*", "one,two", ".system", "bad/uri", "other:cluster", "-remote", "one?"):
            self.target["index"] = idx
            with self.assertRaises(p.PilotError):
                self.plan()
        self.target["index"] = "win"
        for values in (["*"], [], ["REPLACE_WITH_ID"], ["x", "x"], ['x"']):
            self.target["host.id"] = values
            with self.assertRaises(p.PilotError):
                self.plan()

    def test_private_key_permissions(self):
        key = self.site / "api-key"
        key.touch(mode=0o600)
        key.chmod(0o644)
        with self.assertRaises(p.PilotError):
            p.Reader(self.site, self.cfg)

    def test_expiry_precedes_connection(self):
        self.cfg["until"] = self.now.isoformat()
        with patch.object(p, "Reader") as client, self.assertRaises(p.PilotError):
            p.run(self.site, *self.plan(), False)
        client.assert_not_called()

    def test_no_cleartext_or_ambient_credentials(self):
        for endpoint in (
            "http://localhost",
            "https://person@localhost",
            "https://localhost/path",
            "https://localhost?extra",
        ):
            self.cfg["endpoint"] = endpoint
            with self.assertRaises(p.PilotError):
                self.plan()

    def test_tenant_boundary(self):
        self.cfg["hunts"] = {
            f"M365-0{i}": {"index": "audit", "organization.id": [str(i)]} for i in [1, 2]
        }
        with self.assertRaises(p.PilotError):
            self.plan()

    def test_single_sid_baseline(self):
        self.cfg["hunts"] = {"AD-02": self.target}
        with self.assertRaises(p.PilotError):
            self.plan()
        self.target["baseline"] = {"sid": "S-1-5-21-21-22-23-1234", "approved_ipv4": ["192.0.2.34"]}
        query = self.plan()[0]["hunts"]["AD-02"]["query"]
        self.assertIn("192.0.2.34", query)
        self.assertNotIn("192.0.2.10", query)
        self.target["baseline"]["approved_ipv4"] = ["192.0.2.10"]
        with self.assertRaises(p.PilotError):
            self.plan()

    def test_write_privilege_rejected(self):
        client = object.__new__(p.Reader)
        client.post = Mock(
            return_value={
                "index": {"win": {"read": True, "view_index_metadata": True, "write": True}}
            }
        )
        with self.assertRaises(p.PilotError):
            client.check("win", {"host.id"})
        self.assertEqual(client.post.call_count, 1)

    def test_incomplete_or_truncated(self):
        for reply in [
            {"is_partial": True},
            {"is_running": True},
            {"timed_out": True},
            {"shard_failures": [1]},
            {"hits": {"total": {"value": 1000, "relation": "eq"}, "events": [{}] * 1000}},
            {"hits": {"total": {"value": 1, "relation": "gte"}, "events": [{}]}},
        ]:
            with self.assertRaises((ValueError, p.PilotError)):
                self.evaluate(reply)

    def evaluate(self, reply):
        return p.evaluate(
            "WIN-01",
            {"scope": "host.id"},
            self.target,
            self.now - timedelta(hours=1),
            self.now,
            {"is_partial": False, "is_running": False, **reply},
        )

    def test_out_of_scope_source(self):
        for host, delta in [("w2", -10), ("w1", 0), ("w1", -3601)]:
            vals = {
                "host.id": [host],
                "@timestamp": [(self.now + timedelta(seconds=delta)).isoformat()],
            }
            with self.assertRaises(p.PilotError):
                self.evaluate(
                    {
                        "hits": {
                            "total": {"value": 1, "relation": "eq"},
                            "events": [{"fields": vals}],
                        }
                    }
                )

    def test_zero_response(self):
        self.assertEqual(
            self.evaluate({"hits": {"total": {"value": 0, "relation": "eq"}}}), (0, [])
        )

    def test_missing_field_is_inconclusive(self):
        c = Mock()
        c.post.return_value = {
            "timed_out": False,
            "_shards": {"failed": 0},
            "aggregations": {"presence": {"buckets": {"foo": {"doc_count": 0}}}},
        }
        with self.assertRaises(p.PilotError):
            p.coverage(
                c,
                self.target,
                {"fields": ["foo"], "scope": "host.id"},
                self.now - timedelta(hours=1),
                self.now,
            )

    def test_no_install_without_both_receipts(self):
        _, token = self.plan()
        with patch.object(timer, "system") as system, self.assertRaises(FileNotFoundError):
            timer.install(self.site, token)
        system.assert_not_called()

    def test_timer_refuses_inconclusive_run(self):
        _, token = self.plan()
        p.write(self.site / "preflight.json", {"complete": False})
        with patch.object(timer, "system") as system, self.assertRaises(p.PilotError):
            timer.install(self.site, token)
        system.assert_not_called()
