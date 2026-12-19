"""P4 tests: golden vector drift check, Node JS engine parity, and static route security."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from gen_test_vectors import FUZZ_PARITY_PATH, GOLDEN_PATH, build_fuzz_parity_vectors, build_golden_vectors
from quant_guard.firewall.order_firewall import OrderFirewall
from quant_guard.firewall.proposal_store import ProposalStore
from quant_guard.gateway.http_server import GatewayContext, create_handler_class
from quant_guard.policy import load_policy
from test_quant_guard import _dispatch_handler


class JsParityTests(unittest.TestCase):
    def test_golden_vectors_match_python_engine_no_drift(self) -> None:
        self.assertTrue(GOLDEN_PATH.exists(), "Run scripts/gen_test_vectors.py first")
        committed = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
        fresh = build_golden_vectors()
        self.assertGreaterEqual(len(fresh), 60)
        self.assertEqual(
            committed["vectors"],
            fresh,
            "Committed tests/vectors/firewall_vectors.json drifted! Re-run scripts/gen_test_vectors.py",
        )

    def test_fuzz_parity_vectors_match_committed(self) -> None:
        self.assertTrue(FUZZ_PARITY_PATH.exists(), "Run scripts/gen_test_vectors.py first")
        committed = json.loads(FUZZ_PARITY_PATH.read_text(encoding="utf-8"))
        fresh = build_fuzz_parity_vectors(500)
        self.assertEqual(len(fresh), 500)
        self.assertEqual(
            committed["vectors"],
            fresh,
            "Committed tests/vectors/fuzz_parity_vectors.json drifted! Re-run scripts/gen_test_vectors.py",
        )

    def test_node_js_engine_parity_all_vectors(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node binary not found on PATH")
        proc = subprocess.run(
            [node, str(ROOT / "tests" / "js" / "run_vectors.mjs")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node parity failed:\n{proc.stdout}\n{proc.stderr}")

    def test_static_js_route_served_and_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qg_static_") as tmp:
            store = ProposalStore(Path(tmp) / "s.db", hmac_key="test-static-key")
            try:
                ctx = GatewayContext(firewall=OrderFirewall(load_policy(), store), read_only=True)
                h = create_handler_class(ctx)
                code, hdrs, body = _dispatch_handler(h, "GET", "/static/firewall_engine.js")
                self.assertEqual(code, 200)
                self.assertIn("application/javascript", hdrs.get("content-type", ""))
                self.assertIn(b"QuantGuardEngine", body)

                for bad_path in ("/static/../http_server.py", "/static/../../config/policy_default.yaml", "/static/unknown.js"):
                    bad_code, _, _ = _dispatch_handler(h, "GET", bad_path)
                    self.assertEqual(bad_code, 404, msg=f"Expected 404 for {bad_path}")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
