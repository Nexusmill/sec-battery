import unittest

from sec_battery.cli import main


class TestCli(unittest.TestCase):
    def test_run_parser_has_no_api_key_flag(self):
        # Credentials come from the SEC_BATTERY_API_KEY environment variable,
        # never from argv (visible in process listings and shell history).
        with self.assertRaises(SystemExit) as cm:
            main(["run", "--model", "m", "--items", "x.json", "--out", "y.json",
                  "--api-key", "secret"])
        self.assertEqual(cm.exception.code, 2)


    def test_compare_accepts_legacy_missing_config_hash_flag(self):
        # gate finding: the opt-in the INVALID message names must exist on the
        # compare subparser (argparse would exit 2 otherwise).
        import json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "parent.json"
            c = Path(d) / "cand.json"
            o = Path(d) / "verdict.json"
            base = {"run_id": "p", "model": "p", "artifact_hash": "sha256:p", "harness_version": "0.1.0",
                    "pool": {"path": "pools/smoke/items.json", "hash": "sha256:pool", "tier": "dev"},
                    "k": 1, "results": []}
            p.write_text(json.dumps(base), encoding="utf-8")
            c.write_text(json.dumps({**base, "run_id": "c", "model": "c", "artifact_hash": "sha256:c"}),
                         encoding="utf-8")
            rc = main(["compare", "--parent", str(p), "--candidate", str(c), "--out", str(o),
                       "--allow-legacy-missing-config-hash"])
            self.assertEqual(rc, 0)
            self.assertTrue(o.exists())
            self.assertTrue(json.loads(o.read_text(encoding="utf-8"))["legacy_missing_config_hash"])


if __name__ == "__main__":
    unittest.main()
