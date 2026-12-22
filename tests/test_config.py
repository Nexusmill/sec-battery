import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import sec_battery.config as config_module
from sec_battery.config import DEFAULT_CONFIG, load_config


class TestLoadConfig(unittest.TestCase):
    def test_missing_bundled_file_falls_back_to_embedded(self):
        original = config_module._bundled_default_path
        config_module._bundled_default_path = lambda: Path("definitely/missing/default.json")
        try:
            self.assertEqual(load_config(), DEFAULT_CONFIG)
        finally:
            config_module._bundled_default_path = original

    def test_corrupt_bundled_file_raises_instead_of_silent_fallback(self):
        original = config_module._bundled_default_path
        with TemporaryDirectory() as td:
            bad = Path(td) / "default.json"
            bad.write_text("{not json", encoding="utf-8")
            config_module._bundled_default_path = lambda: bad
            try:
                with self.assertRaises(json.JSONDecodeError):
                    load_config()
            finally:
                config_module._bundled_default_path = original


if __name__ == "__main__":
    unittest.main()
