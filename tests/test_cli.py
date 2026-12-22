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


if __name__ == "__main__":
    unittest.main()
