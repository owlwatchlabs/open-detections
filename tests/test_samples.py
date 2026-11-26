"""Every rule gives each of its samples the expected result, and has at least one alerting and one quiet sample."""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run  # noqa: E402


class Samples(unittest.TestCase):
    rules = {rule.ID: rule for rule in run.load_rules(ROOT / "detections")}

    def test_each_rule_has_its_description_and_samples(self):
        for detection in self.rules:
            with self.subTest(detection=detection):
                described = (ROOT / "detections" / f"{detection}.yml").read_text(encoding="utf-8")
                self.assertIn(f"id: {detection}\n", described)
                self.assertTrue((ROOT / "samples" / f"{detection}.json").is_file())

    def test_every_sample_gives_its_expected_result(self):
        for path in sorted((ROOT / "samples").glob("*.json")):
            rule = self.rules[path.stem]
            samples = json.loads(path.read_text(encoding="utf-8"))
            kinds = {sample["expect"]["alert"] for sample in samples}
            self.assertEqual(kinds, {True, False}, f"{path.stem} needs an alerting and a quiet sample")
            for number, sample in enumerate(samples):
                with self.subTest(detection=path.stem, sample=number):
                    alert = run.judge(rule, sample["record"])
                    expect = sample["expect"]
                    self.assertEqual(alert is not None, expect["alert"])
                    if alert:
                        self.assertEqual(alert["severity"], expect["severity"])
                        self.assertEqual(alert["title"], expect["title"])


if __name__ == "__main__":
    unittest.main()
