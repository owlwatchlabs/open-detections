"""run.py --allow: an allow file skips the alerts it names, counts them, and stops on any entry it can't be sure of."""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run  # noqa: E402

SAMPLE = str(ROOT / "samples" / "access_key_created.json")
NEVER = str(ROOT / "samples" / "root_account_used.json")


def lines(rule):
    """The alerts the rule itself raises on its own test events (its expected file also holds other rules')."""
    text = (ROOT / "tests" / "expected" / f"{rule}.jsonl").read_text(encoding="utf-8")
    found = [json.loads(line) for line in text.splitlines()]
    return [alert for alert in found if alert["detection"] == rule]


class Allow(unittest.TestCase):
    def run_py(self, entries, *sources, extra=()):
        with tempfile.TemporaryDirectory() as folder:
            allow = pathlib.Path(folder) / "allow.json"
            allow.write_text(json.dumps(entries if isinstance(entries, dict) else {"allow": entries}), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = run.main(["--allow", str(allow), *extra, *sources])
        return code, [json.loads(line) for line in out.getvalue().splitlines()], err.getvalue().splitlines()

    def refused(self, entries, said):
        with self.assertRaises(SystemExit) as stop:
            self.run_py(entries, SAMPLE)
        self.assertIn(said, str(stop.exception))

    def test_an_entry_skips_the_alerts_whose_values_it_names_and_counts_them(self):
        first = lines("access_key_created")[0]
        code, printed, err = self.run_py([{"detection": "access_key_created", "who": first["who"], "why": "test"}],
                                         SAMPLE, extra=("--only", "access_key_created"))
        expected = [a for a in lines("access_key_created") if a["who"] != first["who"]]
        self.assertEqual((code, printed), (0, expected))
        skipped = len(lines("access_key_created")) - len(expected)
        self.assertGreater(skipped, 0)
        self.assertTrue(err[-1].startswith(f"{skipped} alert{'' if skipped == 1 else 's'} allowed by allow.json: "
                                           f"access_key_created (who {first['who']}) {skipped}"), err[-1])

    def test_a_pattern_matches_with_star_and_question_mark_and_case_counts(self):
        first = lines("access_key_created")[0]
        account = first["account"]
        _, printed, _ = self.run_py([{"detection": "*", "account": account[:-2] + "?*", "why": "test"}], SAMPLE,
                                    extra=("--only", "access_key_created"))
        self.assertNotIn(account, [a.get("account") for a in printed])
        _, printed, err = self.run_py([{"detection": "*", "call": "IAM:*", "why": "test"}], SAMPLE,
                                      extra=("--only", "access_key_created"))
        self.assertEqual(printed, lines("access_key_created"))
        self.assertEqual(err[-1], "0 alerts allowed by allow.json")

    def test_a_value_the_alert_doesnt_have_matches_nothing(self):
        _, printed, _ = self.run_py([{"detection": "access_key_created", "resource": "*[A-Za-z0-9]*", "why": "test"}],
                                    SAMPLE, extra=("--only", "access_key_created"))
        self.assertEqual(printed, [a for a in lines("access_key_created") if "resource" not in a])

    def test_star_passes_over_the_rules_that_cant_be_allowed(self):
        _, printed, _ = self.run_py([{"detection": "*", "who": "arn:aws:*", "why": "test"}], NEVER,
                                    extra=("--only", "root_account_used"))
        self.assertEqual(printed, lines("root_account_used"))
        self.assertTrue(printed)

    def test_the_rules_that_cant_be_allowed_say_so_in_their_files(self):
        self.assertEqual(run.never_allowed(run.load_rules()), {"cloudtrail_disabled", "root_account_used"})

    def test_an_entry_it_cant_be_sure_of_stops_it_before_any_event_is_read(self):
        ok = {"detection": "access_key_created", "who": "x", "why": "test"}
        self.refused([{**ok, "user": "x"}], "unknown key 'user'")
        self.refused([{k: v for k, v in ok.items() if k != "why"}], "no why")
        self.refused([{**ok, "why": " "}], "non-empty string")
        self.refused([{"detection": "*", "why": "test"}], "names nothing to match")
        self.refused([{"detection": "access_key_created", "why": "test"}], "names nothing to match")
        self.refused([{"detection": "*", "who": "*", "why": "test"}], "names nothing to match")
        self.refused([{"detection": "access_key_created", "who": "*", "from": "?*", "why": "test"}], "names nothing to match")
        self.refused([{"detection": "*", "who": "**", "why": "test"}], "names nothing to match")
        self.refused([{**ok, "detection": "root_*"}], "detection is a rule's id or *")
        self.refused([{**ok, "detection": "access_key_create"}], "there's no rule 'access_key_create'")
        self.refused([{k: v for k, v in ok.items() if k != "detection"}], "detection is a rule's id or *")
        for rule in ("root_account_used", "cloudtrail_disabled"):
            self.refused([{**ok, "detection": rule}], f"{rule} can't be allowed")
        self.refused({"allow": ok}, '{"allow": [ ... ]}')
        self.refused({"allow": [], "extra": 1}, '{"allow": [ ... ]}')
        self.refused(["not an entry"], "an entry is an object")

    def test_an_entry_may_name_a_rule_only_leaves_out(self):
        code, printed, _ = self.run_py([{"detection": "ssm_command_sent", "who": "x", "why": "test"}], SAMPLE,
                                       extra=("--only", "access_key_created"))
        self.assertEqual((code, printed), (0, lines("access_key_created")))

    def test_the_page_says_how_many_it_left_out(self):
        first = lines("access_key_created")[0]
        with tempfile.TemporaryDirectory() as folder:
            report = pathlib.Path(folder) / "report.html"
            self.run_py([{"detection": "access_key_created", "who": first["who"], "why": "test"}], SAMPLE,
                        extra=("--only", "access_key_created", "--html", str(report)))
            text = report.read_text(encoding="utf-8")
        self.assertIn('"allowed": {"count": 1, "file": "allow.json"}', text)


if __name__ == "__main__":
    unittest.main()
