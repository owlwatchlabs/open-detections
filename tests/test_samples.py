"""Every rule's sample file prints exactly its expected lines; each has an alerting and a quiet event; run.py reads
only what it's given, writes only to standard output, and says a refused call as Owlwatch says it."""
import ast
import contextlib
import io
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run  # noqa: E402
from record import Record  # noqa: E402

RULES = run.load_rules(ROOT / "detections")


class Samples(unittest.TestCase):
    def test_each_rule_has_its_description_sample_and_expected_lines(self):
        for rule in RULES:
            with self.subTest(detection=rule.ID):
                described = (ROOT / "detections" / f"{rule.ID}.yml").read_text(encoding="utf-8")
                self.assertIn(f"id: {rule.ID}\n", described)
                self.assertTrue((ROOT / "samples" / f"{rule.ID}.json").is_file())
                self.assertTrue((ROOT / "tests" / "expected" / f"{rule.ID}.jsonl").is_file())

    def test_every_sample_prints_its_expected_lines(self):
        for path in sorted((ROOT / "samples").glob("*.json")):
            with self.subTest(sample=path.name):
                results = list(run.alerts(RULES, run.read(str(path))))
                self.assertEqual([text for kind, text in results if kind == "failed"], [])
                expected = (ROOT / "tests" / "expected" / f"{path.stem}.jsonl").read_text(encoding="utf-8").splitlines()
                self.assertEqual([text for kind, text in results if kind == "alert"], expected)

    def test_each_sample_has_an_event_its_rule_alerts_on_and_one_it_doesnt(self):
        for rule in RULES:
            with self.subTest(detection=rule.ID):
                events = run.read(str(ROOT / "samples" / f"{rule.ID}.json"))
                decided = [run.judge(rule, event) is not None for event in events]
                self.assertIn(True, decided)
                self.assertIn(False, decided)

    def test_each_rules_alerts_name_what_the_call_acted_on_at_least_once(self):
        for rule in RULES:
            with self.subTest(detection=rule.ID):
                events = run.read(str(ROOT / "samples" / f"{rule.ID}.json"))
                said = [alert for alert in (run.judge(rule, event) for event in events) if alert]
                self.assertTrue(any("resource" in alert for alert in said))

    def test_the_command_line_prints_the_same(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = run.main(["--only", "access_key_created", str(ROOT / "samples" / "access_key_created.json")])
        self.assertEqual(code, 0)
        expected = [line for line in (ROOT / "tests" / "expected" / "access_key_created.jsonl").read_text(
            encoding="utf-8").splitlines() if line.startswith('{"detection": "access_key_created"')]
        self.assertEqual(out.getvalue().splitlines(), expected)

    def test_one_event_per_line_reads_the_same_as_the_log_file_a_line_at_a_time_or_pretty_printed(self):
        import gzip
        import json
        import tempfile
        records = json.loads((ROOT / "samples" / "access_key_created.json").read_text(encoding="utf-8"))["Records"]
        lines = "\n" + "".join(json.dumps(r) + "\n\n" for r in records)        # blank lines are skipped
        with tempfile.TemporaryDirectory() as folder:
            folder = pathlib.Path(folder)
            (folder / "a.jsonl").write_text(lines, encoding="utf-8")
            with gzip.open(folder / "b.jsonl.gz", "wt", encoding="utf-8") as packed:
                packed.write(lines)
            (folder / "c.jsonl").write_text(json.dumps({"Records": records}, indent=1), encoding="utf-8")
            for name in ("a.jsonl", "b.jsonl.gz", "c.jsonl"):
                with self.subTest(name=name):
                    self.assertEqual(list(run.read(str(folder / name))), records)
        pulled = []

        class Lines:                                         # counts the lines read: one event needs only its own
            def __init__(self, text):
                self.lines = iter(text.splitlines(keepends=True))

            def __iter__(self):
                return self

            def __next__(self):
                line = next(self.lines)
                pulled.append(line)
                return line
        events = run.read_lines(Lines(lines))
        self.assertEqual(next(events), records[0])
        self.assertEqual(len(pulled), 2)                     # the blank first line and the first event

    def test_the_readme_shows_what_try_it_prints(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        expected = [line for line in (ROOT / "tests" / "expected" / "access_key_created.jsonl").read_text(
            encoding="utf-8").splitlines() if line.startswith('{"detection": "access_key_created"')]
        self.assertTrue(expected)
        self.assertIn("\n".join("    " + line for line in expected), readme)


class RunReadsOnly(unittest.TestCase):
    tree = ast.parse((ROOT / "run.py").read_text(encoding="utf-8"))

    def test_it_imports_only_the_standard_library_and_record(self):
        imported = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
        self.assertEqual(imported, {"argparse", "fnmatch", "gzip", "importlib", "json", "os", "pathlib", "re", "sys",
                                    "record", "page"})                    # page.py: --html's page, standard library only

    def test_it_opens_files_only_to_read_text_and_writes_none(self):
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if name == "opener":
                self.assertEqual([a.value for a in node.args[1:2]], ["rt"])
            self.assertNotIn(name, {"write_text", "write_bytes", "mkdir", "unlink", "rename", "replace", "rmdir",
                                    "touch", "system", "popen", "urlopen", "socket"})


class AsOwlwatchSaysIt(unittest.TestCase):
    def outcome(self, **event):
        return run.outcome(Record(event))

    def test_the_outcome_of_a_call(self):
        self.assertEqual(self.outcome(eventName="CreateUser"), "SUCCESS")
        self.assertEqual(self.outcome(errorCode="AccessDenied"), "DENIED")
        self.assertEqual(self.outcome(errorCode="Client.UnauthorizedOperation"), "DENIED")
        self.assertEqual(self.outcome(errorCode="ValidationException"), "FAILED")
        self.assertEqual(self.outcome(eventName="ConsoleLogin", responseElements={"ConsoleLogin": "Failure"}), "FAILED")
        self.assertEqual(self.outcome(eventName="CredentialVerification", eventType="AwsServiceEvent",
                                      serviceEventDetails={"CredentialVerification": "Failure"}), "FAILED")
        self.assertEqual(self.outcome(eventName="CredentialVerification", eventType="AwsServiceEvent",
                                      serviceEventDetails={"CredentialVerification": "Success"}), "SUCCESS")

    def test_a_refused_call_is_one_level_lower_and_said_to_be_blocked(self):
        denied = Record(errorCode="AccessDenied")
        self.assertEqual(run.adjust_for_outcome("high", "Trail stopped", denied), ("medium", "BLOCKED attempt: Trail stopped"))
        self.assertEqual(run.adjust_for_outcome("low", "x", denied), ("low", "BLOCKED attempt: x"))
        self.assertEqual(run.adjust_for_outcome("high", "BLOCKED attempt: x", denied), ("medium", "BLOCKED attempt: x"))

    def test_a_call_that_failed_otherwise_is_low(self):
        failed = Record(errorCode="ValidationException")
        self.assertEqual(run.adjust_for_outcome("critical", "x", failed), ("low", "FAILED attempt: x"))

    def test_a_rule_that_rates_its_own_outcome_is_left_as_it_says(self):
        self.assertEqual(run.adjust_for_outcome("high", "x", Record(errorCode="AccessDenied"), True), ("high", "x"))


if __name__ == "__main__":
    unittest.main()
