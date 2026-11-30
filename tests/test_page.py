"""run.py --html: the page holds every alert run.py prints (repeats on one card), event values only as escaped data, and
loads nothing."""
import ast
import base64
import contextlib
import datetime
import hashlib
import io
import json
import pathlib
import re
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import page  # noqa: E402
import run  # noqa: E402

RULES = run.load_rules(ROOT / "detections")
HOSTILE = "</script><script>alert(1)</script><img src=x onerror=alert(2)> & <!--  "
WHEN = datetime.datetime(2026, 11, 28, 14, 2, tzinfo=datetime.timezone.utc)


def unfold(cards):
    """Every alert on the cards, as run.py printed it."""
    return [{**card["alert"], **each} for card in cards for each in card["each"]]


def data_of(html):
    """The page's data, read back as the page's own script reads it."""
    blocks = re.findall(r'<script type="application/json" id="data">(.*?)</script>', html, re.S)
    assert len(blocks) == 1
    return json.loads(blocks[0])


class Page(unittest.TestCase):
    def render_samples(self):
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / "report.html"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = run.main(["--html", str(target), str(ROOT / "samples")])
            return code, out.getvalue().splitlines(), target.read_text(encoding="utf-8")

    def test_it_holds_every_line_run_py_prints_and_still_prints_them(self):
        code, printed, html = self.render_samples()
        self.assertEqual(code, 0)
        expected = [line for path in sorted((ROOT / "tests" / "expected").glob("*.jsonl"))
                    for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(sorted(printed), sorted(expected))
        data = data_of(html)
        same = lambda alerts: sorted(json.dumps(a, sort_keys=True) for a in alerts)  # noqa: E731
        self.assertEqual(same(unfold(data["cards"])), same(json.loads(line) for line in printed))
        self.assertLess(len(data["cards"]), len(printed))           # the samples repeat some alerts
        self.assertEqual((data["rules"], data["samples"]), (len(RULES), True))
        self.assertEqual(data["source"], f"{page.shown(str(ROOT / 'samples'))} "
                                         f"({len(list((ROOT / 'samples').glob('*.json')))} files)")
        self.assertEqual(set(data["rules_meta"]), {rule.ID for rule in RULES})
        self.assertTrue(all(meta["name"] and meta["check"] for meta in data["rules_meta"].values()))

    def test_an_event_value_is_only_ever_data(self):
        alert = {key: HOSTILE for key in run.KEYS}
        alert["severity"] = "high"
        html = page.render({"version": "v0", "made": "2026-11-28T14:02:00Z", "rules": 1, "only": [], "source": HOSTILE,
                            "samples": False, "events": 1, "cards": page.cards([alert]), "rules_meta": {}})
        self.assertEqual(html.count("<script"), 2)                  # the data and the page's own script, nothing else
        self.assertEqual(html.count("</script>"), 2)
        for raw in ("<img", "<!--", "alert(1)</script>", " & <"):
            self.assertNotIn(raw, html)
        data = data_of(html)
        self.assertEqual(unfold(data["cards"]), [alert])            # read back whole
        self.assertEqual(data["source"], HOSTILE)
        script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
        self.assertNotIn("innerHTML", script)                       # put on the page only as text
        self.assertNotIn("insertAdjacentHTML", script)
        self.assertNotIn("document.write", script)

    def test_alerts_the_same_but_for_time_and_event_id_share_a_card_latest_first(self):
        base = {"detection": "d", "severity": "high", "title": "t", "who": "w", "call": "s:A", "resource": "r"}
        alerts = [{**base, "time": "2026-01-01T00:00:01Z", "eventID": "1"},
                  {**base, "time": "2026-01-01T00:00:03Z", "eventID": "3"},
                  {**base, "time": "2026-01-01T00:00:02Z", "eventID": "2"},
                  {**base, "call": "s:B", "time": "2026-01-01T00:00:00Z", "eventID": "4"},   # another call: its own card
                  {**base, "error": "AccessDenied", "time": "2026-01-01T00:00:05Z", "eventID": "5"},
                  {**base, "time": "2026-01-01T00:00:03Z"}]                                # no eventID: still listed
        cards = page.cards(alerts)
        self.assertEqual([[e.get("eventID") for e in c["each"]] for c in cards], [["5"], ["3", None, "2", "1"], ["4"]])
        self.assertEqual(cards[1]["alert"], base)
        self.assertEqual(sorted(map(json.dumps, unfold(cards))), sorted(map(json.dumps, alerts)))
        self.assertEqual(page.cards(alerts), page.cards(list(reversed(alerts))))  # the same page whatever the order read

    def test_one_severity_hides_the_chips(self):
        script = re.search(r"<script>(.*?)</script>", page.TEMPLATE, re.S).group(1)
        self.assertIn('if ($("chips").children.length < 2) $("chips").hidden = true;', script)

    def test_it_loads_nothing_and_allows_only_its_own_style_and_script(self):
        html = page.render({"version": "v0", "made": "2026-11-28T14:02:00Z", "rules": 0, "only": [], "source": "-",
                            "samples": False, "events": 0, "cards": [], "rules_meta": {}})
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
        self.assertTrue(csp.startswith("default-src 'none';"))
        self.assertNotIn("unsafe", csp)
        for tag in ("style", "script"):
            body = re.search(rf"<{tag}>(.*?)</{tag}>", html, re.S).group(1)
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"{tag}-src 'sha256-{digest}'", csp)
        self.assertIsNone(re.search(r"(src|href)\s*=|https?://|url\(|@import", html))

    def test_where_the_events_came_from(self):
        folder = str(ROOT / "samples")
        count = len(run.files(folder))
        self.assertEqual(page.source_said(["-"], {}), "standard input")
        self.assertEqual(page.source_said(["x.jsonl"], {"x.jsonl": 1}), "x.jsonl")
        self.assertEqual(page.source_said([folder], {folder: count}, here=ROOT), f"samples ({count} files)")
        self.assertEqual(page.source_said([folder + "/"], {folder + "/": count}, here=ROOT), f"samples/ ({count} files)")
        self.assertEqual(page.source_said([folder], {folder: count}, here=ROOT / "detections"), f"{folder} ({count} files)")
        self.assertEqual(page.source_said(["samples/"], {"samples/": count}), f"samples/ ({count} files)")   # relative: as given
        self.assertEqual(page.source_said(["a", "b", "-"], {"a": 1, "b": 1200}), "3 sources (1,201 files)")
        self.assertTrue(page.only_samples([folder, str(ROOT / "samples" / "access_key_created.json")]))
        self.assertFalse(page.only_samples([folder, "-"]))
        self.assertFalse(page.only_samples([str(ROOT / "run.py")]))

    def test_each_rules_name_and_check_read_from_its_yml(self):
        for rule in RULES:
            with self.subTest(detection=rule.ID):
                header = (ROOT / "detections" / f"{rule.ID}.py").read_text(encoding="utf-8")
                name = page.yml_value((ROOT / "detections" / f"{rule.ID}.yml").read_text(encoding="utf-8"), "name")
                self.assertIn(f'"""{name}.\n', header)                # the name the rule's own header gives
        self.assertEqual(page.yml_value("check: 'Say \"no\": then ask.'\n", "check"), 'Say "no": then ask.')
        self.assertEqual(page.yml_value('check: "It\'s \\"x\\": y."\n', "check"), 'It\'s "x": y.')
        self.assertEqual(page.yml_value("check: Plain words.\n", "check"), "Plain words.")


class PageWritesOnlyItsPage(unittest.TestCase):
    tree = ast.parse((ROOT / "page.py").read_text(encoding="utf-8"))

    def test_it_imports_only_the_standard_library(self):
        imported = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
        self.assertEqual(imported, {"base64", "datetime", "hashlib", "json", "os", "pathlib", "re"})

    def test_it_writes_one_file_and_nothing_else(self):
        calls = [getattr(n.func, "attr", None) or getattr(n.func, "id", None)
                 for n in ast.walk(self.tree) if isinstance(n, ast.Call)]
        self.assertEqual((calls.count("open"), calls.count("fdopen"), calls.count("write")), (1, 1, 1))
        for name in ("write_text", "write_bytes", "mkdir", "unlink", "remove", "rename", "replace_file", "rmdir", "touch",
                     "system", "popen", "urlopen", "socket"):
            self.assertNotIn(name, calls)

    def test_the_page_is_readable_by_its_owner_alone(self):
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / "report.html"
            target.write_text("old", encoding="utf-8")
            target.chmod(0o644)
            with contextlib.redirect_stdout(io.StringIO()):
                run.main(["--html", str(target), str(ROOT / "samples" / "access_key_created.json")])
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertTrue(target.read_text(encoding="utf-8").startswith("<!doctype html>"))

    def test_it_still_writes_where_os_has_no_fchmod(self):           # Windows before Python 3.13
        saved = page.os.fchmod
        del page.os.fchmod
        try:
            with tempfile.TemporaryDirectory() as folder:
                target = pathlib.Path(folder) / "report.html"
                with contextlib.redirect_stdout(io.StringIO()):
                    run.main(["--html", str(target), str(ROOT / "samples" / "access_key_created.json")])
                self.assertTrue(target.read_text(encoding="utf-8").startswith("<!doctype html>"))
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)           # os.open's mode, on a new file
        finally:
            page.os.fchmod = saved


if __name__ == "__main__":
    unittest.main()
