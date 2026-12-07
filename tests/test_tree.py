"""The tree is the export's: every file MANIFEST.sha256 lists is here as it shipped, git tracks no other, the scrub gate
finds nothing in them, every link in the README opens a file here, and attack-layer.json says what the .yml files say.

Only the files the repository ships are checked: report.html, alerts.jsonl, a logs/ folder and the other files the
README's steps make here are yours, and .gitignore keeps them out of git."""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import page  # noqa: E402

_spec = importlib.util.spec_from_file_location("open_gate", ROOT / "tests" / "gate.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)


NOT_A_CHECKOUT = "not a git checkout, so extra files aren't looked for; the shipped files are still checked"


def shipped():
    """{path: sha256} of every file the export shipped, from MANIFEST.sha256 (which doesn't list itself)."""
    listed = {}
    for line in (ROOT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        digest, path = line.split("  ", 1)
        listed[path] = digest
    return listed


def tracked():
    """The files git tracks here, or None when this isn't a git checkout (no .git: a zip download). A .git file, as in
    a worktree, is a checkout too. In a checkout whose git doesn't answer, the test fails with git's own words."""
    if not (ROOT / ".git").exists():
        return None
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        done = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z"], cwd=ROOT, env=env,
                              capture_output=True, check=False)
    except OSError as e:
        raise AssertionError(f"this is a git checkout, but git didn't run: {e}") from None
    if done.returncode:
        raise AssertionError("this is a git checkout, but `git ls-files` failed: "
                             + done.stderr.decode("utf-8", "replace").strip())
    return sorted(p for p in done.stdout.decode("utf-8").split("\0") if p)


class Tree(unittest.TestCase):
    def _checkout(self):
        files = tracked()
        if files is None:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail("in GitHub's checks the tree is a git checkout, so nothing may be skipped: " + NOT_A_CHECKOUT)
            self.skipTest(NOT_A_CHECKOUT)
        return files

    def test_every_file_is_the_exports(self):
        for path, digest in sorted(shipped().items()):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), "removed by hand: changes come from the library's next export")
                self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest,
                                 "edited by hand: changes come from the library's next export")

    def test_git_tracks_only_the_exports_files(self):
        self.assertEqual(self._checkout(), sorted([*shipped(), "MANIFEST.sha256"]), "a file was added or removed by hand")

    def test_the_scrub_gate_finds_nothing(self):
        files = tracked()            # never less than the checkout: what git tracks, and what the export shipped
        paths = sorted({*shipped(), "MANIFEST.sha256", *(files or [])})
        self.assertEqual(gate.tree_problems(ROOT, paths=paths), [])

    def test_every_link_in_the_readme_opens_a_file_here(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)\s]+)\)", readme) + re.findall(r'(?:src|srcset)="([^"\s]+)"', readme)
        here = [link for link in links if not re.match(r"[a-z]+:|#", link)]
        self.assertTrue(any(link.startswith("detections/") for link in here), "the catalogue links no rule")
        self.assertLessEqual({"docs/banner-light.svg", "docs/banner-dark.svg", "docs/report-light.png",
                              "docs/report-dark.png"}, set(here), "the pictures are linked")
        for link in here:
            with self.subTest(link=link):
                self.assertTrue((ROOT / link).is_file(), "the README links a file the tree doesn't have")
        rules = sorted(p.stem for p in (ROOT / "detections").glob("*.py"))
        for suffix, times in ((".py", 2), (".yml", 1)):                       # a .py by its name and by "rule"
            listed = sorted(link[len("detections/"):-len(suffix)] for link in here
                            if link.startswith("detections/") and link.endswith(suffix))
            self.assertEqual(listed, sorted(rules * times), f"each rule's {suffix} is in the catalogue {times} times")

    def test_the_banner_shows_how_many_rules_there_are(self):
        rules = len(list((ROOT / "detections").glob("*.py")))
        for scheme in ("light", "dark"):
            with self.subTest(scheme=scheme):
                drawn = re.findall(r'<use href="#d([0-9])"', (ROOT / "docs" / f"banner-{scheme}.svg").read_text(encoding="utf-8"))
                self.assertEqual("".join(drawn), str(rules))

    def test_the_attack_layer_names_each_technique_the_yml_files_name_and_the_rules_that_name_it(self):
        layer = json.loads((ROOT / "attack-layer.json").read_text(encoding="utf-8"))
        named = {}
        for path in sorted((ROOT / "detections").glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            listed = re.search(r"^techniques: \[(.*)\]$", text, re.M)
            self.assertIsNotNone(listed, f"{path.name} lists no techniques")
            for technique in filter(None, listed.group(1).split(", ")):
                named.setdefault(technique, []).append(f"{page.yml_value(text, 'name')} ({path.stem})")
        self.assertEqual({t["techniqueID"]: (t["score"], t["comment"]) for t in layer["techniques"]},
                         {t: (len(rules), "; ".join(rules)) for t, rules in named.items()})
        self.assertEqual([t["techniqueID"] for t in layer["techniques"]], sorted(named))
        self.assertEqual((layer["domain"], layer["versions"]["layer"]), ("enterprise-attack", "4.5"))
        said = re.search(r"MITRE ATT&CK v(\d+) ids", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertEqual(layer["versions"]["attack"], said.group(1), "the layer's ATT&CK version is the README's")


if __name__ == "__main__":
    unittest.main()
