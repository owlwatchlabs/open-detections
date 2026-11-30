"""The tree is the export's: every file matches MANIFEST.sha256, the scrub gate finds nothing, and every link in
the README opens a file here."""
import hashlib
import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("open_gate", ROOT / "tests" / "gate.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)


def files():
    return sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
                  if p.is_file() and ".git" not in p.relative_to(ROOT).parts and "__pycache__" not in p.parts)


class Tree(unittest.TestCase):
    def test_every_file_is_the_exports(self):
        listed = {}
        for line in (ROOT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, path = line.split("  ", 1)
            listed[path] = digest
        on_disk = [p for p in files() if p != "MANIFEST.sha256"]
        self.assertEqual(sorted(listed), on_disk, "a file was added or removed by hand")
        for path in on_disk:
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), listed[path],
                                 "edited by hand: changes come from the library's next export")

    def test_the_scrub_gate_finds_nothing(self):
        problems = [p for p in gate.tree_problems(ROOT) if "__pycache__" not in p[0]]
        self.assertEqual(problems, [])

    def test_every_link_in_the_readme_opens_a_file_here(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)\s]+)\)", readme) + re.findall(r'(?:src|srcset)="([^"\s]+)"', readme)
        here = [link for link in links if not re.match(r"[a-z]+:|#", link)]
        self.assertTrue(any(link.startswith("detections/") for link in here), "the catalogue links no rule")
        self.assertLessEqual({"docs/report-light.png", "docs/report-dark.png"}, set(here), "the pictures are linked")
        for link in here:
            with self.subTest(link=link):
                self.assertTrue((ROOT / link).is_file(), "the README links a file the tree doesn't have")
        rules = sorted(p.stem for p in (ROOT / "detections").glob("*.py"))
        for suffix in (".py", ".yml"):
            listed = sorted(link[len("detections/"):-len(suffix)] for link in here
                            if link.startswith("detections/") and link.endswith(suffix))
            self.assertEqual(listed, rules, f"each rule's {suffix} is in the catalogue once")


if __name__ == "__main__":
    unittest.main()
