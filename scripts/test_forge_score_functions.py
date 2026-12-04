"""Batch scorer tests: map selection and function slicing, no torch imported."""
import json
import tempfile
import unittest
from pathlib import Path

from forge_score_functions import load_map, read_code, select


class ScoreFunctionsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        (self.root / "a.c").write_text(
            "int first(void) {\n  return 1;\n}\n\nint second(void) {\n  return 2;\n}\n",
            encoding="utf8",
        )
        self.functions = [
            {
                "id": "a.c:first:1",
                "name": "first",
                "file": "a.c",
                "startLine": 1,
                "endLine": 3,
                "sinks": [],
            },
            {
                "id": "a.c:second:5",
                "name": "second",
                "file": "a.c",
                "startLine": 5,
                "endLine": 7,
                "sinks": [{"sink": "strcpy", "line": 6, "args": "b, s", "why": "no limit"}],
            },
        ]
        self.map = self.root / "project-map.json"
        self.map.write_text(
            json.dumps({"schema": "vulnforge.project-map/1", "functions": self.functions}),
            encoding="utf8",
        )

    def tearDown(self):
        self.dir.cleanup()

    def test_reads_a_project_map(self):
        self.assertEqual(len(load_map(self.map)), 2)

    def test_rejects_a_file_that_is_not_a_map(self):
        other = self.root / "other.json"
        other.write_text(json.dumps({"schema": "nope", "functions": []}), encoding="utf8")
        with self.assertRaises(ValueError):
            load_map(other)

    def test_riskiest_functions_come_first_so_limit_is_useful(self):
        chosen = select(self.functions, 1, "")
        self.assertEqual([f["id"] for f in chosen], ["a.c:second:5"])

    def test_only_selects_by_id_or_name(self):
        self.assertEqual([f["name"] for f in select(self.functions, 10, "first")], ["first"])
        with self.assertRaises(ValueError):
            select(self.functions, 10, "missing")

    def test_slices_the_line_range_the_map_gave(self):
        code = read_code(self.root, self.functions[1])
        self.assertEqual(code, "int second(void) {\n  return 2;\n}")

    def test_refuses_a_map_entry_outside_the_project(self):
        escape = dict(self.functions[0], file="../secret.c")
        with self.assertRaises(ValueError):
            read_code(self.root, escape)


if __name__ == "__main__":
    unittest.main()
