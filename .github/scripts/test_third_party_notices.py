import importlib.util
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("tpn", pathlib.Path(__file__).parent / "third-party-notices.py")
tpn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tpn)

MIT = "Permission is hereby granted, free of charge, to any person obtaining a copy"


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def module(self, name, files):
        d = self.root / name
        d.mkdir()
        for f, text in files.items():
            (d / f).write_text(text)
        return str(d)

    def test_texts_sorted_and_own_modules_skipped(self):
        mods = [
            {"Path": "example.com/b", "Version": "v1.0.0", "Dir": self.module("b", {"LICENSE": MIT, "NOTICE": "b notice"})},
            {"Path": "example.com/a", "Version": "v2.0.0", "Dir": self.module("a", {"COPYING": MIT})},
            {"Path": "github.com/seawise-io/seawise-client/tunnelwire", "Version": "v0.0.0", "Dir": "/nowhere"},
            {"Path": "example.com/main", "Main": True, "Dir": "/nowhere"},
            {"Path": "std", "Version": "go1.26.11", "Dir": self.module("go", {"LICENSE": MIT})},
        ]
        text, errors = tpn.render(mods)
        self.assertEqual(errors, [])
        self.assertLess(text.index("Go standard library go1.26.11 (MIT)"), text.index("example.com/a v2.0.0 (MIT)"))
        self.assertLess(text.index("example.com/a v2.0.0 (MIT)"), text.index("example.com/b v1.0.0 (MIT)"))
        self.assertIn("--- NOTICE ---\n\nb notice", text)
        self.assertNotIn("seawise-client", text)
        self.assertNotIn("example.com/main", text)

    def test_missing_licence_is_an_error(self):
        mods = [
            {"Path": "example.com/none", "Version": "v1.0.0", "Dir": self.module("none", {"README": "hi"})},
            {"Path": "example.com/gone", "Version": "v1.0.0", "Dir": ""},
        ]
        _, errors = tpn.render(mods)
        self.assertEqual(len(errors), 2)


if __name__ == "__main__":
    unittest.main()
