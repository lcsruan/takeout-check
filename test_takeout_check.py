import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

import takeout_check as tc

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
JPG = b"\xff\xd8\xff\xe0fixture"
META = b'{"photoTakenTime":{"timestamp":"1609459200"},"geoData":{"latitude":0,"longitude":120}}'


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "Photos from 2000"
        self.folder.mkdir()

    def audit(self, files, zipped=False):
        if zipped:
            path = self.root / "part.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                for name, data in files.items():
                    z.writestr("Google Photos/" + name, data)
        else:
            path = self.folder
            for name, data in files.items():
                (path / name).write_bytes(data)
        return tc.scan(path)

    def cli(self, *args):
        return subprocess.run([sys.executable, tc.__file__, *args], capture_output=True, text=True)

    def test_clean(self):
        for zipped in (True, False):
            r = self.audit({"雪.png": PNG, "雪.png.supplemental-metadata.json": META,
                            "metadata.json": b'{"title":"Trip","albumData":{}}'}, zipped)
            self.assertEqual(r["findings"], [])
            self.assertEqual(r["years"], {"2021": 1})
            self.assertEqual(r["summary"]["bytes"], len(PNG))
            self.assertEqual(r["summary"]["high"], 0)

    def test_seeded(self):
        for zipped in (True, False):
            r = self.audit({"a.jpg": JPG, "b.jpg": JPG, "b.jpg.json": META, "c.mp4": b"",
                            "bad.png": b"wrong", "lost.heic.json": META}, zipped)
            self.assertEqual(r["rule_counts"], dict(EMPTY=1, HEADER=1, DUPLICATE=1,
                                                    NO_MEDIA=1, NO_SIDECAR=3))
            self.assertEqual(r["summary"]["duplicate_bytes"], len(JPG))
            self.assertEqual(r["summary"]["videos"], 1)

    def test_metadata(self):
        r = self.audit({"a.jpg": JPG, "a.jpg.json": b"{", "b.png": PNG,
                        "b.png.json": b'{"geoDataExif":{"latitude":95,"longitude":1}}'})
        self.assertEqual(r["rule_counts"], dict(JSON=1, TIME=1, GEO=1))

    def test_ambiguous(self):
        r = self.audit({"a.jpg": JPG, "a.jpg.json": b'{"title":"b.jpg"}'})
        self.assertEqual(r["rule_counts"]["UNCERTAIN"], 1)
        self.assertEqual(r["summary"]["paired"], 0)

    def test_names(self):
        r = self.audit({"a(1).jpg": JPG, "a.jpg(1).json": META,
                        "long.png": PNG, "long.png.supple.json": META,
                        "very-long.jpg": JPG+b"x", "very-l.json": b'{"title":"very-long.jpg"}'})
        self.assertEqual(r["summary"]["paired"], 3)

    def test_skip(self):
        self.assertEqual(self.audit({"a.jpg.json": b" "*(tc.MAX_JSON+1)})["rule_counts"]["SKIP"], 1)

    def test_crc(self):
        path = self.root / "test.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("x.jpg", JPG)
        path.write_bytes(path.read_bytes().replace(JPG, JPG[:-1]+b"X"))
        self.assertEqual(tc.scan(path)["rule_counts"]["READ"], 1)

    def test_sample_collision(self):
        data = b"\xff\xd8\xff" + bytes(tc.LARGE)
        different = data[:100000]+b"X"+data[100001:]
        r = self.audit({"a.jpg": data, "b.jpg": different, "c.jpg": data})
        self.assertEqual(r["summary"]["duplicates"], 1)

    def test_headers(self):
        for kind, value in [("jpg", JPG), ("png", PNG), ("mp4", b"1234ftypisom"),
                            ("heic", b"1234ftypheic")]:
            self.assertTrue(tc.header_ok(value, kind))
            self.assertFalse(tc.header_ok(b"bad", kind))

    def test_output(self):
        self.audit({"a.png": PNG})
        out = self.root / "out.json"
        run = self.cli(self.folder, "--json", "-o", out)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(json.loads(run.stdout), json.loads(out.read_text()))
        recovery = json.loads(run.stdout)["recovery"]
        self.assertEqual(len(recovery), 3)
        self.assertIn("Open one file", recovery[1])
        self.assertTrue(all(step.isascii() for step in recovery))
        self.assertTrue(all(label.isascii() for _, label in tc.RULES.values()))
        output = self.cli(self.folder).stdout
        self.assertIn("Missing sidecars 1", output)
        self.assertIn("No matching metadata sidecar", output)
        self.assertIn("Recovery checklist", output)
        self.assertTrue(output.isascii())
        refused = self.cli(self.folder, "-o", self.folder/"a.png")
        self.assertEqual(refused.returncode, 2)
        self.assertIn("report already exists", refused.stderr)
        self.assertEqual((self.folder/"a.png").read_bytes(), PNG)
        self.assertEqual(list(self.folder.iterdir()), [self.folder/"a.png"])

    def test_bad_input(self):
        bad = self.root / "bad.zip"
        bad.write_bytes(b"bad")
        for path in (bad, self.root/"absent"):
            run = self.cli(path)
            self.assertEqual(run.returncode, 2)
            self.assertNotIn("Traceback", run.stderr)
            self.assertIn("Cannot open this ZIP" if path == bad else "Input path does not exist", run.stderr)


if __name__ == "__main__":
    unittest.main()
