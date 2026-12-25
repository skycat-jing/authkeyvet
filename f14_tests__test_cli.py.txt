import base64
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from authkeyvet.cli import main


def _s(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def ed25519_blob() -> str:
    return base64.b64encode(_s(b"ssh-ed25519") + _s(b"\x01" * 32)).decode()


EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
KEYS = os.path.join(EXAMPLES, "authorized_keys")
CLEAN = os.path.join(EXAMPLES, "clean_authorized_keys")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="authorized_keys"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_example_exits_one(self):
        code, out, _ = self.run_cli([KEYS])
        self.assertEqual(code, 1)
        self.assertIn("rsa-too-small", out)

    def test_clean_example_exits_zero(self):
        code, out, _ = self.run_cli([CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([KEYS, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        path = self.write(f"ssh-ed25519 {ed25519_blob()} a\n")
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out, _ = self.run_cli([KEYS, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "from-wildcard" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/authorized_keys"])
        self.assertEqual(code, 2)

    def test_broken_key_line_exits_two(self):
        path = self.write("ssh-ed25519 not-base64!!\n")
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)

    def test_directory_scan_finds_authorized_keys(self):
        path = self.write(f"ssh-ed25519 {ed25519_blob()} a\n", "authorized_keys")
        code, out, _ = self.run_cli([os.path.dirname(path), "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("unrestricted-key", out)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("from-wildcard", out)


if __name__ == "__main__":
    unittest.main()
