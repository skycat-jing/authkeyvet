import base64
import struct
import unittest

from authkeyvet.parser import KeyLineError, key_bits, parse_authorized_keys, parse_line
from authkeyvet.rules import analyse_text


def _s(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def ed25519_blob() -> str:
    return base64.b64encode(_s(b"ssh-ed25519") + _s(b"\x01" * 32)).decode()


def rsa_blob(bits: int) -> str:
    modulus = b"\x80" + b"\x00" * ((bits // 8) - 1)
    return base64.b64encode(_s(b"ssh-rsa") + _s(b"\x01\x00\x01") + _s(modulus)).decode()


class ParserTests(unittest.TestCase):
    def test_plain_ed25519(self):
        line = parse_line(f"ssh-ed25519 {ed25519_blob()} alice@host", 1)
        self.assertEqual(line.key_type, "ssh-ed25519")
        self.assertEqual(line.comment, "alice@host")
        self.assertEqual(line.bits, 256)
        self.assertFalse(line.has_options)

    def test_options_and_quoted_command(self):
        text = f'from="10.0.0.0/8",command="echo a, b" ssh-ed25519 {ed25519_blob()} ci@host'
        line = parse_line(text, 2)
        self.assertTrue(line.has_options)
        self.assertEqual(line.option_value("from"), "10.0.0.0/8")
        self.assertEqual(line.option_value("command"), "echo a, b")

    def test_option_without_value(self):
        line = parse_line(f"no-pty,no-port-forwarding ssh-ed25519 {ed25519_blob()}", 1)
        self.assertTrue(line.has_option("no-pty"))
        self.assertEqual(line.option_value("no-pty"), "")

    def test_comment_lines_are_skipped(self):
        text = f"# header\n\nssh-ed25519 {ed25519_blob()} a\n"
        keys = parse_authorized_keys(text)
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].line, 3)

    def test_invalid_base64(self):
        with self.assertRaises(KeyLineError):
            parse_line("ssh-ed25519 not-base64!! comment", 1)

    def test_missing_blob(self):
        with self.assertRaises(KeyLineError):
            parse_line("ssh-ed25519", 1)

    def test_unterminated_quote(self):
        with self.assertRaises(KeyLineError):
            parse_line(f'from="10.0.0.0/8 ssh-ed25519 {ed25519_blob()}', 1)

    def test_rsa_bits(self):
        self.assertEqual(key_bits("ssh-rsa", rsa_blob(1024)), 1024)
        self.assertEqual(key_bits("ssh-rsa", rsa_blob(2048)), 2048)

    def test_ecdsa_bits(self):
        self.assertEqual(key_bits("ecdsa-sha2-nistp256", ed25519_blob()), 256)
        self.assertEqual(key_bits("ecdsa-sha2-nistp384", ed25519_blob()), 384)


class RuleTests(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in analyse_text(text)]

    def test_small_rsa_is_high(self):
        rules = self.rules(f"ssh-rsa {rsa_blob(1024)} old\n")
        self.assertIn("rsa-too-small", rules)

    def test_2048_rsa_is_medium(self):
        rules = self.rules(f"ssh-rsa {rsa_blob(2048)} alice\n")
        self.assertIn("rsa-small", rules)
        self.assertNotIn("rsa-too-small", rules)

    def test_3072_rsa_is_fine(self):
        rules = self.rules(f"ssh-rsa {rsa_blob(3072)} alice\n")
        self.assertNotIn("rsa-small", rules)
        self.assertNotIn("rsa-too-small", rules)

    def test_dsa(self):
        self.assertIn("ssh-dss-key", self.rules(f"ssh-dss {ed25519_blob()} legacy\n"))

    def test_ssh_rsa_sha1(self):
        self.assertIn("ssh-rsa-sha1", self.rules(f"ssh-rsa {rsa_blob(3072)} alice\n"))

    def test_from_wildcard(self):
        text = f'from="*" ssh-ed25519 {ed25519_blob()} bob\n'
        rules = self.rules(text)
        self.assertIn("from-wildcard", rules)
        self.assertNotIn("from-any", rules)

    def test_from_any_when_missing(self):
        self.assertIn("from-any", self.rules(f"ssh-ed25519 {ed25519_blob()} bob\n"))

    def test_from_network_is_clean(self):
        text = f'from="10.0.0.0/8",no-pty ssh-ed25519 {ed25519_blob()} bob\n'
        rules = self.rules(text)
        self.assertNotIn("from-any", rules)
        self.assertNotIn("unrestricted-key", rules)

    def test_permitopen_any(self):
        text = f'from="10.0.0.0/8",permitopen="any" ssh-ed25519 {ed25519_blob()} bob\n'
        self.assertIn("permitopen-any", self.rules(text))

    def test_permitopen_specific(self):
        text = f'from="10.0.0.0/8",permitopen="db.internal:5432" ssh-ed25519 {ed25519_blob()} bob\n'
        self.assertNotIn("permitopen-any", self.rules(text))

    def test_environment_ld_preload(self):
        text = f'from="10.0.0.0/8",environment="LD_PRELOAD=/tmp/x.so" ssh-ed25519 {ed25519_blob()} bob\n'
        rules = self.rules(text)
        self.assertIn("environment-ld-preload", rules)
        self.assertIn("environment-option", rules)

    def test_command_metachar(self):
        text = f'from="10.0.0.0/8",command="/bin/run; id" ssh-ed25519 {ed25519_blob()} bob\n'
        self.assertIn("command-shell-metachar", self.rules(text))

    def test_command_plain_is_fine(self):
        text = f'from="10.0.0.0/8",command="/usr/local/bin/deploy.sh" ssh-ed25519 {ed25519_blob()} bob\n'
        self.assertNotIn("command-shell-metachar", self.rules(text))

    def test_cert_authority_without_principals(self):
        text = f"cert-authority ssh-ed25519 {ed25519_blob()} ca\n"
        self.assertIn("cert-authority-unrestricted", self.rules(text))

    def test_cert_authority_with_principals(self):
        text = f'cert-authority,principals="deploy" ssh-ed25519 {ed25519_blob()} ca\n'
        rules = self.rules(text)
        self.assertNotIn("cert-authority-unrestricted", rules)
        self.assertNotIn("from-any", rules)

    def test_duplicate_key(self):
        blob = ed25519_blob()
        text = f'ssh-ed25519 {blob} a\nssh-ed25519 {blob} b\n'
        findings = [f for f in analyse_text(text) if f.rule == "duplicate-key"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)

    def test_clean_key_has_no_findings(self):
        text = f'from="10.20.0.5",command="/usr/local/bin/deploy.sh",no-pty ssh-ed25519 {ed25519_blob()} ci\n'
        self.assertEqual(analyse_text(text), [])


if __name__ == "__main__":
    unittest.main()
