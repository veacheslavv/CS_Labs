"""End-to-end checks of the CLI against a disposable OpenSSL CA."""

from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from pki import find_openssl


SCRIPT = Path(__file__).with_name("pki.py").resolve()
OPENSSL = find_openssl()


@unittest.skipUnless(OPENSSL, "OpenSSL 3.x is required")
class PKIWorkflowTest(unittest.TestCase):
    def cli(self, *args, status=0):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--store", "test store", *args],
            cwd=self.workspace, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def metadata(self, relative_path, bits, days):
        result = subprocess.run(
            [OPENSSL, "x509", "-in", str(self.workspace / "test store" / relative_path),
             "-noout", "-dates", "-text"], capture_output=True, text=True, check=True,
        )
        dates = result.stdout.splitlines()[:2]
        start, end = (datetime.strptime(line.split("=", 1)[1], "%b %d %H:%M:%S %Y GMT")
                      for line in dates)
        self.assertEqual(end - start, timedelta(days=days))
        self.assertIn(f"Public-Key: ({bits} bit)", result.stdout)
        return result.stdout

    def test_certificate_and_signature_lifecycle(self):
        with TemporaryDirectory(prefix="lab51-test-") as location:
            self.workspace = Path(location)
            document = self.workspace / "file to sign.txt"
            document.write_text("Original file.", encoding="utf-8")
            (self.workspace / "changed file.txt").write_text("Changed file.", encoding="utf-8")

            self.cli("init")
            root = self.metadata("ca/ca.crt", 4096, 3650)
            self.assertIn("CA:TRUE", root)
            self.assertIn("Root CA already initialized", self.cli("init"))
            self.cli("issue", "alice")
            leaf = self.metadata("users/alice/user.crt", 2048, 365)
            self.assertIn("Digital Signature", leaf)
            self.assertIn("CA:FALSE", leaf)
            self.cli("issue", "bob")
            self.cli("issue", "alice", status=2)
            self.cli("issue", "../outside", status=2)

            # Simulate an interruption after OpenSSL recorded the issue.
            certificate = self.workspace / "test store" / "users" / "alice" / "user.crt"
            saved_certificate = certificate.read_bytes()
            certificate.unlink()
            self.cli("issue", "alice")
            self.assertEqual(certificate.read_bytes(), saved_certificate)

            self.cli("sign", "alice", document.name, "--out", "original.sig")
            self.cli("sign", "alice", document.name, "--out", "original.sig", status=2)
            self.assertIn("Signature verified", self.cli("verify", "alice", document.name, "original.sig"))
            self.assertIn("Signature rejected", self.cli(
                "verify", "alice", "changed file.txt", "original.sig", status=1))
            self.assertIn("Signature rejected", self.cli(
                "verify", "bob", document.name, "original.sig", status=1))

            self.cli("revoke", "alice")
            self.cli("revoke", "alice")
            self.assertIn("certificate revoked", self.cli(
                "verify", "alice", document.name, "original.sig", status=1))
            self.assertIn("certificate revoked", self.cli(
                "sign", "alice", document.name, status=2))
            self.cli("refresh-crl")
            self.assertRegex(self.cli("list"), r"1000\s+alice\s+revoked")
            self.assertRegex(self.cli("list"), r"1001\s+bob\s+valid")

    def test_demo_ignores_the_configured_store(self):
        with TemporaryDirectory(prefix="lab51-demo-test-") as location:
            self.workspace = Path(location)
            self.assertIn("All four checks passed.", self.cli("demo"))
            self.assertFalse((self.workspace / "test store").exists())


if __name__ == "__main__":
    unittest.main()
