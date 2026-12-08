#!/usr/bin/env python3
"""Run a local RSA certificate authority and sign files with OpenSSL."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT_DAYS = 3650
USER_DAYS = 365


class PKIError(Exception):
    pass


def find_openssl():
    candidates = (
        shutil.which("openssl"),
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
    )
    return next((path for path in candidates if path and Path(path).is_file()), None)


@contextmanager
def locked_store(root):
    """Serialize access to the OpenSSL CA database across program invocations."""
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (root / ".lock").open("a+b") as lock:
        try:
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise PKIError("Another command is using this PKI store.") from error
        except OSError as error:
            if sys.platform == "win32" and error.errno == errno.EACCES:
                raise PKIError("Another command is using this PKI store.") from error
            raise
        yield


def existing_file(value):
    path = Path(value).expanduser().resolve()
    if not path.is_file():
        raise PKIError(f"File does not exist: {path}")
    return path


def openssl_date(value):
    date_format = "%y%m%d%H%M%SZ" if len(value) == 13 else "%Y%m%d%H%M%SZ"
    date = datetime.strptime(value, date_format).replace(tzinfo=timezone.utc)
    if len(value) == 13 and value[:2] >= "50" and date.year >= 2000:
        date = date.replace(year=date.year - 100)
    return date


class PKI:
    def __init__(self, root, openssl, verbose):
        self.ca = root / "ca"
        self.users = root / "users"
        self.openssl = openssl
        self.verbose = verbose

    def run(self, *args, cwd=None, check=True):
        args = [str(arg) for arg in args]
        if self.verbose:
            print("$ " + shlex.join(["openssl", *args]), flush=True)
        result = subprocess.run(
            [self.openssl, *args],
            cwd=self.ca if cwd is None else cwd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        if check and result.returncode:
            detail = result.stderr.strip() or result.stdout.strip()
            raise PKIError(f"OpenSSL {args[0]} failed\n{detail}")
        return result

    def ca_command(self, *args, cwd=None):
        return self.run("ca", "-config", "openssl.cnf", *args, cwd=cwd)

    def require_ca(self):
        for name in ("ca.crt", "ca.key", "index.txt", "serial", "crlnumber", "openssl.cnf"):
            if not (self.ca / name).is_file():
                raise PKIError("CA data is missing or incomplete. Run init for a new store.")
        if not (self.ca / "newcerts").is_dir():
            raise PKIError("The CA certificate archive is missing.")

    def publish_crl(self, directory):
        with TemporaryDirectory(dir=directory) as staging:
            crl = Path(staging) / "crl.pem"
            self.ca_command("-gencrl", "-out", crl, cwd=directory)
            crl.replace(directory / "crl.pem")

    def init(self):
        if self.ca.exists():
            self.require_ca()
            print("Root CA already initialized.")
            return

        with TemporaryDirectory(dir=self.ca.parent) as staging:
            ca = Path(staging) / "ca"
            (ca / "newcerts").mkdir(parents=True, mode=0o700)
            shutil.copyfile(HERE / "openssl.cnf", ca / "openssl.cnf")
            for name, contents in (
                ("index.txt", ""),
                ("index.txt.attr", "unique_subject = no\n"),
                ("serial", "1000\n"),
                ("crlnumber", "1000\n"),
            ):
                (ca / name).write_text(contents, encoding="ascii")
            self.run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096",
                     "-out", "ca.key", cwd=ca)
            self.run("req", "-new", "-x509", "-key", "ca.key", "-sha256", "-days", ROOT_DAYS,
                     "-config", "openssl.cnf", "-extensions", "v3_ca", "-out", "ca.crt", cwd=ca)
            self.publish_crl(ca)
            ca.rename(self.ca)
        print(f"Root CA created (RSA 4096, {ROOT_DAYS} days).")

    def records(self):
        for line in (self.ca / "index.txt").read_text(encoding="utf-8").splitlines():
            status, expires, revoked, serial, _, subject = line.split("\t", 5)
            yield status, expires, revoked, serial, subject

    def user_dir(self, name):
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name)
                or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|(?:COM|LPT)[0-9])", name)):
            raise PKIError("Use a name with 1-32 letters, digits, underscores or hyphens.")
        user = self.users / name
        if user.exists() and user.resolve().name != name:
            raise PKIError(f"Use the registered spelling of the user name: {user.resolve().name}")
        return user

    def certificate(self, name):
        cert = self.user_dir(name) / "user.crt"
        if not cert.is_file():
            raise PKIError(f"No certificate for {name}.")
        return cert

    def issue(self, name):
        user = self.user_dir(name)
        cert = user / "user.crt"
        if cert.exists():
            raise PKIError(f"A certificate already exists for {name}.")

        self.users.mkdir(exist_ok=True, mode=0o700)
        key = user / "user.key"
        csr = user / "user.csr"
        if not user.exists():
            with TemporaryDirectory(dir=self.users) as staging:
                pending = Path(staging) / name
                pending.mkdir(mode=0o700)
                self.run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                         "-out", pending / "user.key")
                self.run("req", "-new", "-sha256", "-key", pending / "user.key",
                         "-config", "openssl.cnf", "-subj", f"/C=MD/O=TUM Lab PKI/CN={name}",
                         "-out", pending / "user.csr")
                pending.rename(user)

        if not key.is_file() or not csr.is_file():
            raise PKIError(f"Incomplete key or CSR for {name}.")

        # An interrupted publication can leave the signed certificate in the CA archive.
        existing = next((serial for _, _, _, serial, subject in self.records()
                         if subject.endswith(f"/CN={name}")), None)
        with TemporaryDirectory(dir=user) as staging:
            issued = Path(staging) / "user.crt"
            if existing is None:
                self.ca_command("-batch", "-notext", "-days", USER_DAYS, "-extensions",
                                "usr_cert", "-in", csr, "-out", issued)
            else:
                archived = self.ca / "newcerts" / f"{existing}.pem"
                expected = self.run("req", "-in", csr, "-pubkey", "-noout").stdout
                actual = self.run("x509", "-in", archived, "-pubkey", "-noout").stdout
                if actual != expected:
                    raise PKIError(f"The archived certificate for {name} uses another key.")
                shutil.copyfile(archived, issued)
            issued.replace(cert)
        print(f"Certificate ready for {name} (RSA 2048, {USER_DAYS} days).")

    def revoke(self, name):
        cert = self.certificate(name)
        serial = self.run("x509", "-in", cert, "-noout", "-serial").stdout.strip().split("=", 1)[1]
        serial_number = int(serial, 16)
        status = next((status for status, _, _, value, _ in self.records()
                       if int(value, 16) == serial_number), None)
        if status is None:
            raise PKIError(f"Certificate {serial} is absent from the CA database.")
        if status != "R":
            # Fail closed if revocation succeeds but CRL generation is interrupted.
            (self.ca / "crl.pem").unlink(missing_ok=True)
            self.ca_command("-revoke", cert, "-crl_reason", "cessationOfOperation")
        self.refresh_crl()
        print(f"Certificate {serial} for {name} is revoked.")

    def refresh_crl(self):
        self.publish_crl(self.ca)
        print("CRL published (30 days).")

    def list(self):
        print(f"{'Serial':<8} {'User':<32} {'Status':<9} {'Expires (UTC)':<15} Revoked (UTC)")
        now = datetime.now(timezone.utc)
        for status, expires, revoked, serial, subject in self.records():
            expiry = openssl_date(expires)
            if status == "R":
                label = "revoked"
            else:
                label = "expired" if status == "E" or expiry <= now else "valid"
            name = subject.rpartition("/CN=")[2] or subject
            revoked_date = str(openssl_date(revoked.split(",", 1)[0]).date()) if revoked else "-"
            print(f"{serial:<8} {name:<32} {label:<9} {expiry.date()!s:<15} {revoked_date}")

    def check_certificate(self, cert):
        if not (self.ca / "crl.pem").is_file():
            raise PKIError("CRL is missing. Run refresh-crl before signing or verifying.")
        return self.run("verify", "-CAfile", "ca.crt", "-no-CApath", "-no-CAstore",
                        "-crl_check", "-CRLfile", "crl.pem", cert, check=False)

    def sign(self, name, file, output=None):
        cert = self.certificate(name)
        trust = self.check_certificate(cert)
        if trust.returncode:
            raise PKIError("Signer certificate rejected.\n" + trust.stderr.strip())
        file = existing_file(file)
        output = Path(output or (str(file) + ".sig")).expanduser().resolve()
        if output == file or output.exists():
            raise PKIError(f"Choose an unused signature output path: {output}")
        with TemporaryDirectory(dir=output.parent) as staging:
            pending = Path(staging) / "signature"
            self.run("dgst", "-sha256", "-sign", cert.with_name("user.key"),
                     "-out", pending, file)
            pending.replace(output)
        print(f"Signature written to {output.name}.")
        return output

    def verify(self, name, file, signature):
        file = existing_file(file)
        signature = existing_file(signature)
        cert = self.certificate(name)
        trust = self.check_certificate(cert)
        if trust.returncode:
            details = trust.stderr.strip()
            if not self.verbose:
                details = next((line for line in details.splitlines()
                                if line.startswith("error ") and ":" in line), details)
            print("Certificate rejected.\n" + details)
            return "certificate"

        with TemporaryDirectory() as staging:
            key = Path(staging) / "user.pub"
            public_key = self.run("x509", "-in", cert, "-pubkey", "-noout").stdout
            key.write_text(public_key, encoding="ascii")
            result = self.run("dgst", "-sha256", "-verify", key,
                              "-signature", signature, file, check=False)
        if result.returncode:
            print("Signature rejected.")
            return "signature"
        print("Signature verified.")
        return "valid"


def demo(openssl, verbose):
    with TemporaryDirectory(prefix="lab5_1-") as staging:
        root = Path(staging)
        pki = PKI(root, openssl, verbose)
        pki.init()
        pki.issue("alice")
        pki.issue("bob")
        document = root / "document.txt"
        shutil.copyfile(HERE / document.name, document)
        altered = root / "document_modified.txt"
        altered.write_bytes(document.read_bytes() + b"\nCorrection: quantity changed to 100 laptops.\n")
        signature = pki.sign("alice", document)

        cases = (
            ("Original file with Alice's certificate", "alice", document, "valid"),
            ("Modified file", "alice", altered, "signature"),
            ("Original file with Bob's certificate", "bob", document, "signature"),
            ("Original file after Alice's certificate is revoked", "alice", document, "certificate"),
        )
        for label, name, file, expected in cases:
            print(f"\n{label}")
            if expected == "certificate":
                pki.revoke("alice")
            if pki.verify(name, file, signature) != expected:
                raise PKIError(f"Unexpected verification result for: {label}")
        print()
        pki.list()
        print("\nAll four checks passed.")


def make_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, default=HERE / "pki", help="local PKI directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="print OpenSSL commands")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("init", help="initialize the root CA")
    commands.add_parser("issue", help="issue a user certificate").add_argument("name")
    commands.add_parser("revoke", help="revoke a user certificate").add_argument("name")
    commands.add_parser("list", help="list CA certificates")
    commands.add_parser("refresh-crl", help="publish a fresh revocation list")
    commands.add_parser("demo", help="run all four checks with a temporary CA")

    sign = commands.add_parser("sign", help="sign a file")
    sign.add_argument("name")
    sign.add_argument("file")
    sign.add_argument("-o", "--out", help="path for the new detached signature")
    verify = commands.add_parser("verify", help="verify a detached signature")
    verify.add_argument("name")
    verify.add_argument("file")
    verify.add_argument("signature")
    return parser


def execute(args, openssl):
    if args.command == "demo":
        demo(openssl, args.verbose)
        return 0

    root = args.store.expanduser().resolve()
    pki = PKI(root, openssl, args.verbose)
    with locked_store(root):
        if args.command == "init":
            pki.init()
            return 0
        pki.require_ca()
        if args.command == "verify":
            return int(pki.verify(args.name, args.file, args.signature) != "valid")
        if args.command == "sign":
            pki.sign(args.name, args.file, args.out)
        elif args.command in ("issue", "revoke"):
            getattr(pki, args.command)(args.name)
        elif args.command == "list":
            pki.list()
        else:
            pki.refresh_crl()
    return 0


def interactive(parser, args, openssl):
    print("Laboratory Work 5.1 - PKI and Digital Signatures")
    actions = {
        "1": ("init",),
        "2": ("issue", "User name"),
        "3": ("revoke", "User name"),
        "4": ("sign", "Signer", "File"),
        "5": ("verify", "Signer", "File", "Signature"),
        "6": ("list",),
        "7": ("demo",),
        "8": ("refresh-crl",),
    }
    while True:
        print("\n1 Init        2 Issue      3 Revoke  4 Sign")
        print("5 Verify      6 List       7 Demo    8 Refresh CRL    0 Exit")
        choice = input("Choose an option: ").strip()
        if choice == "0":
            return 0
        if choice not in actions:
            print("Choose an option from the menu.")
            continue
        command, *prompts = actions[choice]
        values = [input(prompt + ": ").strip().strip('"') for prompt in prompts]
        try:
            command_args = [command, "--", *values] if prompts else [command]
            execute(parser.parse_args(command_args, namespace=args), openssl)
        except (PKIError, OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)


def main():
    parser = make_parser()
    args = parser.parse_args()
    openssl = find_openssl()
    if not openssl:
        print("Error: OpenSSL 3.x was not found. Add it to PATH.", file=sys.stderr)
        return 2
    try:
        return execute(args, openssl) if args.command else interactive(parser, args, openssl)
    except EOFError:
        return 0
    except KeyboardInterrupt:
        return 130
    except (PKIError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
