import base64
import contextlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import client_matrix as matrix


KEYS = Path(__file__).resolve().parents[1] / "package-keys"


def packet(tag, body, old=False):
    if old:
        return bytes([0x80 | tag << 2 | 1]) + len(body).to_bytes(2, "big") + body
    if len(body) < 192:
        return bytes([0xC0 | tag, len(body)]) + body
    rest = len(body) - 192
    return bytes([0xC0 | tag, 192 + (rest >> 8), rest & 0xFF]) + body


def key(name, **options):
    return packet(6, name * 300, **options) + packet(13, name * 20) + packet(2, name * 280, **options)


A, B, C = key(b"a"), key(b"b", old=True), key(b"c")


class KeyFileTest(unittest.TestCase):
    def test_armor_matches_a_key_file_from_the_repository(self):
        for name in ("stable", "cli", "proxy"):
            with self.subTest(name=name):
                binary = (KEYS / f"{name}.gpg").read_bytes()
                armored = (KEYS / f"{name}.asc").read_bytes()
                self.assertEqual(binary, matrix.dearmor(armored))
                self.assertEqual(binary, matrix.dearmor(binary))
                self.assertEqual(binary, matrix.dearmor(matrix.armor(binary)))
                self.assertEqual([binary], matrix.split_keys(binary))
                checksum = [line for line in armored.splitlines() if line.startswith(b"=")]
                if checksum:
                    self.assertIn(checksum[0], matrix.armor(binary).splitlines())

    def test_armor_checksum(self):
        # CRC-24 of "123456789" from the CRC catalogue (CRC-24/OPENPGP).
        expected = b"=" + base64.b64encode(bytes.fromhex("21cf02"))
        self.assertIn(expected, matrix.armor(b"123456789").splitlines())

    def test_dearmor_joins_separate_blocks(self):
        self.assertEqual(A + B, matrix.dearmor(matrix.armor(A) + matrix.armor(B)))

    def test_dearmor_skips_headers_and_carriage_returns(self):
        armored = matrix.armor(A).replace(b"BLOCK-----\n\n", b"BLOCK-----\nVersion: 1\n\n", 1).replace(b"\n", b"\r\n")
        self.assertEqual(A, matrix.dearmor(armored))

    def test_split_keeps_every_byte(self):
        self.assertEqual([A, B, C], matrix.split_keys(A + B + C))

    def test_rejects_other_files(self):
        private = b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n"
        for data in (b"", b"plain text", A[:-1], packet(13, b"no key"), packet(5, b"secret"), b"\xc6", private):
            with self.subTest(data=data[:20]), self.assertRaises(matrix.MatrixError):
                matrix.split_keys(matrix.dearmor(data))

    def test_case_key_files(self):
        for keys, signer, second, untrusted in (
            ([A, B], 0, B + A, B),
            ([A, B], 1, A + B, A),
            ([A, B, C], 0, B + A + C, B + C),
            ([A], 0, C + A, C),
        ):
            with self.subTest(signer=signer, count=len(keys)):
                given = matrix.armor(b"".join(keys)) + b"trailing text\n"
                files = matrix.case_key_files(given, signer, C)
                self.assertEqual((b"".join(keys), given), files["trusted"])
                self.assertEqual((second, matrix.armor(second)), files["second-key"])
                self.assertEqual((untrusted, matrix.armor(untrusted)), files["untrusted"])

    def test_a_binary_key_file_is_used_as_given(self):
        self.assertEqual((A + B, matrix.armor(A + B)), matrix.case_key_files(A + B, 0, b"")["trusted"])


APT = matrix.TARGETS["debian-12"]
GOOD = """##matrix client apt 2.6.2 (arm64)
##matrix client gpgv (GnuPG) 2.2.40
##matrix ready
##matrix refresh exit=0
##matrix newest 2.12.0
##matrix older 2.11.3
##matrix install exit=0
##matrix installed 2.12.0
##matrix pin exit=0
##matrix pinned 2.11.3
##matrix binary 2.11.3
"""
REFUSED = """##matrix client gpgv (GnuPG) 2.2.40
##matrix ready
W: GPG error: The following signatures couldn't be verified: NO_PUBKEY B356A4B4AAAAC6DD
##matrix refresh exit=100
##matrix install exit=100
##matrix installed 
"""


class VerdictTest(unittest.TestCase):
    def assertVerdict(self, passed, reason, case, output, target=APT):
        result = matrix.judge(target, case, output)
        self.assertEqual(passed, result[0], result[1])
        self.assertIn(reason, result[1])

    def test_install(self):
        for case in ("trusted", "second-key"):
            self.assertVerdict(True, "installed 2.12.0, then 2.11.3", case, GOOD)
        rpm = GOOD.replace("2.11.3\n", "2.11.3-1\n").replace("binary 2.11.3-1", "binary v2.11.3")
        self.assertVerdict(True, "then 2.11.3-1", "trusted", rpm)
        for version in ("2.1.3~alpha.1", "2.1.3~alpha.1-1"):
            output = GOOD.replace("binary 2.11.3", "binary 2.1.3-alpha.1").replace("2.11.3", version)
            self.assertVerdict(True, f"then {version}", "trusted", output)

    def test_install_failures(self):
        for old, new, reason in (
            ("client gpgv", "client sqv", "expected a client"),
            ("##matrix ready\n", "", "before the repository was added"),
            ("##matrix installed 2.12.0\n", "", "before the package was checked"),
            ("refresh exit=0", "refresh exit=100", "refused the repository metadata"),
            ("installed 2.12.0", "installed ", "got nothing"),
            ("installed 2.12.0", "installed 2.11.3", "expected to install 2.12.0"),
            ("install exit=0", "install exit=1", "expected to install"),
            ("older 2.11.3", "older ", "no older version"),
            ("pinned 2.11.3", "pinned 2.12.0", "expected to pin"),
            ("pin exit=0", "pin exit=1", "expected to pin"),
            ("binary 2.11.3", "binary 2.12.0", "--version"),
        ):
            with self.subTest(new=new):
                self.assertIn(old, GOOD)
                self.assertVerdict(False, reason, "trusted", GOOD.replace(old, new))

    def test_refusal(self):
        self.assertVerdict(True, "NO_PUBKEY B356A4B4AAAAC6DD", "untrusted", REFUSED)

    def test_an_untrusted_repository_that_works_fails(self):
        self.assertVerdict(False, "installed 2.12.0", "untrusted", GOOD)
        self.assertVerdict(False, "accepted metadata", "untrusted",
                           REFUSED.replace("refresh exit=100", "refresh exit=0"))
        self.assertVerdict(False, "installed 2.12.0", "untrusted", REFUSED.replace("installed ", "installed 2.12.0"))

    def test_an_unrelated_error_is_not_a_refusal(self):
        for error in ("Could not resolve host: repo", "404  Not Found", "Hash Sum mismatch"):
            with self.subTest(error=error):
                self.assertVerdict(False, "not because of the key", "untrusted",
                                   REFUSED.replace("NO_PUBKEY B356A4B4AAAAC6DD", error))

    def test_the_refusal_must_come_from_the_refresh(self):
        line = "NO_PUBKEY B356A4B4AAAAC6DD"
        output = REFUSED.replace(line, "timeout") + line + "\n"
        self.assertVerdict(False, "not because of the key", "untrusted", output)

    def test_client_refusals(self):
        for name, refusal in (
            ("debian-13", "Sub-process /usr/bin/sqv returned an error code (1), error message is: Missing key " + "A" * 40),
            ("rocky-8", "Error: repomd.xml GPG signature verification error: Bad GPG signature"),
            ("fedora-44", ">>> repomd.xml GPG signature verification error: Signing key not found"),
            ("opensuse-leap-15.6", "is signed with an unknown key 'B356A4B4AAAAC6DD'."),
        ):
            with self.subTest(name=name):
                self.assertRegex(refusal, matrix.TARGETS[name].refusal)

    def test_key_warnings(self):
        weak = "W: http://repo/InRelease: Signature by key ABCD uses weak algorithm (rsa1024)"
        policy = "Signing key on ABCD is not bound: SHA1 is not considered secure since 2026-02-01"
        output = "\n".join((weak, weak, policy, "##matrix client weak key", "Importing GPG key 0xABCD:",
                            "warning: /etc/alpamon.conf saved", "Key Algorithm:    RSA 4096"))
        self.assertEqual([weak, policy], matrix.key_warnings(output))


class PlatformImageTest(unittest.TestCase):
    IMAGE = "registry/debian:12@sha256:" + "0" * 64

    def resolve(self, cached):
        manifests = [{"digest": f"sha256:{arch}", "platform": {"os": "linux", "architecture": arch}}
                     for arch in ("amd64", "arm64")]

        def run(command, **_):
            if command[1] == "image":
                return subprocess.CompletedProcess(command, 0 if cached else 1, cached, "")
            return subprocess.CompletedProcess(command, 0, json.dumps({"manifests": manifests}), "")

        with patch.object(subprocess, "run", side_effect=run) as calls:
            return matrix.platform_image(self.IMAGE, "arm64"), calls.call_count

    def test_the_registry_is_asked_only_for_a_foreign_cached_image(self):
        self.assertEqual((self.IMAGE, 1), self.resolve(""))
        self.assertEqual((self.IMAGE, 1), self.resolve("arm64\n"))
        self.assertEqual(("registry/debian@sha256:arm64", 2), self.resolve("amd64\n"))


class OptionsTest(unittest.TestCase):
    def test_run_defaults(self):
        options = matrix.parse(["run", "--url", "https://packages.alpacax.com", "--key-file", "keys.asc"])
        self.assertEqual(list(matrix.TARGETS), options.target)
        self.assertEqual("stable", options.prefix)

    def test_rejects_bad_options(self):
        for extra in ([], ["--url", "file:///etc"], ["--url", "https://a b"], ["--dir", "/does/not/exist"],
                      ["--url", "https://a", "--dir", "."], ["--url", "https://a", "--prefix", "../x$(id)"],
                      ["--url", "https://a", "--parallel", "0"], ["--url", "https://a", "--older-version", ".*"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                matrix.parse(["run", "--key-file", "keys.asc", *extra])

    def test_images_are_pinned(self):
        for name, target in matrix.TARGETS.items():
            with self.subTest(name=name):
                self.assertRegex(target.image, r"@sha256:[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
