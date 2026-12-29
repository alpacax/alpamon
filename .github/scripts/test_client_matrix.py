import base64
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading
import time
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
    def test_reads_the_key_files_of_the_repository(self):
        for name in ("stable", "cli", "proxy"):
            with self.subTest(name=name):
                binary = (KEYS / f"{name}.gpg").read_bytes()
                armored = (KEYS / f"{name}.asc").read_bytes()
                self.assertEqual(binary, matrix.dearmor(armored))
                self.assertEqual(binary, matrix.dearmor(binary))
                self.assertEqual(binary, matrix.dearmor(matrix.armor(binary)))
                self.assertEqual(binary, b"".join(matrix.split_keys(binary)))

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
        for data in (b"", b"plain text", A[:-1], packet(13, b"no key"), packet(5, b"secret"), b"\xc6", private,
                     A + packet(5, b"secret"), A + packet(7, b"secret"), matrix.armor(A) + private,
                     matrix.armor(A) + packet(5, b"secret")):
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
                files = matrix.case_key_files(given, keys, signer, C)
                self.assertEqual((b"".join(keys), given), files["trusted"])
                self.assertEqual((second, matrix.armor(second)), files["second-key"])
                self.assertEqual((untrusted, matrix.armor(untrusted)), files["untrusted"])

    def test_a_binary_key_file_is_used_as_given(self):
        self.assertEqual((A + B, matrix.armor(A + B)), matrix.case_key_files(A + B, [A, B], 0, b"")["trusted"])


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
            ("older 2.11.3", "older ", "no version older than 2.12.0"),
            ("older 2.11.3", "older \n##matrix requested 9.9.9", "no 9.9.9 older than 2.12.0"),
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
            ("amazon-linux-2", "[Errno -1] repomd.xml signature could not be verified for alpamon"),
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


class NativeImageTest(unittest.TestCase):
    IMAGE = "registry/debian:12@sha256:" + "0" * 64

    def resolve(self, cached):
        manifests = [{"digest": f"sha256:{arch}", "platform": {"os": "linux", "architecture": arch}}
                     for arch in ("amd64", "arm64")]

        def run(command, **_):
            output = cached if command[1] == "image" else json.dumps({"manifests": manifests})
            return subprocess.CompletedProcess(command, 0, output, "")

        with patch.object(subprocess, "run", side_effect=run) as calls:
            return matrix.native_image(self.IMAGE, "arm64"), calls.call_count

    def test_the_registry_is_asked_only_for_a_foreign_cached_image(self):
        self.assertEqual((self.IMAGE, 1), self.resolve(""))
        self.assertEqual((self.IMAGE, 1), self.resolve("arm64\n"))
        self.assertEqual(("registry/debian@sha256:arm64", 2), self.resolve("amd64\n"))

    def test_a_digest_without_a_native_image(self):
        result = subprocess.CompletedProcess([], 0, json.dumps({"config": {}}), "")
        with patch.object(subprocess, "run", return_value=result), self.assertRaises(matrix.MatrixError):
            matrix.native_digest(self.IMAGE, "arm64")


class FakeDocker:
    """Answers the docker commands of one run and keeps them in calls."""

    def __init__(self, **outputs):
        self.outputs = outputs
        self.calls = []

    def __call__(self, command, **_):
        args = command[1:]
        self.calls.append(args)
        self.platform = os.environ.get("DOCKER_DEFAULT_PLATFORM")
        status, output = 0, ""
        if args[0] in ("version", "image"):
            output = "arm64\n"
        elif args[0] == "exec":
            output = "apt 0\nyum 0\n"
        elif args[0] == "ps":
            output = "left-over\n"
        elif args[-1] == "prepare":
            status, output = self.prepare()
        elif args[-1] == "case":
            case = next(value for value in args if value.startswith("CASE=")).removeprefix("CASE=")
            output = self.outputs.get(case, REFUSED if case == "untrusted" else GOOD)
        return subprocess.CompletedProcess(command, status, output, "")

    def prepare(self):
        return 0, ""

    def called(self, *start):
        return [args for args in self.calls if args[:len(start)] == list(start)]


class RunTest(unittest.TestCase):
    popen = staticmethod(subprocess.Popen)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "keys").write_bytes(A + B)
        for number in matrix.STOP_SIGNALS:
            self.addCleanup(signal.signal, number, signal.getsignal(number))

    def main(self, docker):
        errors = io.StringIO()
        with (patch.object(subprocess, "run", side_effect=docker),
              patch.dict(os.environ, {"DOCKER_DEFAULT_PLATFORM": "linux/s390x"}, clear=True),
              patch.object(tempfile, "tempdir", str(self.folder)),
              contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(errors)):
            status = matrix.main(["run", "--url", "https://a", "--key-file", str(self.folder / "keys"),
                                  "--target", "debian-12", "--logs", str(self.folder / "logs")])
        self.assertEqual([], list(self.folder.glob("client-matrix-*")))
        return status, output.getvalue(), errors.getvalue()

    def assertCleaned(self, docker):
        self.assertTrue(docker.called("rm", "-f", "left-over"))
        self.assertEqual(1, len(docker.called("rmi")))
        self.assertEqual(1, len(docker.called("network", "rm")))

    def test_pass(self):
        docker = FakeDocker()
        status, output, _ = self.main(docker)
        self.assertEqual((0, 3), (status, output.count("PASS")), output)
        self.assertIsNone(docker.platform)
        self.assertCleaned(docker)

    def test_one_failed_case_fails_the_run(self):
        docker = FakeDocker(trusted=REFUSED)
        status, output, _ = self.main(docker)
        self.assertEqual((1, 2, 1), (status, output.count("PASS"), output.count("FAIL")), output)
        self.assertCleaned(docker)

    def test_a_target_that_cannot_be_prepared_fails_the_run(self):
        docker = FakeDocker()
        docker.prepare = lambda: (1, "no mirror\n")
        status, output, _ = self.main(docker)
        self.assertEqual((1, 3), (status, output.count("could not prepare the container: no mirror")), output)
        self.assertCleaned(docker)

    def test_a_failed_cleanup_does_not_hide_the_error(self):
        docker = FakeDocker()

        def run(command, **options):
            result = docker(command, **options)
            if command[1] in ("exec", "ps"):
                return subprocess.CompletedProcess(command, 1, "", f"{command[1]} broke")
            return result

        status, _, errors = self.main(run)
        self.assertEqual(2, status)
        self.assertIn("exec broke", errors)
        self.assertEqual(1, len(docker.called("network", "rm")))

    def test_an_interrupt_cleans_up_even_when_it_is_repeated(self):
        docker = FakeDocker()
        removed = threading.Event()

        def prepare():
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertTrue(removed.wait(10))
            return 137, ""

        def run(command, **options):
            if command[1] in ("rm", "rmi"):
                for number in matrix.STOP_SIGNALS:
                    os.kill(os.getpid(), number)
                removed.set()
            return docker(command, **options)

        docker.prepare = prepare
        status, output, errors = self.main(run)
        self.assertEqual((130, "Interrupted\n"), (status, errors))
        self.assertNotIn("FAIL", output)
        self.assertEqual([], [args for args in docker.calls if args[-1] == "case"])
        self.assertCleaned(docker)


    def test_a_case_that_times_out_is_removed(self):
        docker = FakeDocker()

        def run(command, **options):
            if "CASE=trusted" in command:
                raise subprocess.TimeoutExpired(command, 600, b"partial output\n")
            return docker(command, **options)

        status, output, _ = self.main(run)
        self.assertEqual((1, 1), (status, output.count("FAIL")), output)
        self.assertTrue(any(args[-1].endswith("-debian-12-trusted") for args in docker.called("rm", "-f")))
        self.assertIn("partial output\n\nTimed out", (self.folder / "logs/debian-12-trusted.log").read_text())

    def test_an_interrupted_case_is_not_judged(self):
        docker = FakeDocker()
        removed = threading.Event()

        def run(command, **options):
            if "CASE=trusted" in command:
                os.kill(os.getpid(), signal.SIGTERM)
                self.assertTrue(removed.wait(10))
                return subprocess.CompletedProcess(command, 137, "", "")
            if command[1:] == ["rm", "-f", "left-over"]:
                removed.set()
            return docker(command, **options)

        status, output, _ = self.main(run)
        self.assertEqual(130, status)
        self.assertNotIn("FAIL", output)

    def test_an_interrupt_during_the_final_cleanup_does_not_stop_it(self):
        docker = FakeDocker()

        def run(command, **options):
            if command[1] == "rmi":
                os.kill(os.getpid(), signal.SIGTERM)
            return docker(command, **options)

        self.assertEqual(0, self.main(run)[0])
        self.assertCleaned(docker)

    def test_an_interrupt_stops_a_pull(self):
        docker = FakeDocker()

        def run(command, **options):
            result = docker(command, **options)
            return subprocess.CompletedProcess(command, 1, "", "") if command[1] == "image" else result

        def pull(command, **options):
            self.assertEqual(["docker", "pull"], command[:2])
            os.kill(os.getpid(), signal.SIGTERM)
            return self.popen(["sleep", "30"], **options)

        with patch.object(subprocess, "Popen", side_effect=pull):
            started = time.monotonic()
            status, output, _ = self.main(run)
        self.assertEqual(130, status)
        self.assertLess(time.monotonic() - started, 10)
        self.assertNotIn("FAIL", output)
        self.assertEqual([], [args for args in docker.calls if args[-1] == "prepare"])
        self.assertCleaned(docker)

    def test_an_interrupt_waits_until_the_repository_container_exists(self):
        docker = FakeDocker()

        def run(command, **options):
            if command[1:3] == ["network", "create"]:
                for number in matrix.STOP_SIGNALS:
                    os.kill(os.getpid(), number)
            if command[1:3] == ["run", "-d"]:
                self.assertTrue(options["start_new_session"])
            return docker(command, **options)

        self.assertEqual(130, self.main(run)[0])
        self.assertEqual(1, len(docker.called("run", "-d")))
        self.assertEqual([], docker.called("exec"))
        self.assertCleaned(docker)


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
