"""Offline regression tests for the APK pipeline. Run with python3 test-apk-validation.py."""

import base64
import datetime
import hashlib
from importlib import import_module
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

xml = import_module("patch-debuggable")
cert_config = import_module("mqtt-certificate")
mqtt = import_module("patch-mqtt-trust")
dex = import_module("check-dex-strings")
verify = import_module("verify-apks")


def manifest(utf8, value):
    pool = xml.StringPool(xml.ChunkHeader.read(struct.pack("<HH6I", 1, 28, 28, 0, 0, 256 if utf8 else 0, 28, 0), 0)[0])
    namespace = pool.append("http://schemas.android.com/apk/res/android")
    tag = pool.append("application")
    attr = pool.append("label" if value is None else "debuggable")
    resource_id = 0x01010001 if value is None else xml.ATTR_DEBUGGABLE
    resources = struct.pack("<HH4I", xml.CHUNK_RESOURCE_MAP, 8, 20, 0, 0, resource_id)
    element = struct.pack("<HH6I4H", xml.CHUNK_START_ELEMENT, 16, 56, 1, 0, 0, tag, 20 | (20 << 16), 1, 0, 0, 0)
    record = struct.pack(xml.ATTR_FORMAT, namespace, attr, -1, 8, 0, xml.ATTR_TYPE_BOOL, value or 0)
    body = pool.header.to_bytes() + resources + element + record
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def make_dex(*strings, trailer=b""):
    start = 112 + 4 * len(strings)
    data = bytearray(start)
    data[:8] = b"dex\n035\0"
    struct.pack_into("<II", data, 56, len(strings), 112)
    for index, raw in enumerate(strings):
        struct.pack_into("<I", data, 112 + 4 * index, len(data))
        length = len(dex.mutf8_units(raw))
        while length >= 128:
            data.append(128 | (length & 127))
            length >>= 7
        data.extend(bytes([length]) + raw + b"\0")
    data.extend(trailer)
    struct.pack_into("<II", data, 104, len(data) - start, start)
    struct.pack_into("<II", data, 32, len(data), 112)
    mqtt.refresh_dex_header(data)
    return bytes(data)


class ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test.invalid")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
            .not_valid_after(datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc))
            .sign(key, hashes.SHA256())
        )
        cls.pin = base64.b64encode(cert.public_bytes(serialization.Encoding.PEM))
        cls.digest = cert.fingerprint(hashes.SHA256()).hex()

    def test_mqtt_trust_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mqtt-trust.pem"
            with self.assertRaises(ValueError):
                cert_config.resolve(path, "")
            self.assertEqual(cert_config.resolve(path, self.digest.upper()), self.digest)
            path.write_bytes(base64.b64decode(self.pin))
            self.assertEqual(cert_config.resolve(path, ""), self.digest)
            self.assertEqual(cert_config.resolve(path, self.digest), self.digest)
            for invalid in ("0" * 64, "malformed"):
                with self.assertRaises(ValueError):
                    cert_config.resolve(path, invalid)

    def test_invalid_pem_never_falls_back_to_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mqtt-trust.pem"
            pem = base64.b64decode(self.pin)
            for invalid in (b"", pem + pem, pem + b"extra", pem[:80], b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----"):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    cert_config.resolve(path, self.digest)

    def test_manifest(self):
        for utf8 in (True, False):
            for value in (None, 0, -1):
                with self.subTest(utf8=utf8, value=value):
                    original = manifest(utf8, value)
                    result = xml.patch_manifest(original)
                    self.assertTrue(xml.debuggable_value(result))
                    self.assertEqual(xml.patch_manifest(result), result)
                    chunks = xml._split_chunks(result)[1]
                    pool = xml.StringPool(chunks[0])
                    self.assertEqual(pool.get(pool.string_count - 1), "debuggable")
                    self.assertEqual(pool.string_count, 4 if value is None else 3)
                    self.assertEqual(struct.unpack_from("<H", chunks[-1].data, 28)[0], 2 if value is None else 1)
                    if utf8:
                        self.assertIn(b"\x0a\x0adebuggable\x00", result)
                    if value == -1:
                        self.assertEqual(original, result)

    def test_match_is_local(self):
        original = make_dex(b"\xc0\x80", self.pin, b"\xed\xa0\x80", trailer=self.pin)
        self.assertIsNone(mqtt.patch_dex(original, "0" * 64))
        result = mqtt.patch_dex(original, self.digest)
        self.assertTrue(result.endswith(self.pin))
        self.assertEqual(len(result), len(original))
        self.assertNotEqual(dex.dex_strings(result)[1], self.pin)
        self.assertTrue(dex.verify_dex_integrity(result))

    def test_invalid_certificate(self):
        invalid = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        self.assertFalse(mqtt.is_pinned_certificate(base64.b64encode(invalid), hashlib.sha256(b"abc").hexdigest()))

    def test_order_and_encoding(self):
        for strings in [(b"a", b"a"), (b"aa", b"a")]:
            data = make_dex(*strings)
            self.assertEqual(dex.check(data, "fixture"), 1)
            with self.assertRaises(mqtt.PatchError):
                mqtt.patch_dex(data, self.digest)
        for raw in (b"\xf0\x90\x80\x80", b"\xc1\x81", b"\xe0", b"\xc0a"):
            with self.assertRaises(ValueError):
                dex.mutf8_units(raw)

    def test_atomic_multidex(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", MQTT_CERT_SHA256=self.digest):
            src, dst = Path(tmp) / "in.apk", Path(tmp) / "out.apk"
            for second in (make_dex(b"a"), make_dex(self.pin), b"bad"):
                with zipfile.ZipFile(src, "w") as archive:
                    archive.writestr("classes.dex", make_dex(self.pin))
                    archive.writestr("classes2.dex", second)
                dst.write_bytes(b"old")
                status = mqtt.main([str(src), str(dst), "--force"])
                if second == make_dex(b"a"):
                    self.assertEqual(status, 0)
                    self.assertTrue(zipfile.is_zipfile(dst))
                else:
                    self.assertEqual(status, 1)
                    self.assertEqual(dst.read_bytes(), b"old")

    def test_verifier_propagates_exit_status(self):
        with patch.object(subprocess, "run") as run:
            verify.verify_signature(Path("sample.apk"))
            self.assertIn("verify", run.call_args.args[0])
            self.assertTrue(run.call_args.kwargs["check"])
            run.side_effect = subprocess.CalledProcessError(1, "java")
            with self.assertRaises(SystemExit):
                verify.verify_signature(Path("sample.apk"))


if __name__ == "__main__":
    unittest.main()
