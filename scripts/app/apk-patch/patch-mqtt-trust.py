#!/usr/bin/env python3
"""Stop the Ecovacs app from pinning a certificate for MQTT.

The app's Paho fork builds its MQTT ``SSLSocketFactory`` from a certificate
embedded in a ``classes*.dex`` and loads it into an empty ``KeyStore``::

    // p000/ceb.m708v()  (TechCloud, "renamed from: v")
    ks.load(null);
    ks.setCertificateEntry("aliasInTechCloud",
        CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(Base64.decode(PIN, 0))));
    tmf.init(ks);                    // <-- app-supplied KeyStore, replaces the platform store

``TrustManagerFactory.init(ks)`` with a non-null KeyStore overrides the platform
trust store, so ``network_security_config.xml`` never applies and the handshake
fails with ``CertPathValidatorException: Trust anchor for certification path not
found``.

This patches the *string*, not the certificate. ``generateCertificate`` throwing
is enough: ``m708v`` catches ``Exception`` and returns ``null``, and Paho's
``SSLNetworkModuleFactory`` treats a null socket factory as "no SSL properties
supplied" and builds the context with null trust managers, i.e. the platform
store::

    if (sf == null) { sf = new SSLSocketFactoryFactory().createSocketFactory(null); }

So the replacement keeps a prefix of the original string and fills the rest with
a marker. ``Base64.decode(str, 0)`` skips every character outside the Base64
alphabet, so what remains cannot decode to a certificate.

The prefix matters because ART verifies that the dex ``string_ids`` table is
sorted by UTF-16 code point and rejects the file otherwise::

    Out-of-order string_ids: 'LS0t...' then 'LS0t...'

Same-length replacement is therefore not enough - it moves the string within the
sort order. Holding a prefix keeps its position. The result is re-checked with
``check-dex-strings.py`` and the patch is refused if the table is out of order.

Usage:
    MQTT_CERT_SHA256=<reviewed DER digest> patch-mqtt-trust.py SRC.apk DST.apk [--force]
"""

import argparse
import base64
import hashlib
from importlib import import_module
import os
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

apk_io = import_module("apk-io")
check_dex_strings = import_module("check-dex-strings")
repack_apk = apk_io.repack
mutf8_units = check_dex_strings.mutf8_units
verify_dex_integrity = check_dex_strings.verify_dex_integrity

FILLER = " bumper-patch: mqtt trust now comes from the Android platform store "


class PatchError(Exception):
    """Raised when the pin cannot be located or the replacement will not sort."""


def refresh_dex_header(dex: bytearray) -> None:
    """Recompute the dex header's SHA-1 signature and Adler-32 checksum in place.

    A dex starts with `magic[8]`, `checksum u4`, `signature[20]`, then the rest of
    the file. The signature is the SHA-1 of bytes 32..end and the checksum is the
    Adler-32 of bytes 12..end, i.e. including the signature, so the signature is
    written first.
    """
    dex[12:32] = hashlib.sha1(bytes(dex[32:])).digest()
    dex[8:12] = struct.pack("<I", zlib.adler32(bytes(dex[12:])) & 0xFFFFFFFF)


def build_replacement(pin: str, previous: bytes | None, following: bytes | None) -> str:
    """Return a same-length replacement for `pin` that keeps its sort position.

    ART requires `previous < replacement < following` in UTF-16 code point
    order. The neighbours are other Base64 PEM blobs and `pin` is a prefix of the
    string above it, so holding a prefix of `pin` satisfies both bounds. Grow the
    prefix until they hold; the shortest prefix that works also leaves the fewest
    decodable bytes behind.
    """
    floor = mutf8_units(previous) if previous is not None else None
    ceiling = mutf8_units(following) if following is not None else None
    pin_units = mutf8_units(pin.encode())
    for keep in range(1, len(pin)):
        head = pin[:keep]
        candidate = (head + FILLER)[: len(pin)].ljust(len(pin), " ")
        if len(mutf8_units(candidate.encode())) != len(pin_units):
            continue
        units = mutf8_units(candidate.encode())
        if floor is not None and units <= floor:
            continue
        if ceiling is not None and units >= ceiling:
            continue
        return candidate
    msg = (
        "no replacement of the same length keeps string_ids sorted, so patching "
        "this literal in place would leave an unloadable dex. Re-check with "
        "check-dex-strings.py."
    )
    raise PatchError(msg)


PEM_HEADER = b"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"
BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="  # pragma: allowlist secret


def is_pinned_certificate(raw: bytes, expected: str) -> bool:
    """Accept only a single, complete X.509 certificate with the reviewed DER digest."""
    if not raw.startswith(PEM_HEADER):
        return False
    try:
        pem = base64.b64decode(b"".join(raw.split()), validate=True)
        lines = pem.strip().splitlines()
        if lines[0] != b"-----BEGIN CERTIFICATE-----" or lines[-1] != b"-----END CERTIFICATE-----":
            return False
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
        if hashlib.sha256(der).hexdigest() != expected:
            return False
        return x509.load_der_x509_certificate(der).public_bytes(Encoding.DER) == der
    except ValueError:
        return False


def patch_dex(data: bytes, expected: str) -> bytes | None:
    """Return None only for a valid DEX with no matching certificate."""
    entries = check_dex_strings.string_entries(data)
    if not verify_dex_integrity(data):
        raise PatchError("invalid input DEX checksum or signature")
    previous = None
    match = None
    for index, (_, raw) in enumerate(entries):
        units = mutf8_units(raw)
        if previous is not None and previous >= units:
            raise PatchError("duplicate or unordered string_ids")
        previous = units
        if is_pinned_certificate(raw, expected):
            if match is not None:
                raise PatchError("ambiguous certificate match")
            match = index
    if match is None:
        return None

    offset, raw = entries[match]
    before = entries[match - 1][1] if match else None
    after = entries[match + 1][1] if match + 1 < len(entries) else None
    replacement = build_replacement(raw.decode("ascii"), before, after).encode("ascii")
    if len(replacement) != len(raw) or replacement == raw:
        raise PatchError("invalid replacement")
    patched = bytearray(data)
    patched[offset : offset + len(raw)] = replacement
    refresh_dex_header(patched)
    result = bytes(patched)
    if not verify_dex_integrity(result) or check_dex_strings.check(result, "patched"):
        raise PatchError("invalid output DEX")
    return result


def main(argv: list[str] | None = None) -> int:
    """Patch the app's MQTT trust store so it uses the platform trust store."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("src", type=Path, help="input APK")
    parser.add_argument("dst", type=Path, help="output APK")
    parser.add_argument("--force", action="store_true", help="overwrite an existing output file")
    args = parser.parse_args(argv)

    expected = os.environ.get("MQTT_CERT_SHA256", "").lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        parser.error("set MQTT_CERT_SHA256 to the reviewed MQTT certificate SHA-256 (hex)")
    if args.src.resolve() == args.dst.resolve() or (args.dst.exists() and not args.force):
        parser.error("use a distinct output path or --force to replace an existing output")

    patches: dict[str, bytes] = {}
    seen: set[str] = set()
    try:
        with zipfile.ZipFile(args.src) as archive:
            for info in archive.infolist():
                name = info.filename
                if not name.endswith(".dex"):
                    continue
                if name in seen:
                    raise PatchError(f"duplicate archive entry: {name}")
                seen.add(name)
                try:
                    patched = patch_dex(archive.read(info), expected)
                except (PatchError, ValueError, struct.error) as exc:
                    raise PatchError(f"{name}: {exc}") from exc
                if patched is not None:
                    if patches:
                        raise PatchError("certificate found in multiple DEX files")
                    patches[name] = patched

        if not patches:
            raise PatchError("no matching MQTT certificate")
        args.dst.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=args.dst.parent) as tmp:
            output = Path(tmp) / "checked.apk"
            repack_apk(args.src, output, patches)
            with zipfile.ZipFile(output) as archive:
                for name, data in patches.items():
                    if archive.read(name) != data:
                        raise PatchError(f"{name}: output differs from validated DEX")
            output.replace(args.dst)
    except (PatchError, OSError, KeyError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"verified {args.dst}: one matching certificate in {next(iter(patches))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
