"""Resolve a reviewed MQTT certificate to a DER fingerprint before a build."""

import base64
import hashlib
import os
from pathlib import Path
import re
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


def read_certificate(path: Path) -> x509.Certificate:
    """Accept exactly one public certificate, with no trailing keys or bundles."""
    lines = path.read_bytes().strip().splitlines()
    if len(lines) < 3 or lines[0] != b"-----BEGIN CERTIFICATE-----" or lines[-1] != b"-----END CERTIFICATE-----":
        raise ValueError("expected one PEM certificate")
    der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    cert = x509.load_der_x509_certificate(der)
    if cert.public_bytes(Encoding.DER) != der:
        raise ValueError("unexpected data after certificate")
    return cert


def resolve(path: Path, expected: str) -> str:
    """Require at least one trusted input and agreement when both are given."""
    expected = expected.lower()
    if expected and not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("MQTT_CERT_SHA256 must contain exactly 64 hexadecimal digits")
    if path.is_symlink():
        raise ValueError("refusing a symlinked MQTT certificate")
    if not path.exists():
        if not expected:
            raise ValueError("provide certs/mqtt-trust.pem or MQTT_CERT_SHA256")
        return expected
    if not path.is_file():
        raise ValueError("expected a regular MQTT certificate file")
    cert = read_certificate(path)
    digest = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    if expected and digest != expected:
        raise ValueError("mqtt-trust.pem disagrees with MQTT_CERT_SHA256")
    try:
        ca = str(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        ca = "unspecified"
    print(f"MQTT subject: {cert.subject.rfc4514_string()!r}", file=sys.stderr)
    print(f"MQTT issuer: {cert.issuer.rfc4514_string()!r}", file=sys.stderr)
    print(f"MQTT CA flag: {ca}", file=sys.stderr)
    return digest


if __name__ == "__main__":
    try:
        fingerprint = resolve(Path(sys.argv[1]), os.environ.get("MQTT_CERT_SHA256", ""))
    except (ValueError, OSError, x509.DuplicateExtension) as exc:
        raise SystemExit(f"Invalid MQTT certificate configuration: {exc}") from exc
    print(f"MQTT certificate SHA-256: {fingerprint}", file=sys.stderr)
    print(fingerprint)
