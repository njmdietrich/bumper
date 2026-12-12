"""Check 64-bit Android ELF load and RELRO alignment in APK splits, without extracting them."""

import argparse
from pathlib import Path
import struct
import sys
import zipfile

PAGE = 16384
PT_LOAD = 1
PT_GNU_RELRO = 0x6474E552
PF_W = 2
HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM = struct.Struct("<IIQQQQQQ")


def problems(stream, size: int) -> list[str]:
    """Read only the ELF64 header and program headers of a little-endian library."""
    header = HEADER.unpack(stream.read(HEADER.size))
    if not header[0].startswith(b"\x7fELF\x02\x01"):
        raise ValueError("expected little-endian ELF64")
    offset, stride, count = header[5], header[9], header[10]
    if offset < HEADER.size or stride != PROGRAM.size or not count or offset + count * stride > size:
        raise ValueError("invalid program header table")
    stream.seek(offset)
    loads = []
    relro_ends = []
    for _ in range(count):
        kind, flags, _, address, _, _, length, alignment = PROGRAM.unpack(stream.read(stride))
        if kind == PT_LOAD:
            loads.append((address, address + length, flags, alignment))
        elif kind == PT_GNU_RELRO and length:
            relro_ends.append(address + length)

    if not loads:
        raise ValueError("missing LOAD segments")
    issues = []
    if any(align < PAGE for _, _, _, align in loads):
        issues.append("LOAD alignment below 16 KB")
    for end in relro_ends:
        # A partial page is safe when no writable data follows in this LOAD.
        if end % PAGE and any(start < end < stop and flags & PF_W for start, stop, flags, _ in loads):
            issues.append(f"RELRO ends at {end:#x} before the end of a writable LOAD")
    return issues


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apks", nargs="+", type=Path)
    args = parser.parse_args()
    checked = affected = 0
    for apk in args.apks:
        with zipfile.ZipFile(apk) as archive:
            for info in archive.infolist():
                if not info.filename.startswith(("lib/arm64-v8a/", "lib/x86_64/")) or not info.filename.endswith(".so"):
                    continue
                checked += 1
                try:
                    with archive.open(info) as stream:
                        issues = problems(stream, info.file_size)
                except (ValueError, struct.error, EOFError) as exc:
                    issues = [f"cannot inspect ELF: {exc}"]
                if issues:
                    affected += 1
                    print(f"{apk.name}: {info.filename}: {', '.join(issues)}", file=sys.stderr)

    print(f"16 KB ELF check: {affected} flagged out of {checked} arm64/x86_64 libraries")
    if affected:
        print("Warning: try an app release with 16 KB compatible libraries. ZIP alignment cannot repair ELF layout.", file=sys.stderr)
    elif not checked:
        print("No 64-bit libraries inspected. Include the ABI split.", file=sys.stderr)
    return 0  # Advisory: the same APKs can still work on devices with 4 KB pages.


if __name__ == "__main__":
    raise SystemExit(main())
