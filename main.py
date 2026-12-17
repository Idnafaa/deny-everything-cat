#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deny Everything: ship the caught-on-the-keyboard cat picture.

The artwork sits beside this script as picture.jpg. Before anything is
written out, the file is checked against the bounty gate: a whole JPEG
(or PNG) image, exactly 1024 by 1024 pixels, no larger than 1 MiB.
Only a picture that passes every check is copied to entry.png in the
output folder the harness points us at.
"""

import os
import shutil
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "picture.jpg"
ENTRY_NAME = "entry.png"
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
MAX_BYTES = 1_048_576  # 1 MiB gate


def jpeg_dimensions(data):
    """Walk JPEG segments until the start-of-frame marker gives size."""
    if len(data) < 4 or data[0] != 0xFF or data[1] != 0xD8:
        return None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            return None
        marker = data[pos + 1]
        if marker in (0xC0, 0xC1, 0xC2):
            height, width = struct.unpack(">HH", data[pos + 5 : pos + 9])
            return width, height
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        segment_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        if segment_len < 2:
            return None
        pos += 2 + segment_len
    return None


def png_dimensions(data):
    """Read width and height from a PNG IHDR chunk."""
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    if data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def check_picture(path):
    """Return the byte count when the picture satisfies the gate."""
    if not path.is_file():
        raise SystemExit(f"missing picture: {path}")
    data = path.read_bytes()
    if not data:
        raise SystemExit("picture is empty")
    if len(data) > MAX_BYTES:
        raise SystemExit(f"picture is {len(data)} bytes, over the 1 MiB gate")
    dims = jpeg_dimensions(data) or png_dimensions(data)
    if dims is None:
        raise SystemExit("picture is neither a whole JPEG nor a PNG")
    if dims != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise SystemExit(
            f"picture is {dims[0]}x{dims[1]}, gate wants "
            f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )
    return len(data)


def output_dir():
    """Harness output folder, with sensible fallbacks for local runs."""
    for var in ("MAKEFUN_OUTPUT_DIR", "OUTPUT_DIR"):
        value = os.environ.get(var)
        if value:
            return Path(value)
    return Path("/output")


def main():
    size = check_picture(SOURCE)
    target_dir = output_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    destination = target_dir / ENTRY_NAME
    shutil.copyfile(SOURCE, destination)
    written = check_picture(destination)
    if written != size:
        raise SystemExit("copied picture changed size on the way out")
    print(f"wrote {destination} ({written} bytes, "
          f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
