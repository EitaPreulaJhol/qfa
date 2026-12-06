#!/usr/bin/env python3
"""Renames what still names QEMU in a built qemu-ga.exe, in place and the
same way at every use (same length): "qemu" -> "hlth", any case."""
import re
import sys

path = sys.argv[1]
data = open(path, "rb").read()


def swap(m):
    out = bytearray(b"hlth")
    for i, c in enumerate(m.group(0)):
        if 0x41 <= c <= 0x5A:  # upper case stays upper case
            out[i] -= 0x20
    return bytes(out)


data, n = re.subn(rb"(?i)qemu", swap, data)
open(path, "wb").write(data)
print(f"== qfa: {n} names renamed in {path}")
