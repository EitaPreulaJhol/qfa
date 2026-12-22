#!/usr/bin/env python3
"""Prints a clang VFS overlay that makes directories case-insensitive."""
import json, os, sys

def tree(d):
    out = []
    for e in sorted(os.scandir(d), key=lambda e: e.name):
        if e.is_dir():
            out.append({"type": "directory", "name": e.name, "contents": tree(e.path)})
        else:
            out.append({"type": "file", "name": e.name, "external-contents": e.path})
    return out

json.dump({"version": 0, "case-sensitive": "false", "use-external-names": "false",
           "roots": [{"type": "directory", "name": d, "contents": tree(d)} for d in sys.argv[1:]]}, sys.stdout)
