#!/usr/bin/env python3
"""Regenerate bins.json (the static copy GitHub Pages serves) from
includes/payloads/Bins.  Run this after adding/removing payloads, then
commit.  Locally, host.py always serves the LIVE listing instead, so this
file only matters for the Pages build."""
import json
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
BINS = os.path.join(ROOT, "includes", "payloads", "Bins")

items = []
if os.path.isdir(BINS):
    for root, dirs, files in os.walk(BINS):
        dirs.sort()
        for fn in sorted(files):
            if fn.lower().endswith((".bin", ".elf")):
                fp = os.path.join(root, fn)
                rel = os.path.relpath(fp, BINS).replace(os.sep, "/")
                items.append({"path": rel, "size": os.path.getsize(fp)})
items.sort(key=lambda it: it["path"].lower())

out = os.path.join(ROOT, "bins.json")
with open(out, "w", encoding="utf-8", newline="\n") as f:
    json.dump(items, f, indent=1)
    f.write("\n")
print("bins.json written: %d entries" % len(items))