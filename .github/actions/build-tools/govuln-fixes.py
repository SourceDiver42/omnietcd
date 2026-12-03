#!/usr/bin/env python3
"""Read govulncheck -format json on stdin; print module@fixed_version for every
non-stdlib module with a known fix (highest fixed version per module)."""
import json, sys

def key(v):
    # semver-ish ordering, good enough for picking the max fixed version
    core = v.lstrip("v").split("-")[0].split("+")[0]
    return tuple(int(x) for x in core.split(".") if x.isdigit()), v

dec, s, i, best = json.JSONDecoder(), sys.stdin.read(), 0, {}
while i < len(s):
    while i < len(s) and s[i].isspace():
        i += 1
    if i >= len(s):
        break
    obj, i = dec.raw_decode(s, i)
    f = obj.get("finding")
    if not f or not f.get("fixed_version"):
        continue
    mod = f["trace"][0].get("module")
    if not mod or mod == "stdlib":
        continue
    if mod not in best or key(f["fixed_version"]) > key(best[mod]):
        best[mod] = f["fixed_version"]
for mod, ver in sorted(best.items()):
    print(f"{mod}@{ver}")
