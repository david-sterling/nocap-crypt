#!/usr/bin/env python3
"""Write the licence texts of everything linked into a nocap-crypt binary.

Usage: third-party-licenses.py --target <triple> [--features <f>] <output>

Walks the dependency graph cargo resolves for nocap-crypt-cli on that
target with those features, following only normal dependencies (what
ends up in the binary; build scripts and tests do not), and copies each
third-party crate's licence files out of its source directory. The
AWS-LC crates carry the C library's own licences in a subdirectory;
those are included too. Fails if a crate has no licence text at all,
so an archive is never published with a gap.
"""
import argparse
import json
import pathlib
import subprocess
import sys

NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
# Licence texts of the C sources vendored by the AWS-LC crates.
VENDORED = ("aws-lc/LICENSE", "aws-lc/NOTICE", "aws-lc/third_party/*/LICENSE*",
            "aws-lc/third_party/*/*/LICENSE*", "aws-lc/third_party/*/COPYING*")


def licence_files(root: pathlib.Path):
    found = [p for p in sorted(root.iterdir())
             if p.is_file() and p.name.upper().startswith(NAMES)]
    for pattern in VENDORED:
        found += [p for p in sorted(root.glob(pattern)) if p.is_file()]
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--features", default="")
    ap.add_argument("output")
    args = ap.parse_args()

    cmd = ["cargo", "metadata", "--locked", "--format-version", "1",
           "--filter-platform", args.target]
    if args.features:
        cmd += ["--features", ",".join(f"nocap-crypt-cli/{f}" for f in args.features.split(","))]
    meta = json.loads(subprocess.run(cmd, check=True, capture_output=True, encoding="utf-8").stdout)

    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(i for i, p in packages.items() if p["name"] == "nocap-crypt-cli")

    linked, stack = set(), [root]
    while stack:
        pid = stack.pop()
        if pid in linked:
            continue
        linked.add(pid)
        for dep in nodes[pid]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                stack.append(dep["pkg"])

    third_party = sorted((packages[i] for i in linked if packages[i]["source"]),
                         key=lambda p: (p["name"], p["version"]))
    missing = []
    with open(args.output, "w", encoding="utf-8", newline="\n") as out:
        out.write("Third-party software in this nocap-crypt binary\n"
                  f"target: {args.target}    features: {args.features or '(none)'}\n\n"
                  "Each component below is linked into the executable (or, for the AWS-LC\n"
                  "FIPS module on Windows and macOS, shipped beside it). Its licence text\n"
                  "follows its name.\n\n")
        for p in third_party:
            out.write(f"  {p['name']} {p['version']}  ({p.get('license') or 'see text'})\n")
        for p in third_party:
            files = licence_files(pathlib.Path(p["manifest_path"]).parent)
            if not files:
                missing.append(f"{p['name']} {p['version']}")
                continue
            for f in files:
                rel = f.relative_to(pathlib.Path(p["manifest_path"]).parent).as_posix()
                out.write("\n" + "=" * 78 + f"\n{p['name']} {p['version']} -- {rel}\n" + "=" * 78 + "\n\n")
                out.write(f.read_text(encoding="utf-8", errors="replace").rstrip() + "\n")
    if missing:
        sys.exit("no licence text found for: " + ", ".join(missing))
    print(f"{args.output}: {len(third_party)} components")


if __name__ == "__main__":
    main()
