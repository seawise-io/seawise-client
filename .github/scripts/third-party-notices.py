#!/usr/bin/env python3
"""Write the third-party notices shipped in the Agent image.

Input on stdin: one JSON object per Go module linked into the binary, from
  go list -deps -f '{{with .Module}}{{if not .Main}}{"Path":"{{.Path}}","Version":"{{.Version}}","Dir":"{{.Dir}}"}{{end}}{{end}}' ./cmd/seawise-agent
plus one object {"Path":"std","Version":"<go version>","Dir":"<GOROOT>"} for
the Go standard library. Modules of this repository are skipped (LICENSE
covers them). Output is sorted and has no timestamps, so it only changes
when a dependency does. Writes to the file given as the only argument,
or to stdout. Regenerate with `make notices`.
"""
import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_licences", HERE / "check-licences.py")
cl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cl)

OWN = "github.com/seawise-io/seawise-client"
NOTICE_FILE = ("NOTICE", "NOTICE.txt", "NOTICE.md")
RULE = "=" * 78


def licence_files(directory):
    d = pathlib.Path(directory)
    files = sorted(p for p in d.iterdir() if cl.LICENCE_FILE.match(p.name))
    files += [d / n for n in NOTICE_FILE if (d / n).is_file()]
    return files


def render(mods):
    out = [
        "Third-party software in the Seawise.io Agent",
        "",
        "The Agent is MIT licensed (see LICENSE). It includes the following",
        "software, each under its own licence, reproduced below.",
        "",
    ]
    errors = []
    seen = set()
    entries = []
    for m in mods:
        path = m.get("Path", "")
        if m.get("Main") or not path or path == OWN or path.startswith(OWN + "/") or path in seen:
            continue
        seen.add(path)
        if not m.get("Dir"):
            errors.append(f"{path}: not downloaded; run go mod download first")
            continue
        files = licence_files(m["Dir"])
        spdx = cl.licence_of(m["Dir"])
        if not files or not spdx:
            errors.append(f"{path}@{m.get('Version')}: no recognised licence file")
            continue
        entries.append((path, m.get("Version", ""), spdx, files))
    entries.sort(key=lambda e: (e[0] != "std", e[0]))
    for path, version, spdx, _ in entries:
        name = "Go standard library" if path == "std" else path
        out.append(f"  {name} {version} ({spdx})")
    for path, version, spdx, files in entries:
        name = "Go standard library" if path == "std" else path
        out += ["", RULE, f"{name} {version}", f"Licence: {spdx}", RULE]
        for f in files:
            out += ["", f"--- {f.name} ---", ""]
            out.append(f.read_text(encoding="utf-8", errors="replace").rstrip())
    return "\n".join(out) + "\n", errors


def main(argv):
    text, errors = render(cl.modules(sys.stdin))
    for e in errors:
        print(f"::error::{e}", file=sys.stderr)
    if errors:
        return 1
    if argv:
        pathlib.Path(argv[0]).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
