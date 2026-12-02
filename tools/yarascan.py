"""YARA over files (runs inside gauntlet-tools).

  yarascan.py compile <rules.yar> <out.yarc>
  yarascan.py scan <rules.yarc> <list-file> <out.json>
"""

from __future__ import annotations

import json
import os
import sys

import yara

EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
MAX_BYTES = 1024**3


def main() -> int:
    if sys.argv[1] == "compile":
        yara.compile(filepath=sys.argv[2], externals=EXTERNALS).save(sys.argv[3])
        return 0
    rules = yara.load(sys.argv[2])
    out, errors = [], []
    for path in (l.strip() for l in open(sys.argv[3])):
        if not path or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            continue
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lstrip(".").lower()
        try:
            matches = rules.match(path, timeout=120, externals={
                "filename": name, "filepath": os.path.dirname(path), "extension": ext, "filetype": ext.upper()})
        except yara.Error as exc:
            errors.append(f"{path}: {exc}")
            continue
        for m in matches:
            out.append({"path": path, "rule": m.rule, "namespace": m.namespace, "tags": list(m.tags),
                        "meta": {k: v for k, v in m.meta.items() if isinstance(v, (str, int, float, bool))}})
    with open(sys.argv[4], "w") as fh:
        json.dump({"matches": out, "errors": errors}, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
