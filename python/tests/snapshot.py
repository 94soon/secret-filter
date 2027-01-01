"""Lists the findings in a folder like `secret-filter-tools snapshot DIR`, or the hash of each
masked text like `wasm/snapshot.ts`, so that the output can be compared:

    python snapshot.py DIR [all | masked]

Files that are not UTF-8 are left out.
"""

import hashlib
import json
import sys
from pathlib import Path

from secret_filter import Filter

folder = Path(sys.argv[1])
mode = sys.argv[2] if len(sys.argv) > 2 else ""
filter = Filter()
for place in folder.rglob("*"):
    if not place.is_file():
        continue
    try:
        text = place.read_bytes().decode()
    except UnicodeDecodeError:
        continue
    file = place.relative_to(folder).as_posix()
    options = {"nearby": True, "skip_non_secrets": file, "copies": True} if mode else {"path": file}
    found = filter.find(text, **options)
    if mode == "masked":
        masked = filter.mask(text, found, lambda item: f"[{item.rule} 비밀 😀 {item.line}]")
        rows = [{"file": file, "sha256": hashlib.sha256(masked.encode()).hexdigest()}]
    else:
        rows = [
            {
                "file": file,
                "start": len(text[: item.start].encode()),
                "end": len(text[: item.end].encode()),
                "rule": item.rule,
                "class": item.class_.capitalize(),
            }
            for item in found
        ]
    for row in rows:
        print(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
