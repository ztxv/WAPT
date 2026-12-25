"""Rebuild the pages in examples/ after the look of the reports changes: python tools/make_examples.py

The results stay as they are. To replace one, copy a scan's result.json into its folder first.
"""

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from wapt import storage
from wapt.files import write_text_atomic

# Reports show the time zone of the computer that writes them. These are for everyone, so they don't say where that is.
os.environ["TZ"] = "UTC0"
if hasattr(time, "tzset"):  # Windows reads TZ by itself
    time.tzset()

EXAMPLES = Path(__file__).parent.parent / "examples"

with tempfile.TemporaryDirectory() as folder:
    scans = Path(folder)
    names = {}
    for example in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
        scan_id = json.loads((example / "result.json").read_text("utf-8"))["scan"]["id"]
        names[scan_id] = example.name
        (scans / scan_id).mkdir()
        shutil.copy(example / "result.json", scans / scan_id)
        (scans / scan_id / "report.html").touch()  # an empty report gets written again
    storage.update_index(scans)
    index = (scans / "index.html").read_text("utf-8")
    for scan_id, name in names.items():
        write_text_atomic(EXAMPLES / name / "report.html", (scans / scan_id / "report.html").read_text("utf-8"))
        index = index.replace(f"{scan_id}/report.html", f"{name}/report.html")
    write_text_atomic(EXAMPLES / "index.html", index)
