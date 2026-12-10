"""Fit pooled nonoverlapping SWELL event-count distributions for the offline Chrome lab."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
MOUSE = {"clicked": 1, "doubleclicked": 1, "wheel turned": 2, "dragged": 3}


def read_events(path, digest):
    raw = path.read_bytes()
    if hashlib.sha1(raw).hexdigest() != digest:
        raise ValueError(f"Dataset checksum mismatch for {path.name}")
    for event in ET.fromstring(raw).iter("Event"):
        kind = event.findtext("EventType")
        stamp = event.findtext("TimeStamp")
        if stamp is None and kind == "Other":
            continue
        dt = datetime.fromisoformat(stamp.rstrip("Z")[:26]).replace(tzinfo=timezone.utc)
        channel = 0 if kind == "Keyboard" else MOUSE.get(event.findtext("EventAction")) if kind == "Mouse" else None
        yield round(dt.timestamp() * 1000000), channel


def fit(folder):
    manifest = json.loads((HERE.parent / "manifest.json").read_text())
    logs = [item for item in manifest if item["source"] == "swell"]
    histograms = {width: Counter() for width in (5, 10, 30, 60)}
    for item in logs:
        events = list(read_events(folder / item["name"], item["sha1"]))
        start = min(t for t, _ in events)
        end = max(t for t, _ in events)
        for width, histogram in histograms.items():
            step = width * 1000000
            bins = [[0] * 4 for _ in range((end - start) // step)]
            for t, channel in events:
                index = (t - start) // step
                if channel is not None and index < len(bins):
                    bins[index][channel] += 1
            histogram.update(map(tuple, bins))
    result = {"recordings": len(logs), "participants": len({re.match(r"a_pp(\d+)", x["name"])[1] for x in logs}), "widths": {}}
    for width, histogram in histograms.items():
        n = histogram.total()
        totals = [sum(v[i] * freq for v, freq in histogram.items()) for i in range(4)]
        result["widths"][width] = {"n": n, "totals": totals,
                                   "joint": [list(v) + [k] for v, k in sorted(histogram.items())]}
        print(width, "seconds:", n, "windows;", totals, "events;", histogram[(0, 0, 0, 0)], "quiet windows")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data_folder", type=Path)
    params = fit(parser.parse_args().data_folder)
    (HERE / "swell-parameters.js").write_text("const SWELL_FIT = " + json.dumps(params, separators=(",", ":")) + ";\n")
