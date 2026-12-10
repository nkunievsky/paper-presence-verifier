"""Observe the English abstract from pixels in the certified PDF's first page."""
import csv
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unicodedata
from statistics import median

from build import canonical

POLICY = "poppler-cropbox-2000-tesseract-eng-page1-v1"
HEADING = re.compile(r"abstract\s*[.:]?", re.I)
END = re.compile(r"(?:(?:1|I)[.)]?\s+)?(?:introduction|background|overview)\s*[.:]?", re.I)


def executable(name):
    path = shutil.which(name)
    if path:
        return path
    for directory in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"):
        candidate = Path(directory) / name
        if candidate.is_file():
            return str(candidate)
    raise ValueError(f"Install {name} to read the abstract from the rendered PDF")


def observe(pdf):
    with tempfile.TemporaryDirectory(prefix="presence-visible-") as temporary:
        root = Path(temporary)
        source = root / "certified.pdf"
        source.write_bytes(pdf)
        def run(args):
            try:
                return subprocess.run(args, capture_output=True, check=True, timeout=60).stdout
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
                raise ValueError("Could not read the visible abstract from the PDF") from e
        run([executable("pdftoppm"), "-f", "1", "-l", "1", "-singlefile", "-cropbox",
             "-scale-to", "2000", "-gray", "-png", str(source), str(root / "page")])
        tsv = run([executable("tesseract"), str(root / "page.png"), "stdout", "-l", "eng", "--psm", "3", "tsv"])
    lines = {}
    for row in csv.DictReader(io.StringIO(tsv.decode("utf-8")), delimiter="\t", quoting=csv.QUOTE_NONE):
        if row["level"] == "5" and row["text"].strip():
            key = (row["block_num"], row["par_num"], row["line_num"])
            lines.setdefault(key, []).append(row)
    rows = list(lines.values())
    text = [" ".join(w["text"] for w in line) for line in rows]
    starts = [i for i, line in enumerate(text) if HEADING.fullmatch(line)]
    if len(starts) != 1:
        raise ValueError("Page one must show one readable, standalone Abstract heading")
    start = starts[0] + 1
    ends = [i for i in range(start, len(text)) if END.fullmatch(text[i])]
    if len(ends) > 1:
        raise ValueError("Ambiguous boundary after the visible Abstract heading")
    if not ends:
        raise ValueError("Show the complete abstract followed by an Introduction, Background, or Overview heading on page one")
    end = ends[0]
    words = [w for line in rows[start:end] for w in line]
    if (len(words) < 4 or min((int(w["height"]) for w in words if len(w["text"]) > 2), default=0) < 8
            or median(float(w["conf"]) for w in words) < 75):
        raise ValueError("The rendered abstract is empty, too small, or unreadable")
    abstract = unicodedata.normalize("NFKC", " ".join(text[start:end])).strip()
    return abstract


def commitment(pdf_hash, text, salt):
    return hashlib.sha256(canonical([POLICY, pdf_hash, salt, text])).hexdigest()


def descriptor(pdf_hash, opening):
    return {"policy": POLICY, "commitment": commitment(pdf_hash, opening["text"], opening["salt"])}


def read_opening(pdf):
    import secrets
    return {"salt": secrets.token_hex(32), "text": observe(pdf)}
