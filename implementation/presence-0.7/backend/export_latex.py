"""Expose original TeX files from a receipt-bound source archive."""
import argparse
import errno
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tempfile
import zipfile
import os

from consolidate import UnsupportedInput, consolidate


def save_latex(archive, expected_hash, folders, *, entry=None):
    data = Path(archive).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_hash:
        raise ValueError("Source archive differs from the signed receipt")
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        files = {}
        for info in bundle.infolist():
            relative = PurePosixPath(info.filename)
            if relative.suffix.lower() != ".tex" or info.is_dir():
                continue
            if relative.is_absolute() or ".." in relative.parts or "\\" in info.filename or relative in files:
                raise ValueError("Invalid LaTeX path in the archived project")
            files[relative] = bundle.read(info)
    if not files:
        raise ValueError("The archived LaTeX project contains no .tex files")

    result = {"files": len(files)}
    merged = None
    if entry is not None:
        if PurePosixPath(entry) not in files:
            raise ValueError("Registered main LaTeX file is missing from the signed archive")
        try:
            merged = consolidate({name.as_posix(): content for name, content in files.items()}, entry)
        except UnsupportedInput as error:
            result["consolidation_warning"] = str(error)

    for folder in folders:
        target = Path(folder) / "latex"
        if not target.exists():
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                staged = Path(tmp) / "latex"
                for name, content in files.items():
                    path = staged / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                try:
                    staged.rename(target)
                except OSError as error:
                    if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                        raise
        # Re-export is idempotent. Leave any author edits in existing copies intact.
        if target.is_symlink() or not target.is_dir():
            raise ValueError(f"Expected a LaTeX export directory at {target}")
        for name, content in files.items():
            path = target / name
            if (path.resolve() != target.resolve() / name or not path.is_file()
                    or path.read_bytes() != content):
                raise ValueError(f"Saved LaTeX differs at {path}. Move the latex folder aside and retry.")
        if merged is not None:
            path = Path(folder) / "consolidated.tex"
            with tempfile.NamedTemporaryFile(dir=folder) as tmp:
                tmp.write(merged)
                tmp.flush()
                try:
                    os.link(tmp.name, path)
                except FileExistsError:
                    if path.is_symlink() or not path.is_file() or path.read_bytes() != merged:
                        raise ValueError(f"Saved LaTeX differs at {path}. Move the file aside and retry.")
            result["consolidated"] = str(path)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("expected_hash")
    parser.add_argument("folders", type=Path, nargs="+")
    parser.add_argument("--entry", help="Export a single private source from this registered main file")
    args = parser.parse_args()
    try:
        print(json.dumps(save_latex(args.archive, args.expected_hash, args.folders, entry=args.entry)))
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, str(error) + "\n")
