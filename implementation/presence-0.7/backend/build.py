"""Trusted local builder. It attests execution; it does NOT prove it in ZK."""
import hashlib
import io
import secrets
import zipfile
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import textwrap

EXCLUDE = {".git", ".venv", "venv", "node_modules", "__pycache__", ".presence-output"}
EXTENSIONS = {".tex", ".bib", ".bbl", ".bst", ".sty", ".cls", ".png", ".jpg", ".jpeg",
              ".pdf", ".eps", ".svg", ".csv", ".txt", ".md", ".json"}
MAX_TOTAL = 64 * 1024 * 1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def latex_preview(entry):
    path = PurePosixPath(entry)
    return path.with_suffix(".pdf").as_posix() if path.suffix.lower() == ".tex" else None


def source_manifest(files):
    return [{"path": p, "sha256": digest(data), "size": len(data)} for p, data in sorted(files.items())]


def matches_legacy_preview(files, preview_name, preview, expected, *, check_prefixes=False):
    # Older recorders committed to the preview alongside the actual inputs.
    manifest = source_manifest(files)
    output = {"path": preview_name, "sha256": digest(preview), "size": len(preview)}
    manifest.append(output)
    manifest.sort(key=lambda item: item["path"])
    if digest(canonical(manifest)) == expected:
        return True
    if check_prefixes:
        # A concurrent TeX build could have completed the PDF after the snapshot.
        # Bound the recovery cost even for projects with many manifest entries.
        limit = min(len(preview), 256 * 1024, MAX_TOTAL // len(canonical(manifest)))
        prefix = hashlib.sha256()
        for size in range(limit + 1):
            output.update(size=size, sha256=prefix.hexdigest())
            if digest(canonical(manifest)) == expected:
                return True
            prefix.update(preview[size:size + 1])
    return False


def source_snapshot(root, entry):
    root = Path(root).resolve(strict=True)
    rel = PurePosixPath(entry)
    if not entry or rel.is_absolute() or ".." in rel.parts or "\\" in entry:
        raise ValueError("Entry point must be a relative project path")
    files = {}
    total = 0
    preview = latex_preview(entry)
    for current, directories, names in os.walk(root, followlinks=False):
        directories[:] = sorted(d for d in directories if not d.startswith(".") and d not in EXCLUDE)
        for d in directories:
            if (Path(current) / d).is_symlink():
                raise ValueError("Source directory symlinks are not supported")
        for name in sorted(names):
            path = Path(current) / name
            if name.startswith(".") or path.suffix.lower() not in EXTENSIONS:
                continue
            relative = path.relative_to(root).as_posix()
            if relative == preview:
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError("Source file symlinks are not supported")
            with path.open("rb") as stream:
                data = stream.read(MAX_TOTAL + 1)
            total += len(data)
            if total > MAX_TOTAL or len(files) >= 2000:
                raise ValueError("Project exceeds 64 MB / 2000 source files; choose a smaller folder")
            files[relative] = data
    if entry not in files:
        raise ValueError("Entry point is missing or excluded from the snapshot")
    return files, digest(canonical(source_manifest(files)))


def text_pdf(text):
    """Small deterministic UTF-8 text -> Latin-1 PDF renderer for a runnable demo."""
    try:
        text.encode("latin-1")
    except UnicodeEncodeError as e:
        raise ValueError("The demo text renderer supports Latin-1; use LaTeX for other scripts") from e
    lines = []
    for line in text.splitlines():
        lines.extend(textwrap.wrap(line, 85, replace_whitespace=False) or [""])
    pages = [lines[i:i + 52] for i in range(0, len(lines), 52)] or [[""]]
    if len(pages) > 100:
        raise ValueError("Text renderer is limited to 100 pages")
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"", b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    kids = []
    for page in pages:
        page_id = len(objects) + 1
        kids.append(f"{page_id} 0 R")
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {page_id + 1} 0 R >>".encode())
        commands = [b"BT /F1 10 Tf 14 TL 48 744 Td"]
        for line in page:
            escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            commands.append(b"(" + escaped.encode("latin-1") + b") Tj T*")
        commands.append(b"ET")
        stream = b"\n".join(commands)
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"\nendstream")
    objects[1] = f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(kids)}] >>".encode()
    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
    start = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(pdf)


def duration(ms):
    seconds, fraction = divmod(ms, 1000)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    parts = []
    if hours:
        parts.append(f"{hours} h")
    if minutes or hours:
        parts.append(f"{minutes} min")
    parts.append(
        (f"{seconds}.{fraction:03d}".rstrip("0") if fraction else str(seconds)) + " sec"
    )
    return " ".join(parts)


def build_project(root, entry, profile, expected_root, receipt_values=None, *, archive_salt=None, comment_mode=None):
    files, snapshot = source_snapshot(root, entry)
    if snapshot != expected_root:
        raise ValueError("Project changed after recording stopped. Resume the session before finalizing.")
    pdf, engine = render_snapshot(files, entry, profile, receipt_values, comment_mode=comment_mode)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        # A private nonce keeps the published digest from identifying guessed sources.
        bundle.comment = (archive_salt or secrets.token_bytes(32)).hex().encode()
        for name, contents in sorted(files.items()):
            bundle.writestr(zipfile.ZipInfo(name), contents, compress_type=zipfile.ZIP_DEFLATED)
    result = {"source_archive": archive.getvalue(), "pdf": pdf, "source_root": snapshot, "engine": engine, "profile": profile, "receipt_values": receipt_values}
    if profile == "pdflatex-v1":
        from consolidate import UnsupportedInput, consolidate, source_descriptor
        try:
            result["judge_source"] = source_descriptor(bytes.fromhex(bundle.comment.decode()), consolidate(files, entry))
        except (UnsupportedInput, UnicodeDecodeError):
            pass  # The edition remains eligible for its own independently earned time.
    return result


def render_snapshot(files, entry, profile, receipt_values=None, *, draft=False, comment_mode=None):
    if profile == "text-pdf-v1":
        content = files[entry].decode("utf-8")
        if receipt_values and len(receipt_values) == 5 and receipt_values[4]:
            recorded, modeled, active_ms, _, _ = receipt_values
            content += f"\n\nCombined recorded project presence: {duration(recorded * 1000)} (person-time)."
            if active_ms is not None:
                content += f" Estimated active project time: {duration(active_ms)} over {duration(modeled * 1000)} of modeled person-time."
        pdf = text_pdf(content)
        engine = "builtin-text-pdf-v1"
    elif profile == "pdflatex-v1":
        executable = shutil.which("pdflatex")
        if not executable:
            candidate = Path("/Library/TeX/texbin/pdflatex")
            executable = str(candidate) if candidate.is_file() else None
        if not executable:
            raise ValueError("pdflatex is not installed; install TeX or use a .txt/.md demo")
        engine = subprocess.check_output([executable, "--version"], timeout=10).decode().splitlines()[0]
        # This is a trusted LOCAL build, not an OS sandbox for hostile TeX.
        with tempfile.TemporaryDirectory(prefix="presence-build-") as temp:
            base = Path(temp)
            for relative, data in files.items():
                destination = base / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                if relative == entry and receipt_values is not None:
                    from tex_statement import definitions
                    data = definitions(*receipt_values) + data
                elif relative == entry and draft:
                    from tex_statement import pending_definitions
                    data = pending_definitions() + data
                destination.write_bytes(data)
            output = base / "_output"
            output.mkdir()
            env = os.environ.copy()
            env.update(openin_any="p", openout_any="p", SOURCE_DATE_EPOCH="0", FORCE_SOURCE_DATE="1")
            def compile_pdf():
                for _ in range(2):
                    run = subprocess.run([executable, "-no-shell-escape", "-interaction=nonstopmode",
                                          "-halt-on-error", "-jobname=paper", "-output-directory=_output",
                                          "./" + entry], cwd=base, env=env, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, timeout=60)
                    if run.returncode:
                        raise ValueError("LaTeX build failed. Check the source and prebuilt .bbl, or try the text demo.")
                return (output / "paper.pdf").read_bytes()

            pdf = compile_pdf()
            if receipt_values and (comment_mode == "add" or (len(receipt_values) == 6 and comment_mode != "omit")):
                from publication import has_inline_proof, has_statement
                has_receipt = has_statement if len(receipt_values) == 6 and receipt_values[5] else has_inline_proof
                if not has_receipt(pdf):
                    # Standard LaTeX titles support an author note via \thanks.
                    # Prefer the existing manuscript macro when the author placed one.
                    hook = rb"\makeatletter\AtBeginDocument{\g@addto@macro\@author{\thanks{\PaperPresenceStatement{}}}}\makeatother"
                    main = base / entry
                    source = main.read_bytes()
                    main.write_bytes(hook + b"\n" + source)
                    try:
                        pdf = compile_pdf()
                    except ValueError:
                        if comment_mode != "add":
                            raise
                        # The unmodified paper compiled, but this class rejects author notes.
                    if not has_receipt(pdf) and comment_mode == "add":
                        # Classes without a printed author block get a visible closing note.
                        main.write_bytes(rb"\AtEndDocument{\par\noindent\PaperPresenceStatement{}\par}" + b"\n" + source)
                        pdf = compile_pdf()
                    if not has_receipt(pdf):
                        raise ValueError(r"Place \footnote{\PaperPresenceStatement{}} beside the author name in the title.")
    else:
        raise ValueError("Unsupported build profile")
    if not pdf.startswith(b"%PDF-") or len(pdf) > 16 * 1024 * 1024:
        raise ValueError("Build did not produce a supported PDF (maximum 16 MB)")
    return pdf, engine

