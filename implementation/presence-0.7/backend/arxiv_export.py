"""Build a standalone submission from the files actually used by the certified manuscript."""
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from pypdf import PdfReader

from chaining import archived_sources
from publication import atomic
from shared_papers import displayed
from tex_statement import definitions


def compile_source(folder, main):
    executable = shutil.which("latexmk") or "/Library/TeX/texbin/latexmk"
    if not Path(executable).is_file():
        raise ValueError("Install latexmk to build the arXiv sources")
    env = dict(os.environ, openin_any="p", openout_any="p", SOURCE_DATE_EPOCH="0", FORCE_SOURCE_DATE="1")
    env["PATH"] = str(Path(executable).parent) + os.pathsep + env.get("PATH", "")
    run = subprocess.run([executable, "-norc", "-pdf", "-g", "-recorder", "-no-shell-escape",
                          "-interaction=nonstopmode", "-halt-on-error", "./" + main],
                         cwd=folder, env=env, capture_output=True, timeout=150)
    job = Path(main).stem
    if run.returncode:
        log = folder / (job + ".log")
        diagnostic = next((line[2:] for line in log.read_text(errors="replace").splitlines()
                           if line.startswith("! ")), "") if log.is_file() else ""
        raise ValueError("arXiv LaTeX compilation failed" + (": " + diagnostic if diagnostic else ""))
    return (folder / (job + ".pdf")).read_bytes()


def marked_links(pdf):
    return {a["/A"]["/URI"] for page in PdfReader(io.BytesIO(pdf)).pages for ref in page.annotations or []
            if (a := ref.get_object()).get("/PaperPresenceArxiv") and a.get("/PaperPresenceStatement")}


def write_files(root, files):
    for name, data in files.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)


def build_arxiv(folder, state, payload, certificate_url, pdf_url, public):
    entry, sources = archived_sources(state, payload)
    # arXiv compiles at the archive root. Keep the same working directory as the certified build.
    main = Path(entry).name
    if entry != main and main in sources:
        main = "arxiv-" + main
        while main in sources:
            main = "arxiv-" + main
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.tex", main, re.I):
        main = "arxiv-paper.tex"
        while main in sources:
            main = "arxiv-" + main
    times = displayed(payload)
    urls = (certificate_url, pdf_url)
    fixed = definitions(times["recorded_seconds"], times["modeled_seconds"], times["estimated_active_ms"],
                        payload.get("history", []), "team" in payload, payload.get("continuity"), arxiv_links=urls)
    # URLs in comments are human-readable. Hex-encoded PDF destinations handle TeX-special characters.
    comments = "".join("% " + label + ": " + url.replace("^", "%5E") + "\n"
                       for label, url in zip(("Certificate", "Certified PDF"), urls))
    preamble = comments.encode("ascii") + fixed
    manuscript = sources.pop(entry)
    sources[main] = preamble + manuscript
    with tempfile.TemporaryDirectory(prefix="presence-arxiv-") as tmp:
        root = Path(tmp).resolve()
        write_files(root, sources)
        pdf = compile_source(root, main)
        if marked_links(pdf) != set(urls):
            author = rb"\makeatletter\AtBeginDocument{\g@addto@macro\@author{\thanks{\PaperPresenceStatement{}}}}\makeatother"
            closing = rb"\AtEndDocument{\par\noindent\PaperPresenceStatement{}\par}"
            for hook in (author, closing):
                (root / main).write_bytes(preamble + hook + b"\n" + manuscript)
                try:
                    pdf = compile_source(root, main)
                except ValueError:
                    if hook == author:
                        continue
                    raise
                if marked_links(pdf) == set(urls):
                    break
            else:
                raise ValueError("The arXiv copy did not typeset its certified statement and both links")
        job = Path(main).stem
        records = (root / (job + ".fls")).read_text(errors="surrogateescape").splitlines()
        inputs = [line[6:] for line in records if line.startswith("INPUT ")]
        # BibTeX and Biber read their databases in separate processes.
        database = (root / (job + ".fdb_latexmk")).read_text(errors="surrogateescape")
        inputs.extend(re.findall(r'^  "([^"\n]+)" ', database, re.M))
        files = {main: (root / main).read_bytes()}
        for item in inputs:
            actual = (root / item).resolve()
            if actual.is_relative_to(root):
                name = actual.relative_to(root).as_posix()
                if name in sources and name != main:
                    files[name] = sources[name]
        bibliography = root / (job + ".bbl")
        if bibliography.is_file():
            files[bibliography.name] = bibliography.read_bytes()
    # Only ship the dependency set that also compiles in a fresh, isolated directory.
    with tempfile.TemporaryDirectory(prefix="presence-arxiv-check-") as tmp:
        root = Path(tmp)
        write_files(root, files)
        preview = compile_source(root, main)
        if marked_links(preview) != set(urls):
            raise ValueError("Standalone arXiv build is missing its certified statement or links")
    files["00README.json"] = json.dumps({"process":{"compiler":"pdflatex"},
                                          "sources":[{"filename":main,"usage":"toplevel"}]}, indent=2).encode()
    for local_name in ("certificate.json", "paper-with-proof.pdf"):
        if local_name in urls:
            content = (folder / local_name).read_bytes()
            if local_name in files and files[local_name] != content:
                raise ValueError("A manuscript dependency uses the reserved preview filename " + local_name)
            files[local_name] = content
    buf = io.BytesIO()
    with ZipFile(buf, "w", ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
    package = folder / ("arxiv-source.zip" if public else "arxiv-local-preview.zip")
    preview_file = folder / "arxiv-preview.pdf"
    atomic(preview_file, preview)
    atomic(package, buf.getvalue())
    return {"package": str(package), "preview": str(preview_file), "public_links": public}
