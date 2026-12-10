"""Publish a finalized receipt and sign a linked presentation of its original PDF."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from revisions import history_statement
from shared_papers import displayed
from build import canonical, text_pdf, duration

MARKER = b"%PaperPresence-Publication-1 "


def final_xref(body):
    match = re.search(rb"startxref\s+([0-9]+)\s+%%EOF\s*$", body[-256:])
    if not match:
        raise ValueError("Missing final PDF cross-reference")
    return b"\nstartxref\n" + match[1] + b"\n%%EOF\n"


LOCAL_LINK = "certificate.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def summary(p):
    if "team" in p:
        t = displayed(p)
        lines = [f"Combined recorded project presence: {duration(1000*t['recorded_seconds'])} (person-time)."]
        if t["estimated_active_ms"] is not None:
            lines.append(f"Estimated active project time: {duration(t['estimated_active_ms'])} over {duration(1000*t['modeled_seconds'])} of modeled person-time.")
        return lines
    lines = [
        f"Recorded project presence allocated to this paper: {duration(p['credited_seconds']*1000)}."
    ]
    e = p.get("engagement") or {}
    if e.get("estimated_active_ms") is not None:
        lines += [
            f"Estimated time the authors worked on this paper: {duration(e['estimated_active_ms'])}.",
            f"The estimate covers {duration(e['modeled_seconds']*1000)} of recorded presence.",
            "The model measures project activity; individual author identity is unverified.",
        ]
    if p.get("history"):
        lines.append(history_statement(p["credited_seconds"], p["history"]))
    return lines


def valid_link(url):
    if url == LOCAL_LINK:
        return
    parsed = urlsplit(url)
    if (
        not url.isascii()
        or any(ord(c) < 33 or ord(c) > 126 for c in url)
        or len(url) > 1500
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "\\" in url
    ):
        raise ValueError("Use a public HTTPS certificate URL")


def original_pdf(pdf, certificate, trust, *, expected_url=None):
    """Verify the publication signature before extracting the originally certified bytes."""
    p = certificate["payload"]
    if sha(pdf) == p["pdf_sha256"]:
        if expected_url is not None:
            raise ValueError("Expected a signed publication with the repository certificate link")
        return pdf
    head, sep, tail = pdf.rpartition(b"\n" + MARKER)
    if not sep or len(tail) > 8192:
        raise ValueError(
            "PDF bytes do not match the allocation or a signed publication copy"
        )
    ending = final_xref(head)
    if not tail.endswith(ending):
        raise ValueError("Invalid publication trailer")
    obj = json.loads(base64.b64decode(tail[: -len(ending)], validate=True))
    meta = obj["manifest"]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["public_key"])).verify(
            bytes.fromhex(obj["signature"]), canonical(meta)
        )
    except InvalidSignature as error:
        raise ValueError("Invalid publication signature") from error
    n = meta["original_length"]
    if (
        type(n) != int
        or not 0 < n < len(head)
        or meta["kind"] != "paper-presence-publication-v1"
        or meta["allocation"] != p["allocation_id"]
        or meta["registry"] != trust["registry_id"]
        or meta["certificate_sha256"] != sha(canonical(certificate))
        or meta["annotated_body_sha256"] != sha(head)
        or sha(head[:n]) != p["pdf_sha256"]
    ):
        raise ValueError("Publication does not match the signed PDF or certificate")
    if expected_url is not None and meta["proof_url"] != expected_url:
        raise ValueError("Publication points to a different certificate URL")
    valid_link(meta["proof_url"])
    return head[:n]


def proof_links(pages):
    for page in pages:
        for ref in page.annotations or []:
            annot = ref.get_object()
            if annot.get("/PaperPresenceProof") and annot.get("/Subtype") == "/Link":
                action = annot.get("/A")
                if action and action.get("/S") == "/URI" and action.get("/URI") == LOCAL_LINK:
                    yield action


def has_inline_proof(pdf):
    from pypdf import PdfReader
    return next(proof_links(PdfReader(io.BytesIO(pdf)).pages), None) is not None


def has_statement(pdf):
    from pypdf import PdfReader
    pages = PdfReader(io.BytesIO(pdf)).pages
    return any(ref.get_object().get("/PaperPresenceStatement") for page in pages for ref in page.annotations or [])


def annotate(original, certificate, url, signer, author="Authors", *, presentation=None):
    if not author.strip() or len(author) > 120 or not author.isprintable():
        raise ValueError("Specify a printable author name (1 to 120 characters)")
    from pypdf.generic import NameObject, TextStringObject
    from pypdf import PdfReader, PdfWriter
    from pypdf.annotations import Link, Text

    valid_link(url)
    p = certificate["payload"]
    lines = summary(p)
    writer = PdfWriter(io.BytesIO(presentation or original), incremental=True)
    macro_links = list(proof_links(writer.pages))
    for action in macro_links:
        action[NameObject("/URI")] = TextStringObject(url)
    if p["build_profile"] == "pdflatex-v1":
        # A local link already points to the sibling certificate. If the
        # certified edition predates the macro, only a new TeX build can place it.
        if presentation is None and (not macro_links or url == LOCAL_LINK):
            return original
    else:
        first = writer.pages[0].cropbox
        rect = (
            float(first.left) + 6,
            float(first.top) - 26,
            float(first.left) + 24,
            float(first.top) - 8,
        )
        comment = Text(
            rect=rect,
            text="\n".join(
                lines + [f"Proof: {url}", "Open the clickable proof link on the last page."]
            ),
        )
        comment[NameObject("/T")] = TextStringObject(author)
        writer.add_annotation(0, comment)
        page_lines = [
            "Paper Presence | Verification record",
            "",
            *lines,
            "",
            "Open the certificate and embedded proofs",
            "",
            "Allocation: " + p["allocation_id"],
            "Original PDF SHA-256:",
            p["pdf_sha256"],
        ]
        writer.add_page(PdfReader(io.BytesIO(text_pdf("\n".join(page_lines)))).pages[0])
        baseline = 744 - 14 * page_lines.index("Open the certificate and embedded proofs")
        writer.add_annotation(
            len(writer.pages) - 1,
            Link(rect=(46, baseline - 3, 340, baseline + 11), url=url, border=[0, 0, 1]),
        )
    stream = io.BytesIO()
    writer.write(stream)
    body = stream.getvalue()
    if not body.startswith(original):
        raise ValueError("PDF library did not preserve the original bytes")
    meta = dict(
        kind="paper-presence-publication-v1",
        allocation=p["allocation_id"],
        registry=p["registry_id"],
        original_length=len(original),
        annotated_body_sha256=sha(body),
        certificate_sha256=sha(canonical(certificate)),
        proof_url=url,
    )
    trailer = canonical(
        dict(manifest=meta, signature=signer.sign(canonical(meta)).hex())
    )
    # An additional PDF comment immediately before the final EOF. Keep the
    # last startxref close enough for readers with bounded backwards scans.
    return body + b"\n" + MARKER + base64.b64encode(trailer) + final_xref(body)


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        name = tmp.name
    os.replace(name, path)


def gh_path():
    executable = shutil.which("gh") or next(
        (x for x in ["/opt/homebrew/bin/gh", "/usr/local/bin/gh"] if Path(x).is_file()),
        None,
    )
    if not executable:
        raise ValueError(
            "Can’t publish to GitHub because GitHub CLI (gh) was not found. Install GitHub CLI, then run gh auth login."
        )
    return executable


def gh(*args, data=None):
    proc = subprocess.run(
        [gh_path(), *args], input=data, capture_output=True, timeout=90
    )
    if proc.returncode:
        raise ValueError(
            proc.stderr.decode(errors="replace").strip() or "GitHub request failed"
        )
    return proc.stdout


def publish_gist(data, directory):
    # The journal lets a retry finish the local PDF without another upload.
    journal = directory / ".proof-gist.json"
    if journal.exists():
        saved = json.loads(journal.read_text())
        if saved["sha256"] != sha(data):
            raise ValueError(
                "Existing upload record belongs to different certificate bytes"
            )
        ident = saved["id"]
    else:
        request = {
            "description": "Paper Presence allocation certificate and proofs",
            "public": False,
            "files": {"certificate.json": {"content": data.decode("utf-8")}},
        }
        response = json.loads(
            gh(
                "api",
                "--hostname",
                "github.com",
                "--method",
                "POST",
                "gists",
                "--input",
                "-",
                data=canonical(request),
            )
        )
        ident = response["id"]
        atomic(journal, canonical(dict(id=ident, sha256=sha(data))))
    if not re.fullmatch("[0-9a-f]{16,64}", ident):
        raise ValueError("Invalid Gist identifier")
    gist = json.loads(gh("api", "--hostname", "github.com", "gists/" + ident))
    owner = gist["owner"]["login"]
    if not re.fullmatch("[A-Za-z0-9-]+", owner):
        raise ValueError("Invalid Gist owner")
    rev = gist["history"][0]["version"]
    if not re.fullmatch("[0-9a-f]{40}", rev):
        raise ValueError("Invalid Gist revision")
    snapshot = json.loads(gh("api", "--hostname", "github.com", f"gists/{ident}/{rev}"))
    file = snapshot["files"]["certificate.json"]
    if file.get("truncated"):
        from urllib.request import urlopen

        raw = f"https://gist.githubusercontent.com/{owner}/{ident}/raw/{rev}/certificate.json"
        with urlopen(raw, timeout=45) as response:
            remote = response.read(len(data) + 1)
    else:
        remote = file["content"].encode()
    if remote != data:
        raise ValueError("Hosted certificate differs from the verified bytes")
    return f"https://gist.github.com/{owner}/{ident}/{rev}#file-certificate-json"


class CertificateRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        valid_link(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def verify_hosted_certificate(url, data):
    if url == LOCAL_LINK:
        raise ValueError("Enter the full HTTPS link to the uploaded certificate")
    valid_link(url)
    try:
        with build_opener(CertificateRedirect()).open(url, timeout=20) as response:
            hosted = response.read(len(data) + 1)
    except OSError as error:
        raise ValueError(f"Could not read the hosted certificate: {error}") from error
    if hosted != data:
        raise ValueError("The URL must serve the exact exported certificate.json. Check the file and the direct download URL.")


def prepare(directory, state, gist=False, author="Authors", entry_depth=0, certificate_url=None, repository=None, comment_mode=None, hosted_pdf_url=None):
    from registry import verify_certificate
    from notary_trust import local_public_key

    directory = Path(directory)
    state = Path(state)
    data = (directory / "certificate.json").read_bytes()
    cert = json.loads(data)
    pdf = (directory / "paper.pdf").read_bytes()
    trust = json.loads((state / "trust.json").read_text())
    verify_certificate(cert, pdf, trust, personal_key=local_public_key(state))
    keys = json.loads((state / "authority.json").read_text())
    signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["signing_key"]))
    if signer.public_key().public_bytes_raw().hex() != trust["public_key"]:
        raise ValueError("Local publication key does not match the verified registry")
    if sum(bool(target) for target in (gist, certificate_url, repository)) > 1:
        raise ValueError("Choose one publication destination")
    if certificate_url is not None:
        verify_hosted_certificate(certificate_url, data)
    folder = directory / ("github" if repository else "website" if certificate_url else "published" if gist else "share")
    folder.mkdir(exist_ok=True)
    # Exercise the entire local operation before a network write.
    p = cert["payload"]
    chain = p.get("continuity")
    presentation = None
    omit = comment_mode == "omit" or (chain or {}).get("layout") == "no-comment" or (not chain and p.get("pdf_comment") == "omit")
    needs_link = (repository or comment_mode == "add") and p["build_profile"] == "pdflatex-v1" and not has_inline_proof(pdf)
    if not omit and (needs_link or (chain and chain.get("layout") != "author-footnote-v1")):
        from chaining import render_archived_footnote
        presentation = render_archived_footnote(state, pdf, p, p.get("history", []), chain, comment_mode=comment_mode)
    artifact = annotate(pdf, cert, LOCAL_LINK, signer, author, presentation=presentation)
    assert original_pdf(artifact, cert, trust) == pdf
    paper_url = None
    public_pair = False
    if repository:
        from github_publish import publish_repository
        def make_pdf(url):
            return annotate(pdf, cert, url, signer, author, presentation=presentation)

        def check_pdf(candidate, url):
            if omit and candidate != pdf:
                raise ValueError("Expected the original PDF without a comment")
            if original_pdf(candidate, cert, trust, expected_url=None if omit else url) != pdf:
                raise ValueError("The repository PDF differs from the certified edition")

        url, artifact, paper_url, public_pair = publish_repository(repository, data, make_pdf, check_pdf, gh, gh_path())
    else:
        url = publish_gist(data, directory) if gist else certificate_url or LOCAL_LINK
        if url != LOCAL_LINK:
            artifact = annotate(pdf, cert, url, signer, author, presentation=presentation)
            if original_pdf(artifact, cert, trust) != pdf:
                raise ValueError("Published copy did not verify")
    statement_path = None
    if p["build_profile"] == "pdflatex-v1" and not omit:
        from tex_statement import definitions
        p = cert["payload"]
        if not re.fullmatch(r"[a-fA-F0-9-]{36}", p["work_id"]) or not 0 <= entry_depth <= 256:
            raise ValueError("Invalid project path for the LaTeX proof link")
        draft_link = url if url != LOCAL_LINK else "../" * entry_depth + f".presence-output/{p['work_id']}/certificate.json"
        if url == LOCAL_LINK and chain and chain.get("base_certificate"):
            draft_link = draft_link.replace("/certificate.json", "/chained/certificate.json")
        statement_path = directory / "statement.tex"
        t = displayed(p)
        atomic(statement_path, definitions(t["recorded_seconds"], t["modeled_seconds"],
                                           t["estimated_active_ms"], p.get("history", []), "team" in p, chain, draft_link=draft_link))
        if certificate_url:
            atomic(folder / "paper-presence-statement.tex", statement_path.read_bytes())
    atomic(folder / "certificate.json", data)
    atomic(folder / "paper-with-proof.pdf", artifact)
    arxiv = arxiv_warning = None
    if p["build_profile"] == "pdflatex-v1":
        try:
            from arxiv_export import build_arxiv
            pdf_link = paper_url or "paper-with-proof.pdf"
            if hosted_pdf_url:
                valid_link(hosted_pdf_url)
                if url == LOCAL_LINK or hosted_pdf_url == LOCAL_LINK or repository:
                    raise ValueError("A hosted PDF needs a public certificate URL")
                limit = 64 * 1024 * 1024
                with build_opener(CertificateRedirect()).open(hosted_pdf_url, timeout=20) as response:
                    hosted = response.read(limit + 1)
                if len(hosted) > limit or original_pdf(hosted, cert, trust) != pdf:
                    raise ValueError("The hosted PDF must match this signed edition")
                public_pair = True
                pdf_link = hosted_pdf_url
            arxiv = build_arxiv(folder, state, p, url, pdf_link, public_pair)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            # The signed pair is already safe to share; arXiv export can be retried independently.
            arxiv_warning = str(error)
    return {
        "pdf": str(folder / "paper-with-proof.pdf"),
        "certificate": str(folder / "certificate.json"),
        "url": url,
        "paper_url": paper_url,
        "arxiv": arxiv,
        "arxiv_warning": arxiv_warning,
        "statement": str(statement_path) if statement_path else None,
        "inline": bool(statement_path and has_inline_proof(presentation or pdf)),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--author", default="Authors", help="Name shown as author of the PDF comment"
    )
    parser.add_argument("--comment-mode", choices=("add", "omit"))
    parser.add_argument("--entry-depth", type=int, default=0)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--hosted-pdf-url", help="Direct HTTPS URL of the matching PDF for the arXiv statement")
    host = parser.add_mutually_exclusive_group()
    host.add_argument("--github-repository", help="Publish PDF and certificate to the default branch of owner/repository")
    host.add_argument("--certificate-url", help="Direct HTTPS URL of the author's exported certificate")
    host.add_argument(
        "--publish-gist",
        action="store_true",
        help="Upload the certificate to an unlisted GitHub Gist",
    )
    args = parser.parse_args()
    try:
        print(
            json.dumps(
                prepare(args.directory, args.state_dir, args.publish_gist, args.author, args.entry_depth, args.certificate_url, args.github_repository, args.comment_mode, args.hosted_pdf_url)
            )
        )
    except Exception as error:
        sys.exit(str(error))
