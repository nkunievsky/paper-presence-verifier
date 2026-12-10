"""Publish one certificate and its linked PDF together on a GitHub repository's default branch."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import shutil
import tempfile


def check_github_setup(destination):
    from publication import gh_path
    executable = gh_path()
    if destination == "github" and not shutil.which("git"):
        raise ValueError("Can’t publish to a GitHub repository because Git was not found. Install Git and try again.")
    try:
        result = subprocess.run([executable, "api", "--hostname", "github.com", "user", "--jq", ".login"],
                                capture_output=True, text=True, timeout=15,
                                env=dict(os.environ, GH_PROMPT_DISABLED="1"))
    except subprocess.TimeoutExpired:
        raise ValueError("Can’t reach GitHub to check your account. Check your connection and try again.") from None
    if result.returncode:
        message = result.stderr.lower()
        if any(text in message for text in ("gh auth login", "http 401", "bad credentials",
                                            "requires authentication", "not logged", "gh_token")):
            raise ValueError("Can’t publish to GitHub because GitHub CLI has no valid sign-in for github.com. "
                             "Run gh auth login --hostname github.com in a terminal, then try again.")
        raise ValueError("Can’t verify your GitHub account. Check your connection and run gh auth status --hostname github.com.")
    return {"login": result.stdout.strip()}


def repository_name(value):
    match = re.fullmatch(r"(?:https://github\.com/)?([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+)/?", value.strip())
    if not match:
        raise ValueError("Enter a GitHub repository as owner/repository or its github.com URL")
    owner, repo = match.groups()
    repo = repo.removesuffix(".git")
    if not repo or repo in (".", ".."):
        raise ValueError("Invalid GitHub repository name")
    return f"{owner}/{repo}"


def writable_repository(target, gh):
    repo = repository_name(target)
    try:
        info = json.loads(gh("api", "--hostname", "github.com", "repos/" + repo))
    except ValueError as error:
        if "HTTP 404" in str(error):
            raise ValueError(f"GitHub could not find {repo} for the signed-in account. Check the repository URL and account access.") from None
        raise
    repo = repository_name(info["full_name"])
    if info.get("archived") or info.get("permissions", {}).get("push") is False:
        raise ValueError(f"Your GitHub account needs write access to {repo}")
    return {"repository": repo, "branch": info["default_branch"], "public": info.get("private") is False}


def publish_repository(target, certificate, make_pdf, check_pdf, gh, gh_path):
    info = writable_repository(target, gh)
    repo, branch = info["repository"], info["branch"]
    prefix = "papers/" + hashlib.sha256(certificate).hexdigest()
    cert_path = prefix + "/certificate.json"
    pdf_path = prefix + "/paper.pdf"
    remote = f"https://github.com/{repo}.git"
    # No checkout, hooks or workspace staging. Only the two supplied byte strings enter the index.
    with tempfile.TemporaryDirectory(prefix="presence-github-") as tmp:
        folder = Path(tmp)
        git_options = ["git", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=",
                       "-c", "credential.https://github.com.helper=!" + shlex.quote(gh_path) + " auth git-credential",
                       "-c", "user.name=Paper Presence", "-c", "user.email=paper-presence@users.noreply.github.com"]
        env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_TERMINAL_PROMPT="0", GH_PROMPT_DISABLED="1")

        def git(*args, data=None):
            proc = subprocess.run([*git_options, *args], input=data, capture_output=True,
                                  timeout=180, cwd=folder, env=env)
            if proc.returncode:
                raise ValueError(proc.stderr.decode(errors="replace").strip() or "Git publication failed")
            return proc.stdout

        git("check-ref-format", "refs/heads/" + branch)
        git("clone", "--no-checkout", "--no-tags", "--single-branch", "--filter=blob:none", "--", remote, ".")
        heads = git("for-each-ref", "--format=%(refname)", "refs/heads/").decode().splitlines()
        head = None
        if heads:
            if "refs/heads/" + branch not in heads:
                raise ValueError("The default branch changed while opening the repository. Retry publication.")
            head = git("rev-parse", "HEAD").decode().strip()
            git("read-tree", head)
            for name in ("papers", prefix):
                entry = git("ls-tree", head, "--", name)
                if entry and not entry.startswith(b"040000 tree "):
                    raise ValueError(f"A file already occupies {name} in {repo}")

        def existing(name):
            if not head:
                return None
            entry = git("ls-tree", head, "--", name)
            if not entry:
                return None
            if not entry.startswith(b"100644 blob "):
                raise ValueError(f"Expected a regular file at {name} in {repo}")
            return git("cat-file", "blob", head + ":" + name)

        def commit_file(name, content, parent, message):
            blob = git("hash-object", "-w", "--stdin", data=content).decode().strip()
            git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
            tree = git("write-tree").decode().strip()
            parents = ["-p", parent] if parent else []
            return git("commit-tree", tree, *parents, "-m", message).decode().strip()

        saved_cert = existing(cert_path)
        saved_pdf = existing(pdf_path)
        if saved_cert is not None:
            if saved_cert != certificate:
                raise ValueError("The repository already contains different certificate bytes at this edition path")
            cert_commit = git("log", "-1", "--format=%H", head, "--", cert_path).decode().strip()
        else:
            if saved_pdf is not None:
                raise ValueError("A PDF already occupies this edition path without its certificate")
            cert_commit = commit_file(cert_path, certificate, head, "Publish Paper Presence certificate")

        url = f"https://github.com/{repo}/blob/{cert_commit}/{cert_path}"
        if saved_pdf is not None:
            check_pdf(saved_pdf, url)
            pdf_commit = head
            pdf = saved_pdf
        else:
            pdf = make_pdf(url)
            check_pdf(pdf, url)
            pdf_commit = commit_file(pdf_path, pdf, head if saved_cert is not None else cert_commit,
                                     "Publish certified paper with its certificate link")
            # Both new commits become visible in a single fast-forward branch update.
            git("push", "--no-follow-tags", "origin", pdf_commit + ":refs/heads/" + branch)
        return url, pdf, f"https://github.com/{repo}/blob/{pdf_commit}/{pdf_path}", info["public"]

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check the GitHub account before publication")
    parser.add_argument("destination", choices=("github", "gist"))
    parser.add_argument("--repository", help="Check access to the existing destination before allocation")
    args = parser.parse_args()
    try:
        if args.repository:
            from publication import gh
            result = writable_repository(args.repository, gh)
        else:
            result = check_github_setup(args.destination)
    except (ValueError, OSError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(result))
