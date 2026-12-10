"""Provision the researcher-owned launcher and verify pinned GitHub witness evidence."""
import argparse
import asyncio
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import quote

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from publication import gh_path
from protocol import HOST, encoded, request_bytes, unique_json
from toolchain import executable

SERVICE = "nkunievsky/paper-presence-witness-probe"
REVISION = "5bf25351e43e5b2e791c2c6833fcc1329829b9de"
SIGNER = SERVICE + "/.github/workflows/continuity.yml"
FILENAME = "paper-presence.yml"
DESCRIPTION = "Paper Presence continuity witness launcher"
PURPOSE = "paper-presence-continuity-v1"
ROOT = Path(__file__).with_name("github-trusted-root.jsonl")
DOMAIN = b"paper-presence-connectivity-probe-v1\0"
LAUNCHER = f"""name: Paper Presence witness
run-name: Paper Presence ${{{{ inputs.client_key }}}}
on:
  workflow_dispatch:
    inputs:
      client_key:
        required: true
        type: string
      provider:
        required: true
        type: choice
        options: [gemini, openai, claude]
permissions:
  contents: read
  id-token: write
  attestations: write
jobs:
  witness:
    uses: {SIGNER}@{REVISION}
    with:
      client_key: ${{{{ inputs.client_key }}}}
      provider: ${{{{ inputs.provider }}}}
""".encode()
ASSETS = {
    "darwin-amd64.tgz":"6153d9ec629174882a3adbff2f7dc5a24b4f3bdd7ccc38eaa84fba26eb890311",
    "darwin-arm64.tgz":"f6d58eeec91ad1ec5fd1f7e4a587303772929b2625be5d24068033851c36ff55",
    "linux-amd64":"56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf",
    "linux-arm64":"04a7b7f08bce85d56b26ffe1fdbfbb21a074495a363d16f0783c40e25b5c5281",
}


def gh(*args, body=None):
    r = subprocess.run([gh_path(), *map(str,args)], input=encoded(body) if body is not None else None,
                       capture_output=True, timeout=150, env=dict(os.environ,GH_HOST="github.com",GH_PROMPT_DISABLED="1"))
    if r.returncode:
        raise ValueError(r.stderr.decode(errors="replace").strip() or "GitHub CLI failed")
    return r.stdout


def api(path, method="GET", **fields):
    args = ["api","--hostname","github.com","-X",method,path]
    raw = gh(*args,"--input","-",body=fields) if fields else gh(*args)
    return unique_json(raw) if raw.strip() else None


def repository(repo):
    if not isinstance(repo,str) or not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}",repo):
        raise ValueError("Invalid GitHub witness repository")
    return repo


def lookup(path):
    try:
        return api(path)
    except ValueError as exc:
        if "HTTP 404" in str(exc): return None
        raise


def install_with_git(repo,branch):
    # Some gh sessions can create repos and dispatch Actions but lack the
    # OAuth workflow scope. A configured Git transport can have write access.
    url = "https://github.com/"+repository(repo)+".git"
    path = ".github/workflows/"+FILENAME
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args, data=None):
            r = subprocess.run(["git","-c","core.hooksPath=/dev/null","-c","user.name=Paper Presence",
                "-c","user.email=paper-presence@users.noreply.github.com",*args],
                cwd=tmp,input=data,capture_output=True,timeout=90,env=dict(os.environ,GIT_TERMINAL_PROMPT="0"))
            if r.returncode: raise ValueError("Git could not install the witness workflow")
            return r.stdout.decode().strip()
        git("init","--quiet")
        git("fetch","--depth=1",url,"refs/heads/"+branch)
        parent=git("rev-parse","FETCH_HEAD")
        if git("ls-tree",parent,"--",path): return
        git("read-tree",parent)
        blob=git("hash-object","-w","--stdin",data=LAUNCHER)
        git("update-index","--add","--cacheinfo","100644,"+blob+","+path)
        commit=git("commit-tree",git("write-tree"),"-p",parent,"-m","Set up Paper Presence witness")
        git("push",url,commit+":refs/heads/"+branch)


def provision(name=None, create=False):
    user = api("user")["login"]
    repo = repository(user + "/" + (name or "paper-presence-witness"))
    path = "repos/" + repo
    info = lookup(path)
    if info is None:
        if not create: return {"repository":repo,"status":"missing"}
        try:
            info = api("user/repos","POST",name=repo.split("/")[1],description=DESCRIPTION,private=False,auto_init=True)
        except ValueError:
            info = lookup(path)
            if info is None: raise
    if info["full_name"].lower()!=repo.lower() or info["private"] or info["archived"]:
        return {"repository":repo,"status":"occupied"}
    file_path = path + "/contents/.github/workflows/" + FILENAME
    existing = lookup(file_path+"?ref="+quote(info["default_branch"],safe=""))
    if existing is None:
        if info.get("description") != DESCRIPTION: return {"repository":repo,"status":"occupied"}
        if not create: return {"repository":repo,"status":"incomplete"}
        try:
            api(file_path,"PUT",message="Set up Paper Presence witness",branch=info["default_branch"],
                content=base64.b64encode(LAUNCHER).decode())
        except ValueError as err:
            if not lookup(file_path):
                try: install_with_git(repo,info["default_branch"])
                except (OSError,ValueError,subprocess.TimeoutExpired):
                    raise ValueError("GitHub denied workflow installation. Run gh auth refresh -h github.com -s workflow and try GitHub Actions again. "+str(err)) from None
        existing=api(file_path)
    if base64.b64decode(existing["content"]) != LAUNCHER:
        return {"repository":repo,"status":"occupied"}
    return {"repository":repo,"repository_id":str(info["id"]),"branch":info["default_branch"],"status":"ready"}


def cloudflared(state):
    found = shutil.which("cloudflared")
    if found: return found
    arch = {"aarch64":"arm64","arm64":"arm64","x86_64":"amd64"}.get(platform.machine().lower(),"")
    suffix = platform.system().lower()+"-"+arch+(".tgz" if sys.platform=="darwin" else "")
    if suffix not in ASSETS: raise ValueError("Install cloudflared to use the GitHub witness on this platform")
    folder=state/"witness-tools"/"2026.11.2"
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    dest=folder/"cloudflared"
    if dest.is_file(): return str(dest)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        download=Path(tmp)/"download"
        gh("release","download","2026.11.2","-R","cloudflare/cloudflared","-p","cloudflared-"+suffix,"-O",download)
        if hashlib.sha256(download.read_bytes()).hexdigest()!=ASSETS[suffix]:
            raise ValueError("Cloudflare tunnel client checksum mismatch")
        binary=Path(tmp)/"binary"
        if suffix.endswith(".tgz"):
            with tarfile.open(download) as package:
                member=next(m for m in package if m.isfile() and Path(m.name).name=="cloudflared")
                with binary.open("wb") as out: shutil.copyfileobj(package.extractfile(member),out)
        else: download.rename(binary)
        binary.chmod(0o700)
        binary.replace(dest)
    return str(dest)


def verify_artifact(folder, name, repo, repo_id, run):
    repository(repo)
    if not all(isinstance(x,str) and re.fullmatch("[1-9][0-9]*",x) for x in (repo_id,run)):
        raise ValueError("Invalid GitHub witness identity")
    rows = unique_json(gh("attestation","verify",folder/(name+".json"),"--bundle",folder/(name+".sigstore.json"),
                          "--custom-trusted-root",ROOT,"--repo",repo,"--signer-workflow",SIGNER,
                          "--signer-digest",REVISION,"--deny-self-hosted-runners","--format","json"))
    for row in rows:
        cert=row["verificationResult"]["signature"]["certificate"]
        if (cert["sourceRepositoryIdentifier"]==repo_id and
            cert["runInvocationURI"]==f"https://github.com/{repo}/actions/runs/{run}/attempts/1"):
            return
    raise ValueError("GitHub attestation belongs to another repository or workflow run")


def validate_ready(ready, evidence):
    if (ready.get("purpose")!=PURPOSE or ready["run_id"]!=evidence["run"] or ready["run_attempt"]!="1"
            or ready["repository"]!=evidence["repository"] or ready["repository_id"]!=evidence["repository_id"]
            or not re.fullmatch("[0-9a-f]{64}",ready["notary_key"])):
        raise ValueError("Unexpected authenticated GitHub witness identity")


def verify_evidence(evidence, session):
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for name in ("ready","receipt"):
            for suffix in (".json",".sigstore.json"):
                data=base64.b64decode(evidence["artifacts"][name+suffix],validate=True)
                if len(data)>256000: raise ValueError("Oversized GitHub witness evidence")
                (folder/(name+suffix)).write_bytes(data)
            verify_artifact(folder,name,evidence["repository"],evidence["repository_id"],evidence["run"])
        raw=(folder/"ready.json").read_bytes()
        ready=unique_json(raw)
        validate_ready(ready,evidence)
        receipt=unique_json((folder/"receipt.json").read_bytes())
        if (receipt["session"]!=session or receipt["ready_sha256"]!=hashlib.sha256(raw).hexdigest()
            or receipt["purpose"]!=PURPOSE or ready["provider"]!=session["body"]["provider"]
            or any(receipt[k]!=ready[k] for k in ("notary_key","run_id","run_attempt"))):
            raise ValueError("GitHub attestation does not match this continuity comparison")
        return ready["notary_key"]


def artifact(repo,run,name,folder,deadline):
    while time.monotonic()<deadline:
        entries=api(f"repos/{repo}/actions/runs/{run}/artifacts")["artifacts"]
        if any(a["name"]==name+"-1" and not a["expired"] for a in entries):
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                gh("run","download",run,"-R",repo,"-n",name+"-1","-D",tmp)
                for suffix in (".json",".sigstore.json"):
                    (Path(tmp)/(name+suffix)).replace(folder/(name+suffix))
            return
        state=api(f"repos/{repo}/actions/runs/{run}")
        if state["status"]=="completed":
            raise ValueError(f"GitHub witness finished without {name}. See {state['html_url']}")
        time.sleep(6)
    raise ValueError(f"Timed out waiting for GitHub witness {name}. See https://github.com/{repo}/actions/runs/{run}")


def write(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(encoded(data)); f.flush(); os.fsync(f.fileno())
    os.replace(f.name,path)


async def private_exchange(reader,writer,host,wire):
    # The Rust endpoint needs an inherited TCP fd. Relay its MPC bytes through
    # the authenticated inner TLS stream, independent of the outer tunnel.
    with socket.create_server(("127.0.0.1",0)) as listener, closing(socket.create_connection(listener.getsockname())) as inherited:
        bridge,_=listener.accept()
        proc=await asyncio.create_subprocess_exec(executable("paper-presence-tls","PAPER_PRESENCE_TLS"),
            "prove",str(inherited.fileno()),host,pass_fds=(inherited.fileno(),),
            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    local_r,local_w=await asyncio.open_connection(sock=bridge)
    async def pump(src,dst):
        while block:=await src.read(65536):
            dst.write(block)
            await dst.drain()
        if dst.can_write_eof(): dst.write_eof()
    tasks=[asyncio.create_task(pump(reader,local_w)),asyncio.create_task(pump(local_r,writer))]
    try:
        raw,_=await asyncio.wait_for(proc.communicate(wire),320)
        if proc.returncode: raise ValueError("GitHub MPC-TLS exchange failed")
        await asyncio.wait_for(tasks[1],10)
        return unique_json(raw)
    finally:
        if proc.returncode is None: proc.kill(); await proc.wait()
        for task in tasks: task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
        local_w.close()


async def connect(tunnel,ready,secret,wire_for,folder):
    if not re.fullmatch(r"https://[a-z0-9-]+\.trycloudflare\.com",ready["url"]):
        raise ValueError("Unexpected Cloudflare tunnel URL")
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=ready["tls_certificate"])
    with socket.create_server(("127.0.0.1",0)) as listener: port=listener.getsockname()[1]
    proc=await asyncio.create_subprocess_exec(tunnel,"access","tcp","--hostname",ready["url"],"--url",f"127.0.0.1:{port}",
                                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        deadline=time.monotonic()+90
        while proc.returncode is None:
            writer=None
            try:
                reader,writer=await asyncio.wait_for(asyncio.open_connection("127.0.0.1",port,ssl=ctx,server_hostname="witness.invalid"),8)
                challenge=await asyncio.wait_for(reader.readexactly(32),8)
                break
            except (OSError,TimeoutError,asyncio.IncompleteReadError):
                if writer: writer.close()
                if time.monotonic()>deadline: raise ValueError("Could not connect to the authenticated GitHub witness")
                await asyncio.sleep(2)
        else: raise ValueError("Cloudflare client stopped before the witness connected")
        try:
            nonce=challenge[:16].hex()
            wire=wire_for(nonce)
            # Persist before authorization. Never silently repeat a paid comparison.
            with (folder/"authorized").open("x") as f: f.write(nonce)
            writer.write(secret.sign(DOMAIN+challenge))
            await writer.drain()
            if await asyncio.wait_for(reader.readexactly(2),10)!=b"OK": raise ValueError("Witness rejected the client")
            private=await private_exchange(reader,writer,HOST[ready["provider"]],wire)
            write(folder/"private.json",{"nonce":nonce,"private":private})
        finally: writer.close()
    finally:
        if proc.returncode is None: proc.terminate()
        await proc.wait()


def capture_github(state,folder,repo,provider,wire_for):
    import fcntl
    repository(repo)
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (folder/"lock").open("a") as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise ValueError("This GitHub comparison is already running") from None
        return _capture(state,folder,repo,provider,wire_for)


def _capture(state,folder,repo,provider,wire_for):
    client_file=folder/"client.key"
    if not client_file.exists():
        with client_file.open("xb") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(Ed25519PrivateKey.generate().private_bytes_raw())
    secret=Ed25519PrivateKey.from_private_bytes(client_file.read_bytes())
    public=secret.public_key().public_bytes_raw().hex()
    dispatch=folder/"dispatch.json"
    if not dispatch.exists():
        info=provision(repo.split("/")[1])
        if info["repository"]!=repo or info["status"]!="ready": raise ValueError("Set up the witness launcher in the signed-in account first")
        cloudflared(state)
        write(dispatch,{"repository_id":info["repository_id"],"branch":info["branch"]})
        try:
            gh("workflow","run",FILENAME,"-R",repo,"--ref",info["branch"],"-f","client_key="+public,"-f","provider="+provider)
        except ValueError as exc:
            # A timeout may follow successful dispatch; retain identity for reconciliation.
            if "HTTP 4" in str(exc): dispatch.unlink(missing_ok=True)
            raise
    info=unique_json(dispatch.read_bytes())
    if "run" not in info:
        for _ in range(20):
            runs=api(f"repos/{repo}/actions/workflows/{FILENAME}/runs?event=workflow_dispatch&per_page=100")["workflow_runs"]
            hits=[r for r in runs if r["display_title"]=="Paper Presence "+public]
            if len(hits)>1: raise ValueError("Ambiguous GitHub witness dispatch")
            if hits:
                info["run"]=str(hits[0]["id"]); write(dispatch,info); break
            time.sleep(3)
        else: raise ValueError("GitHub did not confirm this witness dispatch. Check Actions in "+repo)
    run=info["run"]
    evidence={"repository":repo,"repository_id":info["repository_id"],"run":run}
    if not (folder/"ready.sigstore.json").exists(): artifact(repo,run,"ready",folder,time.monotonic()+1200)
    verify_artifact(folder,"ready",repo,info["repository_id"],run)
    ready=unique_json((folder/"ready.json").read_bytes())
    validate_ready(ready,evidence)
    if ready["client_key"]!=public or ready["provider"]!=provider: raise ValueError("GitHub witness inputs differ from the requested comparison")
    if not (folder/"private.json").exists():
        if (folder/"authorized").exists(): raise ValueError("An authorized GitHub comparison has no saved transcript; the attempt cannot be replayed")
        asyncio.run(connect(cloudflared(state),ready,secret,wire_for,folder))
    if not (folder/"receipt.sigstore.json").exists(): artifact(repo,run,"receipt",folder,time.monotonic()+200)
    evidence["artifacts"]={n+s:base64.b64encode((folder/(n+s)).read_bytes()).decode()
                           for n in ("ready","receipt") for s in (".json",".sigstore.json")}
    session=unique_json((folder/"receipt.json").read_bytes())["session"]
    signer=verify_evidence(evidence,session)
    saved=unique_json((folder/"private.json").read_bytes())
    if session["body"]["attempt"]!=saved["nonce"]: raise ValueError("GitHub witness challenge mismatch")
    return wire_for(saved["nonce"]),saved["private"],session,signer,evidence


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--name")
    parser.add_argument("--create",action="store_true")
    args=parser.parse_args()
    print(json.dumps(provision(args.name,args.create)))
