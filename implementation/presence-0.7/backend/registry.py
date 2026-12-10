"""Single-authority allocation MVP. No API accepts caller-supplied time credit."""
from collections import deque
from contextlib import contextmanager
import hashlib
import hmac
import io
import json
import math
from pathlib import Path
import secrets
import sqlite3
import threading
import time
import uuid
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from build import (MAX_TOTAL, build_project, canonical, digest, latex_preview, matches_legacy_preview,
                   render_snapshot, source_snapshot)
import engagement
import swell
import scoped_time
import camera_audit
import abstract_judge
import visible_abstract
import shared_papers as shared
from revisions import judged_ancestors, judge_context
from activity import legacy_report, verify_report
from notary_trust import local_public_key
from validator import POLICY, SINGLE_FACE_PAD, PAD_POLICIES, MIXED_PAD, pad_coverage, LEGACY_POLICY, screen_window


class Rejected(ValueError):
    pass


class Clock:
    def wall(self):
        return time.time()

    def monotonic(self):
        return time.monotonic()


def verify_certificate(certificate, pdf, trusted, *, notaries=None, personal_key=None):
    """trusted MUST be supplied independently of the certificate."""
    p = certificate["payload"]
    if (p.get("registry_id") != trusted["registry_id"] or
            p.get("kind") != "attendance-allocation-v1" or
            p.get("proof_type") != "ed25519-registry-receipt" or p.get("zero_knowledge") is not False):
        raise Rejected("Unaccepted registry or certificate type")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted["public_key"])).verify(
            bytes.fromhex(certificate["signature"]), canonical(p))
    except Exception as e:
        raise Rejected("Invalid registry signature") from e
    if digest(pdf) != p.get("pdf_sha256"):
        raise Rejected("PDF bytes do not match the allocation")
    chain = p.get("continuity")
    if "continuity" in p:
        from chaining import verify_links
        verify_links(p, trusted, notaries, personal_key)
        scoped_time.compare_verified([(certificate,trusted)])
        base = chain.get("base_certificate")
        if base:
            original = base["payload"]
            if {k:v for k,v in p.items() if k not in ("continuity","history","pdf_sha256")} != {
                    k:v for k,v in original.items() if k not in ("history","pdf_sha256")} or original.get("history"):
                raise Rejected("Linked publication changed its original allocation")
            verify_certificate(base, pdf[:chain["original_length"]], trusted, notaries=notaries, personal_key=personal_key)
            return p
    markers = p.get("nullifiers", [])
    if ((not markers and "team" not in p) or len(markers) != len(set(markers)) or
            p.get("credited_seconds") != len(markers) or
            any(not isinstance(n, str) or len(n) != 64 for n in markers)):
        raise Rejected("Invalid allocation accounting")
    if "passive_liveness" in p:
        report = p["passive_liveness"]
        policy = p["validator_policy"]
        policies = policy.get("policies", [{"policy": policy, "credited_seconds": len(markers)}])
        reported_policy = PAD_POLICIES.get(report["policy_id"])
        if report["policy_id"] == MIXED_PAD:
            reported_policy, screened = pad_coverage(policies)
            if reported_policy != MIXED_PAD:
                raise Rejected("Invalid mixed passive liveness coverage")
        else:
            screened = sum(item["credited_seconds"] for item in policies if item["policy"] == reported_policy)
        windows = report["windows"]
        if (reported_policy is None or report["attestation"] != "registry-signed"
                or type(report["screened_seconds"]) is not int or screened != report["screened_seconds"]
                or not 0 <= screened <= len(markers) or set(windows) != {"passed", "rejected", "inconclusive"}
                or any(type(n) is not int or n < 0 for n in windows.values()) or (screened and not windows["passed"])):
            raise Rejected("Invalid passive liveness coverage")
    scoped_time.verify(p,trusted["public_key"],trusted.get("scoped_credentials",{}).get(trusted["public_key"]))
    if "camera_audit" in p:
        camera_audit.check_report(p["camera_audit"], p["work_id"], trusted["public_key"],
                                  credited_seconds=p["credited_seconds"])
    if "sampled_activity" in p:
        verify_report(p["sampled_activity"], p["registry_id"], p["work_id"])
    if "engagement" in p:
        engagement.verify(p,p["engagement"])
    if "visible_abstract" in p:
        if p["visible_abstract"].get("policy") != visible_abstract.POLICY:
            raise Rejected("Unknown visible abstract policy")
        ancestors = [] if chain else judged_ancestors(p["history"])
        links = p["abstract_proofs"]
        if len(links) != len(ancestors):
            raise Rejected("Missing abstract comparison proof")
        for ancestor, link in zip(ancestors, links):
            earlier = ancestor.get("visible_abstract", link["context"]["earlier_abstract"])
            abstract_judge.verify_link(link, judge_context(p, ancestor, earlier))
    elif p.get("history"):
        raise Rejected("Historical credit requires visible abstract proofs")
    if "team" in p:
        shared.verify_team(p, trusted)
    return p


class Registry:
    def __init__(self, state_dir, clock=None):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.clock = clock or Clock()
        self.lock = threading.RLock()
        self.sessions = {}  # restart ends all capture runs; no credit across restarts
        self.keys_path = self.state_dir / "authority.json"
        self.db_path = self.state_dir / "registry.sqlite3"
        if self.keys_path.exists() != self.db_path.exists():
            raise Rejected("Incomplete registry state. Restore the matching authority and database; time must not reset under an existing key.")
        if not self.keys_path.exists():
            keys = {"registry_id": str(uuid.uuid4()), "subject_id": str(uuid.uuid4()),
                    "signing_key": Ed25519PrivateKey.generate().private_bytes_raw().hex(),
                    "nullifier_key": secrets.token_hex(32), "admin_token": secrets.token_urlsafe(32)}
            with self.keys_path.open("x") as f:
                self.keys_path.chmod(0o600)
                json.dump(keys, f)
        self.keys = json.loads(self.keys_path.read_text())
        self.signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.keys["signing_key"]))
        self.trust = {"registry_id": self.keys["registry_id"],
                      "public_key": self.signer.public_key().public_bytes_raw().hex()}
        (self.state_dir / "trust.json").write_text(json.dumps(self.trust, indent=2) + "\n")
        with self.db() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS works (
                  id TEXT PRIMARY KEY, title TEXT NOT NULL, root TEXT NOT NULL, entry TEXT NOT NULL,
                  profile TEXT NOT NULL, salt TEXT NOT NULL, source_root TEXT NOT NULL,
                  state TEXT NOT NULL DEFAULT 'open', allocation TEXT UNIQUE);
                CREATE TABLE IF NOT EXISTS shared_works (
                  work TEXT PRIMARY KEY REFERENCES works(id), manifest TEXT NOT NULL,
                  sequence INTEGER NOT NULL DEFAULT 0, outbox TEXT);
                CREATE TABLE IF NOT EXISTS observations (
                  id INTEGER PRIMARY KEY, work TEXT NOT NULL, wall REAL NOT NULL,
                  source_root TEXT NOT NULL, present INTEGER NOT NULL, reason TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS credits (
                  nullifier TEXT PRIMARY KEY, subject TEXT NOT NULL, epoch INTEGER NOT NULL,
                  work TEXT NOT NULL REFERENCES works(id), allocation TEXT,
                  UNIQUE(subject, epoch));
                CREATE TABLE IF NOT EXISTS allocations (
                  id TEXT PRIMARY KEY, work TEXT UNIQUE NOT NULL REFERENCES works(id),
                  pdf_hash TEXT NOT NULL, pdf BLOB NOT NULL, certificate TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS linked_publications (
                  work TEXT PRIMARY KEY REFERENCES works(id), pdf BLOB NOT NULL, certificate TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS successors (
                  parent TEXT PRIMARY KEY REFERENCES works(id), work TEXT UNIQUE NOT NULL REFERENCES works(id));
                CREATE TABLE IF NOT EXISTS abstract_openings (
                  work TEXT PRIMARY KEY REFERENCES works(id), opening TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS source_archives (
                  work TEXT PRIMARY KEY REFERENCES works(id), archive BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS pad_counts (
                  work TEXT PRIMARY KEY REFERENCES works(id), passed INTEGER NOT NULL DEFAULT 0,
                  rejected INTEGER NOT NULL DEFAULT 0, inconclusive INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS credit_policies (
                  nullifier TEXT PRIMARY KEY REFERENCES credits(nullifier), policy TEXT NOT NULL);
            """)
        self.db_path.chmod(0o600)
        with self.db() as db:
            engagement.setup(db)
        self.camera = camera_audit.CameraAudit(self)
        self.scoped = scoped_time.Recorder(self)
        pins = {self.trust["public_key"]: self.scoped.identity}
        (self.state_dir / "recording-credential.json").write_text(
            json.dumps({**self.trust, "scoped_credentials":pins}, indent=2) + "\n")

    @contextmanager
    def db(self, write=False):
        db = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException:
            if write:
                db.rollback()
            raise
        finally:
            db.close()

    def work(self, work_id, db=None):
        if db is None:
            with self.db() as connection:
                return self.work(work_id, connection)
        row = db.execute("SELECT * FROM works WHERE id=?", (work_id,)).fetchone()
        if row is None:
            raise Rejected("Unknown paper")
        return dict(row)

    def register(self, root, entry, title, *, share=False, invitation=None, predecessor=None):
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= 160:
            raise Rejected("Paper title must contain 1–160 characters")
        suffix = Path(entry).suffix.lower()
        profile = "pdflatex-v1" if suffix == ".tex" else "text-pdf-v1" if suffix in {".md", ".txt"} else None
        if not profile:
            raise Rejected("Choose a .tex, .md, or .txt entry point")
        root = str(Path(root).resolve(strict=True))
        if self.state_dir.resolve().is_relative_to(Path(root)):
            raise Rejected("Registry state must be outside the recorded project")
        _, snapshot = source_snapshot(root, entry)
        work_id = invitation["body"]["id"] if invitation else str(uuid.uuid4())
        with self.db(write=True) as db:
            if predecessor:
                prior = self.work(predecessor, db)
                if prior["state"] != "finalized" or (prior["root"], prior["entry"]) != (root, entry):
                    raise Rejected("Continue the finalized manuscript in its registered folder")
                existing = db.execute("SELECT work FROM successors WHERE parent=?", (predecessor,)).fetchone()
                if existing:
                    return self.status(existing[0])
            db.execute("INSERT INTO works(id,title,root,entry,profile,salt,source_root) VALUES(?,?,?,?,?,?,?)",
                       (work_id, title.strip(), root, entry, profile, secrets.token_hex(32), snapshot))
            if predecessor:
                db.execute("INSERT INTO successors VALUES(?,?)", (predecessor, work_id))
            if share or invitation:
                doc = invitation or shared.manifest(self, self.work(work_id, db))
                db.execute("INSERT INTO shared_works(work,manifest) VALUES(?,?)", (work_id, canonical(doc).decode()))
        if share:
            self.sync_folder(work_id)
        return self.status(work_id)

    def shared_doc(self, work_id):
        with self.db() as db:
            row = db.execute("SELECT manifest FROM shared_works WHERE work=?", (work_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def sync_folder(self, work_id):
        work = self.work(work_id)
        doc = self.shared_doc(work_id)
        if not doc:
            return
        root = work["root"]
        manifest_path = shared.location(root, work_id, "paper.json")
        if manifest_path.exists() and shared.read(manifest_path) != doc:
            raise Rejected("The shared folder contains a different paper manifest")
        if doc["body"]["issuer"] == self.trust:
            if not manifest_path.exists():
                shared.put(manifest_path, doc)
            if work["state"] == "finalized" and not shared.closed(root, doc):
                _, cert = self.artifact(work_id)
                shared.put(shared.location(root, work_id, "closed.json"),
                           shared.signed(self, dict(kind="closed-v1", issuer=self.trust, paper=digest(canonical(doc)),
                                                    certificate_sha256=digest(canonical(cert)), pdf_sha256=cert["payload"]["pdf_sha256"])))
        else:
            with self.db() as db:
                row = db.execute("SELECT outbox FROM shared_works WHERE work=?", (work_id,)).fetchone()
            if row[0]:
                event = json.loads(row[0])
                path = shared.location(root, work_id, "contributions", self.trust["public_key"] + ".json")
                if not path.exists() or shared.read(path) != event:
                    shared.put(path, event)

    def contribution(self, work_id, state):
        doc = self.shared_doc(work_id)
        if not doc or doc["body"]["issuer"] == self.trust:
            return
        work = self.work(work_id)
        with self.db(write=True) as db:
            seq = db.execute("SELECT sequence FROM shared_works WHERE work=?", (work_id,)).fetchone()[0] + 1
            event = shared.contributor_record(self, work, doc, seq, state, db)
            db.execute("UPDATE shared_works SET sequence=?,outbox=? WHERE work=?",
                       (seq, canonical(event).decode(), work_id))
        self.sync_folder(work_id)

    def recover_shared(self, work_id):
        with self.lock, self.db() as db:
            row = db.execute("SELECT outbox FROM shared_works WHERE work=?", (work_id,)).fetchone()
            if not row:
                return
            if (row[0] and json.loads(row[0])["body"]["state"] == "recording"
                    and not any(s["work"] == work_id for s in self.sessions.values())):
                self.contribution(work_id, "ready")
            else:
                self.sync_folder(work_id)

    def discover(self, root):
        root = str(Path(root).resolve(strict=True))
        with self.lock, self.db() as db:
            legacy = []
            for w in db.execute("SELECT id,title,entry,state FROM works WHERE root=?", (root,)):
                if self.shared_doc(w["id"]):
                    self.recover_shared(w["id"])
                elif w["state"] == "open":
                    legacy.append(dict(id=w["id"], title=w["title"], entry=w["entry"]))
            return sorted(legacy + shared.listing(root), key=lambda w: (w["title"].casefold(), w["id"]))

    def join(self, root, work_id):
        root = str(Path(root).resolve(strict=True))
        shared.paper_id(work_id)
        with self.lock, self.db() as db:
            row = db.execute("SELECT * FROM works WHERE id=?", (work_id,)).fetchone()
            path = shared.location(root, work_id, "paper.json")
            if row and not path.exists() and row["root"] == root and not self.shared_doc(work_id) and row["state"] == "open":
                doc = shared.manifest(self, dict(row))
                db.execute("INSERT INTO shared_works(work,manifest) VALUES(?,?)", (work_id, canonical(doc).decode()))
                self.sync_folder(work_id)
            doc = shared.read(path)
            m = shared.validate_manifest(doc)
            if m["id"] != work_id or shared.closed(root, doc):
                raise Rejected("This shared paper is closed or has a different identifier")
            if row:
                if (row["root"] != root and not Path(row["root"]).exists() and self.shared_doc(work_id) == doc
                        and not self.sessions):
                    db.execute("UPDATE works SET root=? WHERE id=?", (root, work_id))
                    row = self.work(work_id, db)
                if self.shared_doc(work_id) != doc or row["root"] != root or row["state"] != "open":
                    raise Rejected("This registration belongs to another folder or is finalized")
                return self.status(work_id)
            if m["issuer"] == self.trust:
                raise Rejected("This paper's original local registry record is missing")
            return self.register(root, m["entry"], m["title"], invitation=doc)

    def source_archive(self, work_id):
        with self.db() as db:
            row = db.execute("SELECT archive FROM source_archives WHERE work=?", (work_id,)).fetchone()
            if not row:
                raise Rejected("No source archive was saved for this version")
            return bytes(row[0])

    def pad_counts(self, db, work_id):
        row = db.execute("SELECT passed,rejected,inconclusive FROM pad_counts WHERE work=?", (work_id,)).fetchone()
        return dict(row) if row else {"passed": 0, "rejected": 0, "inconclusive": 0}

    def status(self, work_id):
        with self.db() as db:
            work = self.work(work_id, db)
            model=swell.MODEL if swell.enabled(db,work_id) else None
            pad_counts = self.pad_counts(db, work_id)
            unavailable = db.execute("""SELECT count(*) FROM scoped_observations o JOIN second_checkpoints b
                ON b.id=o.checkpoint WHERE o.work=? AND b.error IS NOT NULL""",(work_id,)).fetchone()[0]
            count = db.execute("SELECT count(*) FROM eligible_credits WHERE work=?", (work_id,)).fetchone()[0]
        with self.lock:
            active = any(s["work"] == work_id for s in self.sessions.values())
            posterior = next((s.get("p") for s in self.sessions.values() if s["work"] == work_id), None)
            latest = next((s.get("latest") for s in self.sessions.values() if s["work"] == work_id), None)
        return {"id": work_id, "title": work["title"], "entry": work["entry"], "state": work["state"],
                "timestamp_excluded_seconds":unavailable, "credited_seconds": count, "active": active, "allocation_id": work["allocation"],
                "activity_model":model, "engagement_probability": posterior, "liveness_checks": pad_counts, "policy": POLICY, "registry_id": self.trust["registry_id"], "latest_detection": latest}

    def start(self, work_id, engagement_enabled=False, camera_audit_enabled=False, activity_model=None, scoped=False, private_minutes=False):
        with self.lock:
            work = self.work(work_id)
            if work["state"] != "open":
                raise Rejected("This paper is already finalized")
            if self.sessions:
                raise Rejected("Another paper is recording. Stop it before switching papers.")
            doc = self.shared_doc(work_id)
            if doc and shared.closed(work["root"], doc):
                raise Rejected("This shared paper is already finalized")
            if camera_audit_enabled and doc and doc["body"]["issuer"] != self.trust:
                raise Rejected("The edition issuer records the timestamped camera audit")
            if activity_model and not engagement_enabled:
                raise Rejected("SWELL requires editor observation")
            session_id, token = str(uuid.uuid4()), secrets.token_urlsafe(32)
            session = {"work": work_id, "engagement": engagement_enabled, "token": token, "nonce": secrets.token_urlsafe(24),
                "pad_window": [], "recent_crops": deque(maxlen=POLICY["repeat_history_frames"]), "focus_until": 0, "source_root": None, "last_wall": None, "last_mono": None,
                "run_start": None, "issued_until": None, "nonce_time": self.clock.monotonic()}
            with self.db() as db:
                existing_private = db.execute("SELECT 1 FROM private_time_works WHERE work=?", (work_id,)).fetchone()
            if camera_audit_enabled and (private_minutes or existing_private):
                raise Rejected("The optional camera audit discloses recording minutes. Disable it to start a private recording.")
            with self.db(write=True) as db:
                model=swell.start(db,work_id,session_id,activity_model)
                session["scoped"] = self.scoped.enable(db,work_id,scoped,private_minutes)
            self.camera.start(session, session_id, work_id, camera_audit_enabled)
            session["activity_model"]=model
            self.contribution(work_id, "recording")
            self.sessions[session_id] = session
            return {"session_id": session_id, "camera_token": token,"activity_model":model}

    def get_session(self, session_id, token=None):
        session = self.sessions.get(session_id)
        if not session or (token is not None and not hmac.compare_digest(token, session["token"])):
            raise Rejected("Session is stopped or camera link is invalid")
        return session

    def context(self, session_id, focused, project_editor=False, activity_bins=None):
        with self.lock:
            session = self.get_session(session_id)
            work = self.work(session["work"])
            doc = self.shared_doc(work["id"])
            if doc and shared.closed(work["root"], doc):
                self.stop(session_id)
                raise Rejected("Session is stopped or camera link is invalid")
            _, snapshot = source_snapshot(work["root"], work["entry"])
            session["source_root"] = snapshot
            if not focused or self.clock.monotonic() >= session["focus_until"]:
                session["pad_window"].clear()
                session["run_start"] = None
            session["focus_until"] = self.clock.monotonic() + 2.5 if focused is True else 0
            if focused is not True:
                session["run_start"] = None
            with self.db(write=True) as db:
                db.execute("UPDATE works SET source_root=? WHERE id=?", (snapshot, work["id"]))
                if session.get("activity_model")==swell.MODEL:
                    swell.arm(db,session,session_id,focused and project_editor,self.clock.monotonic(),self.clock.wall())
                    if "swell_origin" in session:
                        swell.submit(db,session,session_id,activity_bins or [],self.clock.wall())
                        swell.refresh_filter(db,session,session_id,self.clock.wall())
                    window=None
                else:
                    window = engagement.tick(session, session_id, self.clock.monotonic(), self.clock.wall(), focused and project_editor, db) if session["engagement"] else None
            return {**self.status(work["id"]), "window_id": window,"swell_origin":session.get("swell_origin")}

    def window(self, session_id, ident, mask):
        with self.lock, self.db(write=True) as db:
            s = self.get_session(session_id)
            if mask is None and s.get("window",{}).get("id") == ident:
                engagement.interrupt(s,db)
            else:
                engagement.submit(s,self.clock.monotonic(),ident,mask,db)
        return {"received":True}

    def challenge(self, session_id, token):
        with self.lock:
            s = self.get_session(session_id, token)
            return {"nonce": s["nonce"], "status": self.status(s["work"]), "timestamp_camera_audit": "camera_audit" in s}

    def observe(self, session_id, token, nonce, verdict, jpeg=None):
        # verdict is computed by the server's validator, never taken from request JSON.
        with self.lock, self.db(write=True) as db:
            s = self.get_session(session_id, token)
            mono, wall = self.clock.monotonic(), self.clock.wall()
            if not isinstance(nonce, str) or not hmac.compare_digest(nonce, s["nonce"]):
                raise Rejected("Frame challenge was already used or is invalid")
            if s["last_mono"] is not None and mono - s["last_mono"] < 0.65:
                raise Rejected("Frames are arriving too quickly")
            fresh = mono - s["nonce_time"] <= 4
            s["nonce"], s["nonce_time"] = secrets.token_urlsafe(24), mono
            previous_wall, previous_mono = s["last_wall"], s["last_mono"]
            high = db.execute("SELECT value FROM meta WHERE key='clock_highwater'").fetchone()
            clock_ok = high is None or wall >= float(high[0])
            if previous_wall is not None:
                clock_ok = clock_ok and abs((wall - previous_wall) - (mono - previous_mono)) <= 0.25
            db.execute("INSERT INTO meta VALUES('clock_highwater',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       (str(max(wall, float(high[0]) if high else wall)),))
            eligible = fresh and clock_ok and mono < s["focus_until"] and bool(s["source_root"])
            contiguous = previous_mono is not None and 0 < mono - previous_mono <= POLICY["sample_gap_limit_seconds"]
            if not eligible or not contiguous:
                s["pad_window"].clear()
            legacy_camera = s.get("camera_audit", {}).get("policy") == camera_audit.POLICY
            if legacy_camera and verdict.get("face_count", 0) > 1:
                verdict = dict(verdict, present=False, pad_score=None, fingerprint=None, reason="More than one face detected")
            check = "waiting"
            check_reason = "Collecting camera samples for the liveness check"
            if eligible:
                score, fingerprint = verdict.get("pad_score"), verdict.get("fingerprint")
                if verdict.get("present") is not True or not fingerprint:
                    score = fingerprint = None
                window = s["pad_window"]
                repeated = fingerprint is not None and fingerprint in s["recent_crops"]
                if fingerprint is not None:
                    s["recent_crops"].append(fingerprint)
                window.append((score, repeated))
                del window[:-POLICY["window_frames"]]
                if len(window) == POLICY["window_frames"]:
                    check, check_reason = screen_window(window)
                    counts = [int(check == outcome) for outcome in ("passed", "rejected", "inconclusive")]
                    db.execute("""INSERT INTO pad_counts VALUES(?,?,?,?) ON CONFLICT(work)
                        DO UPDATE SET passed=passed+excluded.passed, rejected=rejected+excluded.rejected,
                        inconclusive=inconclusive+excluded.inconclusive""", (s["work"], *counts))
            self.camera.observe(s, db, jpeg, wall, eligible, check == "passed")
            present = eligible and check == "passed"
            reason = check_reason if verdict.get("present") else verdict["reason"]
            if mono >= s["focus_until"]:
                reason = "Return to the recorded VS Code project"
            elif not clock_ok:
                reason = "Clock changed; this interval is not credited"
            elif not fresh:
                reason = "Capture interrupted; starting a fresh interval"
            if not present or not contiguous:
                engagement.interrupt(s,db)
            if not present:
                s["run_start"] = None
            elif s["run_start"] is None or not contiguous:
                s["run_start"] = wall
                s["issued_until"] = math.ceil(wall)
            else:
                end = math.floor(wall)
                start = max(math.ceil(s["run_start"]), s["issued_until"])
                for epoch in range(start, end):
                    marker = scoped_time.marker(self.scoped.key,epoch) if s["scoped"] else hmac.new(bytes.fromhex(self.keys["nullifier_key"]),
                        canonical(["attendance-second-v1", self.keys["registry_id"], self.keys["subject_id"], epoch]), hashlib.sha256).hexdigest()
                    inserted = db.execute("INSERT OR IGNORE INTO credits(nullifier,subject,epoch,work) VALUES(?,?,?,?)",
                               (marker, self.keys["subject_id"], epoch, s["work"])).rowcount
                    if inserted:
                        if s["scoped"]:
                            observation = canonical([secrets.token_hex(32),session_id,epoch,
                                s["source_root"],digest(jpeg or b""),check]).decode()
                            db.execute("INSERT INTO scoped_observations VALUES(?,?,?,NULL)",
                                       (epoch,s["work"],observation))
                        if s["engagement"]:
                            if s.get("activity_model")!=swell.MODEL:
                                engagement.on_credit(s,epoch)
                            db.execute("INSERT INTO engagement_credits VALUES(?,?)",(marker,session_id))
                        db.execute("INSERT INTO credit_policies VALUES(?,?)", (marker, canonical(SINGLE_FACE_PAD if legacy_camera else POLICY).decode()))
                s["issued_until"] = max(start, end)
            s["last_wall"], s["last_mono"] = wall, mono
            db.execute("INSERT INTO observations(work,wall,source_root,present,reason) VALUES(?,?,?,?,?)",
                       (s["work"], wall, s["source_root"] or "", int(present), reason))
            total = db.execute("SELECT count(*) FROM eligible_credits WHERE work=?", (s["work"],)).fetchone()[0]
            s["latest"] = {"face_present": verdict.get("present") is True,
                "detection_reason": verdict["reason"], "liveness_check": check, "liveness_reason": check_reason, "focused": mono < s["focus_until"],
                "present": present, "reason": reason, "observed_at": wall}
            result = {"nonce": s["nonce"], "next_sample_ms": 850 + secrets.randbelow(301), **s["latest"],
                    "credited_seconds": total, "face_count": verdict.get("face_count", 0)}

        if s["scoped"]:
            self.scoped.tick(s["work"],int(wall // 60))
        if "camera_audit" in s:
            self.camera.dispatch(s["work"], int(wall // 60))
        return result

    def pause_camera(self, session_id, token):
        with self.lock:
            s = self.get_session(session_id, token)
            s["run_start"] = None
            s["pad_window"].clear()
            if "camera_audit" in s:
                s["camera_audit"]["captures"].clear()
            s["nonce"], s["nonce_time"] = secrets.token_urlsafe(24), self.clock.monotonic()
            s["last_mono"] = None
            s["last_wall"] = None
            with self.db(write=True) as db:
                engagement.interrupt(s,db)

    def stop(self, session_id, *, capture_saved_source=False, automatic=False):
        with self.lock:
            s = self.get_session(session_id)
            with self.db(write=True) as db:
                if s.get("activity_model")==swell.MODEL and not automatic:
                    db.execute("UPDATE swell_sessions SET closed=1 WHERE id=?",(session_id,))
                if capture_saved_source:
                    work = self.work(s["work"], db)
                    _, snapshot = source_snapshot(work["root"], work["entry"])
                    db.execute("UPDATE works SET source_root=? WHERE id=?", (snapshot, work["id"]))
                engagement.interrupt(s,db)
            if s["scoped"]:
                self.scoped.flush(s["work"])
            self.camera.stop(s)
            del self.sessions[session_id]
            self.contribution(s["work"], "ready")
            return self.status(s["work"])

    def contribution_preview(self, work_id):
        work = self.work(work_id)
        doc = self.shared_doc(work_id)
        if not doc:
            return {}
        if doc["body"]["issuer"] != self.trust:
            return {"participant": True}
        peers = shared.read_contributions(work["root"], doc)
        counts = [e["body"]["credited_seconds"] for e in peers]
        return {"snapshot": digest(canonical(peers)), "other_seconds": sum(counts),
                "other_devices": sum(1 for n in counts if n > 0)}

    def continue_edition(self, parent_id):
        prior = self.work(parent_id)
        with self.lock:
            return self.register(prior["root"], prior["entry"], prior["title"], share=True, predecessor=parent_id)

    def editions(self, work_id):
        work = self.work(work_id)
        with self.db() as db:
            rows = db.execute("""SELECT w.id,w.title,COALESCE(l.certificate,a.certificate) AS certificate
                FROM works w JOIN allocations a ON a.work=w.id LEFT JOIN linked_publications l ON l.work=w.id
                WHERE w.root=? AND w.entry=? AND NOT EXISTS
                (SELECT 1 FROM allocations current WHERE current.work=? AND current.rowid<=a.rowid)
                ORDER BY a.rowid DESC""", (work["root"],work["entry"],work_id))
            editions = []
            for row in rows:
                cert = json.loads(row["certificate"])
                payload = cert["payload"]
                editions.append(dict(id=row["id"], title=row["title"], time=payload["finalized_at"],
                                     has_history=bool(payload.get("history")), certificate_sha256=digest(canonical(cert))))
            return editions

    def comment_status(self, work_id):
        from publication import has_inline_proof
        work = self.work(work_id)
        if work["state"] == "finalized":
            pdf, cert = self.artifact(work_id)
            payload = cert["payload"]
            layout = payload.get("continuity", {}).get("layout")
            if layout == "no-comment" or (not layout and payload.get("pdf_comment") == "omit"):
                return {"mode": "omit"}
        else:
            files, _ = source_snapshot(work["root"], work["entry"])
            # Render the actual includes and macros before stopping the session or allocating time.
            pdf, _ = render_snapshot(files, work["entry"], work["profile"], (0, 0, None))
        return {"mode": "existing" if has_inline_proof(pdf) else "choose"}

    def finalize(self, work_id, require_inline=False, expected_contributions=None, chain_request=None, comment_mode=None, private_minutes=False):
        with self.lock:
            if self.sessions:
                raise Rejected("Stop recording before finalizing")
            work = self.work(work_id)
            if work["state"] != "open":
                raise Rejected("This paper already has a final PDF; its time cannot be reassigned")
            doc = self.shared_doc(work_id)
            team = None
            if private_minutes:
                with self.db(write=True) as db:
                    self.scoped.enable(db, work_id, True, private_minutes=True)
            self.scoped.flush(work_id)
            if doc:
                if doc["body"]["issuer"] != self.trust:
                    raise Rejected("Your stopped sessions sync to the folder. Finalize on the computer that created this paper.")
                peers = shared.read_contributions(work["root"], doc)
                if expected_contributions is not None and digest(canonical(peers)) != expected_contributions:
                    raise Rejected("The synced contributions changed. Review the totals and build again.")
            with self.db() as db:
                markers = [r[0] for r in db.execute("SELECT nullifier FROM eligible_credits WHERE work=? ORDER BY epoch", (work_id,))]
                report, _ = engagement.observations_for(db,work_id)
                amounts = (len(markers), report["modeled_seconds"], report["estimated_active_ms"])
                if doc and peers:
                    totals = shared.aggregate(doc, peers, markers, report)
                    team = dict(paper=doc, contributions=peers, totals=totals)
                    amounts = (totals["recorded_seconds"], totals["modeled_seconds"], totals["estimated_active_ms"], (), True)
                if not amounts[0]:
                    if self.status(work_id)["timestamp_excluded_seconds"]:
                        raise Rejected("No certifiable seconds: the timestamp service did not confirm the recording before its deadline.")
                    raise Rejected("Record qualifying presence before finalizing")
                values = amounts if team or work["profile"] == "pdflatex-v1" else None
            if comment_mode not in (None, "add", "omit"):
                raise Rejected("Unknown PDF comment option")
            if team or work["profile"] == "pdflatex-v1":
                files, snapshot = source_snapshot(work["root"], work["entry"])
                if snapshot != work["source_root"]:
                    if not team:
                        name = latex_preview(work["entry"])
                        preview = Path(work["root"]) / name
                        matches = False
                        if preview.is_file() and not preview.is_symlink():
                            with preview.open("rb") as stream:
                                output = stream.read(MAX_TOTAL + 1)
                            if len(output) <= MAX_TOTAL:
                                matches = matches_legacy_preview(files, name, output, work["source_root"], check_prefixes=True)
                        if not matches:
                            raise Rejected("The saved project inputs differ from the last recording. Start a session for this same paper, save the revision, then stop and try again. Your recorded time is still available.")
                    with self.db(write=True) as db:
                        db.execute("UPDATE works SET source_root=? WHERE id=?", (snapshot, work_id))
                    work["source_root"] = snapshot
            chain = None
            if chain_request:
                from chaining import issue
                if work["profile"] != "pdflatex-v1":
                    raise Rejected("Version chaining requires a LaTeX manuscript")
                history, chain, salt, desc = issue(self, work, files, snapshot, chain_request)
                chain["layout"] = "no-comment" if comment_mode == "omit" else "author-footnote-v1"
                values = (*amounts[:3], history, bool(team), chain)
                built = build_project(work["root"], work["entry"], work["profile"], snapshot, values, archive_salt=salt, comment_mode=comment_mode)
                if built.get("judge_source") != desc:
                    raise Rejected("Built source differs from the continuity evaluation")
                built["continuity"] = chain
            else:
                built = build_project(work["root"], work["entry"], work["profile"], work["source_root"], values, comment_mode=comment_mode)
            if comment_mode == "omit":
                from publication import has_inline_proof
                if has_inline_proof(built["pdf"]):
                    raise Rejected("The manuscript now prints a proof link. Review the PDF comment choice and try again.")
                built["pdf_comment"] = "omit"
            elif (require_inline or comment_mode == "add") and work["profile"] == "pdflatex-v1":
                from publication import has_inline_proof
                if not has_inline_proof(built["pdf"]):
                    raise Rejected(r"Place \PaperPresenceStatement{} (or \PaperPresenceProofLink{} with custom wording) in the manuscript, then resume recording briefly and build again. Your time is still available.")
            audit = self.camera.report(work_id)
            if audit is not None:
                built["camera_audit"] = audit
            cert = self._allocate(work_id, built, team)
            self.sync_folder(work_id)
            return cert

    def link_finalized(self, work_id, options, comment_mode=None):
        from chaining import issue, render_archived_footnote
        with self.lock:
            pdf, base = self.artifact(work_id)
            if "continuity" in base["payload"]:
                if base["payload"]["continuity"]["parent"]["payload"]["work_id"] != options["parent"]:
                    raise Rejected("This edition already has a different certified predecessor")
                return base
            if base["payload"].get("history"):
                raise Rejected("Choose an independently finalized edition")
            _, parent = self.artifact(options["parent"])
            parent_time, base_time = (c["payload"]["finalized_at"] for c in (parent, base))
            if any(c["payload"].get("finalized_at_precision") == "utc-day" for c in (parent, base)):
                parent_time, base_time = parent_time // 86400, base_time // 86400
            if parent_time > base_time:
                raise Rejected("Choose a predecessor finalized before this edition")
            if comment_mode is None and base["payload"].get("pdf_comment") == "omit":
                comment_mode = "omit"
            if comment_mode not in (None, "add", "omit"):
                raise Rejected("Unknown PDF comment option")
            if comment_mode == "omit":
                from publication import has_inline_proof
                if has_inline_proof(pdf):
                    raise Rejected("The certified PDF already contains a proof link")
            history, chain, _, _ = issue(self, self.work(work_id), None, None, options, base)
            chain["original_length"] = len(pdf)
            chain["layout"] = "no-comment" if comment_mode == "omit" else "author-footnote-v1"
            linked = pdf if comment_mode == "omit" else render_archived_footnote(self.state_dir, pdf, base["payload"], history, chain, comment_mode=comment_mode)
            payload = dict(base["payload"], history=history, continuity=chain, pdf_sha256=digest(linked))
            certificate = {"payload":payload, "signature":self.signer.sign(canonical(payload)).hex()}
            verify_certificate(certificate, linked, self.trust, personal_key=local_public_key(self.state_dir))
            with self.db(write=True) as db:
                db.execute("INSERT INTO linked_publications VALUES(?,?,?)",(work_id,linked,canonical(certificate).decode()))
            return certificate

    def abstract_opening(self, work_id):
        with self.db() as db:
            row = db.execute("SELECT opening FROM abstract_openings WHERE work=?", (work_id,)).fetchone()
        if row:
            return json.loads(row[0])
        # Legacy certificates still bind the archived PDF. Observe those exact bytes.
        pdf, cert = self.artifact(work_id)
        if "visible_abstract" in cert["payload"]:
            raise Rejected("Missing recorded abstract opening")
        return visible_abstract.read_opening(pdf)

    def _allocate(self, work_id, built, team=None):
        """Internal trusted-builder boundary; never exposed as an HTTP mint/spend API."""
        opening = visible_abstract.read_opening(built["pdf"])
        pdf_hash = digest(built["pdf"])
        observed = visible_abstract.descriptor(pdf_hash, opening)
        with self.db(write=True) as db:
            work = self.work(work_id, db)
            if work["state"] != "open":
                raise Rejected("This work already finalized")
            if built["source_root"] != work["source_root"] or built["profile"] != work["profile"]:
                raise Rejected("Build does not match the registered source and profile")
            rows = db.execute("SELECT nullifier,allocation FROM eligible_credits WHERE work=? ORDER BY epoch", (work_id,)).fetchall()
            if (not rows and not team) or any(row["allocation"] is not None for row in rows):
                raise Rejected("Time is missing or already allocated")
            markers = [row["nullifier"] for row in rows]
            policy_counts = db.execute("""SELECT cp.policy, count(*) AS seconds FROM eligible_credits c
                LEFT JOIN credit_policies cp ON cp.nullifier=c.nullifier
                WHERE c.work=? GROUP BY cp.policy ORDER BY cp.policy""", (work_id,)).fetchall()
            policies = [{"policy": json.loads(row["policy"]) if row["policy"] else LEGACY_POLICY,
                         "credited_seconds": row["seconds"]} for row in policy_counts]
            # Unmapped credits were issued by version 0.1.0's Haar policy. Never
            # relabel those seconds as new detector evidence after an upgrade.
            policy = policies[0]["policy"] if len(policies) == 1 else {
                "id": "mixed-face-presence-policies-v1", "policies": policies}
            allocation = str(uuid.uuid5(uuid.NAMESPACE_URL, "paper-presence/allocation/v3/" + self.trust["public_key"] + "/" + work_id))
            payload = {"kind": "attendance-allocation-v1", "proof_type": "ed25519-registry-receipt",
                "zero_knowledge": False, "registry_id": self.trust["registry_id"], "allocation_id": allocation,
                "work_id": work_id, "credited_seconds": len(markers), "nullifiers": markers,
                "source_commitment": digest(canonical(["project-snapshot-v1", work["salt"], built["source_root"]])),
                "pdf_sha256": digest(built["pdf"]), "build_profile": built["profile"], "build_engine": built["engine"],
                "validator_policy": policy, "finalized_at": int(self.clock.wall()),
                "assurance": "trusted local registry; see per-policy credited seconds and passive liveness coverage"}
            pad_id, screened = pad_coverage(policies)
            payload["passive_liveness"] = {"policy_id": pad_id, "screened_seconds": screened,
                "windows": self.pad_counts(db, work_id), "attestation": "registry-signed"}
            payload.update(history=[], visible_abstract=observed, abstract_proofs=[])
            db.execute("INSERT INTO abstract_openings VALUES(?,?)", (work_id, canonical(opening).decode()))
            payload["source_archive_sha256"] = digest(built["source_archive"])
            if "pdf_comment" in built:
                payload["pdf_comment"] = built["pdf_comment"]
            if "judge_source" in built:
                payload["judge_source"] = built["judge_source"]
            db.execute("INSERT INTO source_archives(work,archive) VALUES(?,?)", (work_id, built["source_archive"]))
            historical = legacy_report(db, work_id)
            if historical["samples"]:
                payload["sampled_activity"] = historical
            if db.execute("SELECT 1 FROM private_time_works WHERE work=?", (work_id,)).fetchone():
                if "camera_audit" in built or historical["samples"]:
                    raise Rejected("This edition already has evidence that discloses its recording schedule. It cannot be issued as private.")
                payload["finalized_at"] = (payload["finalized_at"] // 86400 + 1) * 86400 - 1
                payload["finalized_at_precision"] = "utc-day"
            self.scoped.attach(db,payload)
            payload["engagement"] = engagement.report_for(db,payload)
            report = payload["engagement"]
            values = (len(markers), report["modeled_seconds"], report["estimated_active_ms"])
            doc = self.shared_doc(work_id)
            if doc and shared.read_contributions(work["root"], doc) != (team["contributions"] if team else []):
                raise Rejected("Contributions changed during the build. Retry finalization.")
            if team:
                t = team["totals"]
                payload["team"] = team
                payload["accounting_scope"] = "team.totals is the combined person-time; top-level observations and credits belong to the finalizing registry"
                values = (t["recorded_seconds"], t["modeled_seconds"], t["estimated_active_ms"], (), True)
            if "camera_audit" in built:
                payload["camera_audit"] = built["camera_audit"]
                db.execute("DELETE FROM camera_windows WHERE work=?", (work_id,))
            if "continuity" in built:
                from chaining import lineage, record, verify_links
                payload["continuity"] = built["continuity"]
                payload["history"] = [record(parent) for parent in lineage(payload["continuity"]["parent"])]
                values = (*values[:3], payload["history"], bool(team), payload["continuity"])
                verify_links(payload, self.trust, personal_key=local_public_key(self.state_dir))
            if built.get("receipt_values") is not None and values != built["receipt_values"]:
                raise Rejected("Time changed after typesetting; retry finalization")
            certificate = {"payload": payload, "signature": self.signer.sign(canonical(payload)).hex()}
            if ("camera_audit" in payload or "scoped_time" in payload or team) and len(canonical(certificate)) > 60*1024*1024:
                raise Rejected("The audited certificate exceeds the verifier size limit; allocation was not spent")
            db.execute("INSERT INTO allocations VALUES(?,?,?,?,?)",
                       (allocation, work_id, payload["pdf_sha256"], built["pdf"], canonical(certificate).decode()))
            changed = db.execute("UPDATE credits SET allocation=? WHERE allocation IS NULL AND nullifier IN (SELECT nullifier FROM eligible_credits WHERE work=?)", (allocation, work_id)).rowcount
            if changed != len(markers):
                raise Rejected("Allocation conflict")
            db.execute("UPDATE works SET state='finalized',allocation=? WHERE id=?", (allocation, work_id))
        return certificate

    def current_draft(self, work_id):
        work = self.work(work_id)
        if work["state"] != "finalized":
            raise Rejected("This paper still has an open allocation")
        files, snapshot = source_snapshot(work["root"], work["entry"])
        if snapshot == work["source_root"]:
            return None
        name = latex_preview(work["entry"])
        if name:
            with self.db() as db:
                row = db.execute("SELECT archive FROM source_archives WHERE work=?", (work_id,)).fetchone()
            if row:
                with ZipFile(io.BytesIO(row[0])) as bundle:
                    if name in bundle.namelist() and matches_legacy_preview(files, name, bundle.read(name), work["source_root"]):
                        return None
        pdf, _ = render_snapshot(files, work["entry"], work["profile"], draft=True)
        return pdf

    def artifact(self, work_id):
        with self.db() as db:
            row = db.execute("SELECT pdf,certificate FROM linked_publications WHERE work=?", (work_id,)).fetchone()
            if row is None:
                row = db.execute("SELECT pdf,certificate FROM allocations WHERE work=?", (work_id,)).fetchone()
            if row is None:
                raise Rejected("This paper has no finalized allocation")
            return bytes(row["pdf"]), json.loads(row["certificate"])

    def verification_trust(self, certificate):
        payload = certificate["payload"]
        if payload["registry_id"] == self.trust["registry_id"]:
            self.registered_certificate(certificate)
            return self.trust
        work = self.work(payload["work_id"])
        doc = self.shared_doc(work["id"])
        if not doc:
            raise Rejected("No signed closure has synced for this paper")
        event = shared.read(shared.location(work["root"], work["id"], "closed.json"))
        b = shared.checked(event, "closed-v1")
        if (b["issuer"] != doc["body"]["issuer"] or b["paper"] != digest(canonical(doc))
                or b["certificate_sha256"] != digest(canonical(certificate))):
            raise Rejected("Certificate differs from the joined paper's signed closure")
        return doc["body"]["issuer"]

    def registered_certificate(self, certificate):
        p = certificate["payload"]
        pdf, saved = self.artifact(p["work_id"])
        if saved != certificate and saved["payload"].get("continuity", {}).get("base_certificate") == certificate:
            pdf = pdf[:saved["payload"]["continuity"]["original_length"]]
            saved = certificate
        verify_certificate(certificate, pdf, self.trust, personal_key=local_public_key(self.state_dir))
        if canonical(saved) != canonical(certificate):
            raise Rejected("Certificate is not the finalized registry record")
        return True
