"""Timestamp-only, opt-in three-frame camera audits. No witness log is assumed."""

import base64
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import sys
import threading

import map_audit
from camera_slots import open_map_window
from camera_slots import Enrollment, POLICY, ZERO, canonical, seal, sha, verify_entry

ROOT = Path(__file__).resolve().parents[1]
PROOF_DIR = ROOT / "experiments/presence_proof"
PROTO = ROOT / "camera_timestamp"
if not PROTO.is_dir():
    PROTO = ROOT.parent / "prototype"

SCOPE = "disclosed-history-only"
MAX_MINUTES = 1440


def timestamp_tools(authority="freetsa"):
    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    from revisionproof import rfc3161

    directory = PROTO / "timestamp_trust"
    if authority not in ("freetsa", "opentsa"):
        raise ValueError("Unknown timestamp authority")
    return (
        rfc3161,
        json.loads((directory / f"{authority}-policy.json").read_text()),
        directory,
    )


# Share the public service's per-IP allowance between this registry's two recording features.
_tsa_lock = threading.Lock()
_next_request = {}


def submit_timestamp(tsa, query, endpoint):
    import time
    with _tsa_lock:
        start = max(time.monotonic(), _next_request.get(endpoint, 0))
        _next_request[endpoint] = start + 1.05
    time.sleep(max(0, start - time.monotonic()))
    return tsa.submit(query,endpoint,timeout=5)


def proof_tool():
    if str(PROOF_DIR) not in sys.path:
        sys.path.insert(0, str(PROOF_DIR))
    from window_proof import window_proof

    return window_proof


def slot(work, credential, minute):
    # Separate application sessions, retries and a different claimed paper
    # cannot redraw the target offset for the same credential and UTC minute.
    return Enrollment(work, credential, minute, 1, sha(bytes.fromhex(credential)))


def receipt(entry, query, response):
    tsa, trust, directory = timestamp_tools()
    return tsa.verify_receipt(
        hashlib.sha256(canonical(entry)).digest(), query, response, trust, directory
    )


def expected_minutes(runs):
    minutes = []
    prev_end = None
    for start, end in runs:
        if (
            type(start) is not int
            or type(end) is not int
            or start < 0
            or end < start
            or prev_end is not None
            and start < prev_end
        ):
            raise ValueError("Invalid camera audit recording intervals")
        first = (start + 59999) // 60000
        stop = end // 60000
        if len(minutes) + max(stop - first, 0) > MAX_MINUTES:
            raise ValueError("Camera audit exceeds the supported edition size")
        minutes.extend(range(first, stop))
        prev_end = end
    return minutes


def check_report(report, work, credential, seen=None, *, credited_seconds=None):
    if (
        report.get("policy") not in (POLICY, map_audit.MAP_POLICY)
        or report.get("scope") != SCOPE
    ):
        raise ValueError("Unrecognized camera sampling claim")
    minutes = expected_minutes(report["runs"])
    if credited_seconds is not None:
        available_seconds = sum(max(0, end // 1000 - (start + 999) // 1000)
                                for start, end in report["runs"])
        if type(credited_seconds) is not int or not 0 <= credited_seconds <= available_seconds:
            raise ValueError("Credited duration is inconsistent with the disclosed camera recording intervals")
    slots = report["slots"]
    if not minutes or len(slots) != len(minutes):
        raise ValueError("Missing scheduled camera windows")
    seen = {} if seen is None else seen
    previous = ZERO
    for minute, item in zip(minutes, slots, strict=True):
        entry = item["entry"]
        digest = sha(canonical(entry["body"]))
        enrollment = slot(work, credential, minute)
        verify_entry(enrollment, minute, previous, entry, report["policy"])
        identity = credential, minute
        if seen.setdefault(identity, digest) != digest:
            raise ValueError(f"Conflicting camera histories in minute {minute}")
        query, response = [
            base64.b64decode(item[k], validate=True) for k in ("request", "response")
        ]
        verified = receipt(entry, query, response)
        # Nominal signing time under the pinned FreeTSA clock policy. No
        # subsecond accuracy or camera-origin claim is made.
        issued = datetime.fromisoformat(verified["issued_at"]).timestamp()
        first_capture = minute * 60 + entry["body"]["times_ms"][-1] / 1000
        if not math.floor(first_capture) <= issued <= minute * 60 + 75:
            raise ValueError("Timestamp outside the camera checkpoint deadline")
        if report["policy"] == map_audit.MAP_POLICY:
            map_audit.verify(entry["body"]["commitment"], item["proof"])
        else:
            proof_tool()(entry, item["proof"])
        previous = digest
    return len(minutes)


class CameraAudit:
    def __init__(self, registry):
        self.registry = registry
        self.inflight = set()
        self._key = None
        self.worker_lock = threading.Condition()
        with registry.db() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS camera_runs(
                    run TEXT PRIMARY KEY,work TEXT NOT NULL,start_ms INTEGER NOT NULL,
                    last_ms INTEGER NOT NULL,end_ms INTEGER);
                CREATE TABLE IF NOT EXISTS camera_windows(
                    work TEXT NOT NULL,minute INTEGER NOT NULL,entry TEXT NOT NULL,
                    sealed BLOB NOT NULL,native_pass INTEGER NOT NULL,query BLOB NOT NULL,response BLOB,proof TEXT,error TEXT,
                    PRIMARY KEY(work,minute));
            """
            )
            if "policy" not in {
                r[1] for r in db.execute("PRAGMA table_info(camera_runs)")
            }:
                db.execute(
                    "ALTER TABLE camera_runs ADD COLUMN policy TEXT NOT NULL DEFAULT 'camera-minute-3-experimental-v1'"
                )
            db.execute("UPDATE camera_runs SET end_ms=last_ms WHERE end_ms IS NULL")
            now = int(self.registry.clock.wall())
            pending = list(
                db.execute(
                    "SELECT work,minute FROM camera_windows WHERE response IS NULL AND minute*60+75>=?",
                    (now,),
                )
            )
        for work, minute in pending:
            self.dispatch(work, minute)

    @property
    def credential(self):
        return self.registry.trust["public_key"]

    def unlock(self, secret):
        if not isinstance(secret, str) or len(secret) != 64:
            raise ValueError("Invalid camera storage key")
        key = bytes.fromhex(secret)
        if len(key) != 32:
            raise ValueError("Invalid camera storage key")
        key_id = sha(key)
        with self.registry.db(write=True) as db:
            db.execute(
                "INSERT OR IGNORE INTO meta(key,value) VALUES('camera_storage_key_id',?)",
                (key_id,),
            )
            if (
                db.execute(
                    "SELECT value FROM meta WHERE key='camera_storage_key_id'"
                ).fetchone()[0]
                != key_id
            ):
                raise ValueError("The camera storage key differs from the original key")
        self._key = key

    def key(self):
        if self._key is None:
            raise ValueError(
                "Unlock the camera evidence using this installation's VS Code Secret Storage"
            )
        return self._key

    def start(self, session, run, work, enabled):
        with self.registry.db(write=True) as db:
            existing = db.execute(
                "SELECT policy FROM camera_runs WHERE work=?", (work,)
            ).fetchone()
            if not enabled and not existing:
                return
            if (
                not existing
                and db.execute(
                    "SELECT 1 FROM observations WHERE work=?", (work,)
                ).fetchone()
            ):
                raise ValueError(
                    "Start the camera audit on a fresh edition before recording"
                )
            self.key()
            timestamp_tools()
            policy = existing[0] if existing else map_audit.MAP_POLICY
            if policy == map_audit.MAP_POLICY:
                map_audit.prover_path()
                map_audit.node_path()
            now = int(self.registry.clock.wall() * 1000)
            db.execute(
                "INSERT INTO camera_runs(run,work,start_ms,last_ms,end_ms,policy) VALUES(?,?,?,?,NULL,?)",
                (run, work, now, now, policy),
            )
            session["camera_audit"] = {
                "run": run,
                "start": now,
                "captures": [],
                "policy": policy,
            }

    def stop(self, session):
        audit = session.get("camera_audit")
        if audit:
            end = int(self.registry.clock.wall() * 1000)
            with self.registry.db(write=True) as db:
                db.execute(
                    "UPDATE camera_runs SET end_ms=? WHERE run=?", (end, audit["run"])
                )

    def observe(self, s, db, raw, now, eligible, native_pass):
        audit = s.get("camera_audit")
        if not audit:
            return
        now_ms = int(now * 1000)
        db.execute(
            "UPDATE camera_runs SET last_ms=? WHERE run=?", (now_ms, audit["run"])
        )
        minute, elapsed = divmod(now_ms, 60000)
        if minute * 60000 < audit["start"]:
            return
        if audit.get("minute") != minute:
            audit.update(minute=minute, captures=[], finished=False)
        if audit["finished"]:
            return
        captures = audit["captures"]
        enrol = slot(s["work"], self.credential, minute)
        target = enrol.offset(minute) * 1000
        if elapsed < target:
            return
        if (
            not eligible
            or raw is None
            or (not captures and elapsed > target + 2000)
            or (captures and not 650 <= elapsed - captures[-1][0] <= 2500)
        ):
            audit.update(finished=True, captures=[])
            return
        captures.append((elapsed, raw))
        if len(captures) < 3:
            return
        # The preceding minute might have been a partial run. Only completed
        # previous enrolled minutes belong in the final chain.
        rows = db.execute(
            "SELECT start_ms,COALESCE(end_ms,?) FROM camera_runs WHERE work=? ORDER BY start_ms",
            (minute * 60000, s["work"]),
        ).fetchall()
        past = expected_minutes(rows)
        prior = (
            db.execute(
                "SELECT entry FROM camera_windows WHERE work=? AND minute=?",
                (s["work"], past[-1]),
            ).fetchone()
            if past
            else None
        )
        previous = sha(canonical(json.loads(prior[0])["body"])) if prior else ZERO
        entry, encrypted = seal(
            enrol,
            self.registry.signer,
            previous,
            minute,
            captures,
            self.key(),
            audit["policy"],
        )
        tsa, trust, _ = timestamp_tools()
        query = tsa.request_der(
            hashlib.sha256(canonical(entry)).digest(), trust["request_policy_oid"]
        )
        db.execute(
            "INSERT INTO camera_windows(work,minute,entry,sealed,native_pass,query) VALUES(?,?,?,?,?,?)",
            (
                s["work"],
                minute,
                canonical(entry).decode(),
                encrypted,
                int(native_pass),
                query,
            ),
        )
        audit.update(finished=True, captures=[])

    def dispatch(self, work, minute):
        # Called after the observation transaction commits. The worker uses
        # its own DB connection; no camera or registry lock during network I/O.
        ident = work, minute
        with self.worker_lock:
            if ident in self.inflight:
                return
            with self.registry.db() as db:
                row = db.execute(
                    "SELECT entry,query FROM camera_windows WHERE work=? AND minute=? AND response IS NULL AND error IS NULL",
                    ident,
                ).fetchone()
            if row:
                self.inflight.add(ident)
                threading.Thread(
                    target=self._submit, args=(ident, dict(row)), daemon=True
                ).start()

    def _submit(self, ident, row):
        response = error = None
        try:
            import time

            tsa, trust, _ = timestamp_tools()
            for delay in (0, 1, 2, 4, 8):
                if self.registry.clock.wall() + delay > ident[1] * 60 + 75:
                    break
                if delay:
                    time.sleep(delay)
                try:
                    candidate = submit_timestamp(tsa, row["query"], trust["endpoint"])
                    receipt(json.loads(row["entry"]), row["query"], candidate)
                    response, error = candidate, None
                    break
                except OSError as exc:
                    error = str(exc)[:300]
            if response is None and not error:
                error = "Camera timestamp deadline expired"
        except Exception as exc:
            response, error = None, str(exc)[:300]
        finally:
            try:
                with self.registry.db(write=True) as db:
                    db.execute(
                        "UPDATE camera_windows SET response=?,error=? WHERE work=? AND minute=?",
                        (response, error, *ident),
                    )
            finally:
                with self.worker_lock:
                    self.inflight.discard(ident)
                    self.worker_lock.notify_all()

    def report(self, work):
        with self.registry.db() as db:
            runs = [
                list(r)
                for r in db.execute(
                    "SELECT start_ms,end_ms FROM camera_runs WHERE work=? ORDER BY start_ms",
                    (work,),
                )
            ]
            policies = {
                r[0]
                for r in db.execute(
                    "SELECT DISTINCT policy FROM camera_runs WHERE work=?", (work,)
                )
            }
        if not runs:
            return None
        if len(policies) != 1:
            raise ValueError("Inconsistent camera policies within this edition")
        policy = policies.pop()
        report = dict(policy=policy, scope=SCOPE, runs=runs, slots=[])
        minutes = expected_minutes(runs)
        if not minutes:
            raise ValueError(
                "Record at least one complete UTC minute for the camera audit"
            )
        for minute in minutes:
            with self.worker_lock:
                self.worker_lock.wait_for(
                    lambda: (work, minute) not in self.inflight, timeout=75
                )
            with self.registry.db() as db:
                row = db.execute(
                    "SELECT * FROM camera_windows WHERE work=? AND minute=?",
                    (work, minute),
                ).fetchone()
            if not row:
                raise ValueError(
                    f"Missing scheduled three-frame camera window in minute {minute}"
                )
            if not row["response"]:
                raise ValueError(
                    f"Camera timestamp unavailable for minute {minute}: {row['error'] or 'pending'}"
                )
            if not row["native_pass"]:
                raise ValueError(
                    f"The original camera classifier did not pass the scheduled window in minute {minute}"
                )
            entry = json.loads(row["entry"])
            proof = row["proof"]
            if not proof:
                try:
                    if policy == map_audit.MAP_POLICY:
                        proof = map_audit.prove(
                            open_map_window(entry, row["sealed"], self.key())
                        )
                        map_audit.verify(entry["body"]["commitment"], proof)
                    else:
                        proof = proof_tool()(
                            entry, ciphertext=row["sealed"], key=self.key()
                        )
                except ValueError as exc:
                    raise ValueError(
                        f"Camera proof failed in minute {minute}. {exc}"
                    ) from exc
                with self.registry.db(write=True) as db:
                    db.execute(
                        "UPDATE camera_windows SET proof=? WHERE work=? AND minute=?",
                        (proof, work, minute),
                    )
            report["slots"].append(
                dict(
                    entry=entry,
                    proof=proof,
                    request=base64.b64encode(row["query"]).decode(),
                    response=base64.b64encode(row["response"]).decode(),
                )
            )
        check_report(report, work, self.credential)
        return report
