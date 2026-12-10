"""Offline-verifiable second markers and recording-minute RFC 3161 checkpoints."""

import base64
from datetime import datetime
import hashlib
from http.client import HTTPException
import json
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from build import canonical, digest
import private_time
import merkle_time
import receipt_time
from camera_audit import submit_timestamp, timestamp_tools
from swell_proof import execute

LEGACY_POLICY = "utc-second-sha256-freetsa-honk-v1"
POLICY = "utc-second-sha256-rfc3161-honk-v2"
DATA = Path(__file__).with_name("scopeddata")
VK = "2be35b5e7af90f06dc1369c6b9e078b965d4babae8488c0a64e7e8a618c5ff38"
BATCH = 8
GRACE = 15
HEX = re.compile("[0-9a-f]{64}")


def credential(key):
    return digest(b"\x01" + key)


def marker(key, epoch):
    return digest(b"\x02" + key + epoch.to_bytes(8, "big"))


def inputs(identity, minute, limit, markers):
    words = [int(m[i : i + 16], 16) for m in markers for i in range(0, 64, 16)]
    return dict(
        credential=list(bytes.fromhex(identity)),
        minute=minute,
        limit=limit,
        count=len(markers),
        # TOML integers are signed 64-bit; Noir accepts decimal strings for the full u64 range.
        tags=list(map(str, words + [0] * (4 * BATCH - len(words)))),
    )


def check_stamp(entry, query, response, authority="freetsa"):
    if entry["policy"] not in (POLICY, LEGACY_POLICY, merkle_time.CHECKPOINT) or (
        entry["policy"] == LEGACY_POLICY and authority != "freetsa"
    ):
        raise ValueError("Unaccepted timestamp authority for this checkpoint policy")
    tsa, trust, directory = timestamp_tools(authority)
    if tsa.bounded_der(query, tsa.tsp.TimeStampReq)["req_policy"].native != trust["request_policy_oid"]:
        raise ValueError("Incorrect timestamp request policy")
    stamp = tsa.verify_receipt(hashlib.sha256(canonical(entry)).digest(), query, response, trust, directory)
    issued = int(datetime.fromisoformat(stamp["issued_at"]).timestamp())
    delta = issued - entry["minute"] * 60
    if not 1 <= delta <= 60 + GRACE:
        raise ValueError(
            "Second checkpoint outside its UTC recording minute and grace period"
        )
    return min(59, delta - 1)


def statement(identity, issuer, work, minute, markers, capture, policy=POLICY, offsets=None):
    marker_digest = (merkle_time.checkpoint_root(markers, offsets, capture).hex()
                     if policy == merkle_time.CHECKPOINT else digest(canonical(markers)))
    return dict(
        policy=policy,
        credential=identity,
        issuer=issuer,
        work=work,
        minute=minute,
        markers_sha256=marker_digest,
        recording_commitment=capture,
    )


def verify(body, issuer, pinned=None):
    report = body.get("scoped_time")
    if "scoped_time" not in body:
        if pinned and body["nullifiers"]:
            raise ValueError("Missing required scoped-time proof")
        return 0
    if not isinstance(report, dict):
        raise ValueError("Malformed scoped-time proof")
    if report.get("policy") in (private_time.POLICY, merkle_time.POLICY, merkle_time.SAMPLED_POLICY):
        return private_time.verify(body, issuer, pinned)
    identity = report["credential"]
    if (
        report["policy"] not in (LEGACY_POLICY, POLICY)
        or not HEX.fullmatch(identity)
        or (pinned is not None and identity != pinned)
    ):
        raise ValueError("Unaccepted recording credential or scoped-time policy")
    markers = body["nullifiers"]
    if (
        len(markers) != body["credited_seconds"]
        or len(set(markers)) != len(markers)
        or any(not HEX.fullmatch(m) for m in markers)
    ):
        raise ValueError("Invalid scoped-time marker list")
    pos = 0
    prior = -1
    for batch in report["checkpoints"]:
        minute, count, capture = (
            batch[k] for k in ("minute", "count", "recording_commitment")
        )
        if (
            type(minute) is not int
            or not 0 <= minute < 2**32
            or minute < prior
            or type(count) is not int
            or not 1 <= count <= 60
            or pos + count > len(markers)
            or not HEX.fullmatch(capture)
        ):
            raise ValueError("Invalid second checkpoint")
        prior = minute
        subset = markers[pos : pos + count]
        policy = batch.get("policy", report["policy"])
        if policy != report["policy"] and not (report["policy"] == POLICY and policy == LEGACY_POLICY):
            raise ValueError("Invalid checkpoint policy")
        authority = batch.get("authority", "freetsa" if policy == LEGACY_POLICY else None)
        entry = statement(identity, issuer, body["work_id"], minute, subset, capture, policy)
        limit = check_stamp(
            entry,
            *(
                base64.b64decode(batch[k], validate=True)
                for k in ("request", "response")
            ), authority=authority
        )
        for offset, proof in zip(range(0, count, BATCH), batch["proofs"], strict=True):
            execute(
                inputs(identity, minute, limit, subset[offset : offset + BATCH]),
                {"proof": proof},
                circuit_data=DATA,
                vk_hash=VK,
            )
        pos += count
    if pos != len(markers):
        raise ValueError("Missing timestamp or nullifier proofs for allocated seconds")
    return pos


class Recorder:
    def __init__(self, registry):
        self.reg = registry
        self.key = bytes.fromhex(registry.keys["nullifier_key"])
        self.identity = credential(self.key)
        self.lock = threading.Lock()
        self.workers = {}
        self.timers = {}
        with registry.db() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS scoped_works(work TEXT PRIMARY KEY REFERENCES works(id));
                CREATE TABLE IF NOT EXISTS private_time_works(work TEXT PRIMARY KEY REFERENCES scoped_works(work));
                CREATE TABLE IF NOT EXISTS second_checkpoints(
                    id INTEGER PRIMARY KEY, work TEXT NOT NULL, minute INTEGER NOT NULL,
                    entry TEXT NOT NULL, query BLOB NOT NULL, response BLOB, error TEXT,
                    authority TEXT NOT NULL DEFAULT 'freetsa');
                CREATE TABLE IF NOT EXISTS checkpoint_proofs(
                    checkpoint INTEGER PRIMARY KEY REFERENCES second_checkpoints(id), evidence TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS checkpoint_batch_proofs(
                    binding TEXT PRIMARY KEY, evidence TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS scoped_observations(
                    epoch INTEGER PRIMARY KEY, work TEXT NOT NULL, observation TEXT NOT NULL,
                    checkpoint INTEGER REFERENCES second_checkpoints(id));
                CREATE VIEW IF NOT EXISTS eligible_credits AS
                    SELECT c.* FROM credits c WHERE NOT EXISTS (
                        SELECT 1 FROM scoped_observations o JOIN second_checkpoints b ON b.id=o.checkpoint
                        WHERE o.epoch=c.epoch AND o.work=c.work AND b.error IS NOT NULL);
                CREATE INDEX IF NOT EXISTS scoped_pending ON scoped_observations(work,checkpoint,epoch);
            """
            )
        with registry.db(write=True) as db:
            if "authority" not in {r[1] for r in db.execute("PRAGMA table_info(second_checkpoints)")}:
                db.execute("ALTER TABLE second_checkpoints ADD COLUMN authority TEXT NOT NULL DEFAULT 'freetsa'")
        # Recover committed credits and requests after an extension/registry restart.
        self.dispatch(None, int(registry.clock.wall() // 60) + 1)

    def enable(self, db, work, requested, private_minutes=False):
        if (
            requested
            and not db.execute("SELECT 1 FROM credits WHERE work=?", (work,)).fetchone()
        ):
            db.execute("INSERT OR IGNORE INTO scoped_works VALUES(?)", (work,))
        if db.execute("SELECT 1 FROM scoped_works WHERE work=?", (work,)).fetchone():
            if private_minutes:
                if db.execute("SELECT 1 FROM camera_runs WHERE work=?", (work,)).fetchone():
                    raise ValueError("This edition has a time-disclosing camera audit. Select that audit profile to finish it, or start a private edition.")
                db.execute("INSERT OR IGNORE INTO private_time_works VALUES(?)", (work,))
            return True
        if private_minutes:
            raise ValueError("These earlier seconds have no timestamp checkpoints. A private proof requires a new recording edition.")
        return False

    def tick(self, work, minute):
        # Flush even when the camera tab stops sending frames before the next minute.
        with self.lock:
            prior = self.timers.get(work)
            if prior and prior[0] == minute:
                return
            if prior:
                prior[1].cancel()

            def deadline():
                self.dispatch(work, minute + 1)

            delay = max(0, (minute + 1) * 60 + 1 - self.reg.clock.wall())
            timer = threading.Timer(delay, deadline)
            timer.daemon = True
            self.timers[work] = (minute, timer)
            timer.start()
        self.dispatch(work, minute)

    def dispatch(self, work, before):
        with self.lock, self.reg.db(write=True) as db:
            pending = db.execute(
                """SELECT work,epoch,observation FROM scoped_observations
                WHERE checkpoint IS NULL AND epoch < ? AND (? IS NULL OR work=?)
                ORDER BY work,epoch""",
                (before * 60, work, work),
            ).fetchall()
            from itertools import groupby

            for (w, minute), group in groupby(
                pending, lambda r: (r["work"], r["epoch"] // 60)
            ):
                rows = list(group)
                tags = [marker(self.key, r["epoch"]) for r in rows]
                private = db.execute("SELECT 1 FROM private_time_works WHERE work=?", (w,)).fetchone()
                tree_options = {"policy": merkle_time.CHECKPOINT, "offsets": [r["epoch"] % 60 for r in rows]} if private else {}
                entry = statement(
                    self.identity,
                    self.reg.trust["public_key"],
                    w,
                    minute,
                    tags,
                    digest(canonical([r["observation"] for r in rows])), **tree_options,
                )
                primary = "opentsa" if private else "freetsa"
                tsa, trust, _ = timestamp_tools(primary)
                query = tsa.request_der(
                    hashlib.sha256(canonical(entry)).digest(),
                    trust["request_policy_oid"],
                )
                if private:
                    # A canonical 17-octet positive nonce matches the optimized Open TSA circuit.
                    request = tsa.tsp.TimeStampReq.load(query)
                    request["nonce"] = secrets.randbits(127) | (1 << 127)
                    query = request.dump()
                ident = db.execute(
                    "INSERT INTO second_checkpoints(work,minute,entry,query,authority) VALUES(?,?,?,?,?)",
                    (w, minute, canonical(entry).decode(), query, primary),
                ).lastrowid
                db.executemany(
                    "UPDATE scoped_observations SET checkpoint=? WHERE epoch=?",
                    [(ident, r["epoch"]) for r in rows],
                )
            if not self.workers:
                db.execute(
                    """UPDATE second_checkpoints SET error='Recording checkpoint missed the timestamp deadline'
                          WHERE response IS NULL AND error IS NULL AND (minute+1)*60+? < ?
                          AND (? IS NULL OR work=?)""",
                    (GRACE, self.reg.clock.wall(), work, work),
                )
            jobs = db.execute(
                """SELECT * FROM second_checkpoints WHERE response IS NULL AND error IS NULL
                                AND (? IS NULL OR work=?)""",
                (work, work),
            ).fetchall()
            # Commit before any worker reads or updates the row.
            db.commit()
            for row in jobs:
                if row["id"] in self.workers:
                    continue
                worker = threading.Thread(target=self._submit, args=(row,), daemon=True)
                self.workers[row["id"]] = (row["work"], worker)
                worker.start()

    def _submit(self, row):
        response, error = None, "Recording checkpoint missed the timestamp deadline"
        primary, query = row["authority"], row["query"]
        authority = primary
        try:
            entry = json.loads(row["entry"])
            # Legacy entries already commit to FreeTSA. New entries commit to the
            # verifier's two-authority policy before either service sees the hash.
            backup = "opentsa" if primary == "freetsa" and entry["policy"] == POLICY else "freetsa"
            queries = {primary: row["query"]}
            for authority, delay in ((primary, 0), (backup, 0), (primary, 2), (backup, 4)):
                if self.reg.clock.wall() + delay > (row["minute"] + 1) * 60 + GRACE:
                    break
                time.sleep(delay)
                try:
                    tsa, trust, _ = timestamp_tools(authority)
                    if authority not in queries:
                        queries[authority] = tsa.request_der(hashlib.sha256(canonical(entry)).digest(), trust["request_policy_oid"])
                    query = queries[authority]
                    candidate = submit_timestamp(tsa, query, trust["endpoint"])
                    limit = check_stamp(entry, query, candidate, authority)
                    with self.reg.db() as db:
                        if db.execute("SELECT 1 FROM private_time_works WHERE work=?", (row["work"],)).fetchone():
                            private_time.check_signer(candidate, authority)
                        last = db.execute(
                            "SELECT MAX(epoch) FROM scoped_observations WHERE checkpoint=?",
                            (row["id"],),
                        ).fetchone()[0]
                    if last - row["minute"] * 60 > limit:
                        raise ValueError(
                            "Timestamp precedes the end of a claimed second"
                        )
                    response, error = candidate, None
                    break
                except (ValueError, OSError, HTTPException) as exc:
                    error = str(exc)[:240]
        except Exception as exc:
            error = str(exc)[:240]
        finally:
            try:
                with self.reg.db(write=True) as db:
                    db.execute(
                        "UPDATE second_checkpoints SET query=?,response=?,authority=?,error=? WHERE id=?",
                        (query, response, authority, error, row["id"]),
                    )
            finally:
                with self.lock:
                    self.workers.pop(row["id"], None)

    def flush(self, work):
        with self.lock:
            prior = self.timers.pop(work, None)
            if prior:
                prior[1].cancel()
        self.dispatch(work, 2**32)
        with self.lock:
            workers = [t for w, t in self.workers.values() if w == work]
        for worker in workers:
            worker.join()

    def allocation_receipts(self, db, records):
        # Use the low-memory, background-cached circuit for ordinary editions.
        # For larger editions combine receipt checks to stay within the certificate size limit.
        groups = []
        batch_size = receipt_time.BATCH if len(records) > 256 else 1
        records = sorted(records, key=lambda row: row[1][0]["link"])
        for start in range(0, len(records), batch_size):
            chunk = records[start:start + batch_size]
            prepared = [pair for _, pair in chunk]
            meta = [pair[0] for pair in prepared]
            if len(chunk) == 1:
                table, column, key = "checkpoint_proofs", "checkpoint", chunk[0][0]
            else:
                table, column = "checkpoint_batch_proofs", "binding"
                key = digest(canonical(meta))
            cache = db.execute(f"SELECT evidence FROM {table} WHERE {column}=?", (key,)).fetchone()
            if cache:
                try:
                    prior = json.loads(cache[0])
                    archived = [{k:v for k,v in item.items() if k != "proof"} for item in receipt_time.members(prior)]
                    if archived == meta:
                        receipt_time.verify_group(prior)
                        groups.append(prior)
                        continue
                except (TypeError, ValueError, KeyError):
                    pass
            item = (receipt_time.generate(prepared[0]) if len(chunk) == 1
                    else receipt_time.generate_batch(prepared))
            db.execute(f"INSERT OR REPLACE INTO {table} VALUES(?,?)", (key, canonical(item).decode()))
            groups.append(item)
        return groups

    def attach(self, db, body):
        work = body["work_id"]
        if not db.execute(
            "SELECT 1 FROM scoped_works WHERE work=?", (work,)
        ).fetchone():
            return
        private = bool(db.execute("SELECT 1 FROM private_time_works WHERE work=?", (work,)).fetchone())
        checkpoints = []
        prepared_receipts = []
        all_tags = []
        for row in db.execute(
            "SELECT * FROM second_checkpoints WHERE work=? ORDER BY minute,id", (work,)
        ):
            if row["error"] is not None:
                continue  # Retained locally, excluded from every certified total by eligible_credits.
            if not row["response"]:
                raise ValueError(
                    "Cannot certify these seconds: "
                    + (row["error"] or "timestamp pending")
                )
            observations = db.execute(
                "SELECT epoch,observation FROM scoped_observations WHERE checkpoint=? ORDER BY epoch",
                (row["id"],),
            ).fetchall()
            epochs = [r["epoch"] for r in observations]
            tags = [marker(self.key, e) for e in epochs]
            minute = row["minute"]
            entry = json.loads(row["entry"])
            capture = digest(canonical([r["observation"] for r in observations]))
            if entry != statement(
                self.identity, self.reg.trust["public_key"], work, minute, tags, capture, entry["policy"], [e % 60 for e in epochs]
            ):
                raise ValueError("Changed second checkpoint")
            limit = check_stamp(entry, row["query"], row["response"], row["authority"])
            all_tags.extend(tags)
            if private:
                offsets = [e - minute * 60 for e in epochs]
                if not offsets or min(offsets) < 0 or max(offsets) > limit:
                    raise ValueError("Private checkpoint falls outside the authorized interval")
                prepared = receipt_time.prepare(entry, offsets[-1], row["authority"], row["query"], row["response"])
                if prepared is not None:
                    prepared_receipts.append((row["id"], prepared))
                checkpoints.append((entry, offsets, row["authority"], row["query"], row["response"]))
                continue
            batch = dict(
                minute=minute,
                count=len(tags),
                recording_commitment=capture,
                proofs=[],
                request=base64.b64encode(row["query"]).decode(),
                response=base64.b64encode(row["response"]).decode(),
            )
            if entry["policy"] == POLICY:
                batch["authority"] = row["authority"]
            else:
                batch["policy"] = LEGACY_POLICY
            for i in range(0, len(epochs), BATCH):
                offsets = [e - minute * 60 for e in epochs[i : i + BATCH]]
                item = {}
                execute(
                    inputs(self.identity, minute, limit, tags[i : i + BATCH]),
                    item,
                    dict(
                        key=list(self.key),
                        offsets=offsets + [0] * (BATCH - len(offsets)),
                    ),
                    circuit_data=DATA,
                    vk_hash=VK,
                )
                batch["proofs"].append(item["proof"])
            checkpoints.append(batch)
        if all_tags != body["nullifiers"]:
            raise ValueError(
                "Every credited second requires a contemporaneous checkpoint"
            )
        if private:
            if all_tags:
                from engagement import observations_for
                body["engagement"], _ = observations_for(db, work)
                issuer = self.reg.trust["public_key"]
                sampled = (body.get("kind") == "attendance-allocation-v1" and len(work) == 36
                           and len(prepared_receipts) == len(checkpoints)
                           and all(entry["policy"] == merkle_time.CHECKPOINT for entry, *_ in checkpoints))
                if sampled:
                    links = [record[0]["link"] for _, record in prepared_receipts]
                    witness = private_time.assemble(body, issuer, self.key, checkpoints, sampled_links=links)
                    from sampled_allocation import attach
                    records = ((entry, offsets, prepared) for (entry, offsets, *_), (_, prepared)
                               in zip(checkpoints, prepared_receipts, strict=True))
                    attach(body, issuer, self.key, self.reg.state_dir, records)
                else:
                    receipts = self.allocation_receipts(db, prepared_receipts)
                    witness = private_time.assemble(body, issuer, self.key, checkpoints, receipts)
                private_time.prove(body, issuer, witness)
            return
        policy = LEGACY_POLICY if checkpoints and all(b.get("policy") == LEGACY_POLICY for b in checkpoints) else POLICY
        if policy == LEGACY_POLICY:
            for batch in checkpoints:
                del batch["policy"]
        body["scoped_time"] = dict(policy=policy, credential=self.identity, checkpoints=checkpoints)


def compare_verified(certificates, *, require_scoped=False):
    """Call after verification of every signed edition and its continuity links."""
    owners, credentials, editions = {}, {}, set()
    protected = inherited = private_seconds = directly_checked = 0
    legacy_history = False
    for certificate, trust in certificates:
        current = certificate
        while current:
            body = current["payload"]
            chain = body.get("continuity", {})
            if body.get("history") and not chain:
                legacy_history = True
                if require_scoped or len(certificates) > 1:
                    raise ValueError(
                        "Legacy summary-only history cannot be checked for duplicate allocations"
                    )
            original = chain.get("base_certificate", current)
            if original is not current:
                # Only byte-equivalent accounting may take the shared ancestor exemption.
                ignored = {"continuity", "history", "pdf_sha256"}
                if (
                    original["payload"].get("history")
                    or original["payload"].get("continuity")
                    or {
                        k: v for k, v in original["payload"].items() if k not in ignored
                    }
                    != {k: v for k, v in body.items() if k not in ignored}
                ):
                    raise ValueError(
                        "Linked publication changed its original allocation"
                    )
            allocation = digest(canonical([trust["public_key"], original["payload"]]))
            current = chain.get("parent")
            for part in [
                body,
                *(e["body"] for e in body.get("team", {}).get("contributions", [])),
            ]:
                if not part["nullifiers"]:
                    continue
                issuer = (
                    part.get("issuer", trust)["public_key"]
                    if part is not body
                    else trust["public_key"]
                )
                identity = part.get("scoped_time", {}).get("credential")
                if require_scoped and (
                    not identity
                    or trust.get("scoped_credentials", {}).get(issuer) != identity
                ):
                    raise ValueError(
                        "Every contributing credential needs an independently pinned scoped-time proof"
                    )
                if identity and credentials.setdefault(issuer, identity) != identity:
                    raise ValueError(
                        "Recording credential changed under the same signing key"
                    )
            if allocation in editions:
                inherited += 1
                continue
            editions.add(allocation)
            for part in [
                body,
                *(e["body"] for e in body.get("team", {}).get("contributions", [])),
            ]:
                for tag in part["nullifiers"]:
                    if tag in owners:
                        raise ValueError(
                            "Double allocation: marker "
                            + tag
                            + " occurs in distinct signed allocations "
                            + owners[tag]
                            + " and "
                            + allocation
                        )
                    owners[tag] = allocation
                if "scoped_time" in part:
                    protected += len(part["nullifiers"])
                    report = part["scoped_time"]
                    directly_checked += (len(report["audit"]["openings"]) if report["policy"] == merkle_time.SAMPLED_POLICY
                                         else len(part["nullifiers"]))
                    if part["scoped_time"].get("policy") in (private_time.POLICY, merkle_time.POLICY, merkle_time.SAMPLED_POLICY):
                        private_seconds += len(part["nullifiers"])
    return dict(
        legacy_summary_only_history=legacy_history,
        distinct_allocations=len(editions),
        repeated_shared_allocations=inherited,
        proven_scoped_seconds=protected,
        directly_timestamp_checked_seconds=directly_checked,
        private_recording_seconds=private_seconds,
        distinct_seconds=len(owners),
    )
