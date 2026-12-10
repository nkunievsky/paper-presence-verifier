"""SWELL 30-second editor-proxy policy. Capture provenance is a registry assertion."""

import hashlib
import json
import math
import struct
from pathlib import Path

from build import canonical

DATA = Path(__file__).with_name("swelldata")
MODEL = "swell-joint-pln-30s-5pct-editor-proxy-v1"
Q = 10**9
CHUNK = 16
table = (DATA / "evidence.bin").read_bytes()
if (
    hashlib.sha256(table).hexdigest()
    != "50db89af7f9448fa411d1f9e1358670af2f0fb8408925bf84952afcd61423b90"
):
    raise ValueError("SWELL emission table failed its integrity check")
TABLE = struct.unpack(">2401I", table)


def setup(db):
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS swell_sessions(
            id TEXT PRIMARY KEY, work TEXT NOT NULL REFERENCES works(id), origin INTEGER NOT NULL, hard INTEGER NOT NULL, closed INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS swell_work ON swell_sessions(work);
        CREATE TABLE IF NOT EXISTS swell_bins(
            session TEXT NOT NULL REFERENCES swell_sessions(id), bin INTEGER NOT NULL,
            counts BLOB NOT NULL, PRIMARY KEY(session,bin));
    """
    )


def enabled(db, work):
    return bool(
        db.execute(
            "SELECT 1 FROM swell_sessions WHERE work=? LIMIT 1", (work,)
        ).fetchone()
    )


def start(db, work, sid, requested):
    if requested not in (None, MODEL):
        raise ValueError("Unsupported activity policy")
    if enabled(db, work):
        if requested != MODEL:
            raise ValueError(
                "Update the extension to resume this edition's SWELL recording"
            )
    elif (
        not requested
        or db.execute("SELECT 1 FROM credits WHERE work=? LIMIT 1", (work,)).fetchone()
    ):
        return None
    # Arm once when the camera and focused editor first become eligible.
    origin = -1
    previous = db.execute(
        "SELECT closed FROM swell_sessions WHERE work=? ORDER BY rowid DESC LIMIT 1",
        (work,),
    ).fetchone()
    db.execute(
        "INSERT INTO swell_sessions VALUES(?,?,?,?,0)",
        (sid, work, origin, int(previous is None or previous[0] == 1)),
    )
    return MODEL


def rounded(n, d):
    return (n + d // 2) // d


def forward(prior, counts):
    idx = 0
    for n in counts:
        idx = 7 * idx + sum(n >= edge for edge in (1, 2, 3, 6, 15, 40))
    u = TABLE[idx]
    return rounded(Q * prior * u, prior * u + (Q - prior) * (Q - u))


def predicted(f):
    return rounded(Q + 98 * f, 100)


def infer(counts, modes):
    fs, vs = [], []
    for row, mode in zip(counts, modes, strict=True):
        p = Q if mode == 1 else Q // 2 if mode == 2 else predicted(fs[-1])
        fs.append(forward(p, row))
    for i in reversed(range(len(fs))):
        v = fs[i]
        if modes[i] == 1:
            v = Q
        elif i + 1 < len(fs) and modes[i + 1] == 0:
            a = predicted(fs[i])
            v = min(
                Q,
                rounded(
                    fs[i] * (99 * vs[-1] * (Q - a) + (Q - vs[-1]) * a),
                    100 * a * (Q - a),
                ),
            )
        vs.append(v)
    return fs, list(reversed(vs))


def arm(db, s, sid, focused, mono, wall):
    if (
        "swell_origin" not in s
        and focused
        and (s.get("latest") or {}).get("present")
        and s.get("last_mono") is not None
        and 0 <= mono - s["last_mono"] <= 2.5
    ):
        # Allow a whole heartbeat for the client to install observation listeners.
        origin = math.floor(wall) + 2
        db.execute(
            "UPDATE swell_sessions SET origin=? WHERE id=? AND origin=-1", (origin, sid)
        )
        s["swell_origin"] = origin


def submit(db, s, sid, records, wall):
    origin = s["swell_origin"]
    if not isinstance(records, list) or len(records) > 4:
        raise ValueError("Invalid activity report")
    for record in records:
        i, counts = record
        if (
            type(i) != int
            or i < 0
            or not isinstance(counts, list)
            or len(counts) != 4
            or any(type(n) != int or not 0 <= n <= 40 for n in counts)
        ):
            raise ValueError("Invalid activity bin")
        end = origin + 30 * (i + 1)
        if not end <= wall <= end + 10:
            raise ValueError("Activity bin outside its reporting period")
        old = db.execute(
            "SELECT counts FROM swell_bins WHERE session=? AND bin=?", (sid, i)
        ).fetchone()
        if old and old[0] != bytes(counts):
            raise ValueError("Conflicting activity bin")
        db.execute(
            "INSERT OR IGNORE INTO swell_bins VALUES(?,?,?)", (sid, i, bytes(counts))
        )


def observations(db, work):
    epochs = db.execute(
        """SELECT c.epoch,e.session FROM eligible_credits c LEFT JOIN engagement_credits e
        ON e.marker=c.nullifier WHERE c.work=? ORDER BY c.epoch""",
        (work,),
    ).fetchall()
    positions = {(epoch, sid): i for i, (epoch, sid) in enumerate(epochs)}
    records = db.execute(
        """SELECT s.id,b.bin,s.origin+30*b.bin,b.counts,s.hard FROM swell_bins b
        JOIN swell_sessions s ON b.session=s.id WHERE s.work=? ORDER BY 3""",
        (work,),
    )
    counts, runs = [], []
    previous = None
    for sid, i, t, row, hard in records:
        pos = positions.get((t, sid))
        if pos is None or any(
            positions.get((t + j, sid)) != pos + j for j in range(1, 30)
        ):
            continue
        if previous != (sid, i - 1):
            runs.append([pos, 0, i == 0 and bool(hard)])
        runs[-1][1] += 1
        counts.append(list(row))
        previous = sid, i
    modes = run_modes(runs, len(epochs))
    _, vs = infer(counts, modes)
    return (
        dict(
            model=MODEL,
            runs=runs,
            modeled_seconds=len(counts) * 30,
            estimated_active_ms=rounded(30000 * sum(vs), Q) if counts else None,
            session_starts=sum(hard for _, _, hard in runs),
            proofs=[],
        ),
        counts,
    )


def run_modes(runs, credited):
    modes = []
    end = 0
    for offset, n, hard in runs:
        if (
            type(offset) != int
            or type(n) != int
            or type(hard) != bool
            or offset < end
            or n < 1
            or offset + 30 * n > credited
        ):
            raise ValueError("Invalid SWELL coverage")
        end = offset + 30 * n
        modes.extend([1 if hard else 2] + [0] * (n - 1))
    return modes


def context(p, r, idx):
    fields = [
        MODEL,
        p["registry_id"],
        p["work_id"],
        p["allocation_id"],
        p["pdf_sha256"],
        p["scoped_time"]["order_commitment"] if p.get("scoped_time", {}).get("policy") in ("private-utc-seconds-risc0-v1", "private-utc-seconds-merkle-noir-v2", "private-utc-seconds-sampled-v3")
        else hashlib.sha256(canonical(p["nullifiers"])).hexdigest(),
        r["runs"],
        r["estimated_active_ms"],
        idx,
    ]
    return hashlib.sha256(canonical(fields)).digest()


def refresh_filter(db, s, sid, wall):
    # Camera credit can arrive one frame after the editor closes a bin.
    origin = s["swell_origin"]
    latest = int((wall - origin) // 30) - 1
    if latest < 0:
        return
    for i in range(max(0, latest - 1, s.get("filter_bin", -1) + 1), latest + 1):
        t = origin + 30 * i
        row = db.execute(
            """SELECT b.counts,s.hard FROM swell_bins b JOIN swell_sessions s ON s.id=b.session
            WHERE session=? AND bin=?""",
            (sid, i),
        ).fetchone()
        if row is None:
            continue
        n = db.execute(
            """SELECT count(*) FROM eligible_credits c JOIN engagement_credits e ON c.nullifier=e.marker
            WHERE c.work=? AND e.session=? AND c.epoch>=? AND c.epoch<?""",
            (s["work"], sid, t, t + 30),
        ).fetchone()[0]
        if n == 30:
            p = (
                Q
                if i == 0 and row[1]
                else (
                    predicted(s["filter_value"])
                    if s.get("filter_bin") == i - 1
                    else Q // 2
                )
            )
            s["filter_value"] = forward(p, row[0])
            s["filter_bin"] = i
    s["p"] = s["filter_value"] / Q if s.get("filter_bin") == latest else None
