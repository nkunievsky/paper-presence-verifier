"""Project-scoped five-second windows, online filtering, and receipt verification."""

import hashlib
import json
import math
from pathlib import Path
import secrets

from activity import field, prove, verify_instances
from build import canonical
import swell

DATA = Path(__file__).with_name("hmmdata")
POLICY = json.loads((DATA / "policy.json").read_text())
MODEL = hashlib.sha256(canonical(POLICY)).hexdigest()
PRIOR, ALPHA, BETA = (POLICY[k] for k in ("prior", "alpha", "beta"))
BATCH = 32


def predict(p, seconds=1):
    equilibrium = BETA / (1 - ALPHA + BETA)
    return equilibrium + (p - equilibrium) * (ALPHA - BETA) ** seconds


def update(p, ratio):
    return p * ratio / (1 - p + p * ratio)


def rate(p):
    return 1 + 9 * (1 - p)


def draw(p):
    # Twelve non-overlapping five-second opportunities per eligible minute.
    return secrets.randbelow(1 << 53) < rate(p) / 12 * (1 << 53)


def smooth(length, evidence):
    """One-second forward filter and scaled backward likelihood-ratio messages."""
    p = PRIOR
    forward = []
    for i in range(length):
        p = update(p if i == 0 else predict(p), evidence.get(i, 1))
        forward.append(p)
    backward = 1.0
    total = 0.0
    for i in reversed(range(length)):
        total += update(forward[i], backward)
        factor = backward * evidence.get(i, 1)
        backward = (ALPHA * factor + 1 - ALPHA) / (BETA * factor + 1 - BETA)
    return total


def setup(db):
    swell.setup(db)
    db.executescript(
        """
    CREATE TABLE IF NOT EXISTS engagement_credits (
      marker TEXT PRIMARY KEY REFERENCES credits(nullifier), session TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS engagement_windows (
      id TEXT PRIMARY KEY,work TEXT NOT NULL REFERENCES works(id),session TEXT NOT NULL,
      first_epoch INTEGER NOT NULL,mask INTEGER, status TEXT NOT NULL);
    UPDATE engagement_windows SET status='interrupted' WHERE status IN ('open','pending');
    """
    )


def interrupt(s, db):
    slot = s.pop("window", None)
    if slot:
        db.execute(
            "UPDATE engagement_windows SET status='interrupted',mask=NULL WHERE id=?",
            (slot["id"],),
        )


def on_credit(s, epoch):
    # Keep enough forward messages to apply a window that returns after its
    # last covered second has already been issued.
    history = s.setdefault("forward", {})
    p = predict(history[epoch - 1]) if epoch - 1 in history else PRIOR
    history[epoch] = s["p"] = p
    history.pop(epoch - 16, None)
    if len(history) > 32:
        s["forward"] = {t: v for t, v in history.items() if t >= epoch - 16}


def tick(s, sid, mono, wall, focused, db):
    previous = s.get("engagement_at", mono)
    s["engagement_at"] = mono
    latest = s.get("latest") or {}
    eligible = (
        focused
        and latest.get("present")
        and s.get("last_mono") is not None
        and 0 <= mono - s["last_mono"] <= 2.5
        and mono - previous <= 2.5
    )
    if not eligible:
        interrupt(s, db)
        return None
    s.setdefault("p", PRIOR)
    slot = s.get("window")
    if slot:
        if "mask" in slot:
            n = db.execute(
                """SELECT count(*) FROM eligible_credits c JOIN engagement_credits e ON e.marker=c.nullifier
                WHERE e.session=? AND c.epoch BETWEEN ? AND ?""",
                (sid, slot["epoch"], slot["epoch"] + 4),
            ).fetchone()[0]
            if n == 5:
                cls = POLICY["classes"][slot["mask"]]
                last = slot["epoch"] + 4
                history = s["forward"]
                history[last] = update(history[last], POLICY["likelihood_ratios"][cls])
                while last + 1 in history:
                    history[last + 1] = predict(history[last])
                    last += 1
                s["p"] = history[max(history)]
                db.execute(
                    "UPDATE engagement_windows SET status='complete' WHERE id=?",
                    (slot["id"],),
                )
                s.pop("window")
        if s.get("window") and mono - slot["start"] > 9:
            interrupt(s, db)
        if s.get("window"):
            return None
    if mono < s.get("next_slot", 0):
        return None
    s["next_slot"] = mono + 5
    if not draw(s["p"]):
        return None
    first = math.ceil(wall)
    ident = secrets.token_hex(16)
    s["window"] = dict(id=ident, start=mono, epoch=first)
    db.execute(
        "INSERT INTO engagement_windows VALUES(?,?,?,?,NULL,'open')",
        (ident, s["work"], sid, first),
    )
    return ident


def submit(s, mono, ident, mask, db):
    slot = s.get("window")
    if (
        not slot
        or ident != slot["id"]
        or "mask" in slot
        or not 5 <= mono - slot["start"] <= 7.5
        or type(mask) != int
        or not 0 <= mask < 32
    ):
        raise ValueError("Window expired or invalid")
    slot["mask"] = mask
    db.execute(
        "UPDATE engagement_windows SET mask=?,status='pending' WHERE id=?",
        (mask, ident),
    )


def binding(payload, report, idx):
    fields = [
        MODEL,
        payload["registry_id"],
        payload["work_id"],
        payload["allocation_id"],
        payload["pdf_sha256"],
        payload["scoped_time"]["order_commitment"] if payload.get("scoped_time", {}).get("policy") in ("private-utc-seconds-risc0-v1", "private-utc-seconds-merkle-noir-v2", "private-utc-seconds-sampled-v3")
        else hashlib.sha256(canonical(payload["nullifiers"])).hexdigest(),
        report["runs"],
        report["positions"],
        idx,
    ]
    return hashlib.sha256(canonical(fields)).digest()[:16]


def estimate(runs, positions, classes):
    evidence = dict(zip(positions, (POLICY["likelihood_ratios"][c] for c in classes)))
    total = 0.0
    for offset, length in runs:
        total += smooth(
            length,
            {i: evidence[i + offset] for i in range(length) if i + offset in evidence},
        )
    return round(total * 1000)


def observations_for(db, work_id):
    if swell.enabled(db,work_id):
        return swell.observations(db,work_id)
    rows = db.execute(
        """SELECT c.epoch,e.session FROM eligible_credits c LEFT JOIN engagement_credits e ON e.marker=c.nullifier
        WHERE c.work=? ORDER BY epoch""",
        (work_id,),
    ).fetchall()
    runs = []
    index = {}
    previous = None
    for i, (epoch, sid) in enumerate(rows):
        if sid:
            if previous != (epoch - 1, sid):
                runs.append([i, 0])
            runs[-1][1] += 1
            index[(sid, epoch)] = i
        previous = (epoch, sid)
    masks = []
    positions = []
    for sid, epoch, mask in db.execute(
        """SELECT session,first_epoch,mask FROM engagement_windows
            WHERE work=? AND status='complete' ORDER BY first_epoch""",
        (work_id,),
    ):
        if any((sid,epoch+j) not in index for j in range(5)):
            continue
        positions.append(index[sid, epoch + 4])
        masks.append(mask)
    classes = [POLICY["classes"][m] for m in masks]
    report = dict(
        model=MODEL,
        calibration=POLICY["calibration"],
        runs=runs,
        positions=positions,
        classes=classes,
        proofs=[],
        modeled_seconds=sum(n for _, n in runs),
        estimated_active_ms=estimate(runs, positions, classes) if runs else None,
        interrupted_windows=db.execute(
            "SELECT count(*) FROM engagement_windows WHERE work=? AND status='interrupted'",
            (work_id,),
        ).fetchone()[0],
    )
    return report, masks


def report_for(db, payload):
    report, masks = observations_for(db,payload["work_id"])
    if report["model"]==swell.MODEL:
        import swell_proof
        return swell_proof.prove(payload,report,masks)
    for i in range(0, len(masks), BATCH):
        chunk = masks[i : i + BATCH]
        inputs = (
            chunk
            + [0] * (BATCH - len(chunk))
            + list(secrets.token_bytes(32))
            + list(binding(payload, report, i))
        )
        report["proofs"].append(prove(inputs, DATA))
    verify(payload, report)
    return report


def verify(payload, report):
    if report["model"]==swell.MODEL:
        import swell_proof
        return swell_proof.verify(payload,report)
    if report["model"] != MODEL or report["calibration"] != POLICY["calibration"]:
        raise ValueError("Unapproved engagement model")
    end = covered = 0
    allowed = set()
    for offset, length in report["runs"]:
        if (
            type(offset) != int
            or type(length) != int
            or offset < end
            or length < 1
            or offset + length > payload["credited_seconds"]
        ):
            raise ValueError("Invalid allocation coverage")
        end = offset + length
        covered += length
        allowed.update(range(offset + 4, end))
    positions, classes = report["positions"], report["classes"]
    if (
        len(positions) != len(classes)
        or any(type(i) != int or i not in allowed for i in positions)
        or any(b - a < 5 for a, b in zip(positions, positions[1:]))
        or any(
            type(c) != int or not 0 <= c < len(POLICY["likelihood_ratios"])
            for c in classes
        )
        or covered != report["modeled_seconds"]
        or len(report["proofs"]) != (len(classes) + BATCH - 1) // BATCH
    ):
        raise ValueError("Invalid observation sequence")
    for n, item in enumerate(report["proofs"]):
        i = n * BATCH
        chunk = classes[i : i + BATCH]
        expected = [
            item["commitment"],
            *map(
                field,
                [c + 1 for c in chunk]
                + [POLICY["classes"][0] + 1] * (BATCH - len(chunk)),
            ),
            *map(field, binding(payload, report, i)),
        ]
        verify_instances(item["proof"], expected, DATA)
    total = estimate(report["runs"], positions, classes) if covered else None
    if total != report["estimated_active_ms"] or (
        covered and not 0 <= total <= 1000 * covered
    ):
        raise ValueError("Incorrect smoothed engagement estimate")
