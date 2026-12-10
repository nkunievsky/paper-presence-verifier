"""Plan a per-allocation 1%-at-95% audit. Supplying a seed replays a draw; it does not authenticate it."""
import argparse
import hashlib
import json


def sample_size(seconds, *, attempt_budget=1):
    if type(attempt_budget) is not int or attempt_budget < 1:
        raise ValueError("Expected a positive attempt budget")
    if type(seconds) is not int or not 0 <= seconds < 2**64:
        raise ValueError("Credited seconds must be an unsigned 64-bit integer")
    if seconds == 0:
        return 0
    bad = (seconds + 99) // 100
    # Miss probability after n distinct draws is numerator / denominator.
    # The integer comparison also handles populations exactly on the 95% boundary.
    numerator = denominator = 1
    for i in range(seconds):
        numerator *= seconds - bad - i
        denominator *= seconds - i
        if 20 * attempt_budget * numerator <= denominator:
            return i + 1
    raise AssertionError("Exhaustive sampling must detect at least one unsupported second")


def sampled_positions(seconds, draw_seed, *, attempt_budget=1):
    """Zero-based positions in the fixed ordered claim, for an independently authorized 32-byte seed."""
    count = sample_size(seconds, attempt_budget=attempt_budget)
    if not isinstance(draw_seed, bytes) or len(draw_seed) != 32:
        raise ValueError("Expected a 32-byte draw seed")
    prefix = b"paper-presence/audit-1pct-95/v1\0" + draw_seed + seconds.to_bytes(8, "big")
    # Sparse Fisher-Yates shuffle. Use rejection sampling to avoid modulo bias.
    remaining = {}
    positions = []
    counter = 0
    for i in range(count):
        width = seconds - i
        limit = 2**256 - 2**256 % width
        while True:
            digest = hashlib.sha256(prefix + counter.to_bytes(8, "big")).digest()
            counter += 1
            value = int.from_bytes(digest, "big")
            if value < limit:
                break
        slot = value % width
        positions.append(remaining.get(slot, slot))
        remaining[slot] = remaining.get(width - 1, width - 1)
    return sorted(positions)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("credited_seconds", type=int)
    parser.add_argument("--seed", type=bytes.fromhex, help="Replay a synthetic draw with a 32-byte hex seed")
    args = parser.parse_args()
    try:
        result = {"credited_seconds": args.credited_seconds, "sample_size": sample_size(args.credited_seconds)}
        if args.seed is not None:
            result["positions"] = sampled_positions(args.credited_seconds, args.seed)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result))
