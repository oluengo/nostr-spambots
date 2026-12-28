#!/usr/bin/env python3
"""Mirror a public Nostr spambot list (kind 30000, d=spambots) into plain files.

Reads the newest list event of one author from several relays, checks its id and
BIP-340 signature, and writes spambots.txt and spambots.json. It never signs or
publishes anything on Nostr.
"""
import asyncio
import datetime as dt
import hashlib
import json
import os
import sys
import time

import websockets

AUTHOR_NPUB = os.environ.get("NPUB", "").strip() or "npub1vuf2g6s0mcjr34lhkg2vvtj4x65w29xn28nznw9fhcqcpyr4zc9q6myguj"
LIST_D = os.environ.get("LIST_D", "").strip() or "spambots"
RELAYS = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.nostr.band",
    "wss://purplepag.es",
]
TIMEOUT = 12
MAX_DROP = 0.30          # refuse a list that shrinks by more than this at once
STALE_DAYS = 7           # fail if no valid list has been read for this long
STATE = os.path.join(".state", "last-ok")  # time of the last good read (kept in the Actions cache)


def notice(kind: str, msg: str) -> None:
    """Print a GitHub Actions annotation (error/warning) that also reads fine locally."""
    print(f"::{kind}::{msg}")


def mark_read_ok() -> None:
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w") as f:
        f.write(str(int(time.time())))


def days_since_last_read():
    try:
        with open(STATE) as f:
            return (time.time() - int(f.read().strip())) / 86400
    except (OSError, ValueError):
        return None

# ---------------------------------------------------------------- bech32 (NIP-19)
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    elif not pad and (bits >= frombits or ((acc << (tobits - bits)) & maxv)):
        raise ValueError("bad padding")
    return ret


def bech32_encode(hrp, data: bytes) -> str:
    d = _convertbits(data, 8, 5)
    poly = _polymod(_hrp_expand(hrp) + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[x] for x in d + [(poly >> 5 * (5 - i)) & 31 for i in range(6)])


def bech32_decode(s: str):
    s = s.lower()
    pos = s.rfind("1")
    hrp, data = s[:pos], [CHARSET.find(c) for c in s[pos + 1:]]
    if -1 in data or _polymod(_hrp_expand(hrp) + data) != 1:
        raise ValueError("bad bech32")
    return hrp, bytes(_convertbits(data[:-6], 5, 8, False))


def npub_to_hex(npub: str) -> str:
    hrp, data = bech32_decode(npub)
    if hrp != "npub" or len(data) != 32:
        raise ValueError("not an npub")
    return data.hex()


def hex_to_npub(h: str) -> str:
    return bech32_encode("npub", bytes.fromhex(h))


def naddr(d: str, author_hex: str, kind: int, relays=()) -> str:
    tlv = bytes([0, len(d.encode())]) + d.encode()
    for r in relays:
        tlv += bytes([1, len(r.encode())]) + r.encode()
    tlv += bytes([2, 32]) + bytes.fromhex(author_hex) + bytes([3, 4]) + kind.to_bytes(4, "big")
    return bech32_encode("naddr", tlv)


# ---------------------------------------------------------------- BIP-340 (verify only)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x3 = (lam * lam - p1[0] - p2[0]) % P
    return x3, (lam * (p1[0] - x3) - p1[1]) % P


def _mul(p, n):
    r = None
    while n:
        if n & 1:
            r = _add(r, p)
        p = _add(p, p)
        n >>= 1
    return r


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def schnorr_verify(msg: bytes, pub: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    x = int.from_bytes(pub, "big")
    if x >= P:
        return False
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if pow(y, 2, P) != (pow(x, 3, P) + 7) % P:
        return False
    pk = (x, y if y % 2 == 0 else P - y)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + pub + msg), "big") % N
    R = _add(_mul(G, s), _mul(pk, N - e))
    return R is not None and R[1] % 2 == 0 and R[0] == r


def event_ok(ev: dict) -> bool:
    try:
        ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                         separators=(",", ":"), ensure_ascii=False)
        eid = hashlib.sha256(ser.encode()).hexdigest()
        return eid == ev["id"] and schnorr_verify(bytes.fromhex(eid), bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["sig"]))
    except Exception:
        return False


# ---------------------------------------------------------------- relays
async def query(relay: str, flt: dict) -> list:
    out = []
    try:
        async with websockets.connect(relay, open_timeout=TIMEOUT, close_timeout=3) as ws:
            await ws.send(json.dumps(["REQ", "s", flt]))
            while True:
                msg = json.loads(await asyncio.wait_for(ws.recv(), TIMEOUT))
                if msg[0] == "EVENT" and len(msg) > 2:
                    out.append(msg[2])
                elif msg[0] in ("EOSE", "CLOSED"):
                    break
    except Exception as e:  # one bad relay must not stop the others
        print(f"  {relay}: {type(e).__name__}", file=sys.stderr)
    return out


async def query_all(relays, flt) -> list:
    res = await asyncio.gather(*(query(r, flt) for r in relays))
    return [ev for evs in res for ev in evs]


def newest(evs, check):
    good = [e for e in evs if check(e) and event_ok(e)]
    return max(good, key=lambda e: (e["created_at"], e["id"]), default=None)


async def main() -> int:
    author = npub_to_hex(AUTHOR_NPUB)
    relays = list(RELAYS)
    # the author's own write relays (NIP-65), if any
    rl = newest(await query_all(relays, {"authors": [author], "kinds": [10002]}),
                lambda e: e.get("pubkey") == author and e.get("kind") == 10002)
    if rl:
        for t in rl["tags"]:
            if len(t) > 1 and t[0] == "r" and t[1].startswith("wss://") and (len(t) < 3 or t[2] == "write"):
                if t[1].rstrip("/") not in [r.rstrip("/") for r in relays]:
                    relays.append(t[1])
    evs = await query_all(relays, {"authors": [author], "kinds": [30000], "#d": [LIST_D]})
    ev = newest(evs, lambda e: e.get("pubkey") == author and e.get("kind") == 30000
                and any(len(t) > 1 and t[0] == "d" and t[1] == LIST_D for t in e.get("tags", [])))
    print(f"{len(relays)} relays, {len(evs)} events, newest: {ev['id'] if ev else 'none'}")
    if ev is None:
        days = days_since_last_read()
        if days is None or days > STALE_DAYS:
            since = "and there is no earlier good read on record" if days is None else f"for {days:.0f} days"
            notice("error", f"No valid spambot list could be read from any relay {since}; the mirror may be out of date.")
            return 1
        notice("warning", f"No valid list found this time (last good read {days:.1f} days ago); nothing changes.")
        return 0
    mark_read_ok()

    old = {}
    if os.path.exists("spambots.json"):
        with open("spambots.json", encoding="utf-8") as f:
            old = json.load(f)
    if old.get("list", {}).get("created_at", 0) > ev["created_at"]:
        print("Relays returned an older list than the one already here; nothing changes.")
        return 0
    added = {a["hex"]: a["added"] for a in old.get("accounts", [])}
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()

    pks = sorted({t[1].lower() for t in ev["tags"] if len(t) > 1 and t[0] == "p" and len(t[1]) == 64
                  and all(c in "0123456789abcdefABCDEF" for c in t[1])})
    accounts = sorted(({"npub": hex_to_npub(h), "hex": h, "added": added.get(h, today)} for h in pks), key=lambda a: a["npub"])
    old_count = len(old.get("accounts", []))
    if not accounts:
        notice("error", "The list on Nostr has no accounts; refusing to publish an empty list.")
        return 1
    allow_drop = os.environ.get("ALLOW_DROP", "").strip().lower() in ("1", "true", "yes")
    if old_count and len(accounts) < old_count * (1 - MAX_DROP) and allow_drop:
        notice("warning", f"The list dropped from {old_count} to {len(accounts)} accounts; published because the run was started with “Accept a big drop”.")
    elif old_count and len(accounts) < old_count * (1 - MAX_DROP):
        notice("error", f"The list dropped from {old_count} to {len(accounts)} accounts "
                        f"(more than {MAX_DROP:.0%} at once); refusing to publish it. Check the list on Nostr; if the drop is "
                        f"on purpose, run “Update” by hand with “Accept a big drop”.")
        return 1
    created = dt.datetime.fromtimestamp(ev["created_at"], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {
        "list": {
            "title": next((t[1] for t in ev["tags"] if len(t) > 1 and t[0] == "title"), LIST_D),
            "author": AUTHOR_NPUB,
            "naddr": naddr(LIST_D, author, 30000, RELAYS[:2]),
            "event_id": ev["id"],
            "created_at": ev["created_at"],
            "date": created,
            "count": len(accounts),
        },
        "accounts": accounts,
    }
    with open("spambots.json", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    with open("spambots.txt", "w", encoding="utf-8") as f:
        f.write("".join(a["npub"] + "\n" for a in accounts))
    print(f"{len(accounts)} accounts, list date {created}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
