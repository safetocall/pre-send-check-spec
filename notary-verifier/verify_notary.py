#!/usr/bin/env python3
"""verify_notary.py - check one SafeToCall notary record against the published daily roots and their anchors.

Standalone: Python stdlib + the `opentimestamps` library (pip install opentimestamps-client) for .ots files.
MIT licence. No network access unless --online is given.

Input:
  --bundle  proof bundle JSON  {date, record, salt, leaf_index, tree_size, path, tree_root, day_root}
  --roots   roots.jsonl        one line per day {date, n_leaves, tree_root, records_head, prev_day_root, day_root}
  --leaves  <date>.leaves.txt  (optional) every salted leaf hash of that day, sorted
  --ots     <date>.dayroot.bin.ots (optional) OpenTimestamps proof over sha256(day_root bytes)
  --base    base/<date>.sent.json (optional) {"tx_hash": "0x..."} of the Base anchor transaction
  --online  also query public endpoints: Base RPC (anchor tx), Bitcoin block explorer (OTS), the record's chain
            (not_before block hash)

Construction:
  leaf      = sha256(0x00 || salt32 || canonical(record))     canonical = JSON, sorted keys, no spaces, UTF-8
  node      = sha256(0x01 || left || right)                   RFC 6962 tree, leaves sorted by hash
  day_root  = sha256(0x02 || "STC-NOTARY-v1" || date || prev_day_root || tree_root || n_leaves u64be || records_head)
  Base calldata = "STC-NOTARY-v1" || date || day_root
Prints PASS / FAIL / PENDING / INFO per check. Exit code 1 if any check FAILs.

Daily key-exposure snapshots (exposure/v1, added 2026-12-13; public data, unsalted leaves):
  --exposure SNAPSHOT.json --exposure-roots exposure/roots.jsonl [--exposure-proofs PROOFS.json] [--contract C:ADDR]
  --exposure-bundle BUNDLE.json --exposure-roots exposure/roots.jsonl            (one contract, without the snapshot)
  plus --ots <date>.root.bin.ots and --online as above; --online also re-reads the facts of the chosen contract at its
  stated blocks (block hashes, nonce-0 transactions of the keys, and, from an archive endpoint, thresholds, owners,
  delays, key nonces). --archive-rpc CHAIN=URL replaces an archive endpoint.
  leaf     = sha256(0x00 || "STC-EXPOSURE-v1" || canonical(contract record))   (RFC 6962 tree, snapshot order)
  root     = sha256(0x03 || "STC-EXPOSURE-v1" || date || prev_root || tree_root || n(u64be) || sha256(snapshot file))
  Every listed public key is checked offline: the last 20 bytes of keccak256(public key) must be the signer address.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import urllib.request

TAG = b"STC-NOTARY-v1"
ZERO32 = "0" * 64
RPC = {1: "https://ethereum-rpc.publicnode.com", 8453: "https://mainnet.base.org",
       42161: "https://arbitrum-one-rpc.publicnode.com", 10: "https://optimism-rpc.publicnode.com",
       137: "https://polygon-bor-rpc.publicnode.com", 56: "https://bsc-rpc.publicnode.com",
       43114: "https://avalanche-c-chain-rpc.publicnode.com"}
BTC_API = "https://mempool.space/api"


def canonical(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(salt_hex, rec) -> bytes:
    return H(b"\x00" + bytes.fromhex(salt_hex) + canonical(rec))


def node(a, b) -> bytes:
    return H(b"\x01" + a + b)


def mth(leaves):
    if not leaves:
        return H(b"")
    level = list(leaves)
    while len(level) > 1:
        nxt = [node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def root_from_path(leaf, index, size, path):
    """RFC 9162 section 2.1.3.2."""
    if index >= size:
        raise ValueError("leaf index >= tree size")
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            raise ValueError("path too long")
        if fn % 2 == 1 or fn == sn:
            r = node(p, r)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("path too short")
    return r


def day_root(e) -> str:
    return H(b"\x02" + TAG + e["date"].encode() + bytes.fromhex(e["prev_day_root"]) + bytes.fromhex(e["tree_root"])
             + int(e["n_leaves"]).to_bytes(8, "big") + bytes.fromhex(e["records_head"])).hex()


def calldata(date, droot) -> str:
    return "0x" + (TAG + date.encode() + bytes.fromhex(droot)).hex()


def http_json(url, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"content-type": "application/json",
                                                          "user-agent": "stc-notary-verifier/1"})
    raw = urllib.request.urlopen(req, timeout=timeout).read()
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode().strip()


def rpc(chain, method, params):
    out = http_json(RPC[chain], {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["result"]


def iso(ts):
    return dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Report:
    def __init__(self):
        self.fail = 0

    def __call__(self, status, check, detail=""):
        if status == "FAIL":
            self.fail += 1
        print(f"{status:8} {check:22} {detail}")


def check_roots_chain(roots, rep):
    ok = True
    prev, prev_date = ZERO32, ""
    for e in roots:
        if e["prev_day_root"] != prev:
            rep("FAIL", "chain_of_roots", f"{e['date']}: prev_day_root does not match the previous day root")
            ok = False
        if e["date"] <= prev_date:
            rep("FAIL", "chain_of_roots", f"{e['date']}: dates not strictly increasing")
            ok = False
        if day_root(e) != e["day_root"]:
            rep("FAIL", "chain_of_roots", f"{e['date']}: day_root does not recompute")
            ok = False
        prev, prev_date = e["day_root"], e["date"]
    if ok:
        rep("PASS", "chain_of_roots", f"{len(roots)} day(s) linked from genesis, every day_root recomputes")
    return ok


def verify(a) -> int:
    rep = Report()
    with open(a.bundle, encoding="utf-8") as fh:
        b = json.load(fh)
    with open(a.roots, encoding="utf-8") as fh:
        roots = [json.loads(x) for x in fh if x.strip()]
    rec, date = b["record"], b["date"]

    # 1. record shape
    need = {"v", "id", "kind", "observed_at", "logged_day", "source", "provenance", "not_before", "public",
            "payload_sha256"}
    if rec.get("v") == "notary/v1" and need <= set(rec) and rec["logged_day"] == date:
        rep("PASS", "record_schema", f"{rec['kind']} {rec['id']} logged_day={date}")
    else:
        rep("FAIL", "record_schema", "missing fields, wrong version, or logged_day != proof date (replayed proof?)")

    # 2. payload (optional)
    if a.payload:
        p = json.load(open(a.payload, encoding="utf-8"))
        got = hashlib.sha256(canonical(p)).hexdigest()
        rep("PASS" if got == rec["payload_sha256"] else "FAIL", "payload_hash", got)

    # 3. inclusion
    leaf = leaf_hash(b["salt"], rec)
    entry = next((e for e in roots if e["date"] == date), None)
    if entry is None:
        rep("FAIL", "day_in_roots", f"no roots entry for {date}")
        return 1
    try:
        r = root_from_path(leaf, b["leaf_index"], entry["n_leaves"], [bytes.fromhex(x) for x in b["path"]])
        okinc = r.hex() == entry["tree_root"]
    except ValueError as e:
        okinc, r = False, None
        rep("FAIL", "inclusion", str(e))
    if r is not None:
        rep("PASS" if okinc else "FAIL", "inclusion",
            f"leaf {leaf.hex()[:16]}.. index {b['leaf_index']}/{entry['n_leaves']} -> tree_root "
            f"{'matches' if okinc else 'DOES NOT match'} roots file")
    if b.get("tree_root") and b["tree_root"] != entry["tree_root"]:
        rep("FAIL", "bundle_vs_roots", "bundle tree_root differs from the published roots file")

    # 4. day root + chain of roots
    rep("PASS" if day_root(entry) == entry["day_root"] else "FAIL", "day_root", entry["day_root"])
    if b.get("day_root") and b["day_root"] != entry["day_root"]:
        rep("FAIL", "bundle_vs_roots", "bundle day_root differs from the published roots file")
    check_roots_chain(roots, rep)

    # 5. published leaves (detects a record dropped after publication)
    if a.leaves:
        with open(a.leaves, encoding="utf-8") as fh:
            lv = [bytes.fromhex(x.strip()) for x in fh if x.strip()]
        okl = lv == sorted(set(lv)) and len(lv) == entry["n_leaves"] and mth(lv).hex() == entry["tree_root"]
        rep("PASS" if okl else "FAIL", "leaves_file",
            f"{len(lv)} leaves sorted, recompute tree_root: {'yes' if okl else 'NO'}")
        rep("PASS" if leaf in set(lv) else "FAIL", "leaf_in_leaves_file", "")

    anchor_times = []
    # 6. OpenTimestamps
    if a.ots:
        try:
            from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
            from opentimestamps.core.serialize import StreamDeserializationContext
            from opentimestamps.core.timestamp import DetachedTimestampFile
            with open(a.ots, "rb") as fd:
                dtf = DetachedTimestampFile.deserialize(StreamDeserializationContext(fd))
            want = H(bytes.fromhex(entry["day_root"]))
            rep("PASS" if dtf.file_digest == want else "FAIL", "ots_digest",
                f"ots commits to sha256(day_root) {'yes' if dtf.file_digest == want else 'NO'}")
            pend, btc = [], []
            for msg, att in dtf.timestamp.all_attestations():
                if isinstance(att, PendingAttestation):
                    pend.append(att.uri)
                elif isinstance(att, BitcoinBlockHeaderAttestation):
                    btc.append((att.height, msg))
            if btc:
                for height, msg in btc:
                    if a.online:
                        bh = http_json(f"{BTC_API}/block-height/{height}")
                        blk = http_json(f"{BTC_API}/block/{bh}")
                        ok = blk["merkle_root"] == msg[::-1].hex()
                        rep("PASS" if ok else "FAIL", "ots_bitcoin",
                            f"block {height} {iso(blk['timestamp'])} merkle root {'matches' if ok else 'MISMATCH'}")
                        if ok:
                            anchor_times.append(("bitcoin", blk["timestamp"]))
                    else:
                        rep("INFO", "ots_bitcoin", f"Bitcoin attestation at block {height} (use --online to check)")
            if pend and not btc:
                rep("PENDING", "ots_attestation", f"{len(pend)} calendar(s): {', '.join(pend)}; run `ots upgrade`")
        except ImportError:
            rep("INFO", "ots", "opentimestamps library not installed; skipped")

    # 7. Base anchor tx
    if a.base:
        bj = json.load(open(a.base, encoding="utf-8"))
        if not bj.get("tx_hash"):
            rep("INFO", "base_anchor", "no tx sent yet (unsigned transaction only)")
        elif not a.online:
            rep("INFO", "base_anchor", f"tx {bj['tx_hash']} (use --online to check)")
        else:
            tx = rpc(8453, "eth_getTransactionByHash", [bj["tx_hash"]])
            rc = rpc(8453, "eth_getTransactionReceipt", [bj["tx_hash"]])
            blk = rpc(8453, "eth_getBlockByNumber", [tx["blockNumber"], False])
            ok = tx["input"].lower() == calldata(date, entry["day_root"]) and rc["status"] == "0x1"
            ts = int(blk["timestamp"], 16)
            rep("PASS" if ok else "FAIL", "base_anchor",
                f"tx {bj['tx_hash'][:12]}.. block {int(tx['blockNumber'], 16)} {iso(ts)} calldata "
                f"{'= STC-NOTARY-v1||date||day_root' if ok else 'MISMATCH'}")
            if ok:
                anchor_times.append(("base", ts))

    # 8. not_before (block hash) and the provable window
    nb = rec["not_before"]
    t_nb = None
    if a.online:
        try:
            blk = rpc(int(nb["chain_id"]), "eth_getBlockByNumber", [hex(int(nb["block"])), False])
            ok = blk["hash"].lower() == nb["block_hash"].lower()
            t_nb = int(blk["timestamp"], 16)
            rep("PASS" if ok else "FAIL", "not_before",
                f"chain {nb['chain_id']} block {nb['block']} hash {'matches' if ok else 'MISMATCH'}, {iso(t_nb)}")
        except Exception as e:  # noqa: BLE001
            rep("INFO", "not_before", f"could not read block: {str(e)[:80]}")
    else:
        rep("INFO", "not_before", f"chain {nb['chain_id']} block {nb['block']} (use --online to check)")
    if anchor_times:
        first = min(anchor_times, key=lambda x: x[1])
        lo = iso(t_nb) if t_nb else "?"
        rep("INFO", "provable_window", f"record existed between {lo} and {iso(first[1])} ({first[0]} anchor)")
    else:
        rep("INFO", "provable_window", "no confirmed anchor yet: time is not provable until OTS or Base confirms")
    if rec.get("provenance") == "historical_unanchored":
        rep("INFO", "provenance", f"historical_unanchored: observed_at {rec['observed_at']} is our own clock and is "
                                  f"NOT provable; only 'existed by the anchor time' is")
    print(f"RESULT   {'FAIL' if rep.fail else 'PASS'} ({rep.fail} failed check(s))")
    return 1 if rep.fail else 0


# ---------------------------------------------------------------------------------------------------------------------
# exposure/v1 (daily key-exposure snapshots)
EXPO_TAG = b"STC-EXPOSURE-v1"
ARCHIVE = {1: "https://gateway.tenderly.co/public/mainnet", 8453: "https://base-rpc.publicnode.com",
           42161: "https://arbitrum.gateway.tenderly.co", 10: "https://optimism.gateway.tenderly.co",
           137: "https://polygon.gateway.tenderly.co", 56: "https://bsc-rpc.publicnode.com"}
SEL = {"getThreshold": "0xe75235b8", "getOwners": "0xa0e67e2b", "required": "0xdc8452cd", "getMinDelay": "0xf27a0c92",
       "delay": "0x6a42b8f8"}

_KRC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
        0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
        0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
        0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_KROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def keccak256(data: bytes) -> bytes:
    """Keccak-256 as used by Ethereum (pure Python, stdlib)."""
    m64 = (1 << 64) - 1
    rol = lambda x, n: ((x << n) | (x >> (64 - n))) & m64 if n else x  # noqa: E731
    p = bytearray(data) + b"\x01"
    while len(p) % 136:
        p.append(0)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _KRC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(a[x][y] ^ d[x], _KROT[x][y])
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def expo_leaf(rec) -> bytes:
    return H(b"\x00" + EXPO_TAG + canonical(rec))


def expo_root(e) -> str:
    return H(b"\x03" + EXPO_TAG + e["date"].encode() + bytes.fromhex(e["prev_root"]) + bytes.fromhex(e["tree_root"])
             + int(e["n_contracts"]).to_bytes(8, "big") + bytes.fromhex(e["snapshot_sha256"])).hex()


def check_expo_chain(roots, rep):
    ok, prev, prev_date = True, ZERO32, ""
    for e in roots:
        if e["prev_root"] != prev or e["date"] <= prev_date or expo_root(e) != e["root"]:
            rep("FAIL", "exposure_roots", f"{e['date']}: not linked to the previous day, dates out of order, or the "
                                          f"root does not recompute")
            ok = False
        prev, prev_date = e["root"], e["date"]
    if ok:
        rep("PASS", "exposure_roots", f"{len(roots)} day(s) linked from genesis, every root recomputes")
    return ok


def _signers(rec):
    for p in rec.get("paths") or []:
        for s in p.get("signers") or []:
            yield p, s


def check_public_keys(recs, rep):
    n, bad = 0, []
    for rec in recs:
        for _p, s in _signers(rec):
            pk = (s.get("public_key_evidence") or {}).get("public_key")
            if not pk:
                continue
            n += 1
            b = bytes.fromhex(pk[2:])
            if len(b) != 64 or "0x" + keccak256(b)[12:].hex() != s["address"].lower():
                bad.append(s["address"])
    if bad:
        rep("FAIL", "public_keys", f"{len(bad)} of {n} public keys do not hash to their signer address: {bad[:3]}")
    else:
        rep("PASS", "public_keys", f"{n} public key(s): keccak256(public key) ends with the signer address")


def _eth_call(url, to, sel, tag):
    return http_json(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": to, "data": SEL[sel]}, tag]})


def _rpc_url(url, method, params):
    out = http_json(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if not isinstance(out, dict) or "error" in out:
        raise RuntimeError(str(out.get("error") if isinstance(out, dict) else out)[:100])
    return out["result"]


def online_expo(rec, rep, archive):
    """Re-read one record's facts at its stated blocks."""
    reads = {rec["chain_id"]: rec.get("read_block")}
    hashes = {rec["chain_id"]: rec.get("read_block_hash")}
    for o in rec.get("other_chain_reads") or []:
        reads[o["chain_id"]], hashes[o["chain_id"]] = o["block"], o["block_hash"]
    for c, b in sorted(reads.items()):
        try:
            blk = rpc(c, "eth_getBlockByNumber", [hex(b), False])
            ok = blk["hash"].lower() == str(hashes[c]).lower()
            rep("PASS" if ok else "FAIL", "read_block", f"chain {c} block {b} hash {'matches' if ok else 'MISMATCH'} "
                                                        f"({iso(int(blk['timestamp'], 16))})")
        except Exception as e:  # noqa: BLE001
            rep("INFO", "read_block", f"chain {c} block {b}: not read ({str(e)[:60]})")
    seen = set()
    for _p, s in _signers(rec):
        ev = s.get("public_key_evidence") or {}
        if not ev.get("tx_hash") or s["address"] in seen:
            continue
        seen.add(s["address"])
        try:
            tx = rpc(int(ev["chain_id"]), "eth_getTransactionByHash", [ev["tx_hash"]])
            if ev.get("public_key_from") == "eip7702_authorization":
                ok = int(tx["blockNumber"], 16) == ev["block"] and int(tx.get("type", "0x0"), 16) == 4
                what = "EIP-7702 authorization transaction found at the stated block (authority not re-derived here)"
            else:
                ok = (tx["from"].lower() == s["address"].lower() and int(tx["nonce"], 16) == 0
                      and int(tx["blockNumber"], 16) == ev["block"])
                what = "sent by the signer, nonce 0, at the stated block" if ok else "MISMATCH (sender/nonce/block)"
            rep("PASS" if ok else "FAIL", "key_evidence", f"{s['address'][:10]}.. tx {ev['tx_hash'][:12]}.. chain "
                                                          f"{ev['chain_id']}: {what}")
        except Exception as e:  # noqa: BLE001
            rep("INFO", "key_evidence", f"{s['address'][:10]}..: not read ({str(e)[:60]})")
    # state at the stated blocks (needs an archive endpoint)
    for p in rec.get("paths") or []:
        c = p.get("chain_id") or rec["chain_id"]
        if c not in reads or c not in archive:
            rep("INFO", "state_at_block", f"chain {c}: no block or endpoint to re-read")
            continue
        url, tag = archive[c], hex(reads[c])
        try:
            k, ca = p.get("controller_kind"), p.get("controller_address")
            if k in ("multisig", "multisig_classic") and ca:
                th = _rpc_url(url, "eth_call", [{"to": ca, "data": SEL["getThreshold" if k == "multisig" else "required"]}, tag])
                ow = _rpc_url(url, "eth_call", [{"to": ca, "data": SEL["getOwners"]}, tag])[2:]
                n = int(ow[64:128], 16)
                owners = {"0x" + ow[128 + 64 * i + 24:128 + 64 * (i + 1)] for i in range(n)}
                listed = {s["address"].lower() for s in p.get("signers") or []}
                ok = int(th, 16) == p.get("signatures_required") and owners == listed
                rep("PASS" if ok else "FAIL", "state_at_block", f"chain {c} block {reads[c]}: {ca[:10]}.. "
                    f"{int(th, 16)}-of-{n} {'= record' if ok else 'differs from the record'}")
            tl = p.get("timelock_address") or (ca if str(k).startswith("timelock_") else None)
            if tl and isinstance(p.get("delay_seconds"), int) and p["delay_seconds"] > 0:
                d = None
                for f in ("getMinDelay", "delay"):
                    try:
                        r = _rpc_url(url, "eth_call", [{"to": tl, "data": SEL[f]}, tag])
                        if r and r != "0x":
                            d = int(r[:66], 16)
                            break
                    except RuntimeError:
                        continue
                ok = d == p["delay_seconds"]
                rep("PASS" if ok else "FAIL", "state_at_block", f"chain {c} block {reads[c]}: delay of {tl[:10]}.. "
                    f"{d} s {'= record' if ok else 'differs from the record'}")
            for s in p.get("signers") or []:
                if s.get("type") != "eoa" or s.get("sent_transactions") is None:
                    continue
                code = _rpc_url(url, "eth_getCode", [s["address"], tag])
                nonce = int(_rpc_url(url, "eth_getTransactionCount", [s["address"], tag]), 16)
                ok = code in ("0x", "") and nonce == s["sent_transactions"]
                rep("PASS" if ok else "FAIL", "state_at_block", f"chain {c} block {reads[c]}: key {s['address'][:10]}.. "
                    f"no code, nonce {nonce} {'= record' if ok else 'differs from the record'}")
        except Exception as e:  # noqa: BLE001
            rep("INFO", "state_at_block", f"chain {c}: archive read failed ({str(e)[:70]}); pass --archive-rpc {c}=URL")


def verify_exposure(a) -> int:
    rep = Report()
    with open(a.exposure_roots, encoding="utf-8") as fh:
        roots = [json.loads(x) for x in fh if x.strip()]
    check_expo_chain(roots, rep)
    archive = dict(ARCHIVE)
    for x in getattr(a, "archive_rpc", None) or []:
        c, _, u = x.partition("=")
        archive[int(c)] = u
    rec, entry = None, None
    if getattr(a, "exposure", None):
        raw = open(a.exposure, "rb").read()
        snap = json.loads(raw)
        date = snap.get("date")
        entry = next((e for e in roots if e["date"] == date), None)
        if entry is None:
            rep("FAIL", "day_in_roots", f"no exposure roots entry for {date}")
            print("RESULT   FAIL (1 failed check(s))")
            return 1
        got = hashlib.sha256(raw).hexdigest()
        rep("PASS" if got == entry["snapshot_sha256"] else "FAIL", "snapshot_hash",
            f"sha256 {got[:16]}.. {'=' if got == entry['snapshot_sha256'] else '!='} roots entry for {date}")
        recs = snap.get("contracts") or []
        keys = [(int(r["chain_id"]), r["address"].lower()) for r in recs]
        shape = (snap.get("schema") == "exposure/v1" and keys == sorted(keys) and len(set(keys)) == len(keys)
                 and all(r.get("date") == date and r.get("schema") == "exposure/v1" for r in recs))
        rep("PASS" if shape else "FAIL", "snapshot_schema", f"exposure/v1, date {date}, {len(recs)} contracts, sorted "
                                                            f"and unique: {'yes' if shape else 'NO'}")
        leaves = [expo_leaf(r) for r in recs]
        okt = mth(leaves).hex() == entry["tree_root"] and len(leaves) == entry["n_contracts"]
        rep("PASS" if okt else "FAIL", "exposure_tree", f"{len(leaves)} leaves recompute tree_root: {'yes' if okt else 'NO'}")
        check_public_keys(recs, rep)
        if a.contract:
            c, _, ad = a.contract.partition(":")
            k = (int(c), ad.lower())
            if k not in keys:
                rep("FAIL", "contract", f"{a.contract} is not in this snapshot")
            else:
                i = keys.index(k)
                rec = recs[i]
                if getattr(a, "exposure_proofs", None):
                    pf = json.load(open(a.exposure_proofs, encoding="utf-8"))
                    pr = pf["proofs"][i]
                    try:
                        r = root_from_path(leaves[i], pr["leaf_index"], pf["tree_size"], [bytes.fromhex(x) for x in pr["path"]])
                        okp = (r.hex() == entry["tree_root"] and (pr["chain_id"], pr["address"]) == k
                               and pr["leaf_index"] == i)
                    except ValueError:
                        okp = False
                    rep("PASS" if okp else "FAIL", "inclusion", f"{a.contract[:16]}.. leaf {i}/{len(recs)} path from "
                        f"the proofs file -> tree_root {'matches' if okp else 'DOES NOT match'}")
    else:
        b = json.load(open(a.exposure_bundle, encoding="utf-8"))
        rec, date = b["record"], b["date"]
        entry = next((e for e in roots if e["date"] == date), None)
        if entry is None:
            rep("FAIL", "day_in_roots", f"no exposure roots entry for {date}")
            print("RESULT   FAIL (1 failed check(s))")
            return 1
        okr = rec.get("schema") == "exposure/v1" and rec.get("date") == date
        rep("PASS" if okr else "FAIL", "record_schema", f"{rec.get('chain_id')}:{str(rec.get('address'))[:12]}.. "
                                                        f"date {rec.get('date')} (bundle date {date})")
        same = all(b.get(k) in (None, entry[k2]) for k, k2 in (("tree_root", "tree_root"), ("root", "root"),
                                                               ("snapshot_sha256", "snapshot_sha256")))
        rep("PASS" if same else "FAIL", "bundle_vs_roots", "tree_root / root / snapshot_sha256 of the bundle equal "
                                                           f"the published roots entry: {'yes' if same else 'NO'}")
        try:
            r = root_from_path(expo_leaf(rec), b["leaf_index"], entry["n_contracts"], [bytes.fromhex(x) for x in b["path"]])
            oki = r.hex() == entry["tree_root"]
        except ValueError as e:
            oki = False
            rep("FAIL", "inclusion", str(e))
        rep("PASS" if oki else "FAIL", "inclusion", f"leaf {expo_leaf(rec).hex()[:16]}.. index {b['leaf_index']}/"
                                                    f"{entry['n_contracts']} -> tree_root {'matches' if oki else 'DOES NOT match'}")
        check_public_keys([rec], rep)
    okroot = expo_root(entry) == entry["root"]
    rep("PASS" if okroot else "FAIL", "exposure_root", entry["root"])
    anchor = None
    if a.ots:
        try:
            from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
            from opentimestamps.core.serialize import StreamDeserializationContext
            from opentimestamps.core.timestamp import DetachedTimestampFile
            with open(a.ots, "rb") as fd:
                dtf = DetachedTimestampFile.deserialize(StreamDeserializationContext(fd))
            want = H(bytes.fromhex(entry["root"]))
            rep("PASS" if dtf.file_digest == want else "FAIL", "ots_digest",
                f"ots commits to sha256(root) {'yes' if dtf.file_digest == want else 'NO'}")
            pend, btc = [], []
            for msg, att in dtf.timestamp.all_attestations():
                if isinstance(att, PendingAttestation):
                    pend.append(att.uri)
                elif isinstance(att, BitcoinBlockHeaderAttestation):
                    btc.append((att.height, msg))
            for height, msg in sorted(btc)[:1] if not a.online else sorted(set(btc)):
                if a.online:
                    bh = http_json(f"{BTC_API}/block-height/{height}")
                    blk = http_json(f"{BTC_API}/block/{bh}")
                    ok = blk["merkle_root"] == msg[::-1].hex()
                    rep("PASS" if ok else "FAIL", "ots_bitcoin",
                        f"block {height} {iso(blk['timestamp'])} merkle root {'matches' if ok else 'MISMATCH'}")
                    if ok and (anchor is None or blk["timestamp"] < anchor):
                        anchor = blk["timestamp"]
                else:
                    rep("INFO", "ots_bitcoin", f"Bitcoin attestation at block {height} (use --online to check)")
            if pend and not btc:
                rep("PENDING", "ots_attestation", f"{len(pend)} calendar(s): {', '.join(sorted(set(pend)))}; run `ots upgrade`")
        except ImportError:
            rep("INFO", "ots", "opentimestamps library not installed; skipped")
    if rec is not None and a.online:
        online_expo(rec, rep, archive)
    if rec is not None:
        rep("INFO", "provable_window", f"facts read at chain {rec['chain_id']} block {rec.get('read_block')}; "
            + (f"existed by {iso(anchor)} (Bitcoin)" if anchor else "time not provable until the OTS proof has a "
                                                                    "Bitcoin attestation"))
    print(f"RESULT   {'FAIL' if rep.fail else 'PASS'} ({rep.fail} failed check(s))")
    return 1 if rep.fail else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bundle")
    ap.add_argument("--roots")
    ap.add_argument("--leaves")
    ap.add_argument("--ots")
    ap.add_argument("--base")
    ap.add_argument("--payload")
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--exposure", help="exposure/v1 <date>.snapshot.json")
    ap.add_argument("--exposure-bundle", help="one contract's exposure proof bundle")
    ap.add_argument("--exposure-roots", help="exposure/roots.jsonl")
    ap.add_argument("--exposure-proofs", help="<date>.proofs.json (Merkle path of every contract)")
    ap.add_argument("--contract", help="CHAIN:ADDRESS inside --exposure")
    ap.add_argument("--archive-rpc", action="append", help="CHAIN=URL archive endpoint for --online state re-reads")
    a = ap.parse_args()
    if a.exposure or a.exposure_bundle:
        if not a.exposure_roots:
            ap.error("--exposure-roots is required with --exposure / --exposure-bundle")
        sys.exit(verify_exposure(a))
    if not (a.bundle and a.roots):
        ap.error("--bundle and --roots are required (or --exposure / --exposure-bundle with --exposure-roots)")
    sys.exit(verify(a))


if __name__ == "__main__":
    main()
