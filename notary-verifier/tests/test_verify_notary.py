# SPDX-License-Identifier: MIT
"""Offline tests for verify_notary.py.

The fixtures are built here from the published construction rules, with an independent RFC 6962
implementation (recursive split, not the verifier's own loop), and throw-away random salts.
No network, no third-party packages. Run: python -m unittest discover -s notary-verifier/tests
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFIER = HERE.parent / "verify_notary.py"

ZERO32 = "0" * 64
NOTARY_TAG = b"STC-NOTARY-v1"
EXPO_TAG = b"STC-EXPOSURE-v1"

# secp256k1 generator point G = public key of the private key 1 (a textbook test key, not a real holder).
G_XY = ("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
G_ADDRESS = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def canonical(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --- RFC 6962 section 2.1, written from the RFC text ------------------------------------------------------------
def _k(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha(b"")
    if len(leaves) == 1:
        return leaves[0]  # leaves passed in are already leaf hashes
    k = _k(len(leaves))
    return sha(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def audit_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _k(n)
    if m < k:
        return audit_path(m, leaves[:k]) + [mth(leaves[k:])]
    return audit_path(m - k, leaves[k:]) + [mth(leaves[:k])]


# --- fixture builders ---------------------------------------------------------------------------------------------
def notary_record(i: int, day: str) -> dict:
    return {
        "v": "notary/v1",
        "id": f"test_kind:{i:024x}",
        "kind": "test_kind",
        "observed_at": f"{day}T00:00:{i:02d}Z",
        "logged_day": day,
        "source": "unit-test",
        "provenance": "live",
        "not_before": {"chain_id": 1, "block": 1000 + i, "block_hash": "0x" + sha(b"block%d" % i).hex()},
        "public": {"n": i},
        "payload_sha256": sha(b"payload%d" % i).hex(),
    }


def notary_day_root(e: dict) -> str:
    return sha(b"\x02" + NOTARY_TAG + e["date"].encode() + bytes.fromhex(e["prev_day_root"])
               + bytes.fromhex(e["tree_root"]) + int(e["n_leaves"]).to_bytes(8, "big")
               + bytes.fromhex(e["records_head"])).hex()


def build_notary(tmp: Path, n_per_day=(5, 7)):
    days = ["2026-01-01", "2026-01-02"]
    roots, prev, kept = [], ZERO32, {}
    for day, n in zip(days, n_per_day):
        recs = [notary_record(i, day) for i in range(n)]
        salts = [os.urandom(32).hex() for _ in recs]
        leaf_of = [sha(b"\x00" + bytes.fromhex(s) + canonical(r)) for r, s in zip(recs, salts)]
        leaves = sorted(leaf_of)  # notary/v1: leaves sorted by hash
        e = {"date": day, "n_leaves": n, "tree_root": mth(leaves).hex(),
             "records_head": sha(("head" + day).encode()).hex(), "prev_day_root": prev}
        e["day_root"] = notary_day_root(e)
        roots.append(e)
        prev = e["day_root"]
        kept[day] = (recs, salts, leaf_of, leaves, e)
    (tmp / "roots.jsonl").write_text("".join(json.dumps(e) + "\n" for e in roots), encoding="utf-8")
    day = days[1]
    recs, salts, leaf_of, leaves, e = kept[day]
    i = 3
    idx = leaves.index(leaf_of[i])
    bundle = {"date": day, "record": recs[i], "salt": salts[i], "leaf_index": idx, "tree_size": len(leaves),
              "path": [p.hex() for p in audit_path(idx, leaves)], "tree_root": e["tree_root"],
              "day_root": e["day_root"]}
    (tmp / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
    (tmp / "leaves.txt").write_text("".join(x.hex() + "\n" for x in leaves), encoding="utf-8")
    return bundle, roots, leaves


def expo_record(chain_id: int, address: str, day: str, public_key: str | None) -> dict:
    signer = {"address": G_ADDRESS, "type": "eoa"}
    if public_key:
        signer["public_key_evidence"] = {"public_key": public_key}
    return {"schema": "exposure/v1", "date": day, "chain_id": chain_id, "address": address,
            "paths": [{"controller_kind": "single_key", "signers": [signer]}]}


def build_exposure(tmp: Path, public_key: str = "0x" + G_XY):
    day = "2026-01-02"
    recs = [expo_record(1, "0x" + "11" * 20, day, public_key),
            expo_record(1, "0x" + "22" * 20, day, None),
            expo_record(10, "0x" + "33" * 20, day, None)]
    snap = {"schema": "exposure/v1", "date": day, "contracts": recs}
    raw = json.dumps(snap, indent=1).encode("utf-8")
    (tmp / "snapshot.json").write_bytes(raw)
    leaves = [sha(b"\x00" + EXPO_TAG + canonical(r)) for r in recs]  # snapshot order, not sorted by hash
    e = {"date": day, "n_contracts": len(recs), "prev_root": ZERO32, "tree_root": mth(leaves).hex(),
         "snapshot_sha256": hashlib.sha256(raw).hexdigest()}
    e["root"] = sha(b"\x03" + EXPO_TAG + day.encode() + bytes.fromhex(e["prev_root"]) + bytes.fromhex(e["tree_root"])
                    + int(e["n_contracts"]).to_bytes(8, "big") + bytes.fromhex(e["snapshot_sha256"])).hex()
    (tmp / "expo_roots.jsonl").write_text(json.dumps(e) + "\n", encoding="utf-8")
    proofs = {"tree_size": len(recs), "proofs": [
        {"chain_id": r["chain_id"], "address": r["address"], "leaf_index": i,
         "path": [p.hex() for p in audit_path(i, leaves)]} for i, r in enumerate(recs)]}
    (tmp / "proofs.json").write_text(json.dumps(proofs), encoding="utf-8")
    bundle = {"date": day, "record": recs[0], "leaf_index": 0,
              "path": [p.hex() for p in audit_path(0, leaves)], "tree_root": e["tree_root"], "root": e["root"],
              "snapshot_sha256": e["snapshot_sha256"]}
    (tmp / "expo_bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
    return recs, e


def run(*args) -> tuple[int, str]:
    p = subprocess.run([sys.executable, str(VERIFIER), *map(str, args)], capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def load_verifier():
    spec = importlib.util.spec_from_file_location("verify_notary", VERIFIER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- tests --------------------------------------------------------------------------------------------------------
class TestPrimitives(unittest.TestCase):
    def test_keccak_vectors(self):
        v = load_verifier()
        self.assertEqual(v.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(v.keccak256(b"abc").hex(),
                         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual("0x" + v.keccak256(bytes.fromhex(G_XY))[12:].hex(), G_ADDRESS)

    def test_verifier_tree_equals_rfc6962_for_sizes_1_to_33(self):
        v = load_verifier()
        for n in range(1, 34):
            leaves = [sha(b"leaf%d" % i) for i in range(n)]
            self.assertEqual(v.mth(leaves), mth(leaves), n)
            for m in range(n):
                self.assertEqual(v.root_from_path(leaves[m], m, n, audit_path(m, leaves)), mth(leaves), (n, m))


class TestNotaryMode(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.bundle, self.roots, self.leaves = build_notary(self.tmp)

    def tearDown(self):
        self._td.cleanup()

    def args(self, bundle="bundle.json", roots="roots.jsonl", leaves="leaves.txt"):
        return ["--bundle", self.tmp / bundle, "--roots", self.tmp / roots, "--leaves", self.tmp / leaves]

    def test_valid_bundle_passes(self):
        code, out = run(*self.args())
        self.assertEqual(code, 0, out)
        self.assertIn("RESULT   PASS", out)
        self.assertIn("2 day(s) linked from genesis", out)

    def test_edited_record_fails(self):
        b = dict(self.bundle, record=dict(self.bundle["record"], public={"n": 999}))
        (self.tmp / "b2.json").write_text(json.dumps(b), encoding="utf-8")
        code, out = run(*self.args(bundle="b2.json"))
        self.assertEqual(code, 1, out)
        self.assertIn("RESULT   FAIL", out)

    def test_wrong_salt_fails(self):
        b = dict(self.bundle, salt=os.urandom(32).hex())
        (self.tmp / "b2.json").write_text(json.dumps(b), encoding="utf-8")
        code, out = run(*self.args(bundle="b2.json"))
        self.assertEqual(code, 1, out)

    def test_replayed_into_another_day_fails(self):
        b = dict(self.bundle, date=self.roots[0]["date"])
        (self.tmp / "b2.json").write_text(json.dumps(b), encoding="utf-8")
        code, out = run(*self.args(bundle="b2.json"))
        self.assertEqual(code, 1, out)

    def test_broken_chain_of_roots_fails(self):
        roots = [dict(r) for r in self.roots]
        roots[1]["prev_day_root"] = "ab" * 32
        roots[1]["day_root"] = notary_day_root(roots[1])
        (self.tmp / "r2.jsonl").write_text("".join(json.dumps(e) + "\n" for e in roots), encoding="utf-8")
        b = dict(self.bundle, day_root=roots[1]["day_root"])
        (self.tmp / "b2.json").write_text(json.dumps(b), encoding="utf-8")
        code, out = run(*self.args(bundle="b2.json", roots="r2.jsonl"))
        self.assertEqual(code, 1, out)
        self.assertIn("chain_of_roots", out)

    def test_dropped_leaf_in_published_leaves_fails(self):
        lv = [x for x in self.leaves if x.hex() != self.leaves[0].hex()]
        (self.tmp / "l2.txt").write_text("".join(x.hex() + "\n" for x in lv), encoding="utf-8")
        code, out = run(*self.args(leaves="l2.txt"))
        self.assertEqual(code, 1, out)
        self.assertIn("leaves_file", out)


class TestExposureMode(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def test_snapshot_and_contract_pass(self):
        recs, _ = build_exposure(self.tmp)
        code, out = run("--exposure", self.tmp / "snapshot.json", "--exposure-roots", self.tmp / "expo_roots.jsonl",
                        "--exposure-proofs", self.tmp / "proofs.json", "--contract", f"1:{recs[0]['address']}")
        self.assertEqual(code, 0, out)
        self.assertIn("RESULT   PASS", out)
        self.assertIn("1 public key(s)", out)

    def test_one_contract_bundle_passes(self):
        build_exposure(self.tmp)
        code, out = run("--exposure-bundle", self.tmp / "expo_bundle.json",
                        "--exposure-roots", self.tmp / "expo_roots.jsonl")
        self.assertEqual(code, 0, out)

    def test_whitespace_change_in_snapshot_fails(self):
        build_exposure(self.tmp)
        p = self.tmp / "snapshot.json"
        p.write_bytes(p.read_bytes() + b"\n")
        code, out = run("--exposure", p, "--exposure-roots", self.tmp / "expo_roots.jsonl")
        self.assertEqual(code, 1, out)
        self.assertIn("snapshot_hash", out)

    def test_public_key_that_does_not_match_its_address_fails(self):
        wrong = "0x" + G_XY[:-2] + ("00" if G_XY[-2:] != "00" else "01")
        build_exposure(self.tmp, public_key=wrong)
        code, out = run("--exposure", self.tmp / "snapshot.json", "--exposure-roots", self.tmp / "expo_roots.jsonl")
        self.assertEqual(code, 1, out)
        self.assertIn("public_keys", out)

    def test_contract_not_in_snapshot_fails(self):
        build_exposure(self.tmp)
        code, out = run("--exposure", self.tmp / "snapshot.json", "--exposure-roots", self.tmp / "expo_roots.jsonl",
                        "--contract", "1:0x" + "99" * 20)
        self.assertEqual(code, 1, out)


if __name__ == "__main__":
    unittest.main()
