# Test results

Run on 2026-12-13 on Windows 11, Python 3.14.6, pytest 9.1.1, Node 24.19.0. All offline.

| suite | command | result |
|---|---|---|
| Python guard (`python/tests`) | `cd python && python -m pytest tests` | 62 passed |
| TypeScript guard (`ts/test`) | `cd ts && node --test "test/*.test.ts"` | 59 passed, 0 failed |
| Notary verifier (`notary-verifier/tests`) | `python -m unittest discover -s notary-verifier/tests` | 13 tests, OK |

Both guard suites run all 28 conformance vectors in `vectors/vectors.json`.

## Check against published data

On 2026-12-13 the verifier in this repository was also run, offline, on the published key-exposure
snapshot of 2026-12-13 (files from https://safetocall.xyz/proofs/exposure/), with one contract
record chosen from the snapshot:

```
PASS     exposure_roots         1 day(s) linked from genesis, every root recomputes
PASS     snapshot_hash          sha256 f93a53c08a42c1e1.. = roots entry for 2026-12-13
PASS     snapshot_schema        exposure/v1, date 2026-12-13, 135 contracts, sorted and unique: yes
PASS     exposure_tree          135 leaves recompute tree_root: yes
PASS     public_keys            95 public key(s): keccak256(public key) ends with the signer address
PASS     inclusion              leaf 0/135 path from the proofs file -> tree_root matches
PASS     exposure_root          87a48a821efa0684ad2668bad22e6ba5d9ef5e82633414945475f23f30c24042
PASS     ots_digest             ots commits to sha256(root) yes
PENDING  ots_attestation        4 calendar(s); run `ots upgrade`
RESULT   PASS (0 failed check(s))
```

The Bitcoin attestation for that day was still pending at the calendars when this was run.
