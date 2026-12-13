# notary-verifier

`verify_notary.py` checks SafeToCall's daily records against their published roots and their
OpenTimestamps (Bitcoin) proofs. It is one file, MIT, Python standard library; the Bitcoin part
uses the `opentimestamps` library (`pip install opentimestamps-client`). It makes no network calls
unless `--online` is given.

The copy here is byte-identical to the published file
https://safetocall.xyz/proofs/verify_notary.py
(SHA-256 `62cff5315880c62054ad43e95be40ddeefb79dfb6b689535ddc9bd0665ce98a5`, compared on 2026-12-13).

## What it checks

Two record formats.

**notary/v1: daily observation records (salted).**

- `leaf = sha256(0x00 || salt32 || canonical(record))`, canonical = JSON with sorted keys, no spaces, UTF-8.
- RFC 6962 Merkle tree over the day's leaves, sorted by hash.
- `day_root = sha256(0x02 || "STC-NOTARY-v1" || date || prev_day_root || tree_root || n_leaves (u64, big-endian) || records_head)`.
  Each day links to the previous day root.
- The published leaf files contain salted hashes, so they reveal nothing about record content. A
  single record is proven by handing out the record, its salt and its Merkle path (a "bundle").

**exposure/v1: daily key-exposure snapshots (public, not salted).**

- `leaf = sha256(0x00 || "STC-EXPOSURE-v1" || canonical(contract record))`, RFC 6962 tree in snapshot order.
- `root = sha256(0x03 || "STC-EXPOSURE-v1" || date || prev_root || tree_root || n (u64, big-endian) || sha256(snapshot file))`.
- Every public key listed in a snapshot is checked offline: the last 20 bytes of
  `keccak256(public key)` must equal the signer address.
- With `--online` it also re-reads the block hashes the facts were read at, each key's nonce-0
  transaction, and, from a public archive endpoint, a chosen contract's thresholds, owners, delays
  and key nonces at the stated block.

For both formats it checks the hash chain of day roots, the Merkle inclusion, and, with `--ots`,
that the `.ots` file commits to the day root. With `--online` it checks each Bitcoin attestation's
Merkle root against the block header (mempool.space API).

## Run it

```
pip install opentimestamps-client        # optional: needed for --ots

# a notary record (bundle handed out on request)
python verify_notary.py --bundle proof.json --roots roots.jsonl \
    --leaves 2026-12-12.leaves.txt --ots 2026-12-12.dayroot.bin.ots --online

# a key-exposure snapshot, and one contract inside it
python verify_notary.py --exposure 2026-12-13.snapshot.json --exposure-roots roots.jsonl \
    --exposure-proofs 2026-12-13.proofs.json --contract CHAIN:ADDRESS \
    --ots 2026-12-13.root.bin.ots --online
```

Each check prints PASS, FAIL, PENDING or INFO. The last line is `RESULT PASS` or `RESULT FAIL`;
the exit code is 1 if any check failed.

The published data lives at https://safetocall.xyz/notary, https://safetocall.xyz/quantum and
https://safetocall.xyz/proofs/ (a `SHA256SUMS` file lists every file).

## Tests

```
python -m unittest discover -s notary-verifier/tests -v
```

The tests build their own fixtures from the rules above, with an RFC 6962 implementation written
separately from the verifier's, and random throw-away salts. They need no network and no
third-party packages. They cover valid bundles and snapshots, edited records, wrong salts, a
bundle replayed into another day, a broken chain of roots, a dropped leaf, a whitespace change in
a snapshot, a public key that does not hash to its address, and tree equality for sizes 1 to 33.

## What a timestamp does and does not prove

- An OpenTimestamps proof shows that a day root existed by the time of the Bitcoin block. It does
  not show who wrote a record, and it does not show that a record is true.
- Records kept before anchoring began (the 2026-12-11 batch) carry times from our own clock. Those
  times are not provable; the anchor proves that the records existed by the anchor time.
- A notary record can be opened by whoever holds its salt. Without the salt nothing can be proven
  about it.
- Exposure facts are read from public chains and can be recomputed by anyone with an archive node.
  The anchored snapshot shows what was recorded on a given day; it does not make the facts exclusive.
- Role-based powers (access-control roles, timelock proposer and executor roles, governor voting),
  multisig modules and guards are not enumerated in exposure/v1. See the published `DEFINITIONS.md`.
