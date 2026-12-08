# DeskSeam Wire Protocol & `.cuatrace` v2 Specification

## 1. Action IR v1 (`spec/action-ir.v1.schema.json`)

Every model output dialect (`ui-tars-1.5`, `opencua-pyautogui`, `qwen3-norm-1000`, `qwen25-smart-px`, `holo-norm-01`, `agent-s`) normalizes deterministically to `deskseam.ir/v1` with logical screen pixels `(x, y)` inside the signed virtual desktop topology.

## 2. Formal 2D Information-Flow Control (IFC) Lattice

Labels take the form $L = (C, I, K, T)$ where:
- **Confidentiality:** $C \in \{C_0\text{ (PUBLIC)} < C_1\text{ (INTERNAL)} < C_2\text{ (SENSITIVE)} < C_3\text{ (SECRET)}\}$ with compartment set $K$.
- **Integrity:** $I \in \{I_0\text{ (UNTRUSTED\_WEB)} < I_1\text{ (UNTRUSTED\_DOC)} < I_2\text{ (TRUSTED\_APP)} < I_3\text{ (TRUSTED\_OS)}\}$ with taint tags $T$.

Lattice join operation:
$$L_1 \sqcup L_2 = (\max(C_1, C_2),\; \min(I_1, I_2),\; K_1 \cup K_2,\; T_1 \cup T_2)$$

Sink invariants:
1. Privileged `terminal` / `bash` actuation requires $I \ge I_2\text{ (TRUSTED\_APP)}$.
2. External browser/network actuation under $C = C_3$ requires an explicit RFC-6454 origin allowlist match (`host == d` or `host.endswith("." + d)`).
3. Declassification transfers integrity/confidentiality solely via explicitly approved one-shot tokens bound to `{surfaceId, allowedSinks}`.

## 3. RFC-8785 Canonical Serialization Parity

Python's `json.dumps(1.0)` emits `"1.0"` whereas ECMAScript `JSON.stringify(1.0)` emits `"1"`. Before SHA-256 hashing, `deskseam.cuatrace._normalize_jcs` converts finite whole-valued floats to `int` and normalizes `-0.0 -> 0` so JS and Python compute identical SHA-256 hashes across every trajectory entry.

## 4. `.cuatrace` v2 Binary Container Layout

| Offset | Length | Field |
|---|---|---|
| `0` | `6 B` | Magic bytes `CUAT\x00\x02` |
| `6` | `4 B` | Big-endian `uint32` `hdr_len` |
| `10` | `hdr_len` | UTF-8 canonical JSON `{ "ledger": ..., "casIndex": { key: { sha256, offset, compressedSize, rawSize } } }` |
| `10 + hdr_len` | variable | Concatenated zlib-compressed content-addressed frame/DOM blobs |

All entries are hash-chained (`entry[i].prevHash == entry[i-1].chainHash`) and committed into a binary SHA-256 `merkleRoot`.
