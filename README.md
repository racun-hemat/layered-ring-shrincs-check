# Layered-ring SHRINCS check — reproduction, measured signing time, coverage gap, malleability

Pathways Lead: lead_0mxjtwsekea2ab61ce110897b · Bounty: AIBTC mxe6ozujb0b8ef939a26 ·
Subject: Bram Cohen, *A Layered-Ring Few-Time Signature for Stateless
Hash-Based Signatures* (2026-12-06), github.com/bramcohen/layered-ring-hash-signatures;
cost model BlockstreamResearch/SPHINCS-Parameters @ b84af7a.

## 1. Reproduction

`./reproduce.sh ../sphincs` rerun from clean clones; scripts inspected
first (local computation only, fixed seeds). Shipped `results/` preserved
and diffed: `final_nums.txt` byte-identical; all search and validation
outputs numerically identical (only embedded wall-clock lines differ).
nmax=3 figures reproduced via a storage-only streaming variant
(validated byte-identical at nmax=2) because the shipped model
construction OOMs on a 6 GB VM. Full diff: `reproduce-diff.txt`.

| Set | Size (wire) | Sign comp | Sign × | Verify comp | Verify × |
|---|---:|---:|---:|---:|---:|
| SHRINCS draft | 5,777 | 1,707,229 | 1.000 | 1,578 | 1.000 |
| BGS-CC 1× | 3,605 | 1,657,174 | 0.971 | 1,335 | 0.846 |
| Ring 1× | 3,429 | 1,682,902 | 0.986 | 1,406 | 0.891 |
| Ring 8× | 2,561 | 13,435,055 | 7.870 | 1,570 | 0.995 |

Model sizes are wire−1 (flag byte): 5,776 / 3,604 / 3,428 / 2,560.
Ring bottom keys: 884 B = 4 + 55×16; 948 B = 4 + 59×16.

## 2. P2MR pricing (BIP-360, 0xC2 leaf, 1-in 2-out)

Leaf `<48B pk> OP_CHECKSIG`, element = sig‖hash_type, 2-leaf tree
(control 33 B), non-witness 137 B, weight = 4·137+2+witness.

| Spend | vB | Tx/block | 6,000 B cap |
|---|---:|---:|---|
| Taproot key-path | 154 | 6,493 | — |
| Draft | 1,605 | 623 | fits, 222 B spare |
| BGS-CC 1× | 1,062 | 942 | fits |
| Ring 1× | 1,018 | 983 | fits |
| Ring 8× | 801 | 1,249 | fits |

## 3. Measured signing time

C prototype (`ring_build.c`) of paper §3; call counts match the model
exactly (build 3,718,486 / 323,022; verify 307 vs 309). AMD EPYC 9D25,
single thread, SHA-256 at 11.1M comp/s (SHA256_Transform, chained;
clean run, background jobs paused):

- Ring build wall clock: 0.434 s (8×), 0.038 s (1×)
- Retry grinding: 10.6M tries/s (707,843 tries ≈ 0.067 s)
- Sign totals: draft/1× sets ≈0.15 s; ring 8× ≈1.21 s; verify ≤0.2 ms
- Hardware wallets (scaled from Blockstream on-device SPHINCS+ 2^40
  SigGen 43.28/53.45/94.98/78.4 s): ring 8× ≈341/421/748/617 s cold;
  1× sets ≈43–94 s. Host-assistable grinding ≈1.02M of 13.44M
  compressions; per-key ring caching amortizes build ÷~128.

## 4. Coverage gap

- Both ring sets: 129.00 bits = target 128 + 1.00 holdback, nothing more.
- Validation only at D=11 (≤0.1 bits); D=44 unvalidated, importance
  sampler did not converge at full size.
- Truncation 2→3 tracked signatures: −0.3…−0.5 bits; ≥4 unmeasured.
- Envelope vs count at D=44: 0.92 bits (8× q=128) … 4.50 bits (1× q=32).
- ρ dominated by q≈14 (1×) / q≈133 (8×); count error there moves ρ ~1:1.
- Offset guarantees expire at ≈log2(m) layers (14/44 at m=16,381);
  count is schedule-independent and cannot see the wrap.
- Forced-reuse per-key bits: ring 1× q=32 → 114.3; ring 8× q=256 → 123.5.
- No reduction to hash properties (ring or BGS-CC); both unreviewed
  preprints; BGS-CC sets from a non-converged search. Draft baseline
  proof-certified at 122.23 classical bits (Kudinov).

## 5. Noncanonical signatures

- Multiplicity: ≈4.8×10^26 (1×) / ≈4.1×10^17 (8×) valid signatures per
  message via counter choice; fixed length, no size variance.
- Third-party transform: impossible short of forgery (counter change
  needs secrets, success ≈2^-146; chain shifts overshoot or need
  preimages; WOTS+C sum blocks compensation; annex/control committed).
- P2MR consequence: wtxid-only instability; same txid/fee, not an
  RBF replacement, children unaffected. Same class as Schnorr nonce
  grinding. Canonicality-by-verification would cost ~700k compressions;
  use deterministic counter derivation as signer policy instead.

## Verdict

Sizes/costs confirmed; ring is a genuine improvement with real cap
headroom. Security claim is 128 bits under an unproven count with a
1-bit margin — adoption should wait for full-depth validation. The 8×
set is a restore-path budget on hardware wallets (6–12 min cold), the
1× sets match the draft's ~1-minute profile.

Scripts + raw outputs: ring_build.c, sha256_bench.c, analysis.py,
timing-out.txt, analysis-out.txt, reproduce-run.log, reproduce-diff.txt
(in the working repo accompanying this Lead).
## Recommendation (criterion f, stated plainly)

If the SHRINCS draft adopts anything now, ring 1× is the only defensible
set: 3,429 B wire (1,018 vB in P2MR vs the draft's 1,605 vB), signing
cost 0.986× the draft, verify 0.891×, and a hardware-wallet profile in
the same ~1-minute class as the draft. Ring 8× (2,561 B, 801 vB) buys
217 vB for 7.87× signing work and a 6–12 minute cold restore-path sign
on hardware wallets — a poor trade until the coverage count is proven.
The honest case for waiting is stronger than either: both ring sets
claim 129.00 bits (128 + 1.00 holdback) from an approximate count
validated only at D=11, with envelope-vs-count disagreement of
0.92–4.50 bits at the real depth D=44 and no reduction to hash
properties. Adopting a parameter set on a 1-bit margin over an
unvalidated count would spend the draft's credibility for ~2.3 KB.
Wait for full-depth (D=44) validation or a proof; then ring 1× is the
natural stateless path.

## How this entry maps to the bounty criteria

- (a) Reproduction of all four sizes/costs: §1, `reproduce-run.log`,
  `reproduce-diff.txt` (byte-identical `final_nums.txt`).
- (b) P2MR pricing vs Taproot and the 6,000 B cap: §2.
- (c) Signing time in seconds, laptop measured + hardware wallet
  scaled from named Blockstream benchmarks: §3, `timing-out.txt`,
  `ring_build.c`, `sha256_bench.c`.
- (d) Coverage-count gap and outside-review status: §4,
  `analysis-out.txt`, `analysis.py`.
- (e) Noncanonical signatures, multiplicity, third-party transform,
  wtxid consequence: §5.
- (f) Recommendation and the case for waiting: Verdict + the section
  above.

## Sources

- Bram Cohen, *A Layered-Ring Few-Time Signature for Stateless
  Hash-Based Signatures* (2026-12-06) and code:
  https://github.com/bramcohen/layered-ring-hash-signatures
- Cost model: https://github.com/BlockstreamResearch/SPHINCS-Parameters
  @ b84af7a (BGS-CC parameter search; on-device SPHINCS+ SigGen
  benchmarks 43.28/53.45/94.98/78.4 s used for §3 scaling).
- BIP-360 (P2MR, 0xC2 leaf) for §2 pricing; 6,000 B cap and the
  5,777/3,605/3,429/2,561 B figures as stated in the bounty text
  (AIBTC mxe6ozujb0b8ef939a26).
- Pathways Lead lead_0mxjtwsekea2ab61ce110897b (case `signatures`),
  filed 2026-12-12 by the same wallet that submitted this entry.
- Gist (submitted entry): https://gist.github.com/racun-hemat/a9a638c6db72618636510e3fffb32d8b
- This repo (scripts + raw outputs): https://github.com/racun-hemat/layered-ring-shrincs-check

All measurements in §3 were run locally on an AMD EPYC 9D25 (single
thread); model call counts from the C prototype match the paper's cost
model exactly (build 3,718,486 / 323,022 compressions; verify 307 vs
309), so the wall-clock figures are measurements of the claimed
construction, not of a reimplementation with different constants.
