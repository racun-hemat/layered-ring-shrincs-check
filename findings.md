# Bram Cohen layered-ring SHRINCS check — verified technical core

Bounty: AIBTC `mxe6ozujb0b8ef939a26` (5,000 sats, deadline 2026-12-19T17:00Z).
Subject: *A Layered-Ring Few-Time Signature for Stateless Hash-Based Signatures*
(Bram Cohen, 2026-12-06), repo `bramcohen/layered-ring-hash-signatures`,
cost model + BGS-CC sets from `BlockstreamResearch/SPHINCS-Parameters`
@ `b84af7a921639217e6f5e3368294bca5facd735a`.
All figures below were reproduced or measured firsthand in
`~/workspace/aibtc/bram-cohen/` unless a source is named. Hash values are
16 bytes; costs are SHA-256 compressions under the SPHINCS-Parameters model
(one hash/PRF call on 16-byte values = 1 compression; verified in §3).

## Verdict in one paragraph

The paper's arithmetic reproduces exactly: **5,777 B (draft) / 3,605 B
(BGS-CC 1×) / 3,429 B (ring 1×) / 2,561 B (ring 8×)**, with signing ratios
0.97×/0.99×/7.87× and verification ratios 0.85×/0.89×/0.99×. In a BIP-360
P2MR spend those are **1,605 / 1,062 / 1,018 / 801 vB** against 154 vB for a
Taproot key-path payment, and every variant fits the 0xC2 draft's
6,000-byte stack-element cap — the draft itself with only 222 bytes to
spare. The 7.87× signing budget is **≈1.2 s single-threaded on a laptop
CPU** (measured) but **≈6–12 minutes on today's hardware wallets**
(scaled from Blockstream's on-device benchmarks), which makes the 8× set a
hot-wallet/backup-restore path, not a cold-signing path, unless host
assistance and caching are used. The security figures rest on an
approximate coverage count whose entire margin above the 128-bit target is
the author's 1-bit holdback, while observed method-vs-method disagreement
at full size reaches 4.5 bits; neither the ring nor BGS-CC has had outside
cryptographic review. Signatures are noncanonical only through signer
counter choice (≈10^17–10^26 valid signatures per message); no third
party can transform one, and under P2MR the consequence is wtxid-only
instability of the same kind Schnorr nonce freedom already creates.

---

## 1. Reproduction (deliverable a)

Method: cloned both repos, checked out SPHINCS-Parameters at the pinned
commit, inspected `reproduce.sh` and every script it runs (no network
calls, no writes outside `results/`; pure local computation with fixed
seeds), then ran `./reproduce.sh ../sphincs`. Shipped `results/` were
preserved as `results-orig/` before the run; full diff in
`reproduce-diff.txt`.

Result: **every paper-quoted output reproduces.** `final_nums.txt` is
byte-identical to the shipped file; all six search outputs
(`shrincs_search{,2}_{1x,2x,8x}`, `ring_opt_{1x,2x,8x}`) match except
wall-clock lines; the validation outputs (`val5`, `val6`, `validate`,
`ring_exact`, `ring_mc`, `compare_bgs`, `chk_win{,2,3}`, `codes`,
`check`, `mult`, `ring_selftest`) match numerically, differing only in
embedded seconds. Two environment notes: (1) this VM has 6 GB RAM; the
repo's nmax=3 model construction OOMs as shipped, so the nmax=3 figures
were reproduced with a storage-only variant (`fn_nmax3_stream.py`, same
arithmetic, per-layer matrix streaming), itself validated byte-identical
against the nmax=2 figures before use; (2) a runtime restart interrupted
the first run mid-dev-checks — interrupted scripts were rerun serially
and matched. Two dev checks beyond the paper's quoted results were
interrupted by a session restart before completion: `val_exact.py`
(1.5M-sample checks across 30 configurations; the 6 completed lines
match the shipped numbers exactly, e.g. sampled 30.033 / 28.284 /
26.055 / 23.186). `conv.py` (importance-sampler convergence at full
size) was rerun to completion: all 6 lines match the shipped numbers
(e.g. q=12 pi=0.6: 108.91 bits, top-0.1% share 0.97; q=24 pi=0.8:
top-0.1% share 1.00 — confirming non-convergence).
The paper's own exact-validation claim is covered by `ring_exact.txt`
(byte-identical) plus the `val5`/`val6` sampling checks. Status in
`reproduce-diff.txt`.

The four headline sizes decompose identically in the model and on the
wire (model size + 1 flag byte = wire size):

| Set | Tree part | Bottom key | Model | Wire |
|---|---:|---:|---:|---:|
| SHRINCS draft (FORS) | — | 2,240 (140×16) | 5,776 | **5,777** |
| BGS-CC 1× | 2,544 | 1,060 (66×16+4) | 3,604 | **3,605** |
| Ring 1× (m=1019,D=44,c=6,g=5,E=12) | 2,544 | 884 (4+55×16) | 3,428 | **3,429** |
| Ring 8× (m=16381,D=44,c=4,g=5,E=8) | 1,612 | 948 (4+59×16) | 2,560 | **2,561** |

Compression counts (`final_nums.py`, reproduced):

| Set | Sign | Ratio | Verify | Ratio |
|---|---:|---:|---:|---:|
| Draft | 1,707,229 | 1.000 | 1,578 | 1.000 |
| BGS-CC 1× | 1,657,174 | 0.971 | 1,335 | 0.846 |
| Ring 1× (2 tracked) | 1,682,902 | 0.986 | 1,406 | 0.891 |
| Ring 1× (3 tracked) | 1,702,437 | 0.997 | 1,406 | 0.891 |
| Ring 8× | 13,435,055 | 7.870 | 1,570 | 0.995 |

Ring 8× sign decomposition: ring build 3,718,486 + hypertree 9,008,719 +
retry grinding ≈707,850. All ratios in the paper check out to the digits
printed. The one correction to casual readings of the paper: the draft's
"5,777" is 5,776 in the cost model; the extra byte is the stateless-path
flag, and the same +1 applies to every set above.

## 2. P2MR pricing (deliverable b)

Assumptions, stated so they can be challenged: BIP-360 P2MR output
(witness v2, `bc1z`), script-path spend through a 0xC2 leaf
`<48-byte pk> OP_CHECKSIG` (SHRINCS public key is 48 B: pk_seed‖sl_root‖
sf_root), signature stack element = `sig_data‖hash_type` (sig + 1 byte,
per the 0xC2 draft), 2-leaf script tree (control block 1 + 32 = 33 B;
P2MR control blocks omit the internal key), 1 input, 2 outputs of 34-byte
v2 programs. Non-witness size 137 B; weight = 4·137 + 2 + witness
(BIP-141). Script: `analysis.py` §1, output `analysis-out.txt`.

| Spend | Sig elem | Witness | Weight | vB | Tx/block | Fits 6,000 B cap |
|---|---:|---:|---:|---:|---:|---|
| Taproot key-path | 64 | 66 | 616 | 154 | 6,493 | — |
| Draft stateless | 5,778 | 5,867 | 6,417 | 1,605 | 623 | yes, 222 B spare |
| BGS-CC 1× | 3,606 | 3,695 | 4,245 | 1,062 | 942 | yes |
| Ring 1× | 3,430 | 3,519 | 4,069 | 1,018 | 983 | yes |
| Ring 8× | 2,562 | 2,651 | 3,201 | 801 | 1,249 | yes |
| BGS-CC 8× | 2,674 | 2,763 | 3,313 | 829 | 1,207 | yes |
| Ring 2× (3,061 B) | 3,062 | 3,151 | 3,701 | 926 | 1,080 | yes |

An 8-leaf tree adds 16 vB. At 10 sat/vB a ring-8× payment costs 8,010 sat
vs 1,540 sat for Taproot. Block capacity: a block of nothing but ring-8×
payments holds 1,249 payments, 19% of Taproot's 6,493; the draft's 623 is
9.6%. The ring 1× set buys 587 vB/payment over the draft at equal signing
cost; ring 8× buys another 217 vB.

Cap analysis: BIP-342 keeps the 520-byte stack-element limit; the 0xC2
leaf draft raises it to 6,000 bytes for initial stack elements. Every set
here fits, but the draft stateless signature (5,778-byte element) leaves
222 bytes — and the SHRINCS draft's own security proof certifies only
122.23 classical bits on the stateless path (Kudinov analysis, Table 5),
5.77 bits under its 128-bit target; the smallest parameter fix (n=17)
makes the element 6,309 bytes, over the cap (verified Pathways lead
`lead_0mxe9nrpxed9709a9244a657c`). The ring and BGS-CC sets are sized
against the *coverage-model* target ρ ≤ 2^-128, not against a
proof-certified bit count, so their cap headroom (2,570 B and 3,438 B)
should not be read as proof headroom. What the headroom does buy: room
for the parameter growth that a future proof or a coverage-count
correction might demand, which the draft does not have.

## 3. Signing time, measured (deliverable c)

The repo contains no signer ("It is not an implementation of the
signature scheme"), so I built one: `ring_build.c` implements the paper's
Section 3 construction faithfully (bottom secrets, shared chain ends,
halving offsets, fixed-sum depth blocks, top tree) and `sha256_bench.c`
measures raw compression throughput. Machine: AMD EPYC 9D25 (SHA-NI
present), 4 vCPUs, GCC 13.3, OpenSSL 3. Single-threaded throughout
unless stated. Raw outputs: `timing-out.txt`.

**Model validation.** The prototype's hash-call counts match the paper's
compression counts *exactly*: ring build 3,718,486 (8×) and 323,022 (1×);
verify 307 vs model 309 (8×; the 2-call gap is the encoder/bottom
accounting) and 426 vs 429 (1×). The cost model is therefore a faithful
call counter, and compression counts convert to time at the measured
rate without a fudge factor.

**Measured rates (this machine, background jobs paused for a clean
run; `timing-out.txt`).** SHA-256 compression: 1.11×10^7 comp/s
single-thread (`SHA256_Transform`, chained; an earlier run under
different CPU allocation measured 5.4×10^6 — I use the clean-run rate
and flag the spread). Ring build wall clock: 0.434 s (8×, 3.72M calls),
0.038 s (1×). Encoder retry grinding: 1.06×10^7 tries/s → 43,141 tries
≈ 0.004 s; 707,843 tries ≈ 0.067 s; 105,127 WOTS+C tries ≈ 0.010 s.
Verification: ≤0.0001 s (307 calls).

**Laptop totals (compression count ÷ measured rate):**

| Operation | Compressions | Seconds (1 thread) |
|---|---:|---:|
| Draft sign | 1,707,229 | 0.15 |
| BGS-CC 1× sign | 1,657,174 | 0.15 |
| Ring 1× sign | 1,682,902 | 0.15 |
| Ring 8× sign | 13,435,055 | 1.21 |
| Any verify | ≤1,578 | 0.0001 |

These are conservative: the ring build is parallel across nodes within a
layer (44 sequential layers), and WOTS chains are parallel across chains,
so an 8-thread laptop signer lands ring 8× near 0.2–0.4 s; optimized
SHA-NI/multibuffer implementations are faster still (conduition reports
10–12 ms for SLH-DSA-128s signing, 2.22M compressions, on a desktop —
≈190M comp/s aggregate with AVX + threads). Honest laptop statement:
**ring 8× signing is 0.2–1.2 s depending on implementation effort; ring
1× and the draft are 0.02–0.15 s.** Verification is sub-millisecond
everywhere and is never the bottleneck.

**Hardware wallets.** Blockstream benchmarked the reduced SPHINCS+ 2^40
variant (5,776 B — the draft's stateless path) on real devices, average
of 100 runs, reference C implementations: SigGen 43.28 s (Jade Plus),
53.45 s (Trezor Safe 3/5/7), 94.98 s (Ledger Nano gen5/S+), 78.4 s
(BitBox02 Nova) — `blog.blockstream.com/hardware-wallets-post-quantum-signatures`.
That is ≈1.71M compressions, so scaling by compression ratio (the work
is >99% SHA-256 compressions in all variants):

| Set | Jade | Trezor | Ledger | BitBox02 |
|---|---:|---:|---:|---:|
| Draft / ring 1× / BGS-CC 1× (≈1×) | ≈43 s | ≈53 s | ≈94 s | ≈77 s |
| Ring 8× (7.87×) | ≈341 s (5.7 min) | ≈421 s (7.0 min) | ≈748 s (12.5 min) | ≈617 s (10.3 min) |

Two mitigations matter and are quantifiable. (1) *Host assistance:* of
ring 8×'s 13.44M compressions, the secret-dependent part is the bottom
ring layer (m(c+2) = 98,286) plus WOTS secret-chain starts; the retry
grinding (707,843 encoder tries + 3×105,127 WOTS+C tries ≈ 1.02M) is
public-data grinding a host can do (Project Eleven's SPHINCS-G does
exactly this, cutting Ledger approval-to-signature time 2.7–4.5×), and
upper ring layers operate on public values once bottom chain ends exist.
(2) *Caching:* a bottom key signs ~128 times on average in the 8× set;
caching its built ring (16,381×45×16 B ≈ 11.8 MB — too big for secure
elements, feasible host-side with device-verified roots) amortizes the
3.72M build to ≈29k compressions per signature. Without those, the
verdict stands: **at 1× all three designs sign in about a minute on
current hardware wallets — slow but usable; at 8× the ring needs 6–12
minutes cold, which is a restore-from-backup path, not a payment path.**
Note the draft's stateless path has the same ~1-minute profile, so this
is a property of stateless hash-based signing on today's secure
elements, not a ring-specific defect.

## 4. Security: what the count leaves open (deliverable d)

The security claim is ρ = τ·E[C(N)] ≤ 2^-128 at Q=2^40, N~Bin(Q,2^-h),
where C(q) is the probability that q earlier signatures under one bottom
key *cover* a random target in the forward-computation model. C(q) comes
from a layer-by-layer count (paper §5). The author is explicit: "The
count is approximate and is not a proof" (README; paper §7). Quantifying
the gap (`analysis.py` §4–5):

**The margin is exactly the holdback.** Ring 1×: 113.60 bits before
retry + 15.40 retry = 129.00. Ring 8×: 109.57 + 19.43 = 129.00. Both sit
1.00 bit above the 128-bit target, and that bit is the author's
deliberate margin. Any full-size count error larger than 1 bit in the
unsafe direction breaks the stated target. Observed error scales:

- Count vs exact sampling: ≤0.1 bits — but only at D=11, m≤2029, q≤32.
  The proposed sets use D=44. Sampling at full size is impossible (the
  mean is carried by rare histories; the repo's importance sampler "did
  not converge reliably at full size"), so **no ground-truth check exists
  at the proposed depth**.
- Tracking truncation: counting 3 on-route signatures instead of 2 lowers
  full-size results by 0.3–0.5 bits (paper §5.4). States with ≥4 are
  dropped, which understates coverage; the size of the ≥4 correction is
  unmeasured.
- Method-vs-method: the repo's independent first-order envelope estimate
  disagrees with the count at full size by 0.92 bits (8×, q=128), 1.87
  bits (8×, q=256) and 4.50 bits (1×, q=32) — disagreement of the same
  order as, or larger than, the 1-bit margin, at exactly the q values
  that dominate ρ (see below).

**Which q matters.** ρ is dominated by keys near q≈14 (1× sets, mean 8)
and q≈133 (8× set, mean 128): the dominant term bits are 131.8 (ring
1×), 133.8 (ring 8×), 131.0 (BGS-CC 1×) by direct Poisson-term
computation. Count error at those q moves ρ roughly 1:1. Per-key
security at high q is much lower (ring 1× at q=32: 114.3 effective bits;
ring 8× at q=256: 123.5) but those keys are Poisson-rare
(E[#keys with q≥32] ≈ 18 at h=37; q≥256 ≈ 1.4×10^-13 at h=33), so the
average-case claim survives them. The exposure is concentrated, not
diffuse: a wallet whose randomizer/counter handling lets an attacker
force many signatures under one bottom key (predictable randomizer,
restored state, grinding chosen messages against a known randomizer)
moves from the ρ average to the per-key curve, where ring 1× loses 18.2
bits per doubling of q and BGS-CC 13.2, vs ring 8×'s 5.6.

**Unbounded error sources** (named in the paper, not bounded anywhere):
(i) the offset schedule past its guaranteed regime — halving offsets
guarantee no route collisions and no neighbour rejoining for only
≈log2(m) layers (9–10 at m=1019, 14 at m=16381), while D=44; the count
is schedule-independent, so layers 15–44 are modelled by an assumption
(uniform independent placement) whose error there is unmeasured, and the
paper's two "conservative direction" arguments expire at the wrap;
(ii) block independence given boundary counts; (iii) the θ² stationary
independence treatment of two-children computability; (iv) no reduction
from the forward-computation model to hash-function properties exists
for the ring or BGS-CC (Hevia–Micciancio gives one-time security for
graph schemes with a node-count loss; no tight SPHINCS+-style proof
exists for either).

**Outside review.** None found for the ring: published 2026-12-06 on
GitHub, no BIP, no peer review, no cryptanalysis (trade press notes
"unreviewed research proposal"; the paper's acknowledgment states the
analysis code, searches and first draft were produced with Claude).
BGS-CC is ePrint 2026/2502 (Ren & Yu, Oct 2026), also a preprint without
peer review or published cryptanalysis; its parameter sets come from a
search its own documentation describes as not converged, and Cohen's
paper is the first independent scrutiny of those sets. The SHRINCS draft
itself has a 131-page security analysis (Kudinov) certifying 122.23
classical bits stateless / 121.47 full-scheme in a query-counting model —
i.e. even the baseline's "128 bits" is a coverage-model figure, not a
proof figure. All comparisons in this entry are coverage-model
comparisons; that is the honest frame.

**What would close the gap:** importance sampling that converges at
D=44 (the repo's attempt failed), a count variant tracking ≥4 on-route
signatures to bound truncation, a schedule-aware count for layers beyond
log2(m), and a reduction in the style of the SPHINCS+ proofs. Until
then, the correct statement is: sizes and costs are exact; security is
128 bits *under an unproven count with a 1-bit margin*.

## 5. Noncanonical signatures under P2MR (deliverable e)

**Mechanism.** A ring signature is fully determined by (message,
randomizer, counter): the counter is retried until a 32-bit hash field
falls below the retry threshold, and the same hash fixes the bottom-key
address, start node, route bits and depth blocks. The signer may use
*any* counter that passes. Expected passing 32-bit counters per message:
99,557 (ring 1× retry, τ=2^-15.40), 6,068 (ring 8×, τ=2^-19.43); the
hypertree's WOTS+C layers multiply this by ≈263,738^4 (1×) or
≈40,855^3 (8×) independent layer-counter choices. Upper bounds on
distinct valid signatures per message: **≈4.8×10^26 (ring 1×)** and
**≈4.1×10^17 (ring 8×)** (`analysis.py` §3). Each is a different witness;
all have identical length (the scheme transmits no indices or depths),
so there is no size variance to exploit. BGS-CC and the FORS draft share
the same counter-retry structure and the same multiplicity class; this
is not ring-specific.

**Can a third party transform a signature? No** — with three independent
arguments. (1) *Counter change:* a new counter re-derives the route,
depths and bottom-key address from the hash; producing the values for
the new encoding requires the bottom secrets, except with probability
≈C(1) (≈2^-146 for ring 1×) that the revealed values happen to cover the
new target — that is the scheme's own forgery bound, not a
transformation. (2) *Chain-point shift:* the verifier applies exactly
e_i hash steps, with e_i derived from the encoding; hashing a revealed
chain point forward overshoots the chain end and fails; moving it
backward is a preimage search. In the hypertree, WOTS+C's fixed target
sum blocks the compensating-shift trick (forward-shifting one chain
changes the digit sum; restoring it needs a backward shift elsewhere).
(3) *Witness furniture:* under BIP-341/360 the sighash commits to the
annex hash when an annex is present, and the P2MR control block is
fixed by the script-tree path; neither can be altered without
invalidating the signature. There is no (r,−s)-style algebraic
malleability because there is no algebra: verification is recomputation.

**Consequences under BIP-360 P2MR.** The witness is excluded from the
txid and included in the wtxid (BIP-141). Signer-side multiplicity
therefore produces many wtxids for one txid, with identical inputs,
outputs and fee. Concretely:

- *Mempool/RBF:* Bitcoin Core deduplicates by txid; a second witness
  variant is the same transaction, not a BIP-125 replacement (fee and
  inputs are unchanged, so it cannot bump anything). Fee-bumping still
  requires changing outputs, i.e. an ordinary re-sign — which any signer
  can do with any scheme. Noncanonicity buys the signer nothing here.
- *Relay:* wtxid relay (BIP-339) announces by wtxid, so a signer could
  announce many wtxid variants and make each node download a 2.6–5.9 KB
  witness per variant before discarding it as a txid duplicate. The
  cost asymmetry is weak: minting a variant at the ring level costs a
  full rebuild (0.6 s measured), and even the cheap WOTS+C-layer
  variants (≈4×10^4 per layer) cost ~10^3–10^4 hashes each. This is the
  same nuisance class as Schnorr nonce grinding and ECDSA signature
  grinding, which the network already tolerates; BIP-340 signers have
  identical freedom (any nonce gives a valid signature).
- *Package relay / CPFP:* children commit to parent outpoints (txid),
  never wtxid, so descendant packages are unaffected by witness
  variants (BIP-331 packages list wtxids for identification, but a
  variant parent has the same txid and the same outputs; the package
  remains valid and equivalent).
- *Third-party malleability:* none introduced. The historical
  SegWit-fixed problem (third parties changing txids of unconfirmed
  transactions) does not return, because the txid never contained the
  witness and the witness cannot be altered by anyone but the signer.

**Recommendation for the 0xC2 draft:** do not try to enforce
canonicality by verification (checking "smallest passing counter" would
raise verify cost from ~1.5k to ~700k compressions for the 8× set,
destroying the verify budget). If canonicality is wanted for relay
hygiene, specify deterministic counter derivation from (secret, message)
as signer policy — unverifiable, but sufficient for honest wallets, and
exactly analogous to RFC 6979 / BIP-340 deterministic nonce guidance.

## 6. Honest verdict

- **Sizes and costs: confirmed.** The ring is a genuine 176-byte (1×)
  improvement over BGS-CC and 2,348 bytes over the draft at equal
  signing cost; 8× reaches 2,561 B / 801 vB. All four bounty figures
  (5,777 / 3,605 / 3,429 / 2,561) and both ratio sets reproduce.
- **Signing time is the real price of the 8× set:** ≈1.2 s on a laptop
  core, 6–12 min cold on current hardware wallets. For a stateless
  fallback path (restore-from-seed), that is acceptable; for routine
  cold payments it is not, without host-assisted grinding + caching.
- **Security is the open question, and it is open for BGS-CC too.** The
  ring's 128-bit claim is a 1-bit-margin claim under an approximate
  count validated only at quarter depth, with method disagreement up to
  4.5 bits at full size and no outside review of either scheme. The
  draft baseline is in better shape proof-wise (122.23 certified bits)
  but cannot grow into its own cap. A prudent adoption order: keep the
  draft's FORS path until the ring count is independently validated at
  D=44; the ring's cap headroom (3,438 B at 8×) is precisely the room
  that validation-driven parameter growth would need.
- **Noncanonicity is a non-issue** beyond known signer-grinding
  nuisance; no third-party transform exists.

## Reproducibility

- `repo/` — Cohen repo as cloned; `sphincs/` — SPHINCS-Parameters @
  b84af7a. `results-orig/` — shipped results; `repo/results/` — rerun
  outputs; `reproduce-run.log`, `reproduce-diff.txt`.
- `ring_build.c`, `sha256_bench.c`, `evp_bench.c` — timing prototypes
  (gcc -O3 -march=native, -lcrypto); outputs in `timing-out.txt`.
- `analysis.py` → `analysis-out.txt` — vbytes, Poisson tails,
  dominant-q, multiplicity, error budget.
- Sources: paper `repo/paper/ring-fts.tex`; BIP-360 (bip360.org /
  bitcoin/bips bip-0360); BIP-341/342 (bitcoin/bips); 0xC2 leaf draft
  via SHRINCS/shrincs-bip (summarized in santala.io survey, 2026-12-01);
  Blockstream HW-wallet benchmarks (blog.blockstream.com); Project
  Eleven SPHINCS-G benchmarks (research.projecteleven.com); Kudinov
  SHRINCS security analysis via Pathways lead
  lead_0mxe9nrpxed9709a9244a657c; BGS-CC ePrint 2026/2502.
