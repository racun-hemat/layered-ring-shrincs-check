#!/usr/bin/env python3
"""Quantitative analysis for the Bram Cohen layered-ring bounty entry.
Sections: (1) P2MR vbyte pricing, (2) Poisson tail / few-time reuse exposure,
(3) noncanonical-signature multiplicity, (4) coverage-count error budget."""
import math
from math import comb, exp, log2, ceil

print("="*70); print("1) P2MR (BIP-360, witness v2) 1-input 2-output spend pricing")
print("   Leaf: <48B pk> OP_CHECKSIG (0xC2 draft, sig element = sig||hash_type)")
print("   Non-witness: 4 ver +1 vin +41 input +1 vout +2*(8+1+34) out +4 lock = 137 B")
NW = 137
def varint(n): return 1 if n<253 else 3 if n<65536 else 5
def spend(sig_bytes, label, tree_leaves=2):
    elem = sig_bytes + 1  # +1 hash-type byte in 0xC2 element
    script = 1 + 48 + 1   # push48 + pk + OP_CHECKSIG
    depth = ceil(log2(tree_leaves)) if tree_leaves>1 else 0
    control = 1 + 32*depth  # control byte + path (P2MR: no internal key)
    wit = 1 + varint(elem)+elem + varint(script)+script + varint(control)+control
    weight = 4*NW + 2 + wit
    vb = ceil(weight/4)
    per_block = 4_000_000 // weight
    print(f"{label:34s} sig={sig_bytes:5d} elem={elem:5d} wit={wit:5d} WU={weight:6d} vB={vb:5d} tx/block={per_block:5d} fits6000={elem<=6000} headroom={6000-elem}")
    return vb, per_block, weight

# Taproot key-path baseline: witness = 1 + (1+64)
wit_tr = 1 + 1 + 64
w_tr = 4*NW + 2 + wit_tr
print(f"{'Taproot keypath (baseline)':34s} sig=   64 elem=   64 wit={wit_tr:5d} WU={w_tr:6d} vB={ceil(w_tr/4):5d} tx/block={4_000_000//w_tr:5d}")
for s,l in [(5777,'SHRINCS draft stateless'),(3605,'BGS-CC 1x'),(3429,'Ring 1x'),(2561,'Ring 8x'),(2673,'BGS-CC 8x'),(3061,'Ring 2x')]:
    spend(s,l)
print("  (8-leaf tree adds 64 witness bytes = +16 vB)")
spend(2561,'Ring 8x, 8-leaf tree',8)
print(f"  Block capacity ratio vs Taproot: draft {4_000_000//w_tr} -> ring8x tx/block above;")
print(f"  fee at 10 sat/vB: Taproot {ceil(w_tr/4)*10} sat, ring8x {spend(2561,'(fee calc)',2)[0]*10} sat")

print(); print("="*70); print("2) Few-time reuse exposure: Poisson tails + per-key security decay")
def poisson_tail(lam, k):
    # P(X>=k) for Poisson(lam), stable recurrence from mode
    # use log-sum via incomplete gamma approximation: direct sum of pmf from k upward using recurrence
    # pmf(k) via logs
    logpmf = -lam + k*math.log(lam) - math.lgamma(k+1)
    pmf = math.exp(logpmf); s = pmf; term = pmf; i = k
    while term > 1e-300 and i < k+100000:
        i += 1; term *= lam/i; s += term
        if term < s*1e-18: break
    return s

for lam, name in [(8,'Ring/BGS 1x (h=37)'), (128,'Ring 8x (h=33)')]:
    for mult in [2,4,8]:
        k = lam*mult
        p = poisson_tail(lam,k)
        print(f"{name}: P(q>={k}) = {p:.3e}" + (f"  (2^{log2(p):.1f})" if p>0 else "  (underflows double; < 2^-1000)"))

# expected number of bottom keys with load >= k among 2^h keys at Q=2^40
for h,lam in [(37,8),(33,128)]:
    for mult in [2,4,8,16]:
        k=lam*mult; p=poisson_tail(lam,k)
        print(f"h={h} mean q={lam}: E[#keys with q>={k}] = {2**h*p:.3e}")

print()
print("Per-key bits before retry (paper curves) + retry bits -> effective per-key bits:")
ring8 = {1:132.9,2:130.9,4:128.7,8:126.2,16:123.3,32:119.8,64:115.3,128:109.7}
ring1 = {1:145.9,2:129.5,4:123.8,8:117.1,16:108.9,32:98.9,64:86.1,128:67.9}
bgs1  = {1:158.0,2:139.3,4:128.8,8:118.9,16:108.3,32:96.5,64:83.3}
for q in [1,2,4,8,16,32,64,128,256]:
    r8 = ring8.get(q, 109.7 - (log2(q/128))*5.6)  # extrapolate last slope ~5.6 bits/doubling
    r1 = ring1.get(q, 67.9 - (log2(q/128))*18.2)
    print(f" q={q:4d}: ring8x {r8:6.1f}+19.43={r8+19.43:6.1f} | ring1x {r1:6.1f}+15.40={r1+15.40:6.1f} | bgs1x {bgs1.get(q,float('nan')):6.1f}+14.93={(bgs1.get(q,0)+14.93):6.1f}")
print(" bits lost per doubling of q (last measured interval): ring8x 5.6, ring1x 18.2, bgs1x 13.2")

print(); print("="*70); print("3) Noncanonical multiplicity: valid counters per message")
for tries,name in [(43141,'Ring 1x retry'),(707843,'Ring 8x retry'),(16285,'Hypertree 1x WOTS+C/layer'),(105127,'Hypertree 8x WOTS+C/layer')]:
    tau = 1/tries
    print(f"{name}: tau=2^{log2(tau):.2f}; expected valid 32-bit counters = 2^32*tau = {2**32*tau:,.0f}")
print("Ring 8x total signer choices per message ~ (2^32/707843) * prod over 3 layers (2^32/105127) [counter spaces independent]")
print(f"  = {2**32/707843:.3e} * {(2**32/105127)**3:.3e} = {(2**32/707843)*(2**32/105127)**3:.3e} distinct valid signatures (upper bound;")
print("  each counter also fixes route/depths/bottom-key, so distinct counters give distinct signatures)")
print(f"Ring 1x: (2^32/43141)*(2^32/16285)^4 = {(2**32/43141)*(2**32/16285)**4:.3e}")

print(); print("="*70); print("4) Coverage-count error budget (paper Sec 5.4/7 + repo results)")
print(" validation: D=11 only (proposed D=44); m=509/2029; q<=32; count vs sampled <=0.1 bits")
print(" tracking truncation 2->3 sigs: -0.3..-0.5 bits at full size (paper); chk_win3 nmax2->3: 112.38->112.16")
print(" margin held: 1.0 bit. Envelope (independent 1st-order) vs count(3 tracked) at full size:")
print("   1x q=32: quick 102.63 vs count 98.13 (gap 4.50 bits); 8x q=128: 110.66 vs 109.74 (0.92); 8x q=256: 104.47 vs 102.60 (1.87)")
print(" offset schedule: L=J=log2(m): m=1019 -> 9-10 layers; m=16381 -> 14 layers; D=44 => 30+ layers beyond guaranteed regime")
print(f" count validity condition q <= 0.15*m: 1x: q<=152 (mean 8, tail P(q>152)={poisson_tail(8,153):.2e}); 8x: q<=2457 (mean 128, P={poisson_tail(128,2458):.2e})")
print(" rho target: tau*E[C(N)] <= 2^-128 at Q=2^40. Ring 8x: E[C] bits 109.6 + retry 19.43 = 129.03 -> margin over 128 = 1.03 bits")
print(" Ring 1x (2 tracked): 113.60+15.40=129.00; (3 tracked): 113.06+15.94=129.00 -> margin 1.00 bit")
print(" So the ENTIRE safety margin above 128 bits is the 1-bit holdback; any count error >1 bit at full size breaks the target.")
print(" Observed error scales: 0.1 (validation, D=11) / 0.5 (truncation) / 0.9-4.5 (method-vs-method at D=44, q-dependent).")

print(); print("="*70); print("5) Which q dominates rho = tau * E[C(N)]? (term bits = -log2 P(N=q) + bits(q) + retry)")
def interp_bits(curve, q):
    pts=sorted(curve.items())
    if q<=pts[0][0]: return pts[0][1]
    for (q0,b0),(q1,b1) in zip(pts,pts[1:]):
        if q0<=q<=q1:
            f=(log2(q)-log2(q0))/(log2(q1)-log2(q0)); return b0+f*(b1-b0)
    # extrapolate last slope
    (q0,b0),(q1,b1)=pts[-2],pts[-1]; slope=(b1-b0)/(log2(q1)-log2(q0))
    return b1+slope*(log2(q)-log2(q1))
def logpmf(lam,q): return -lam + q*math.log(lam) - math.lgamma(q+1)
for name,curve,lam,retry in [("Ring 1x",ring1,8,15.40),("Ring 8x",ring8,128,19.43),("BGS 1x",bgs1,8,14.93)]:
    terms=[]
    for q in range(0, lam*6+50):
        lp=logpmf(lam,q)/math.log(2)
        tb = -lp + interp_bits(curve,max(q,1)) + retry
        terms.append((tb,q))
    terms.sort()
    print(f"{name}: dominant terms (term bits, q): " + ", ".join(f"({t:.1f}, q={q})" for t,q in terms[:4]))
    print(f"   -> rho is dominated by keys with q~{terms[0][1]} (mean {lam}); count error at THAT q moves rho ~1:1.")
