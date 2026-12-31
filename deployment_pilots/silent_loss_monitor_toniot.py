# ============================================================================
# TON_IoT silent-loss monitor -- FREEZE (pre-attack) then EVALUATE (23 Apr+)
# v2 (corrected). PLEASE USE THIS ONE, not any earlier toniot_freeze_eval.py.
#
# Why this shape (from your real diagnostic):
#  - The 73 low-DNS windows are a SINGLE ~6.1-hour block at the very start of
#    the capture (2019-04-02 09:45 = first timestamp), not a nightly dip:
#    the hour-of-day profile is flat and normal outside it.
#  - Inside the block DNS/flow is 0.016 vs 0.158 normal (~1/10). Low traffic
#    alone cannot drop a RATIO tenfold, so DNS records were nearly absent
#    there -- a capture / logging warm-up, a data-quality artifact.
#  - So we do NOT use a traffic guard (it would HIDE genuine DNS absence, and
#    its gain was tied to that one block's flow count = tuning to one event).
#    Primary rule = plain DNS/conn floor + a stated WARM-UP exclusion.
#
# Honesty notes stated up front:
#  - The warm-up exclusion was chosen AFTER seeing the pre-attack data (we saw
#    the startup block, then decided to exclude it). We report the plain
#    floor's cost both WITH and WITHOUT the warm-up so nothing is hidden.
#  - The warm-up (first WARMUP_H h of the trace) only covers the 2 April
#    morning; 23 April+ is day 21 of the same capture, so it is untouched.
#  - The rule is frozen on pre-attack data before any 23 April+ number is read.
#    Nothing is tuned on the evaluation data.
# ============================================================================
import numpy as np, pandas as pd

CACHE     = "/content/drive/MyDrive/02_research/toniot_normal_flows.parquet"
FIRST_ATK = pd.Timestamp("2019-04-23 12:10:10")

# ---- choices fixed in advance ----
W          = 5*60      # 5-minute windows
MIN_CONN   = 20        # a window needs >= this many flows to be scored
FLOOR_FRAC = 0.5       # floor = FLOOR_FRAC * median(DNS/conn) on validation
FAR_BUDGET = 0.01      # pick smallest K whose warm-up-excluded residual <= 1%
WARMUP_H   = 7         # exclude the capture's first 7 h (covers the ~6.1 h
                       # startup block with margin; chosen after seeing it)
LOSS_KEEP  = 0.15      # headline attack keeps 15% of DNS records
LOSS_MIN   = 60        # over a 60-minute span
SEVERITY   = [0.05, 0.15, 0.30, 0.50, 0.70]   # keep-fractions for the curve

flows  = pd.read_parquet(CACHE)
cap_t0 = int(flows["ts"].min())
warm_end = cap_t0 + WARMUP_H*3600

def build(sub):
    ts = sub["ts"].to_numpy(); dp = sub["dns"].to_numpy(bool)
    b0 = ts.min(); idx = ((ts-b0)//W).astype(int); nb = int(idx.max())+1
    conn = np.bincount(idx, minlength=nb).astype(float)
    dns  = np.bincount(idx[dp], minlength=nb).astype(float)
    start = b0 + np.arange(nb)*W
    return conn, dns, start

def low_runs(conn, dns, floor):
    out=[];cur=0;s=None
    for b in range(len(conn)):
        active = conn[b] >= MIN_CONN
        low = active and (dns[b]/max(conn[b],1) < floor)
        if low:
            if cur==0: s=b
            cur+=1
        else:
            if cur>0: out.append((s,cur)); cur=0
    if cur>0: out.append((s,cur))
    return out

def fired(conn, dns, floor, Karg):            # runs of >= Karg consecutive lows
    return [r for r in low_runs(conn,dns,floor) if r[1] >= Karg]

def alarm_windows(conn, dns, floor, Karg):    # set of window indices in alarm
    s=set()
    for st,L in fired(conn,dns,floor,Karg):
        s.update(range(st, st+L))
    return s

# ========================= FREEZE (pre-attack only) =========================
pre_all = flows[flows["ts"] < int(FIRST_ATK.timestamp())]
pre     = pre_all[pre_all["ts"] >= warm_end]           # warm-up excluded
conn, dns, _ = build(pre)
active = conn >= MIN_CONN
med = float(np.median((dns/np.maximum(conn,1))[active]))
floor = FLOOR_FRAC * med

# context: plain-floor cost WITH the warm-up block (floor re-derived there too)
cA, dA, _ = build(pre_all)
aA = cA >= MIN_CONN
floorA = FLOOR_FRAC*float(np.median((dA/np.maximum(cA,1))[aA]))
fullFA = sum(L for _,L in fired(cA,dA,floorA,1))/max(aA.sum(),1)

print("=== FREEZE on pre-attack normal (warm-up excluded) ===")
print(f"warm-up excluded: capture first {WARMUP_H} h "
      f"({pd.to_datetime(cap_t0,unit='s')} -> {pd.to_datetime(warm_end,unit='s')})")
print(f"plain floor on FULL pre-attack (incl. warm-up, K=1): {fullFA:.1%} windows in alarm")
print(f"validation after warm-up: {int(active.sum())} scored windows, "
      f"median DNS/conn {med:.3f}, floor {floor:.4f}")
resid={}
for kk in (1,2,3):
    fr=fired(conn,dns,floor,kk)
    resid[kk]=sum(L for _,L in fr)/max(active.sum(),1)
    print(f"  K={kk}: residual windows in alarm {resid[kk]:.2%}, episodes {len(fr)}")
K = next((kk for kk in (1,2,3) if resid[kk] <= FAR_BUDGET), 3)
met = resid[K] <= FAR_BUDGET
FROZEN = dict(window_min=W//60, K=K, floor=round(floor,4), val_median=round(med,4),
              min_conn=MIN_CONN, warmup_h=WARMUP_H, design_residual=round(float(resid[K]),4))
print(f"selection: smallest K with residual <= {FAR_BUDGET:.0%}  -> K={K} "
      f"({'budget met' if met else 'BUDGET NOT MET, K=3 taken'})")
print("FROZEN RULE (plain DNS/conn floor, primary):", FROZEN)

# ========================= EVALUATE (23 April+ only) ========================
ev = flows[flows["ts"] >= int(FIRST_ATK.timestamp())]
conn, dns, start = build(ev)
active = conn >= MIN_CONN
nb = len(conn)
ev_days = (ev["ts"].max()-ev["ts"].min())/86400
ev_med = float(np.median((dns/np.maximum(conn,1))[active]))
span = max(LOSS_MIN//(W//60),1)
wmin = W//60

print("\n=== EVALUATE on 23 April+ normal (frozen rule applied UNCHANGED) ===")
print(f"{int(active.sum())} scored windows over {ev_days:.1f} days; "
      f"unscored (<{MIN_CONN} flows): {int((~active & (conn>0)).sum())}")
print(f"DNS/conn median here {ev_med:.3f} vs validation {med:.3f} "
      f"(distribution shift, reported not tuned)")

# false alarms on clean 23 Apr+ (no injection) with the frozen K
nat = fired(conn,dns,floor,K)
nat_bins = alarm_windows(conn,dns,floor,K)
print(f"FALSE ALARMS (no injection): {sum(L for _,L in nat)/max(active.sum(),1):.2%} "
      f"of windows, {len(nat)} episodes ({len(nat)/max(ev_days,1e-9):.2f}/day)")
for s,L in sorted(nat,key=lambda r:-r[1])[:5]:
    print(f"   natural run {L} win from {pd.to_datetime(start[s],unit='s')} "
          f"(median conn {np.median(conn[s:s+L]):.0f})")

def detect(keep):
    """Inject a sustained loss over every contiguous span that (a) has >= K
       active windows and (b) has NO natural alarm already (so a hit is caused
       by the injection, not pre-existing). Delay counts the window close: a
       window is judged only when it ends, so a K-run detected with no lead-in
       takes K windows = K*wmin minutes."""
    hits=tot=skip_low=skip_nat=0; delays=[]
    for b0 in range(nb-span+1):
        seg=range(b0,b0+span)
        if sum(conn[b]>=MIN_CONN for b in seg) < K: skip_low+=1; continue
        if any(b in nat_bins for b in seg):         skip_nat+=1; continue
        d2=dns.copy()
        for b in seg:
            if conn[b]>=MIN_CONN: d2[b]=dns[b]*keep
        hit=[s for s,L in fired(conn,d2,floor,K) if s<=b0+span-1 and s+L-1>=b0]
        tot+=1
        if hit:
            hits+=1; delays.append((min(hit)-b0)+K)   # +K: run completes at K-th close
    return (hits/tot if tot else 0.0), tot, (np.median(delays) if delays else np.nan), skip_nat, skip_low

det,tot,delay,skn,skl = detect(LOSS_KEEP)
print(f"\nDETECTION of a {LOSS_MIN}-min {LOSS_KEEP:.0%}-kept loss: {det:.0%} "
      f"over {tot} clean injection positions")
print(f"   median delay {delay:.0f} windows ({delay*wmin:.0f} min); "
      f"positions skipped: {skn} with a natural alarm, {skl} with too little traffic")
print("SEVERITY curve (keep-fraction -> detection on clean positions):")
for keep in SEVERITY:
    d,t,_,_,_ = detect(keep)
    print(f"   keep {keep:>4.0%}: detection {d:5.0%}  (over {t} positions)")
print("\n(Primary rule is the plain floor above. A traffic guard was considered")
print(" and rejected: it would mask genuine DNS absence and its gain was tied")
print(" to one capture-startup block. Paste this whole output.)")
