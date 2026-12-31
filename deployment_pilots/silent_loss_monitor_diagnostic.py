# ============================================================================
# TON_IoT -- characterise the low-DNS block + test a traffic guard
#
# Your real design-set result showed the 73 low-DNS windows are ONE ~6-hour
# run, and that those windows carry FEWER flows (median conn 160) than normal
# windows (358). So the low-DNS period is a low-TRAFFIC period, not a non-DNS
# burst: the earlier "denominator inflation" guess is rejected, and no
# consecutive-window (K) rule can separate a 6-hour natural dip from a
# sustained attack. 13.2% of windows in alarm (not 0.52 episodes/day) is the
# fair false-alarm cost of a plain DNS/conn floor.
#
# This cell does two things on the PRE-ATTACK (design) data only:
#   (A) says WHAT the block is -- its clock-time span and the hour-of-day
#       profile of traffic and DNS, to see if it is a nightly quiet period;
#   (B) tests a GUARD: only alarm when there is enough traffic to judge DNS,
#       i.e. conn >= CONN_FLOOR. A silent-loss attack keeps the flows in
#       conn.log (conn stays normal) while DNS vanishes, whereas the natural
#       quiet block has low conn -- so the guard should drop the false alarms
#       while still catching a loss injected into normal-traffic windows.
#
# Nothing here is tuned on the 23 April+ data. Paste the whole output.
# ============================================================================
import numpy as np, pandas as pd

CACHE     = "/content/drive/MyDrive/02_research/toniot_normal_flows.parquet"
FIRST_ATK = pd.Timestamp("2019-04-23 12:10:10")
MIN_CONN  = 20
FLOOR_FRAC = 0.5
W         = 5*60                       # 5-minute windows
LOSS_KEEP = 0.15                       # attacker keeps 15% of DNS records
LOSS_MIN  = 60                         # over a 60-minute span

flows = pd.read_parquet(CACHE)
pre   = flows[flows["ts"] < int(FIRST_ATK.timestamp())].copy()
ts    = pre["ts"].to_numpy(); dp = pre["dns"].to_numpy(bool)
t0    = ts.min()
idx   = ((ts - t0)//W).astype(int); nb = int(idx.max())+1
conn  = np.bincount(idx, minlength=nb).astype(float)
dns   = np.bincount(idx[dp], minlength=nb).astype(float)
bin_start = t0 + np.arange(nb)*W                       # unix start of each bin
active = conn >= MIN_CONN
ratio  = np.where(conn>0, dns/np.maximum(conn,1), np.nan)
med    = float(np.median(ratio[active])); floor = FLOOR_FRAC*med
med_conn = float(np.median(conn[active]))
print(f"scored windows {int(active.sum())}  median ratio {med:.3f}  "
      f"floor {floor:.4f}  median conn {med_conn:.0f}\n")

def runs(mask):
    out=[];cur=0;s=None
    for b,m in enumerate(mask):
        if m:
            if cur==0:s=b
            cur+=1
        else:
            if cur>0:out.append((s,cur));cur=0
    if cur>0:out.append((s,cur))
    return out

# ---- (A) what is the block? ----
low = active & (ratio < floor)
print("=== (A) low-DNS blocks (ratio < floor), gap-aware ===")
for s,L in runs(low):
    a=pd.to_datetime(bin_start[s],unit="s"); b=pd.to_datetime(bin_start[s+L-1]+W,unit="s")
    print(f"  {a}  ->  {b}   {L} windows ({L*W/3600:.1f} h)   "
          f"median conn {np.median(conn[s:s+L]):.0f}  median ratio {np.nanmedian(ratio[s:s+L]):.3f}")
hour = pd.to_datetime(bin_start[active],unit="s").hour
prof = pd.DataFrame({"hour":hour,"conn":conn[active],"ratio":ratio[active]}) \
         .groupby("hour").agg(n=("conn","size"),conn=("conn","median"),ratio=("ratio","median"))
print("\nhour-of-day profile (median conn, median DNS/conn):")
print(prof.to_string(float_format=lambda x:f"{x:.3f}"))

# ---- (B) does a traffic guard remove the false alarms? ----
span = max(LOSS_MIN//(W//60),1)
def win_in_alarm(mask): return mask.sum()/max(active.sum(),1)
def detection(CF):
    hits=tot=0
    for b0 in range(nb-span+1):
        seg=range(b0,b0+span)
        if any(low[b] for b in seg): continue            # skip natural low block
        if sum(conn[b]>=CF for b in seg)<span: continue  # need normal traffic
        d2=dns.copy()
        for b in seg: d2[b]=dns[b]*LOSS_KEEP
        r2=np.where(conn>0,d2/np.maximum(conn,1),np.nan)
        alarm=active&(conn>=CF)&(r2<floor)
        hits+=any(alarm[b] for b in seg); tot+=1
    return (hits/tot if tot else 0.0), tot

print(f"\n=== (B) guard test (floor={FLOOR_FRAC}*median; "
      f"detection of a {LOSS_MIN}-min {LOSS_KEEP:.0%}-kept loss in normal traffic) ===")
print(f"  NAIVE (no guard): win_in_alarm {win_in_alarm(low):.1%}")
for fr in (0.4,0.5,0.6):
    CF=fr*med_conn
    g = active & (conn>=CF) & (ratio<floor)
    det,tot = detection(CF)
    print(f"  guard conn>={fr}*median={CF:.0f}: win_in_alarm {win_in_alarm(g):.1%}  "
          f"detection {det:.0%} over {tot} positions")
print("\nRead off: if a guard brings win_in_alarm near ~1% while detection stays")
print("high, the monitor watches DNS only when traffic is high enough to judge")
print("it, and the natural quiet block no longer looks like an attack. If not,")
print("the honest result is that a record-count floor carries a ~13% false-alarm")
print("cost on this data from traffic variation.")
