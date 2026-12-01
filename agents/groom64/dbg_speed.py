import sys,os,time
sys.argv=["x","10.0.3.50","2049","probe"]
os.environ["TF_KC"]="1"; os.environ["TF_LIVE_JSONL"]="/tmp/dbg3.jsonl"
import tf2_s1_harness as H
for lo,hi,off in H.SEGS:
    if not (0xffff800000000000<=lo<0xffffc00000000000) or hi-lo>0x800000000: continue
    for sz in (4<<20,64<<20):
        a=lo; t=time.time(); tot=0
        while a<hi and tot<256<<20:
            n=min(sz,hi-a,(256<<20)-tot)
            H.KCF.seek(off+(a-lo)); d=H.KCF.read(n); tot+=n; a+=n
        dt=time.time()-t
        print(hex(lo),"sz",sz>>20,"MB",tot>>20,"%.2fs"%(dt),"%.0f MB/s"%(tot/1e6/max(dt,1e-9)),flush=True)
