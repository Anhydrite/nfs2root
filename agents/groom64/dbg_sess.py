import sys,os,struct,json,time
sys.argv=["x","10.0.3.50","2049","probe"]
os.environ["TF_KC"]="1"
os.environ["TF_LIVE_JSONL"]="/tmp/dbg2.jsonl"
import tf2_s1_harness as H
sids=[]
for line in open("/tmp/g64h.jsonl"):
    d=json.loads(line)
    if d.get("kind")=="g64_row" and d.get("sid"):
        sids.append(bytes.fromhex(d["sid"]))
print("sids",len(sids),flush=True)
def q(m,o): return struct.unpack_from("<Q",m,o)[0]
found={}
segs=sorted([s for s in H.SEGS if 0xffff800000000000<=s[0]<0xffffc00000000000 and s[1]-s[0]<=0x800000000],reverse=True)
t0=time.time()
for lo,hi,off in segs:
    a=lo
    while a<hi:
        n=min(1<<26,hi-a); H.KCF.seek(off+(a-lo)); d2=H.KCF.read(n)
        for sid in sids:
            i=d2.find(sid)
            if i>=0 and i>=0x38:
                cand=a+i-0x38
                hdr=H.KCX.read(cand,0x200)
                sls=[q(hdr,0xb0+8*j) for j in range(42)]
                found[sid.hex()]=(hex(cand),all(H.KCX.canon(x) for x in sls),
                                  len({x&~0xfff for x in sls}),hex(sls[0]),
                                  hex(hdr[0x38:0x48].hex() if False else 0))
        a+=n
print("%.1fs"%(time.time()-t0),flush=True)
for k,v in found.items(): print(k,v)
print("missing",[s.hex() for s in sids if s.hex() not in found])
