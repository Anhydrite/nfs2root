import sys,os,struct
sys.argv=["x","10.0.3.50","2049","probe"]
os.environ["TF_KC"]="1"; os.environ["TF_LIVE_JSONL"]="/tmp/dbg5.jsonl"
import tf2_s1_harness as H
KCX=H.KCX
import json
sids=[bytes.fromhex(json.loads(l)["sid"]) for l in open("/tmp/g64i.jsonl") if json.loads(l).get("kind")=="g64_row"]
pref=sorted({s[:8] for s in sids})[0]
want={s[8:16]:s for s in sids}
segs=sorted([s for s in H.SEGS if 0xffff800000000000<=s[0]<0xffffc00000000000 and s[1]-s[0]<=0x800000000],reverse=True)
lo,hi,off=segs[0]; a=lo; found=[]
while a<hi and len(found)<3:
    n=min(1<<26,hi-a); H.KCF.seek(off+(a-lo)); data=H.KCF.read(n)
    pos=0
    while True:
        i=data.find(pref,pos)
        if i<0: break
        pos=i+1
        if i<0x38 or i+16>len(data): continue
        sid=want.get(data[i+8:i+16])
        if sid is None: continue
        cand=a+i-0x38
        hdr=KCX.read(cand,0x300)
        if hdr[0x38:0x48]==sid: found.append((cand,sid,hdr))
    a+=n
print("cands",len(found))
for cand,sid,hdr in found[:2]:
    print("cand",hex(cand),"sid",sid.hex())
    for o in range(0,0x300,8):
        v=struct.unpack_from("<Q",hdr,o)[0]
        if o<0x100 or v: print("  +%#04x %#x"%(o,v))
