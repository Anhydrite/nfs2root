import sys,os,struct,json,time
sys.argv=["x","10.0.3.50","2049","probe"]
os.environ["TF_KC"]="1"; os.environ["TF_LIVE_JSONL"]="/tmp/dbg4.jsonl"
import tf2_s1_harness as H
KCX=H.KCX
try:
    KCX.dm_hi = max(hi for lo,hi,off in H.SEGS if 0xffff800000000000<=lo<0xffffc00000000000 and hi-lo<=0x800000000)
except ValueError: pass
print("dm_hi",hex(KCX.dm_hi),flush=True)
sids=[bytes.fromhex(json.loads(l)["sid"]) for l in open("/tmp/g64i.jsonl") if json.loads(l).get("kind")=="g64_row"]
print("sids",[s.hex()[:20] for s in sids],flush=True)
pref=sorted({s[:8] for s in sids}); want={s[8:16]:s for s in sids}
print("pref",pref[0].hex(),"nsuf",len(want),flush=True)
def q(m,o): return struct.unpack_from("<Q",m,o)[0]
segs=sorted([s for s in H.SEGS if 0xffff800000000000<=s[0]<0xffffc00000000000 and s[1]-s[0]<=0x800000000],reverse=True)
out={}
t0=time.time()
for lo,hi,off in segs:
    a=lo; php=0; wm=0; bad=[]
    while a<hi:
        n=min(1<<26,hi-a); H.KCF.seek(off+(a-lo)); data=H.KCF.read(n)
        for p8 in pref:
            pos=0
            while True:
                i=data.find(p8,pos)
                if i<0: break
                pos=i+1
                if i<0x38 or i+16>len(data): continue
                php+=1
                sid=want.get(data[i+8:i+16])
                if sid is None: continue
                wm+=1
                cand=a+i-0x38
                hdr=H.KCX.read(cand,0x200)
                if hdr[0x38:0x48]!=sid:
                    bad.append(("sidmismatch",hex(cand))); continue
                sls=[q(hdr,0xb0+8*j) for j in range(42)]
                ok=all(KCX.canon(x) for x in sls)
                npg=len({x&~0xfff for x in sls})
                if not ok or npg>2:
                    bad.append(("bad slots",hex(cand),ok,npg,hex(sls[0]),hex(sls[-1]))); continue
                out[sid]=(cand,sls)
        a+=n
    print("seg",hex(lo),"prefixhits",php,"wantmatch",wm,"found",len(out),"bad",bad[:3],"%.1fs"%(time.time()-t0),flush=True)
print("total",len(out),flush=True)
