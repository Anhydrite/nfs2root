import sys,os,struct,json
FN = os.environ.get("FN", "/tmp/d20.jsonl")
sys.argv=["x","10.0.3.50","2049","probe"]
os.environ["TF_KC"]="1"; os.environ["TF_LIVE_JSONL"]="/tmp/dbg8.jsonl"
import tf2_s1_harness as H
KCX=H.KCX
def q(m,o): return struct.unpack_from("<Q",m,o)[0]
rows=[json.loads(l) for l in open(FN) if json.loads(l).get("kind")=="g64_row"]
for d in rows:
    for p in d.get("pages",[]):
        pg=p["pg"]; after=int(pg,16)+0x1000
        try: mem=KCX.read(after,0x1000)
        except ValueError: continue
        sess=[]
        for o in range(0,0x1000-0x200,0x200):
            raw=mem[o:o+0x200]
            sid=raw[0x38:0x48]
            if not sid.strip(b"\0"): continue
            sls=[q(raw,0xb0+8*j) for j in range(42)]
            if all(KCX.canon(x) for x in sls):
                sess.append((o,sid.hex(),raw[0x98:0xa8].hex()))
        text=sum(1 for i in range(0,0xff8,8) if 0xffffffff80000000<=q(mem,i)<0xffffffffc0000000)
        print(d["k"],p["pg"],p.get("after_cls"),"obj",p.get("after_objects"),"nz",p.get("after_nz"),"text",text,"sessions",len(sess),sess[:2])
