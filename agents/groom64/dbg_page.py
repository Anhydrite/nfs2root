import sys,os,struct,json
sys.argv=["x","10.0.3.50","2049","probe"]
os.environ["TF_KC"]="1"; os.environ["TF_LIVE_JSONL"]="/tmp/dbg6.jsonl"
import tf2_s1_harness as H
KCX=H.KCX
pg=int(sys.argv[-1],0) if False else None
addr=int(os.environ["PG"],0)
mem=KCX.read(addr,0x1000)
def q(o): return struct.unpack_from("<Q",mem,o)[0]
print("page",hex(addr),"inuse/obj",KCX.page(addr))
for o in range(0,0x300,8):
    v=q(o)
    if v: print(" +%#04x %#x"%(o,v))
print("--- conn refs")
for o in range(0,0x1000-8,8):
    w=q(o)
    if KCX.canon(w):
        try:
            raw=KCX.read(w,0x40)
        except Exception: continue
        c=H.C2.is_conn(raw,0)
        if c: print("  +%#04x -> conn %#x xp=%#x ses=%#x pers_ok=%s"%(o,w,c["xp"],c["ses"],c["pers_ok"]))
