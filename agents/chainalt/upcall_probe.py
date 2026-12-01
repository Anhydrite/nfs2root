#!/usr/bin/env python3
import os,sys,time
HOST="10.0.3.50"; PORT=2049
sys.path.insert(0,"/home/lab/nfs2root/experiments")
import zf_exploit3 as Z
stats={}
c=Z.Client(HOST,PORT,stats,"up")
c.exchange_id()
sid,ca,re=c.create_session(100,42,"up")
print("session",sid.hex(),ca,re,flush=True)
BASE=int(os.environ.get("UB","9000")); N=int(os.environ.get("UN","20"))
seq={}
for pas in (1,2):
    ok=non=oth=0; t0=time.time()
    for i in range(N):
        uid=BASE+42*pas+i
        q=seq.get(i,1)
        try:
            st,body,full=c.sequence(sid,q,0,i,cred=Z.cred_unix(uid,0,()))
        except Exception as e:
            print("exc",uid,type(e).__name__,str(e)[:60],flush=True); non+=1; continue
        if st is None: non+=1
        elif st==Z.E_OK: ok+=1; seq[i]=q+1
        else: oth+=1; print("st",uid,Z.status_name(st),flush=True)
    print("pass",pas,"ok",ok,"none",non,"other",oth,"dt %.2f"%(time.time()-t0),flush=True)
