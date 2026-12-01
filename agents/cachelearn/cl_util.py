"""cl_util.py -- small helpers for the cache-learn probes (LAB ONLY)."""


def hold_uid(ch, T, Z, sid, idx, uid, gids=None, gid=0, label="hold"):
    """cachethis=0 store of AUTH_UNIX(uid,...) on slot idx (empty tag).
    Returns the status; retries a seqid sweep so it works on a slot that the
    victim builder has already touched."""
    gids = list(gids) if gids is not None else [1 + k for k in range(14)]
    last = None
    for q in T.seq_cands(ch, sid, idx):
        st = ch.cn.call([Z.op_sequence(sid, q, 0, idx)], tag=b"", label=label,
                        cred=Z.cred_unix(uid, gid, gids, host=b"clhold"))[0]
        last = st
        if st == Z.E_OK:
            ch.seqid[(sid, idx)] = (q + 1) & 0xFFFFFFFF
            return st
    return last


def read_slot(T, Z, sl, idx):
    try:
        return Z.parse_slot_bytes(T.KCX.read(T.KCX.q(sl + 176 + 8 * idx), 96))
    except Exception:                                          # noqa: BLE001
        return None


def slot_gi(T, Z, sid, idx):
    sl = T.KCX.sess(sid)
    r = read_slot(T, Z, sl, idx) if sl else None
    return r
