#!/usr/bin/env python3
"""kcore.py -- tiny /proc/kcore reader for lab validation only.

Not part of the exploit: the NFS-only chain never reads /proc/kcore.  This
helper is used on the disposable lab VM (root) to check hypotheses about the
heap layout (e.g. "is this leaked kmalloc-64 chunk a live nfsd4_conn?").

usage: sudo python3 kcore.py <hexaddr> [len] [words]
"""
import struct
import sys


class KCore:
    def __init__(self, path="/proc/kcore"):
        self.f = open(path, "rb", buffering=0)
        self.segs = []
        hdr = self.f.read(64)
        if hdr[:4] != b"\x7fELF":
            raise RuntimeError("not an ELF core")
        e_phoff = struct.unpack_from("<Q", hdr, 0x20)[0]
        e_phentsize = struct.unpack_from("<H", hdr, 0x36)[0]
        e_phnum = struct.unpack_from("<H", hdr, 0x38)[0]
        for i in range(e_phnum):
            self.f.seek(e_phoff + i * e_phentsize)
            ph = self.f.read(e_phentsize)
            p_type = struct.unpack_from("<I", ph, 0)[0]
            if p_type != 1:                      # PT_LOAD
                continue
            p_offset = struct.unpack_from("<Q", ph, 0x08)[0]
            p_vaddr = struct.unpack_from("<Q", ph, 0x10)[0]
            p_filesz = struct.unpack_from("<Q", ph, 0x20)[0]
            self.segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))

    def read(self, addr, n):
        for lo, hi, off in self.segs:
            if lo <= addr and addr + n <= hi:
                self.f.seek(off + (addr - lo))
                return self.f.read(n)
        raise ValueError("no PT_LOAD segment for %#x" % addr)

    def qwords(self, addr, count):
        return struct.unpack("<%dQ" % count, self.read(addr, 8 * count))


def main():
    addr = int(sys.argv[1], 0)
    n = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x40
    k = KCore()
    print("[*] %d PT_LOAD segments" % len(k.segs))
    for lo, hi, off in k.segs:
        if lo <= addr < hi:
            print("[*] seg %#x-%#x off %#x" % (lo, hi, off))
    data = k.read(addr, n)
    print("[*] %#x:" % addr)
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexs = " ".join("%02x" % b for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print("  +%03x  %-47s %s" % (i, hexs, asc))


if __name__ == "__main__":
    main()
