#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从「原始 libapp.so」「补丁后 libapp.so」生成 Patches.java 里的一段 Profile。

用法:
    python3 gen_patches.py <orig.so> <patched.so> <PROFILE_NAME> [--text-len 0x...] [--vaddr 0x...]
输出直接贴进 Patches.java（新的 Profile 排在 ALL 数组最前面）。
"""
import struct, sys, argparse

PROLOGUE_EPILOGUE = None

def text_phdr(D):
    e_phoff = struct.unpack_from('<Q', D, 0x20)[0]
    es = struct.unpack_from('<H', D, 0x36)[0]
    n = struct.unpack_from('<H', D, 0x38)[0]
    for i in range(n):
        o = e_phoff + i * es
        if struct.unpack_from('<I', D, o)[0] != 1: continue
        f = struct.unpack_from('<I', D, o + 4)[0]
        if not (f & 1): continue
        off = struct.unpack_from('<Q', D, o + 8)[0]
        va = struct.unpack_from('<Q', D, o + 16)[0]
        sz = struct.unpack_from('<Q', D, o + 32)[0]
        return off, va, sz
    raise SystemExit('no executable segment')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('orig'); ap.add_argument('patched'); ap.add_argument('name')
    ap.add_argument('--vaddr', type=lambda s: int(s, 0))
    ap.add_argument('--text-len', type=lambda s: int(s, 0))
    a = ap.parse_args()
    A = open(a.orig, 'rb').read(); B = open(a.patched, 'rb').read()
    if len(A) != len(B): raise SystemExit('size differs')
    off, va, sz = text_phdr(A)
    if off != va: raise SystemExit('text p_offset != p_vaddr (%#x vs %#x)' % (off, va))
    va = a.vaddr or va
    sz = a.text_len or sz
    t = [(o, struct.unpack_from('<I', A, o)[0], struct.unpack_from('<I', B, o)[0])
         for o in range(0, len(A), 4) if A[o:o+4] != B[o:o+4]]
    print('    static final Profile %s = new Profile(' % a.name, end='')
    print('\n            "%s", %dL, 0x%xL, 0x%xL,' % (a.name, len(A), va, sz))
    print('            new long[]{')
    for o, x, y in t:
        print('                0x%xL, 0x%08xL, 0x%08xL,' % (o, x, y))
    print('            });')
    sys.stderr.write('# sites = %d\n' % len(t))

main()
