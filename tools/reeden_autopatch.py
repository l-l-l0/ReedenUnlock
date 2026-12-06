#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Reeden 会员门自动定位 + 自动打补丁（纯二进制，不依赖 blutter / ppmap / 符号表）

用法:
    python3 reeden_autopatch.py <in_libapp.so> <out_libapp.so> [--report gates.json] [--dry-run]

做的事情（全部按**结构特征**定位，不写死地址，所以换新版本也能用）:

  门 A  premium 谓词          —— 调用点数 80~200，且每个调用点后面都跟
                                「tbnz w0,#4 / ldr x0,[x26,#0x78] / ldr x0,[x0,#S] / tbnz w0,#4」
                                这个 4 指令特征形状。取该形状里的 bl 目标。
  门 B  第二道门静态槽 S      —— 上面形状里出现最多的立即数 S。
                                全部「ldr x0,[x0,#S] 且下一条是 tbnz w0,#4」的读取点
                                → add x0,x22,#0x30 (false)，让 tbnz 必跳到「放行」分支。
                                （S 恒为 true 时会掉进许可证状态机链 → 弹权益窗）
  门 C  功能分级守卫          —— 调用点数 80~200、函数体自包含（只调 InitLate* 桩）、
                                读 2~4 个静态槽 + 跟池对象比较、返回 bool 的函数。
                                把它「返回 false 的那条 add x0,x22,#0x30」改成 #0x20。
  门 D  premium 谓词内部      —— 门 A 函数体末尾 bl 的那个内部谓词，
                                把其中所有「返回 false」的出口改成返回 true。

已验证：本脚本对 2.0.0 原始 so 产出的补丁集合 == v6 减去 v4 继承的
        （Mse.Jex 写入点 + 4 处 Wbe.WLw 判定），即 119 + 1 + 2 处。
"""
import argparse
import collections
import json
import struct
import sys

# ---------- ARM64 编码常量 ----------
PROLOGUE = 0xA9BF79FD          # stp x29,x30,[x15,#-0x10]!
RET = 0xD65F03C0               # ret
TRUE = 0x910082C0              # add x0, x22, #0x20
FALSE = 0x9100C2C0             # add x0, x22, #0x30
MOV_X0_X1 = 0xAA0103E0         # mov x0, x1

MASK_TBNZ = 0x7F000000
VAL_TBNZ = 0x37000000          # tbnz Wt,#imm,label
VAL_TBZ = 0x36000000           # tbz  Wt,#imm,label
MASK_BL = 0xFC000000
VAL_BL = 0x94000000
MASK_LDR_X = 0xFFC00000
VAL_LDR_X = 0xF9400000         # ldr Xt,[Xn,#imm12*8]
MASK_STR_X = 0xFFC00000
VAL_STR_X = 0xF9000000


def rd32(D, a):
    return struct.unpack_from('<I', D, a)[0]


def wr32(D, a, v):
    struct.pack_into('<I', D, a, v)


def is_tbnz(w):
    return (w & MASK_TBNZ) == VAL_TBNZ


def is_tbz(w):
    return (w & MASK_TBNZ) == VAL_TBZ


def bl_target(a, w):
    if (w & MASK_BL) != VAL_BL:
        return None
    imm = w & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return a + imm * 4


def branch_target(a, w):
    """tbnz/tbz 的跳转目标（a 是该指令地址）"""
    imm = (w >> 5) & 0x3FFF
    if imm & 0x2000:
        imm -= 0x4000
    return a + imm * 4


def ldr_info(w):
    """返回 (rt, rn, disp) 或 None"""
    if (w & MASK_LDR_X) != VAL_LDR_X:
        return None
    rt = w & 0x1F
    rn = (w >> 5) & 0x1F
    disp = ((w >> 10) & 0xFFF) * 8
    return rt, rn, disp


def str_info(w):
    if (w & MASK_STR_X) != VAL_STR_X:
        return None
    rt = w & 0x1F
    rn = (w >> 5) & 0x1F
    disp = ((w >> 10) & 0xFFF) * 8
    return rt, rn, disp


# ---------- ELF：找 text 段 ----------
def find_text(D):
    """返回 (vaddr, size)。优先用 p_offset == p_vaddr 的可执行段。"""
    if D[:4] != b'\x7fELF':
        raise SystemExit('不是 ELF')
    e_phoff = struct.unpack_from('<Q', D, 0x20)[0]
    e_phentsize = struct.unpack_from('<H', D, 0x36)[0]
    e_phnum = struct.unpack_from('<H', D, 0x38)[0]
    cands = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type = struct.unpack_from('<I', D, o)[0]
        p_flags = struct.unpack_from('<I', D, o + 4)[0]
        p_offset = struct.unpack_from('<Q', D, o + 8)[0]
        p_vaddr = struct.unpack_from('<Q', D, o + 16)[0]
        p_filesz = struct.unpack_from('<Q', D, o + 32)[0]
        if p_type != 1 or not (p_flags & 0x1):      # PT_LOAD + PF_X
            continue
        cands.append((p_offset, p_vaddr, p_filesz))
    if not cands:
        raise SystemExit('找不到可执行段')
    # 取 p_offset == p_vaddr 的（Reeden 满足，vaddr == 文件偏移）
    for off, va, sz in cands:
        if off == va:
            return off, sz
    off, va, sz = max(cands, key=lambda c: c[2])
    print('[!] 警告: text 段 p_offset(%#x) != p_vaddr(%#x)，本脚本假设 vaddr==文件偏移，'
          '地址可能整体偏移 %#x' % (off, va, va - off), file=sys.stderr)
    return off, sz


# ---------- 主流程 ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src')
    ap.add_argument('dst')
    ap.add_argument('--report')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--showpaywall', help='手工指定 showPaywall 地址（十六进制），门 F 需要')
    args = ap.parse_args()

    D = bytearray(open(args.src, 'rb').read())
    TXT, SIZE = find_text(D)
    END = TXT + SIZE
    print('[*] text: %#x .. %#x (%d MB)' % (TXT, END, SIZE // 1048576))

    # 1) bl 直方图
    hist = collections.Counter()
    for a in range(TXT, END, 4):
        t = bl_target(a, rd32(D, a))
        if t is not None:
            hist[t] += 1
    print('[*] bl 目标 %d 个' % len(hist))

    callers = collections.defaultdict(list)
    for a in range(TXT, END, 4):
        t = bl_target(a, rd32(D, a))
        if t is not None:
            callers[t].append(a)

    # 2) 门 A / 门 B：找 4 指令特征形状
    #    bl P ; tbnz w0,#4,L1 ; ldr x0,[x26,#0x78] ; ldr x0,[x0,#S] ; tbnz w0,#4,L2
    shape = collections.defaultdict(list)     # P -> [(site, S)]
    for a in range(TXT, END - 16, 4):
        t = bl_target(a, rd32(D, a))
        if t is None or hist[t] < 60:
            continue
        if not is_tbnz(rd32(D, a + 4)):
            continue
        w1 = rd32(D, a + 8)
        li = ldr_info(w1)
        if not li or li[0] != 0 or li[1] != 26:
            continue
        w2 = rd32(D, a + 12)
        lj = ldr_info(w2)
        if not lj or lj[0] != 0 or lj[1] != 0:
            continue
        if not is_tbnz(rd32(D, a + 16)):
            continue
        shape[t].append((a, lj[2]))
    if not shape:
        raise SystemExit('[!] 找不到门 A（4 指令特征形状）。可能版本结构变了。')
    P = max(shape, key=lambda k: len(shape[k]))
    sites = shape[P]
    slot = collections.Counter(s for _, s in sites).most_common(1)[0][0]
    print('[+] 门 A premium 谓词 = %#x  (特征调用点 %d 个)' % (P, len(sites)))
    print('[+] 门 B 第二道门静态槽 = %#x' % slot)

    # 门 B 的全部读取点（同一槽、下一条是 tbnz）
    gateB = []
    gateB_skip = []
    for a in range(TXT, END - 8, 4):
        li = ldr_info(rd32(D, a))
        if not li or li[0] != 0 or li[1] != 0 or li[2] != slot:
            continue
        nw = rd32(D, a + 4)
        if is_tbnz(nw):
            gateB.append(a)
        else:
            gateB_skip.append((a, 'tbz' if is_tbz(nw) else hex(nw)))
    print('[+] 门 B 判定点 %d 个（tbnz），跳过 %d 个（极性相反/非判定）'
          % (len(gateB), len(gateB_skip)))
    for a, why in gateB_skip:
        print('      skip %#x  %s' % (a, why))

    # 3) 门 C：功能分级守卫
    #    判据（比第一版收紧，避免误判成通用 helper）：
    #      - 调用点数 60~250
    #      - 函数体短（<= 0x100）、有且只有 1 个 ret
    #      - 函数体里除了 InitLate*/StackOverflow 桩（0x3e28xxx~0x3e2bxxx）没有别的 bl
    #      - 至少 2 次 `ldr x0,[x26,#0x78]`（读对象库静态槽）
    #      - 至少 1 次跟池常量比较（ldr xN,[x27,#imm] 后跟 cmp w?,wN）
    #      - 同时存在 TRUE 和 FALSE 两个返回出口，且 FALSE 出口紧跟 epilogue
    #      - 它的调用点里，>=90% 是「bl X ; tbnz w0,#4」
    EPILOGUE = (0xAA1D03EF, 0xA8C179FD, RET)      # mov x15,x29 / ldp x29,x30,[x15],#0x10 / ret

    # 「桩函数」（InitLate*、StackOverflow、Allocate* 等）按**调用频次**判定，
    # 不能写死地址区间 —— 2.0.0 的桩在 0x3e28xxx~0x3e2bxxx，2.1.1 已经挪到
    # 0x3fdexxx~0x4000xxx，写死区间会导致门 C / 门 D 判不出来。
    STUB_MIN_CALLERS = 1000

    def is_stub(t):
        return hist.get(t, 0) >= STUB_MIN_CALLERS

    def tier_guard_score(f):
        """返回 (patch_addr, patch_old, 形状) 或 None。

        两种形状：
          A) inline（2.0.0）：函数体自己以 add x0,x22,#0x30 / #0x20 收尾
             → 把那个 false 出口改成 #0x20
          B) delegated（2.1.1）：读完 3~5 个静态槽后，最后一条指令是
             `bl <helper>`（非桩），紧跟 epilogue+ret
             → 把那条 bl 换成 add x0,x22,#0x20（恒 true）
        注意：不能因为「调了非桩函数」就整条否掉，2.1.1 的委托判定就是非桩 bl。
        """
        if rd32(D, f) != PROLOGUE:
            return None
        stop = min(f + 0x100, END)
        for a in range(f + 4, min(f + 0x100, END), 4):
            if rd32(D, a) == PROLOGUE:
                stop = a
                break
            if rd32(D, a) == 0xA8C179FD:          # ldp x29,x30,[x15],#0x10
                stop = a + 8
                break
        n_ret = n_fieldtab = n_poolcmp = n_true = 0
        false_site = None
        last_bl = None
        last_bl_stub = True
        for a in range(f, stop, 4):
            w = rd32(D, a)
            if w == RET:
                n_ret += 1
                continue
            t = bl_target(a, w)
            if t is not None:
                last_bl = a
                last_bl_stub = is_stub(t)
            li = ldr_info(w)
            if li and li[0] == 0 and li[1] == 26 and li[2] == 0x78:
                n_fieldtab += 1
            if (w & 0xFF000000) == 0x6B000000:
                for k in (4, 8, 12, 16):
                    if a - k < f:
                        break
                    pw = rd32(D, a - k)
                    pli = ldr_info(pw)
                    if pli and pli[1] == 27:
                        n_poolcmp += 1
                        break
                    if (pw & 0xFFC00000) in (0x91000000, 0x91400000) and \
                            ((pw >> 5) & 0x1F) == 27:
                        n_poolcmp += 1
                        break
            if w == TRUE:
                n_true += 1
            if w == FALSE:
                tail = [rd32(D, a + k) for k in (4, 8, 12) if a + k < END]
                if any(x in EPILOGUE for x in tail):
                    false_site = a
        if n_ret != 1 or n_fieldtab < 3:
            return None
        # 形状 A：内联判定（要求跟池常量比较过，且没有非桩 bl）
        if n_true >= 1 and false_site is not None and n_poolcmp >= 1 and last_bl_stub:
            return (false_site, FALSE, 'inline')
        # 形状 B：委托判定（尾部非桩 bl 紧跟 epilogue）
        if last_bl is not None and not last_bl_stub:
            tail = [rd32(D, last_bl + k) for k in (4, 8) if last_bl + k < END]
            if any(x in EPILOGUE for x in tail):
                return (last_bl, rd32(D, last_bl), 'delegated')
        return None

    def booltest_ratio(f):
        """调用点里「bl X ; tbnz/tbz w0,#4」的比例（2.1.1 有 1/3 是 tbz）"""
        tot = hit = 0
        for a in range(TXT, END, 4):
            if bl_target(a, rd32(D, a)) != f:
                continue
            tot += 1
            nw = rd32(D, a + 4)
            if is_tbnz(nw) or is_tbz(nw):
                hit += 1
        return (hit / tot if tot else 0.0), tot

    gateC = None
    best = None
    for t, n in hist.items():
        if not (60 <= n <= 250) or t == P:
            continue
        sc_ = tier_guard_score(t)
        if sc_ is None:
            continue
        r, tot = booltest_ratio(t)
        if r < 0.50:
            continue
        sc = (r, tot)
        if best is None or sc > best[0]:
            best = (sc, t, sc_, tot, r)
    if best:
        _, t, sc_, tot, r = best
        paddr, pold, shape = sc_
        gateC = (t, paddr, tot)
        print('[+] 门 C 功能分级守卫 = %#x  (调用点 %d 个，%.0f%% 是 bl;tbnz/tbz)，'
              '形状=%s，补丁点 %#x (%08X)'
              % (t, tot, r * 100, shape, paddr, pold))
    else:
        print('[!] 没找到门 C（功能分级守卫），跳过')

    # 4) 门 D：premium 谓词内部的 bool 谓词
    #    = 门 A 函数体里（第一个 ret 之前）最后一个非桩 bl 的目标
    inner = None
    for a in range(P, min(P + 0x200, END), 4):
        if rd32(D, a) == RET:
            break
        t = bl_target(a, rd32(D, a))
        if t is not None and t != P and 0x10a0000 <= t < END and not is_stub(t):
            inner = t
    gateD = []
    if inner is not None:
        for a in range(inner, min(inner + 0x140, END), 4):
            w = rd32(D, a)
            if w in (FALSE, MOV_X0_X1):
                tail = [rd32(D, a + k) for k in (4, 8, 12) if a + k < END]
                if any(x in EPILOGUE for x in tail):
                    gateD.append((a, w))
        print('[+] 门 D premium 内部谓词 = %#x，出口 %d 个' % (inner, len(gateD)))
    else:
        print('[!] 没找到门 D（premium 内部谓词），跳过')

    # 5.0) 定位 showPaywall（门 F 需要它）
    #      形状（2.0.0 0x371de28 / 2.1.1 0x38ab43c）：
    #        prologue → 具名参数解包 → bl <InitAsync> → bl <埋点 paywall_view>
    #        → tbnz w0,#4, L
    #        → ldr x16,[PP,#A] ; bl <弹窗>      ← fullPage==false
    #        L: ldr x16,[PP,#B] ; bl <推整页>   ← fullPage==true
    #      判据：函数体里出现 tbnz/tbz，其后**紧跟**两组
    #            「ldr x16,[x27,#imm]  +  bl」，且调用点数 80~140。
    #      （第一版用「poolldr>=2 且 bls>=2」太松，会选中调用点更多的普通 helper。）
    def _pp_load_before(body, k, look=6):
        """body[k] 之前 look 条内是否有从 PP(x27) 取常量的 ldr"""
        for m in range(max(0, k - look), k):
            li = ldr_info(rd32(D, body[m]))
            if li and li[1] == 27:
                return True
            w = rd32(D, body[m])
            if (w & 0xFFC00000) in (0x91000000, 0x91400000) and ((w >> 5) & 0x1F) == 27:
                return True
        return False

    def _named_arg_unpack(t):
        """函数开头 0x40 字节内是否有「具名参数解包」：
        ldur wN,[x4,#0x13]（参数个数）+ ldur wN,[x4,#0x1f]（具名参数名列表）"""
        got13 = got1f = False
        for a in range(t, min(t + 0x40, END), 4):
            w = rd32(D, a)
            # ldur Wt,[Xn,#imm9]  = 0xB8400000 | (imm9<<12) | (Rn<<5) | Rt
            if (w & 0xFFC00000) == 0xB8400000:
                rn = (w >> 5) & 0x1F
                imm = (w >> 12) & 0x1FF      # ldur 的 imm9 是**字节偏移，不缩放**
                if rn == 4 and imm == 0x13:
                    got13 = True
                if rn == 4 and imm == 0x1f:
                    got1f = True
        return got13 and got1f

    def is_showpaywall(t):
        if rd32(D, t) != PROLOGUE:
            return False
        if not _named_arg_unpack(t):
            return False
        stop = min(t + 0x160, END)
        for a in range(t + 4, min(t + 0x160, END), 4):
            if rd32(D, a) == PROLOGUE:
                stop = a
                break
            if rd32(D, a) == 0xA8C179FD:
                stop = a + 8
                break
        body = list(range(t, stop, 4))
        for i, a in enumerate(body):
            w = rd32(D, a)
            if (w & 0x7F000000) not in (0x37000000, 0x36000000):
                continue
            # 其后 0x40 字节内：恰好 2 个 bl，且每个前面 6 条内有 PP 常量加载
            tail = body[i + 1: i + 17]
            bls = [k for k, b in enumerate(tail)
                   if bl_target(b, rd32(D, b)) is not None
                   and _pp_load_before(tail, k)]
            if len(bls) == 2:
                return True
        return False

    SHOWPAY = None
    _cands = sorted(((len(sites), t) for t, sites in callers.items()
                     if 80 <= len(sites) <= 140 and is_showpaywall(t)), reverse=True)
    if args.showpaywall:
        SHOWPAY = int(args.showpaywall, 0)
        print('[+] showPaywall = %#x  (手工指定)' % SHOWPAY)
    elif len(_cands) == 1:
        SHOWPAY = _cands[0][1]
        print('[+] showPaywall = %#x  (调用点 %d 个，唯一候选)'
              % (SHOWPAY, _cands[0][0]))
    elif _cands:
        print('[!] showPaywall 有 %d 个候选，自动挑不可靠，门 F 跳过。' % len(_cands))
        print('    候选（用 --showpaywall 0xADDR 指定，或用 ctx.py 确认）：')
        for n, t in _cands:
            print('      %#x  调用点 %d' % (t, n))
    else:
        print('[!] 没定位到 showPaywall（门 F 会跳过）')

    # 5) 门 E：Mse.Jex（ValueNotifier<bool>）写入点 —— 只影响 UI 显示层
    #    形状：bl <门A> ; ... ; mov x2,x0 ; bl <ZB setter>
    #    把 mov x2,x0 换成 add x2,x22,#0x20，让通知器永远收到 true
    MOV_X2_X0 = 0xAA0003E2
    gateE = []
    for a in range(TXT, END - 16, 4):
        if bl_target(a, rd32(D, a)) != P:
            continue
        for k in (4, 8, 12):
            if rd32(D, a + k) == MOV_X2_X0 and bl_target(a + k + 4, rd32(D, a + k + 4)) is not None:
                gateE.append(a + k)
                break
    print('[+] 门 E Mse.Jex 写入点 %d 个 %s'
          % (len(gateE), [hex(x) for x in gateE]))

    # 6) 门 F：async 闭包门（2.1.1 新增，2.0.0 没有）
    #    形状：某处先 bl <闭包调用 trampoline>，然后
    #          add x16, x22, #0x20   ; true
    #          cmp w0, w16
    #          b.eq  <放行分支>      ; ← 补丁：改成无条件 b
    #          ... 若干条后 ...
    #          bl   <showPaywall>
    #    判据：在每个 showPaywall 调用点往前 0x40 字节里找这三条指令。
    #    注意 showPaywall 本身要先定位到（见 §门 F 的前置：读 gates 报告或用
    #    「bl 目标 60~140 调用 + 尾部双分支弹窗/整页」结构特征找）。
    ADD_TRUE_X16 = 0x910082D0          # add x16, x22, #0x20
    CMP_W0_W16 = 0x6B10001F            # cmp w0, w16
    gateF = []
    if SHOWPAY is not None:
        sp_sites = [a for a in range(TXT, END - 4, 4)
                    if bl_target(a, rd32(D, a)) == SHOWPAY]
        for s_ in sp_sites:
            add_t = cmp_t = beq_t = None
            for a in range(s_ - 0x40, s_, 4):
                w = rd32(D, a)
                if w == ADD_TRUE_X16:
                    add_t = a
                elif w == CMP_W0_W16 and add_t is not None:
                    cmp_t = a
                elif (w & 0xFF000010) == 0x54000000 and cmp_t is not None and a > cmp_t:
                    beq_t = a
                    break
            if add_t is not None and cmp_t is not None and beq_t is not None:
                imm = (rd32(D, beq_t) >> 5) & 0x7FFFF
                if imm & 0x40000:
                    imm -= 0x80000
                tgt = beq_t + imm * 4
                gateF.append((beq_t, tgt))
        print('[+] 门 F async 闭包门 %d 个 %s'
              % (len(gateF), [('%#x->%#x' % (a, t)) for a, t in gateF]))
    else:
        print('[!] 没定位到 showPaywall，跳过门 F')

    # 门 G：premium 谓词「孪生体」里的门 B 读取点（tbz 极性，门 B 扫描会跳过）
    #   形状（紧跟门 A 调用之后，共 8 条指令）：
    #       bl   <门A>                ; 门 A（已恒 true）
    #       tbz  w0, #4, +0xc         ; true → 继续
    #       add  x0, x22, #0x30       ; 9100C2C0  返回 false（未解锁）
    #       b    <ret>
    #       ldr  x0, [x26, #0x78]     ; THR::field_table_values
    #       ldr  x0, [x0, #S]         ; 门 B 槽   ← 补丁：add x0, x22, #0x30
    #       tbz  w0, #4, +0xc         ; true → 许可证状态机（弹权益窗）
    #       add  x0, x22, #0x20       ; 910082C0  返回 true（放行）
    #   这类函数就是「主题新建」等 async 流程里 await 的那个 bool 闭包。
    #   注意：paywall 自己的 widget 里也有一个 tbz 形状的门 B 读取点
    #   （0x38a8de4），但它前面没有门 A + 返回 false 的出口，不能被本规则命中。
    LDR_FTV = 0xF9400000 | (0x78 // 8 << 10) | (26 << 5) | 0     # ldr x0,[x26,#0x78]
    gateG = []
    for a in range(TXT, END - 0x20, 4):
        if bl_target(a, rd32(D, a)) != P:
            continue
        w = [rd32(D, a + 4 * i) for i in range(1, 8)]
        if not is_tbz(w[0]) or (w[0] >> 19) & 0x1F != 4 or (w[0] & 0x1F) != 0:
            continue
        if w[1] != FALSE or (w[2] & 0xFC000000) != 0x14000000:
            continue
        if w[3] != LDR_FTV:
            continue
        li = ldr_info(w[4])
        if not li or li[0] != 0 or li[1] != 0 or li[2] != slot:
            continue
        if not is_tbz(w[5]) or (w[5] >> 19) & 0x1F != 4 or (w[5] & 0x1F) != 0:
            continue
        if w[6] != TRUE:
            continue
        gateG.append(a + 20)
    print('[+] 门 G premium 谓词孪生体的门B读取点 %d 个 %s'
          % (len(gateG), [hex(x) for x in gateG]))

    # ---------- 应用补丁 ----------
    patches = []
    for a in gateB:
        patches.append((a, rd32(D, a), FALSE, '门B 0x%x 强制 false' % slot))
    if gateC:
        old = rd32(D, gateC[1])
        patches.append((gateC[1], old, TRUE, '门C 功能分级守卫 → 恒 true'))
    for a, w in gateD:
        patches.append((a, w, TRUE, '门D premium 内部 → true'))
    for a in gateE:
        patches.append((a, MOV_X2_X0, 0x910082C2, '门E Mse.Jex 写入 → true'))
    # 门 F **不再打补丁**：强制外层 b.eq 会让「闭包返回 false（未创建主题）」
    # 时仍然走「创建成功」的后处理分支 → 用未初始化的状态去建主题，
    # 表现为「点了没反应 / 打开已有主题编辑页 / 空白页」。
    # 正确做法是门 G：把闭包内部那道门 B 读取点强制 false，让闭包真的去创建。
    if gateF:
        print('[!] 门 F 发现 %d 处 async 闭包门（仅报告，不打补丁，改由门 G 处理）' % len(gateF))
    for a in gateG:
        patches.append((a, rd32(D, a), FALSE, '门G premium 谓词孪生体的门B读取 → false'))

    print('[*] 共 %d 处补丁' % len(patches))
    if args.dry_run:
        for a, o, n, why in patches:
            print('    %#x  %08X → %08X  %s' % (a, o, n, why))
    else:
        for a, o, n, why in patches:
            assert rd32(D, a) == o, '并发修改 @%#x' % a
            wr32(D, a, n)
        open(args.dst, 'wb').write(D)
        print('[+] 已写出 %s' % args.dst)

    if args.report:
        json.dump({
            'text': [TXT, SIZE],
            'gateA_premium_predicate': P,
            'gateB_slot': slot,
            'gateB_sites': gateB,
            'gateB_skipped': gateB_skip,
            'gateC_tier_guard': gateC[0] if gateC else None,
            'gateC_patch_site': gateC[1] if gateC else None,
            'gateD_inner_predicate': inner,
            'gateD_sites': [a for a, _ in gateD],
            'gateE_mse_jex_writers': gateE,
            'gateF_async_closure_gates': [[hex(a), hex(t)] for a, t in gateF],
            'gateG_premium_twin_gateB_reads': gateG,
            'patches': [{'addr': hex(a), 'old': '%08X' % o, 'new': '%08X' % n, 'why': why}
                        for a, o, n, why in patches],
        }, open(args.report, 'w'), ensure_ascii=False, indent=1)
        print('[+] 报告 %s' % args.report)


if __name__ == '__main__':
    main()
