package com.yg.reedenunlock;

import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/**
 * libapp.so 载入后，把 129 处会员判定补丁写进已映射的 .text。
 *
 * .text 是 R-E 的 MAP_PRIVATE 文件映射，整段没有任何动态重定位（readelf -r 为空），
 * 所以内存内容 == 磁盘内容。三条写入路径按顺序尝试：
 *
 *   A. 原址 MAP_FIXED 重映射成文件支持的 RWX（原子替换，无空窗）
 *      权限依据 plat_sepolicy.cil:
 *        (allow appdomain apk_data_file (file (ioctl read getattr lock map execute open execute_no_trans)))
 *      MAP_PRIVATE + PROT_WRITE 只需要 file:map，不需要 file:write。
 *   B. 原址 MAP_FIXED 匿名 RWX，再把磁盘上的 .text 拷回来
 *      权限依据: (allow appdomain self (process (execmem)))
 *   C. 不动映射，直接写 /proc/self/mem（内核 access_process_vm + FOLL_FORCE，绕过页保护）
 *
 * 写单个 int 时优先 sun.misc.Unsafe，失败则退回 /proc/self/mem。
 */
final class Patcher {

    private static final String TAG = "ReedenUnlock";

    interface Logger {
        void w(String msg, Throwable t);
        void i(String msg);
    }

    private Patcher() {}

    private static Object UNSAFE;
    private static Method M_PUT_INT, M_GET_INT, M_COPY;
    private static long BYTE_BASE;
    private static RandomAccessFile MEM;

    static synchronized boolean apply(Logger log) {
        try {
            return doApply(log);
        } catch (Throwable t) {
            log.w("apply crashed", t);
            return false;
        }
    }

    private static boolean doApply(Logger log) throws Exception {
        Mapping text = findTextMapping();
        if (text == null) {
            log.i("libapp.so .text mapping not found, skip");
            return false;
        }
        long addr = text.start;
        long len = text.end - text.start;
        log.i("libapp.so text @0x" + Long.toHexString(addr) + " len=0x" + Long.toHexString(len));

        File so = new File(text.path);
        if (!so.canRead()) {
            log.i("libapp.so not readable, skip");
            return false;
        }

        // 按「文件长度 + 补丁点原始字节」挑出匹配的版本 Profile
        Patches.Profile prof = null;
        for (Patches.Profile p : Patches.ALL) {
            if (so.length() != p.libSize) continue;
            if (p.textVaddr != findTextFileOffset(text)) continue;
            if (!verifyAgainstDisk(log, so, p)) continue;
            prof = p;
            break;
        }
        if (prof == null) {
            log.i("no matching patch profile (libapp.so " + so.length()
                    + " bytes) - unsupported version, skip");
            return false;
        }
        log.i("profile " + prof.name + ": all " + prof.count()
                + " patch sites verified against on-disk bytes");
        int n = prof.count();

        initUnsafe(log);
        openMem(log);

        // ---- 拿一个可写的 .text ----
        String how = remapFileBacked(log, so, addr, len, text.fileOffset);
        if (how == null) how = remapAnonymous(log, so, addr, len, text.fileOffset);
        if (how == null) {
            log.i("no remap possible, will write through /proc/self/mem");
            how = "proc-mem";
        }
        log.i("write path = " + how);

        // ---- 写补丁 ----
        int done = 0;
        for (int i = 0; i < n; i++) {
            long off = prof.table[i * 3];
            int val = (int) prof.table[i * 3 + 2];
            writeInt(addr + (off - prof.textVaddr), val);
            done++;
        }

        // ---- 回读校验 ----
        int bad = 0;
        for (int i = 0; i < n; i++) {
            long off = prof.table[i * 3];
            int want = (int) prof.table[i * 3 + 2];
            if (readInt(addr + (off - prof.textVaddr)) != want) bad++;
        }
        if (bad != 0) {
            log.i("readback mismatch on " + bad + "/" + n + " sites - FAILED");
            return false;
        }
        log.i("patched " + done + " sites in libapp.so (" + how + "), readback OK");
        return true;
    }

    // ------------------------------------------------------------------ 映射

    private static String remapFileBacked(Logger log, File so, long addr, long len,
                                         long textFileOffset) {
        try (FileInputStream fis = new FileInputStream(so)) {
            FileDescriptor fd = fis.getFD();
            Os.mmap(addr, len,
                    OsConstants.PROT_READ | OsConstants.PROT_WRITE | OsConstants.PROT_EXEC,
                    OsConstants.MAP_PRIVATE | OsConstants.MAP_FIXED,
                    fd, textFileOffset);
            return "file-mmap-fixed-rwx";
        } catch (Throwable t) {
            log.w("file-backed MAP_FIXED RWX failed", t);
            return null;
        }
    }

    private static String remapAnonymous(Logger log, File so, long addr, long len,
                                         long textFileOffset) {
        try {
            Os.mmap(addr, len,
                    OsConstants.PROT_READ | OsConstants.PROT_WRITE | OsConstants.PROT_EXEC,
                    OsConstants.MAP_PRIVATE | OsConstants.MAP_FIXED | OsConstants.MAP_ANONYMOUS,
                    null, 0);
        } catch (Throwable t) {
            log.w("anonymous MAP_FIXED RWX failed", t);
            return null;
        }
        try {
            copyText(log, so, addr, len, textFileOffset);
            return "anon-mmap-fixed-rwx+copy";
        } catch (Throwable t) {
            log.w("copy .text back failed", t);
            return null;
        }
    }

    private static void copyText(Logger log, File so, long addr, long len,
                                long textFileOffset) throws Exception {
        final int CHUNK = 1 << 20;
        byte[] buf = new byte[CHUNK];
        long done = 0;
        try (RandomAccessFile raf = new RandomAccessFile(so, "r")) {
            raf.seek(textFileOffset);
            while (done < len) {
                int want = (int) Math.min(CHUNK, len - done);
                int got = 0;
                while (got < want) {
                    int r = raf.read(buf, got, want - got);
                    if (r < 0) break;
                    got += r;
                }
                if (got <= 0) break;
                writeBytes(addr + done, buf, got);
                done += got;
            }
        }
        log.i("copied 0x" + Long.toHexString(done) + " bytes of .text back");
    }

    // ------------------------------------------------------------------ 读写

    private static void initUnsafe(Logger log) {
        if (UNSAFE != null) return;
        try {
            Class<?> c = Class.forName("sun.misc.Unsafe");
            Field f = c.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            UNSAFE = f.get(null);
            M_PUT_INT = c.getMethod("putInt", long.class, int.class);
            M_GET_INT = c.getMethod("getInt", long.class);
            try {
                M_COPY = c.getMethod("copyMemory",
                        Object.class, long.class, Object.class, long.class, long.class);
                Field bo = c.getDeclaredField("ARRAY_BYTE_BASE_OFFSET");
                bo.setAccessible(true);
                BYTE_BASE = ((Number) bo.get(UNSAFE)).longValue();
            } catch (Throwable ignored) {
                M_COPY = null;
            }
            log.i("sun.misc.Unsafe ready (copyMemory=" + (M_COPY != null) + ")");
        } catch (Throwable t) {
            UNSAFE = null;
            log.w("sun.misc.Unsafe unavailable, falling back to /proc/self/mem", t);
        }
    }

    private static void openMem(Logger log) {
        if (MEM != null) return;
        try {
            MEM = new RandomAccessFile("/proc/self/mem", "rw");
            log.i("/proc/self/mem opened rw");
        } catch (Throwable t) {
            MEM = null;
            log.w("cannot open /proc/self/mem rw", t);
        }
    }

    private static void writeInt(long addr, int val) throws Exception {
        if (M_PUT_INT != null) {
            try {
                M_PUT_INT.invoke(UNSAFE, addr, val);
                return;
            } catch (Throwable ignored) {
            }
        }
        if (MEM == null) throw new IllegalStateException("no write channel at 0x" + Long.toHexString(addr));
        MEM.seek(addr);
        MEM.write(new byte[]{(byte) val, (byte) (val >> 8), (byte) (val >> 16), (byte) (val >> 24)});
    }

    private static int readInt(long addr) throws Exception {
        if (M_GET_INT != null) {
            try {
                return (int) M_GET_INT.invoke(UNSAFE, addr);
            } catch (Throwable ignored) {
            }
        }
        if (MEM == null) throw new IllegalStateException("no read channel");
        byte[] b = new byte[4];
        MEM.seek(addr);
        MEM.readFully(b);
        return (b[0] & 0xff) | ((b[1] & 0xff) << 8) | ((b[2] & 0xff) << 16) | ((b[3] & 0xff) << 24);
    }

    private static void writeBytes(long addr, byte[] buf, int len) throws Exception {
        if (M_COPY != null) {
            try {
                M_COPY.invoke(UNSAFE, buf, BYTE_BASE, null, addr, (long) len);
                return;
            } catch (Throwable ignored) {
            }
        }
        if (MEM != null) {
            MEM.seek(addr);
            MEM.write(buf, 0, len);
            return;
        }
        throw new IllegalStateException("no bulk write channel");
    }

    // ------------------------------------------------------------------ 校验 / 定位

    private static boolean verifyAgainstDisk(Logger log, File so, Patches.Profile prof)
            throws Exception {
        byte[] buf = new byte[4];
        int n = prof.count();
        try (RandomAccessFile raf = new RandomAccessFile(so, "r")) {
            for (int i = 0; i < n; i++) {
                long off = prof.table[i * 3];
                long want = prof.table[i * 3 + 1];
                raf.seek(off);
                raf.readFully(buf);
                long got = (buf[0] & 0xffL) | ((buf[1] & 0xffL) << 8)
                        | ((buf[2] & 0xffL) << 16) | ((buf[3] & 0xffL) << 24);
                if (got != want) {
                    log.i("profile " + prof.name + " mismatch at patch #" + i
                            + " @0x" + Long.toHexString(off)
                            + " want 0x" + Long.toHexString(want)
                            + " got 0x" + Long.toHexString(got));
                    return false;
                }
            }
        }
        return true;
    }

    private static final class Mapping {
        long start, end;
        long fileOffset;
        String path;
    }

    private static long findTextFileOffset(Mapping m) {
        return m.fileOffset;
    }

    /** 找 file offset 等于某个 profile 的 textVaddr 的那条 libapp.so 映射，就是 .text。 */
    private static Mapping findTextMapping() throws Exception {
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream("/proc/self/maps")))) {
            String line;
            while ((line = r.readLine()) != null) {
                String[] p = line.split("\\s+");
                if (p.length < 6) continue;
                String path = p[p.length - 1];
                if (!path.endsWith("/libapp.so")) continue;
                long off;
                try {
                    off = Long.parseLong(p[2], 16);
                } catch (NumberFormatException e) {
                    continue;
                }
                boolean match = false;
                for (Patches.Profile pr : Patches.ALL) {
                    if (pr.textVaddr == off) { match = true; break; }
                }
                if (!match) continue;
                int dash = p[0].indexOf('-');
                Mapping m = new Mapping();
                m.start = Long.parseLong(p[0].substring(0, dash), 16);
                m.end = Long.parseLong(p[0].substring(dash + 1), 16);
                m.path = path;
                m.fileOffset = off;
                return m;
            }
        }
        return null;
    }
}
