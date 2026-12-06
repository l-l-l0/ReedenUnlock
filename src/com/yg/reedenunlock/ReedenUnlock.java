package com.yg.reedenunlock;

import android.util.Log;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedModule;

import java.lang.reflect.Method;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Reeden 2.0.0 会员判定解锁（LSPosed / libxposed API 102）。
 *
 * 目标：app.reeden 2.0.0（versionCode 808），libapp.so 65340304 字节。
 * 做法：在 libapp.so 载入完成后把 129 处判定补丁写进 .text（详见 Patcher / Patches）。
 *
 * ───────────────────────── 1.1 修了什么 ─────────────────────────
 * 1.0 用 intercept() 拦 System.loadLibrary(String)，结果 ColorOS 上必闪退：
 *
 *   java.lang.UnsatisfiedLinkError: dlopen failed: library
 *     "/system_ext/lib64/liboplushwui_jni.so" needed or dlopened by
 *     "/apex/com.android.art/lib64/libnativeloader.so" is not accessible
 *     for the namespace "clns-10"
 *     at java.lang.System.loadLibrary(System.java:1765)
 *     at android.graphics.OplusBaseRenderNode.<clinit>(OplusBaseRenderNode.java:25)
 *     at android.graphics.RenderNode.<init>(RenderNode.java:230)
 *     at android.view.View.<init>(View.java:6126)
 *     at app.reeden.MainActivity.onCreate(SourceFile:160)
 *
 * 原因：System.loadLibrary 是 @CallerSensitive ——
 *     public static void loadLibrary(String libname) {
 *         Runtime.getRuntime().loadLibrary0(Reflection.getCallerClass(), libname);
 *     }
 * 用 intercept() 包一层后，原方法跑在拦截器的 Java 栈帧里，
 * Reflection.getCallerClass() 拿到的是拦截器类而不是 OplusBaseRenderNode，
 * 于是 loadLibrary0 用拦截器类的 ClassLoader 去解析 namespace（clns-10，
 * LSPosed/模块 ClassLoader 的 namespace，不含 /system_ext/lib64），
 * ColorOS 的 UI 扩展库加载失败 → 整个 Activity 起来就崩。
 *
 * 1.1 不再碰任何 @CallerSensitive 方法，改拦：
 *   1) java.lang.Runtime.loadLibrary0(Class fromClass, String libname)
 *      —— fromClass 是显式参数，不依赖 getCallerClass()，namespace 解析不受影响；
 *   2) 兜底 android.app.Instrumentation.callActivityOnCreate(Activity, Bundle)
 *      —— 到这里 libapp.so 一定已映射，且不是 caller-sensitive。
 *
 * ───────────────────────── 补丁集（= tools/libapp_v6.so） ─────────────────────────
 *   0x12977b8            功能分级守卫 0x1297714 恒返回 true（128 个调用点）
 *   119 处 ldr x0,[x0,#0x5580] → add x0,x22,#0x30  许可证状态机门强制走放行分支
 *   另有 v4 遗留的 Mse.Jex / premium 谓词 / Wbe.WLw 判定
 */
public class ReedenUnlock extends XposedModule {

    private static final String TAG = "ReedenUnlock";
    private static final String PKG = "app.reeden";
    private static final String LIB = "app";

    private final AtomicBoolean patched = new AtomicBoolean(false);

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        super.onModuleLoaded(param);
        i("module loaded in process=" + param.getProcessName()
                + " systemServer=" + param.isSystemServer()
                + " api=" + getApiVersion()
                + " fw=" + getFrameworkName() + " " + getFrameworkVersion());
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        super.onPackageReady(param);
        if (!PKG.equals(param.getPackageName())) return;

        i("onPackageReady " + PKG);

        // 兜底：万一 libapp.so 在挂钩之前就已经载入
        tryPatch("onPackageReady");

        // 两个挂钩点**都装**：谁先到谁生效，tryPatch 内部有 CAS 只跑一次。
        //   1) Runtime.loadLibrary0(Class,String) —— 最早、精确，但个别 ROM 上可能不触发
        //   2) Instrumentation.callActivityOnCreate —— 一定触发，代价是晚一点（onCreate 之后）
        boolean a = hookLoadLibrary0();
        boolean b = hookCallActivityOnCreate();
        if (!a && !b) w("no usable hook point installed", null);
    }

    // ------------------------------------------------------------------ 挂钩点 1

    /**
     * 拦 Runtime.loadLibrary0(Class, String)。
     * fromClass 是显式参数，所以即使原方法跑在拦截器栈帧里，
     * namespace 解析仍然用真正的调用方 —— 不会重演 1.0 的 clns-10 事故。
     */
    private boolean hookLoadLibrary0() {
        try {
            Class<?> runtime = Class.forName("java.lang.Runtime");
            Method m = null;
            String sig = null;

            // 先试 (Class, String)——Android 14+ 的 System.loadLibrary 走这个重载。
            // 候选必须**逐个**解析：不能塞进一个数组里一次构造完，
            // 否则某个候选类不存在（Android 17 上就没有 java.lang.reflect.Reflection）
            // 会让整个数组构造抛异常，连第一个候选都试不到。
            try {
                m = runtime.getDeclaredMethod("loadLibrary0", Class.class, String.class);
                sig = "loadLibrary0(Class,String)";
            } catch (NoSuchMethodException ignored) {
            }
            if (m == null) {
                try {
                    Class<?> refl = Class.forName("java.lang.reflect.Reflection");
                    m = runtime.getDeclaredMethod("loadLibrary0", refl, String.class);
                    sig = "loadLibrary0(Reflection,String)";
                } catch (Throwable ignored) {
                }
            }
            if (m == null) {
                // 再兜一层：按名字扫所有 loadLibrary0 重载
                for (Method c : runtime.getDeclaredMethods()) {
                    if (!"loadLibrary0".equals(c.getName())) continue;
                    Class<?>[] ps = c.getParameterTypes();
                    if (ps.length == 2 && ps[1] == String.class) {
                        m = c;
                        sig = "loadLibrary0(" + ps[0].getName() + ",String)";
                        break;
                    }
                }
            }
            if (m == null) {
                i("Runtime.loadLibrary0 not found, skip");
                return false;
            }
            final String hookSig = sig;      // lambda 里要 effectively final
            hook(m)
                    .setId("reeden-unlock-loadLibrary0")
                    .setPriority(XposedInterface.PRIORITY_DEFAULT)
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept(chain -> {
                        Object result = chain.proceed();
                        Object arg1 = chain.getArg(1);
                        if (arg1 instanceof String && LIB.equals(arg1)) {
                            tryPatch("Runtime." + hookSig + " \"" + LIB + "\"");
                        }
                        return result;
                    });
            i("hooked Runtime." + sig);
            return true;
        } catch (Throwable t) {
            w("failed to hook Runtime.loadLibrary0", t);
            return false;
        }
    }

    // ------------------------------------------------------------------ 挂钩点 2

    /**
     * 兜底：拦 Instrumentation.callActivityOnCreate。
     * FlutterActivity.onCreate 里才会 loadLibrary("app")，所以这里用 after 语义，
     * 等 onCreate 跑完（libapp.so 已映射）再打补丁。
     * 会员判定只在用户点功能时才执行，此时补丁早已就位。
     */
    private boolean hookCallActivityOnCreate() {
        try {
            Class<?> inst = Class.forName("android.app.Instrumentation");
            Class<?> act = Class.forName("android.app.Activity");
            Method m = inst.getDeclaredMethod("callActivityOnCreate", act, android.os.Bundle.class);
            hook(m)
                    .setId("reeden-unlock-callActivityOnCreate")
                    .setPriority(XposedInterface.PRIORITY_DEFAULT)
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept(chain -> {
                        Object result = chain.proceed();
                        tryPatch("Instrumentation.callActivityOnCreate");
                        return result;
                    });
            i("hooked Instrumentation.callActivityOnCreate (fallback)");
            return true;
        } catch (Throwable t) {
            w("failed to hook Instrumentation.callActivityOnCreate", t);
            return false;
        }
    }

    // ------------------------------------------------------------------ 打补丁

    private void tryPatch(String where) {
        if (!patched.compareAndSet(false, true)) return;
        i("tryPatch from " + where);
        boolean ok = Patcher.apply(new Patcher.Logger() {
            @Override public void w(String msg, Throwable t) { ReedenUnlock.this.w(msg, t); }
            @Override public void i(String msg) { ReedenUnlock.this.i(msg); }
        });
        if (!ok) {
            // 允许后续挂钩点再试一次
            patched.set(false);
            i("patch not applied (will retry on next hook point)");
        }
    }

    private void i(String msg) {
        Log.i(TAG, msg);
        try {
            log(Log.INFO, TAG, msg);
        } catch (Throwable ignored) {
        }
    }

    private void w(String msg, Throwable t) {
        Log.w(TAG, msg, t);
        try {
            log(Log.WARN, TAG, msg, t);
        } catch (Throwable ignored) {
        }
    }
}
