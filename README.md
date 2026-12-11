# Reeden Unlock

一个 **LSPosed 模块**，解锁 Reeden 阅读器（`app.reeden`）的全部会员功能。

- 只在内存里生效，**不改动 App 的任何磁盘文件**
- App 更新 / 重装后自动回到原版，不会写坏
- 未收录的版本会**逐点核对后尽力匹配**，匹配不上自动跳过，不会误改

---

## 已解锁的功能

| 功能 | 备注 |
|---|---|
| 会员权益判定（去除全部付费墙） | 全局生效 |
| AI / API 翻译 | 需在设置里填自己的 API Key |
| AI 生成封面 | |
| 阅读日历时间线 | |
| 更换 App 图标 | |
| 字体导入 | 可导入多个自定义字体 |
| 阅读页划词编辑 | 编辑 / 删除 / 插入 / 设为 / 角色 / 配置 → 保存 |
| 新建阅读主题 | 我的 → 阅读主题 →「+」→ 新建主题；阅读器 → 设置 → 阅读主题 →「+」也能建 |

> Reeden 2.1.1 起大部分会员功能需要**先登录账号**才能看到效果。

---

## 支持的版本

| Reeden | versionCode | 补丁数 | 状态 |
|---|---|---|---|
| 2.1.1 | **818** | 135 | ✅ 已验证 |
| 2.1.1 | 817 | 134 | ✅ 已验证 |
| 2.1.1 | 816 | 132 | ✅ 已验证 |
| 2.1.1 | 815 | 131 | ✅ 已验证 |
| 2.1.1 | 814 | 129 | ✅ 已适配 |
| 2.0.0 | 808 | 129 | ✅ 已适配 |

### 未收录的版本会「尽力匹配」

从 1.7 起模块**不再要求版本严格相等**：

- 不再校验 `libapp.so` 的文件长度和 text 段基址
- 逐个补丁点核对磁盘上的原始 4 字节，**命中多少写多少**，对不上的点直接跳过
- 命中的点少于一半（或少于 8 个）时**整体放弃**，App 保持原样
- 另外会额外尝试「整段平移」的偏移（text 段基址变了但段内代码没变的情况）

所以遇到没收录的小版本，模块会自己试一把。日志里能看到：

```
profile V818 (delta +0x0): 135/135 patch sites verified against on-disk bytes
patched 132 sites in libapp.so (file-mmap-fixed-rwx), readback OK
```

`135/135` 是完全匹配；如果是 `97/135` 就说明只生效了一部分。
出现 `best candidate ... only matched 0/135 sites (need 68) - skip` 就是彻底没戏，
去 [Issues](../../issues) 提一下版本号，我会补一个 Profile。

查看 Reeden 版本：设置 → 关于，或 `dumpsys package app.reeden | grep versionCode`。

---

## 安装

**前置条件**：已刷入 LSPosed（Zygisk 版），Android 8.0 及以上。

1. 下载并安装 [`ReedenUnlock-1.9.apk`](https://github.com/l-l-l0/ReedenUnlock/releases/latest)
2. 打开 **LSPosed 管理器 → 模块**，勾选 **Reeden Unlock**
   （作用域已固定为 `app.reeden`，不用手动选）
3. **强杀 Reeden** 再重新打开（必须，不能只从后台划掉）
4. 确认生效：

```bash
adb logcat -s ReedenUnlock
```

最后一行应该出现：

```
patched 135 sites in libapp.so (file-mmap-fixed-rwx), readback OK
```

（`135` 是 2.1.1/818 的补丁数，817 是 `134`，816 是 `132`，815 是 `131`，814 / 2.0.0 是 `129`。）

---

## 常见问题

**Q：勾选了模块但没效果？**
A：确认 Reeden 被**彻底强杀**过（设置 → 应用 → 强制停止），只从后台划掉不生效。

**Q：日志里没有任何 `ReedenUnlock` 输出？**
A：说明 LSPosed 没把模块注入进 `app.reeden`。检查模块是否勾选、LSPosed 是否为 Zygisk 版。

**Q：Reeden 更新后失效了？**
A：先看日志。1.7 起模块会自己尝试匹配新版本；如果日志里是
`best candidate ... - skip`，说明新版本整体重新布局了，需要重新生成补丁表（见下）。

**Q：会不会把 App 弄坏 / 被封号？**
A：模块只改内存里的判定，不改磁盘文件、不改账号数据；重装 App 即完全恢复原版。

**Q：不想用 root / LSPosed？**
A：也可以走「替换 `libapp.so`」路线 —— 用 `tools/reeden_autopatch.py` 生成补丁后的 so，
再重打包 APK 安装。这个包体积较大且包含原 App 代码，本仓库不提供。

---

## 适配新版本

仓库自带自动脚本，不需要手工逆向：

```bash
# 1. 从新版本 APK 里取出 lib/arm64-v8a/libapp.so
# 2. 自动定位并生成补丁后的 so + 补丁表
python3 tools/reeden_autopatch.py <orig_libapp.so> <out_libapp.so> --report gates.json

# 3. 生成 Profile 代码，贴进 src/com/yg/reedenunlock/Patches.java
#    （新的 Profile 放到 ALL 数组最前面）
python3 gen_patches.py <orig_libapp.so> <out_libapp.so> <PROFILE_NAME>

# 4. 重新构建
./build.sh
```

脚本会按结构特征自动定位全部会员门，不写死地址，换版本一般不用改脚本。

---

## 自行构建

```bash
./build.sh
```

需要 Android SDK（build-tools 35、platforms/android-35）和
`io.github.libxposed:api:102.0.0` 的 `classes.jar`（放到 `/tmp/lxp/classes.jar`）。
产物是 `ReedenUnlock-1.9.apk`。

---

## 目录结构

```
src/                      模块源码（libxposed API 102）
  AndroidManifest.xml
  com/yg/reedenunlock/
    ReedenUnlock.java     入口：挂钩 libapp.so 载入 + Activity 创建
    Patcher.java          内存补丁写入（三种写入路径 + 回读校验）
    Patches.java          各版本的补丁表（自动生成，勿手改）
res/  resources/          资源与 LSPosed 元数据
build.sh                  一键构建 + 签名
gen_patches.py            由「原始 so / 补丁后 so」生成 Patches.java 里的 Profile
tools/reeden_autopatch.py 自动定位会员门并打补丁（换新版本用）
```

---

## 说明

仅供个人学习与研究使用。Reeden 是其权利人的产品，本仓库与 Reeden 官方无关。
