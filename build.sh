#!/bin/bash
# 构建 Reeden Unlock (libxposed API 102) 模块 APK
set -e
cd "$(dirname "$0")"
SDK="${ANDROID_SDK_ROOT:-/root/android-sdk}"
BT=$SDK/build-tools/35.0.0
AJ=$SDK/platforms/android-35/android.jar
API="${LXP_API_JAR:-/tmp/lxp/classes.jar}"   # io.github.libxposed:api:102.0.0 的 classes.jar
OUT=build
rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/compiled" "$OUT/stage/META-INF/xposed"

echo "[1/6] javac"
javac -source 17 -target 17 -nowarn -Xlint:-options \
      -classpath "$AJ:$API" -d "$OUT/classes" \
      $(find src -name '*.java')

echo "[2/6] d8"
( cd "$OUT/classes" && jar cf ../classes.jar . )
"$BT/d8" --min-api 26 --lib "$AJ" --classpath "$API" \
         --output "$OUT/dex" "$OUT/classes.jar"

echo "[3/6] aapt2 compile + link"
"$BT/aapt2" compile -o "$OUT/compiled" \
      res/values/strings.xml res/mipmap-mdpi/ic_launcher.png 2>/dev/null
"$BT/aapt2" link -o "$OUT/base.apk" -I "$AJ" \
      --manifest src/AndroidManifest.xml \
      --min-sdk-version 26 --target-sdk-version 35 --auto-add-overlay \
      "$OUT"/compiled/*.flat 2>/dev/null

echo "[4/6] 注入 classes.dex + META-INF/xposed"
cp -r resources/META-INF/xposed/. "$OUT/stage/META-INF/xposed/"
cp "$OUT/dex/classes.dex" "$OUT/stage/classes.dex"
( cd "$OUT/stage" && zip -q -r ../base.apk classes.dex META-INF/xposed )

echo "[5/6] zipalign"
"$BT/zipalign" -f -p 4 "$OUT/base.apk" "$OUT/aligned.apk"

echo "[6/6] apksigner"
KS="${REEDEN_KEYSTORE:-$PWD/reeden.keystore}"
[ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass 123456 -keypass 123456 \
      -alias reeden -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=reeden-patch" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:123456 --key-pass pass:123456 \
      --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
      --out ReedenUnlock-1.6.apk "$OUT/aligned.apk"
"$BT/apksigner" verify --print-certs ReedenUnlock-1.6.apk | head -2

echo
echo "=== APK 内容 ==="
unzip -l ReedenUnlock-1.6.apk
echo "=== module.prop / java_init.list / scope.list ==="
unzip -p ReedenUnlock-1.6.apk META-INF/xposed/module.prop
unzip -p ReedenUnlock-1.6.apk META-INF/xposed/java_init.list
unzip -p ReedenUnlock-1.6.apk META-INF/xposed/scope.list
echo
echo "OK -> $(pwd)/ReedenUnlock-1.6.apk  ($(du -h ReedenUnlock-1.6.apk | cut -f1))"
