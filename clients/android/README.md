# clients/android

安卓客户端 P0 骨架（路线 A：手机做瘦客户端，连用户自有的 hub；见 Obsidian 安卓设计规划）。

## 结构

- `www/`：移动端 WebView UI（单列会话流、未读角标、确定性本地徽标、私信文本/邀请、分级提醒，统一暖纸配色）
- `plugins.json`：本地原生插件清单（构建时由 `app/build.gradle` 的 `copySecureDmPlugins` 恢复到 `capacitor.plugins.json`）
- `android/app/src/main/java/com/babelspan/securedm/`：
  - `MainActivity.java`：`addJavascriptInterface` 注入 `SecureDmBridge`，并处理 `securedm://hub?url=...&token=...` 深链配对
  - `SecureDmBridge.java`：Android Keystore AES-GCM 加密存储 hub 地址与令牌、系统通知（默认不显示正文）、App 锁定

## 设计约束

- 凭据只经原生桥存 Android Keystore 加密首选项，**不进 localStorage**；`allowBackup=false`
- 手机不跑 Python 服务、不持有 `libsimplex.so`；身份与聊天库留在用户自有 hub（Windows 或自托管 Linux）
- 首版 P0 只做私信文本/联系人/邀请/未读/提醒；群聊 E2E、文件、语音、x402、agent 协作按规划后续迭代

## 构建与真机验证

```bash
npm install
npx cap sync android
cd android && ./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

局域网开发需 hub 绑 `0.0.0.0` 且带 token；Android 侧 `androidScheme: http` 以允许访问局域网 HTTP hub。
