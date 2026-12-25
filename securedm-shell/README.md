# SecureDM Shell（Tauri 桌面壳）

独立桌面端：WebView 加载本机 `securedm_web`，并在需要时自动拉起
`ws_signal_server.py` + `securedm_web.py`。可单独分发，不依赖其它浏览器外壳。

**定位**：身份与聊天库默认在本机 `%USERPROFILE%\.local\share\aureon\`，
不是网站账号。

## 启动（开发）

先按仓库根目录 README 配好 Python / libsimplex，然后：

```bat
cd securedm-shell\src-tauri
set SECUREDM_ROOT=<本仓库目录>
cargo run
```

`SECUREDM_ROOT` 指向包含 `securedm_web.py` 的目录；也可省去，壳会从可执行文件
所在位置向上查找，或从 `backend/` 子目录加载便携布局。

## 环境变量

| 变量 | 含义 |
|---|---|
| `SECUREDM_ROOT` | 含 `securedm_web.py` 的目录 |
| `SECUREDM_BASE` | UI 地址，默认 `http://127.0.0.1:18801` |
| `SECUREDM_TOKEN` / `SECUREDM_TOKEN_FILE` | 本地访问令牌 |
| `SECUREDM_PYTHON` | Python 可执行文件 |
| `SECUREDM_KILL_BACKEND=1` | 壳退出时结束由壳拉起的后端 |
| `DM_*` / `WS_*` / `SIMPLEX_LIBS_DIR` | 与 `start-securedm.cmd` 相同 |

## 能力

- 打开本机密信页
- `pick_file` / `pick_folder` 原生对话框（发文件绝对路径）
- 检测 `:18801`，未就绪则自动启动后端
- 托盘未读角标

## 打包

```bat
cd securedm-shell\src-tauri
cargo tauri build
```

Linux deb / AppImage 自带后端运行时，构建前先准备资源（Python 独立运行时、
`vendor/` 依赖、`libsimplex.so` 与后端脚本）：

```bash
./securedm-shell/stage-linux-backend.sh
cd securedm-shell/src-tauri
LINUXDEPLOY_EXCLUDED_LIBRARIES='libHS*;libsimplex.so' \
  npx --yes @tauri-apps/cli@2 build --bundles deb,appimage
```

`LINUXDEPLOY_EXCLUDED_LIBRARIES` 让 AppImage 的 linuxdeploy 跳过后端已自带的
Haskell / libsimplex 动态库，避免其按构建机 RUNPATH 解析依赖失败或重复部署。
若 `/tmp` 空间较小，可加 `TMPDIR=/var/tmp`。

可用环境变量指定来源：`SIMPLEX_LIBS_DIR`、`SECUREDM_VENV_SITE`、
`SECUREDM_PYTHON_TARBALL`（默认缓存一套 python-build-standalone CPython 3.13）。
产物安装到 `/usr/lib/securedm/backend`，启动时自动探测；依赖缺失时会弹出说明框。
