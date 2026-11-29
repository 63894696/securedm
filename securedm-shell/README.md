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

产物需要本机 Python 与 libsimplex；也可把后端放进安装目录旁的 `backend/` 做便携分发。
