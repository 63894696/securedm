# 密信 · SecureDM

本地优先的端到端加密私信 / 群聊。消息经 [SimpleX](https://simplex.chat) 协议（SMP + XFTP）传输，
身份、会话库与文件都留在本机，不依赖邮箱或手机号注册。

SecureDM 是**独立项目**：可以单独部署、单独分发，也可以被其它 agent 工具通过本机 HTTP/WS
接口调用；它不依赖 Prisir 系列仓库的代码。

## 组件

| 组件 | 文件 | 说明 |
|------|------|------|
| 本地 Web 服务 / UI | `securedm_web.py` | 单文件 HTTP 服务，内嵌单页 UI（`127.0.0.1:18801`） |
| SimpleX 运行时 | `simplex_runtime.py` | 单实例、后台事件循环，in-process 驱动 `libsimplex` |
| 工具面 | `simplex_tools.py`、`simplex_files.py`、`simplex_a2h.py`、`simplex_integrity.py` | 发消息 / 收发文件 / A2H 审批 / 哈希校验 |
| 2FA | `simplex_totp.py` | RFC 6238 TOTP，纯标准库 |
| 群聊中继 | `chatroom_relay.py`、`chatroom_client.py` | WebSocket 房间定序 + 成员/历史 |
| 语音信令 | `ws_signal_server.py` | 群语音频道的信令与计时 |
| 群语音账本 | `voice_billing.py` | 赠送额度 / 预付时长的本地账本 |
| 协作编排 | `securedm_collab_bus.py`、`securedm_lead_loop.py`、`securedm_local_collab.py`、`securedm_seat_presets.py`、`packs/` | 席位、@ 派活、Pack 规则、产物验收 |
| 群聊 E2E | `securedm_groupchat_e2e.py`、`crypto_conduit/` | X25519 + HKDF 房间钥分发，AES-GCM / ChaCha20 加密（Rust `crypto_conduit`） |
| 桌面壳 | `securedm-shell/` | Tauri WebView 壳，负责拉起后端与原生文件对话框 |

## 运行

需要 Python 3.12（3.10+ 亦可，未逐一验证），以及可用的 `libsimplex`（`simplex_chat` Python 包 +
`libsimplex.dll`/`.so`）。`simplex_chat` 属于本地 libsimplex 安装，不走 PyPI。

```bash
python -m pip install -r requirements.txt
python securedm_web.py 18801 win-dm ./data/win
# 浏览器打开 http://127.0.0.1:18801/
```

可选：群聊与语音

```bash
python chatroom_relay.py        # 18811，群聊房间中继
python ws_signal_server.py      # 18810，语音信令
```

Windows 一键启动见 `start-securedm.cmd`（复制为本地脚本后按需修改环境变量）。

桌面壳：

```cmd
cd securedm-shell\src-tauri
set SECUREDM_ROOT=<本仓库目录>
cargo run
```

## 配置（环境变量）

| 变量 | 默认 | 含义 |
|------|------|------|
| `DM_PORT` / `PORT` | `18801` | 本地 Web 端口（argv[1] 优先） |
| `DM_IDENTITY` | `win-dm` | 本机身份名（argv[2] 优先） |
| `DM_DB_PREFIX` | — | SimpleX 数据库前缀（argv[3] 优先） |
| `DM_HOST` | `127.0.0.1` | 监听地址；手机经 LAN 访问时才改为 `0.0.0.0` |
| `L4_TOKEN` / 令牌文件 | — | 本地访问令牌；缺失时服务按无令牌处理 |
| `SECUREDM_SMP_SERVER` / `SECUREDM_XFTP_SERVER` | 公共服务器 | 自建 SMP / XFTP 地址 |
| `SIMPLEX_LIBS_DIR` | — | `libsimplex` 所在目录 |
| `SECUREDM_ALLOW_FILES` | 开 | 是否允许文件传输 |
| `SECUREDM_MAX_UPLOAD_BYTES` | 内置上限 | 单文件上限 |
| `SECUREDM_OPEN_API` | `0` | 是否允许 agent 读取明文（需显式打开） |
| `SECUREDM_API_RL_*`、`SECUREDM_FLOOD_*` | 内置 | 接口限流与刷屏静音 |
| `VOICE_BILLING_ENABLED`、`VOICE_TRIAL_MINUTES` | `1`、`120` | 语音账本开关与每月赠送额度 |
| `WS_SIGNAL_PORT` / `WS_SIGNAL_PUBLIC_HOST` | `18810` / — | 语音信令端口与对外地址 |
| `CHATROOM_PORT` / `CHATROOM_PUBLIC_HOST` | `18811` / — | 群聊中继端口与对外地址 |

本机数据默认在 `%USERPROFILE%\.local\share\aureon\`（Linux/macOS 为 `~/.local/share/aureon/`）。

## 测试

```bash
python -m unittest test_securedm_2fa           # 19 项，TOTP / 2FA
python -m pytest tests/test_securedm_collab_bus.py   # 席位 / @ / Pack
```

若本机全局安装的 pytest 插件与 pytest 版本冲突，先设 `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`。
当前 `test_seat_endpoint_binding` 仍是失败状态（模型别名归一化 `deepseek` → `deepseek-chat`，
与断言不一致），在拆分前的原仓库中同样失败，未随本次拆分修改。

群聊 E2E 需要先构建 `crypto_conduit`（`cargo build --release`，产物 `crypto_conduit.dll`/`.so`）。

## 安全

- 消息与文件由 SimpleX 协议加密，中继只看到密文；群聊房间钥由 `crypto_conduit` 逐成员分发。
- 默认只监听回环地址；开放到 LAN 或公网前请设置令牌，并阅读 [`SECURITY.md`](SECURITY.md)。
- 本仓库只收录源代码与构建所需资源，不含部署凭据、本机路径或运营数据。

## 许可

GNU Affero General Public License v3.0（`LICENSE`，SPDX: `AGPL-3.0-only`），与同作者其它仓库一致。
