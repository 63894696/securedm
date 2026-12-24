# 密信 · SecureDM

本地优先的加密通信工具。**私信**经 [SimpleX](https://simplex.chat) 协议（SMP + XFTP）做端到端加密传输；
**群聊**在 Web/客户端内做端到端加密（suite=2：AES-256-GCM 房间钥 + X25519 逐人分发，见下方「安全」一节；
含 agent/席位短连接；中继只见密文与元数据）。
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
| 发码站（测试网充值） | `voice_code_portal.py`、`voice_x402.py` | 新订单仅 Base Sepolia x402 exact 结算后幂等发码；旧微信/支付宝下单入口已关闭 |
| 加联系人 / 身份轮换 | `simplex_auto_accept.py`、`simplex_rotation.py` | 邀请链接经审批闸后自动接受；换假名 / 重建连接切断可链接性 |
| 协作编排 | `securedm_collab_bus.py`、`securedm_lead_loop.py`、`securedm_local_collab.py`、`securedm_seat_presets.py`、`packs/` | 席位、@ 派活、Pack 规则、产物验收 |
| 群聊 E2E | `securedm_groupchat_e2e.py`（协议参考）、`securedm_web.py`（Web 端内嵌实现） | suite=2：X25519 + HKDF 房间钥分发，AES-256-GCM 加密（浏览器 WebCrypto + 纯 JS X25519，与 Python 逐字节互通）。Web/客户端与 agent/席位短连接均已接入 |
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
| `DM_HOST` | `127.0.0.1` | 监听地址。非回环监听必须置于 HTTPS 反代后：浏览器只在 HTTPS/localhost 视为安全上下文，HTTP 页面 fail-closed 停止加载（不支持局域网 HTTP） |
| `L4_TOKEN` / 令牌文件 | — | 本地访问令牌；缺失时服务按无令牌处理 |
| `SECUREDM_SMP_SERVER` / `SECUREDM_XFTP_SERVER` | 公共服务器 | 自建 SMP / XFTP 地址 |
| `SIMPLEX_LIBS_DIR` | — | `libsimplex` 所在目录 |
| `SECUREDM_ALLOW_FILES` | 开 | 是否允许文件传输 |
| `SECUREDM_MAX_UPLOAD_BYTES` | 内置上限 | 单文件上限 |
| `SECUREDM_OPEN_API` | `0` | 是否允许 agent 读取明文（需显式打开） |
| `SECUREDM_API_RL_*`、`SECUREDM_FLOOD_*` | 内置 | 接口限流与刷屏静音 |
| `VOICE_BILLING_ENABLED`、`VOICE_TRIAL_MINUTES` | `1`、`120` | 语音账本开关与每月赠送额度 |
| `VOICE_X402_ENABLED` | `0` | 显式启用 Base Sepolia 测试网付款；代码不支持主网 |
| `VOICE_X402_PAY_TO` | — | Base Sepolia 收款 EVM 地址；仅使用测试 USDC |
| `VOICE_X402_FACILITATOR_URL` | `https://x402.org/facilitator` | 测试网 facilitator；生产环境不得沿用 |
| `VOICE_X402_PUBLIC_ORIGIN` | `https://www.babelspan.com` | 充值页的公开 origin；与实际支付 API 地址保持一致 |
| `VOICE_X402_PAYER_ORDER_MAX` | `5` | 同一 payer 的 24 小时 x402 订单上限 |
| `VOICE_X402_MCP_INTERNAL_TOKEN` | — | MCP 与门户共享的随机内部 API 令牌；必须仅由 loopback 调用，勿提交到仓库 |
| `VOICE_X402_MCP_HOST` / `VOICE_X402_MCP_PORT` | `127.0.0.1` / `18822` | MCP 服务监听地址；只应绑定 loopback |
| `VOICE_X402_MCP_PORTAL_URL` | `http://127.0.0.1:18821` | MCP 调用门户内部 API 的 loopback 地址 |
| `VOICE_X402_MCP_PUBLIC_URL` | `https://www.babelspan.com/voice-pay/mcp` | MCP 客户端使用的外部地址 |
| `WS_SIGNAL_PORT` / `WS_SIGNAL_PUBLIC_HOST` | `18810` / — | 语音信令端口与对外地址 |
| `CHATROOM_PORT` / `CHATROOM_PUBLIC_HOST` | `18811` / — | 群聊中继端口与对外地址 |
| `SECUREDM_ICE_SERVERS` | — | WebRTC ICE/TURN 服务器（JSON 数组，格式同 `RTCPeerConnection` 的 `iceServers`）；未设时仅用 Google STUN。配置文件 `securedm_network.json` 里的 `ice_servers` 同效。
| `SECUREDM_OPEN_API_FILE` / `SECUREDM_NOTIFY_FILE` / `SECUREDM_NETWORK_FILE` / `SECUREDM_PREFS_FILE` / `SECUREDM_GROUP_AGENT_KEY_FILE` | 用户目录 `aureon/` | 各配置文件路径；多实例时分别指定，否则会共写同一份 |
| `SECUREDM_SEATS_FILE` / `SECUREDM_SEAT_SECRETS_FILE` / `SECUREDM_ROOM_POLICY_FILE` / `SECUREDM_TASKS_FILE` / `SECUREDM_PACK_EXPORTS_DIR` | 用户目录 `aureon/` | 协作总线的席位 / 房间策略 / 任务与 Pack 导出目录 |
| `SECUREDM_INTEGRITY_TRUST_FILE` | 用户目录 `aureon/simplex/` | 文件签名信任根；多实例不指定会共写 |
| `CHATROOM_STATE` / `VOICE_BILLING_PATH` / `VOICE_BILLING_AUDIT` | 用户目录 `aureon/` | 群聊历史、语音账本与审计文件（`CHATROOM_STATE=off` 关闭落盘） |

本机数据默认在 `%USERPROFILE%\.local\share\aureon\`（Linux/macOS 为 `~/.local/share/aureon/`）。

### 发码站与 x402 测试网

默认代码配置不开放任何新充值。充值页不再展示微信/支付宝；旧支付方式的 API 下单也会拒绝。当前只接入 Base Sepolia 测试网 USDC 的 EVM `exact` 方案；生产站现已开启这一测试网实验，其他网络和主网资产仍不支持。默认套餐测试标价为 `$0.15 / $0.45 / $1.40 USDC`，可在 `VOICE_PORTAL_CFG` 指向的配置文件中调整。其他 facilitator 宣告支持的网络/币种不等于 SecureDM 已接入，当前不能用于付款。用户指南由充值页链接提供，也可通过 `/voice-pay/guide` 访问。历史订单仍保留管理员人工收尾能力。

测试币没有现金价值，实验语音额度不可提现或兑换现金；不得把测试网开关当作主网收款许可。用户操作、钱包安全、Base Sepolia 测试币获取和当前支持边界见[测试网实验说明](web_assets/voice_x402_guide.html)。

用户的钱包只在本机签署 EIP-712/EIP-3009 授权，不向 SecureDM 提供助记词或私钥。兑换码在 facilitator 结算回执核验后发放；订单号不是领取凭证，查询和领取还需要独立的订单访问密钥。访问密钥只在创建时返回，页面临时保存在当前标签页会话并允许复制备份。`/api/order/paid` 仅提交用户声明，不会触发发码；旧自动发码设置已停用。

兼容 x402 的 MCP 客户端可连接 `https://www.babelspan.com/voice-pay/mcp`。工具按当前启用套餐生成 `purchase_voice_<套餐 ID>`；另提供套餐查询、订单状态和兑换码查询。普通 MCP 客户端若不支持 x402 payment metadata，不能完成购买。服务端不持有用户钱包密钥；应使用逐笔人工批准的钱包。MCP 服务经 loopback 内部 API 调用门户，部署时必须为两项服务配置同一个随机 `VOICE_X402_MCP_INTERNAL_TOKEN`，并由 Nginx 阻断外部访问 `/voice-pay/api/internal/x402-mcp/`。

语音时长按经过群成员状态与 Ed25519 签名校验的 `user_id` 归属，信令客户端提交的 `account` 不参与语音计费身份选择。服务端按连接计时，并在断线或切换房间时结算尚未到周期扣费点的尾段；额度耗尽后的只听宽限期不计费。

**不要把测试网开关当作主网收费许可。** 本实现未配置地区合规分流，也未实现 Base 主网、退款或生产金库管理。当前公开服务仅开放 Base Sepolia 测试 USDC 实验；启用真实资产支付前，必须完成地区访问控制、法规审查、金库/密钥治理、退款与告警流程。

构建前端钱包 bundle：

```bash
cd voice_pay_web
npm ci
npm run build
```

相关回归：

```bash
python -m pytest -q test_voice_portal_privacy.py
```

## 测试

```bash
python -m unittest test_securedm_2fa           # 19 项，TOTP / 2FA
python -m pytest tests/test_securedm_collab_bus.py   # 席位 / @ / Pack
python -m pytest tests/test_token_file_path.py       # 令牌文件路径：SECUREDM_TOKEN_FILE > TOKEN_FILE > 默认
python -m pytest tests/test_state_file_path.py       # 五处配置路径：环境变量优先，回退用户目录
```

另有 SimpleX 工具面单测（`python -m pytest test_simplex_*.py`，需要 `simplex_chat` 可选导入）。

便携包状态落点冒烟（用包内 embed Python 在临时目录真跑 setup、设口令/SQLCipher 迁移、
口令解锁与 2FA 解锁（含关闭后回退）、口令变更（含未 rekey 的已知缺口）、
身份 Ed25519 密钥（含属主不符拒绝）、对方公钥库、simplex_files 收件目录、
信任根、中继状态（含 `CHATROOM_STATE=0` 关闭负例）、语音账本、各类设置文件与包导出、
下载目录覆盖，外加双实例互不串库/串钥/串信任根，再断言用户目录零改动）：

```bash
python portable_state_paths_e2e.py            # 默认 dist/securedm-win
python portable_state_paths_e2e.py --package <便携包目录> --keep
```

若本机全局安装的 pytest 插件与 pytest 版本冲突，先设 `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`。
两套主测试当前全绿（19 项 + 9 项）。

群聊 E2E 需要先构建 `crypto_conduit`（`cargo build --release`，产物 `crypto_conduit.dll`/`.so`）。
Web 端（`securedm_web.py` 内嵌 GroupE2E）、Python 客户端（`chatroom_client.py`）与
`/dm/api/collab` 下的 agent/席位短连接（`_group_oneshot`）均已接入 suite=2。

## 回归脚本与打包

- `e2e/`：本机多端点 / 跨进程 / 跨机协作回归（`run_baseline.py`、`securedm_*_collab.py`、`securedm_remote_peer.py` 等）。
  其中走 MCP 的那条腿需要外部宿主提供 `mcp_prisiragent_server`，裸 HTTP/RPC 腿只依赖本仓。
- `deploy/`：Windows 便携包与安装包（`pack-securedm-*.ps1` + `securedm-setup.nsi`，需 NSIS 与已装好的运行树），
  远端常驻 peer 的安装脚本，以及语音充值部署模板（`voice-code-portal-venv.override.conf`、
  `voice-x402-mcp.service`、`voice-pay.conf`）。
- 打包需要预编译的 `sqlcipher3`（cp312-win_amd64，PyPI 只有 sdist）：设 `SECUREDM_SQLCIPHER3_DIR`
  指向含 `sqlcipher3/` 的 site-packages，否则包里设聊天记录口令会 `ModuleNotFoundError`。

## 安全

- 私信与文件由 SimpleX 协议端到端加密，中继只看到密文。
- **Web/客户端群聊端到端加密（suite=2）**：房间钥为随机 32B（AES-256-GCM），群主逐人用 X25519 ECDH 封装分发
  （定向 `key-dist`），消息发 `ctext` 密文；成员离开自动轮换 epoch。中继只见密文与路由元数据（seq/成员表/时间仍可见）。
  需安全上下文（localhost 或 HTTPS）；缺房间钥时显示占位、不回落明文发送。房间钥仅存本机 localStorage。
- **agent/席位短连接**（`_group_oneshot`）同样走 suite=2 E2E：join 公告 `e2e_x25519`，等群主/持钥成员分发
  `key-dist` 后只发 `ctext`，历史按 epoch 解密；本机持久 x25519 私钥与房间钥账本（0600）。拿不到钥时拒绝发送、不回落明文。
- **加入即轮换**：新成员/离开后重入（`member-joined`）由群主生成新 epoch 房间钥并分发给所有 e2e 成员，
  新成员只拿到新 epoch 钥、读不到任何旧 epoch 历史（防顶替后翻旧账）；成员重连（`member-online`）只补发当前钥不轮换；
  非群主不向新成员发钥（群主离线时新成员等到群主上线后再轮换分发）；成员离开群主同样轮换。
- **非安全上下文 fail-closed**：页面加载即检查 WebCrypto + Ed25519；局域网 HTTP 等非安全上下文或旧浏览器
  直接停止加载（不降级到无签名/明文）。请用 `https://` 反代、`localhost` 或桌面客户端。
- **语音频道成员鉴权**：`voice-*` 房间 join 必须带群内身份 `user_id` + `pubkey` + Ed25519 签名
  （`canon({type:"voice-join",room,user_id,peer,ts})`，指纹==`user_id`，`peer=="u-"+user_id`，时间窗 ±180s）；
  服务端核对 chatroom state 的 `claims`/`members` 且不在 `banned`，否则 `voice-member-required` 拒绝。
  跨房 `signal` 不能投进 `voice-*`（语音房须同房成员互发），未 join 的连接不能发 `signal`；客户端只处理
  `allowedPeers`（服务端已认证公告的 peer）的信令后才 addTrack/offer。公网部署请给 ws-signal 配
  `SECUREDM_TOKEN_FILE`（否则匿名可连 `/ws`，仅剩语音成员校验挡 voice 房）。
- **1:1 通话信令**：每次通话随机 `call` 会话 id + 随机通话房 `call-<随机>`（不再用可猜的 `call-a__b`）；
  所有 1:1 信令自动带 `from`+`call`，接收端校验 `call===当前通话`（offer 必须带 id、answer 另校验 `from`），
  伪造/跨会话 offer/answer/ICE/end 一律丢弃。来电仍需在 `inbox-<profile 名>` 房接收；公网部署给 `/ws` 配令牌
  （否则 `inbox-*` 可被猜名加入，仍需信令令牌挡入场）。
- **自建 STUN/TURN**：默认 ICE 改用与信令同主机的 `stun:<ws_host>:3478`（不再默认 `stun.l.google.com`，避免
  通话时向第三方泄露 IP）；可用 `SECUREDM_ICE_SERVERS` 或 `securedm_network.json` 的 `ice_servers` 配自建
  TURN（如 coturn）。本机 VPS 已部署 coturn（3478 + 49200-49220/udp，凭据在 `/root/.local/share/aureon/turn_credentials.json` 0600）。
- **本机落盘（设备被控时可见，属本地信任边界）**：SimpleX 聊天库默认明文 SQLite，首启可选「设口令」迁移为
  SQLCipher（未设/跳过时页面底部常驻警告条）；`localStorage` 存群房间钥账本/`e2e_x25519` 私钥/join 凭据/
  邀请码/`dm_token`/身份 JWK（明文，浏览器 profile 或桌面壳数据目录可读）；接收文件落下载目录明文。请开启
  系统整盘加密并设置聊天库口令；不要与他人共用系统账户或浏览器 profile。
- **中继元数据**：结构上中继仍必须知道房间号、在线成员/`user_id`（鉴权、防顶号、群主/管理）、消息序号与到达时间、
  密文大小；已最小化：`invite`/`join_secret` 只存 SHA-256（邀请码明文只发给群主一次、不写 state）、
  不再传输/存储 `mentions`、正文为 E2E 密文。要彻底去掉成员表/seq/时间需放弃定序/同步/管理，未采用。
- **成员身份凭据**：同 `user_id` 重连必须出示首入时 `join_secret` 的 SHA-256（中继只存哈希），
  否则拒绝且不踢旧连接（防顶号/冒用）；消息另行 Ed25519 验签。
- **群 E2E 公钥身份绑定**：join 公告 `pubkey`(Ed25519) + `e2e_x25519` + `e2e_x25519_sig`
  （签名 `canon({type:"e2e-key",room,user_id,x25519})`）；客户端先验 `fingerprint(pubkey)==user_id`
  与签名，通过后才把该 `e2e_x25519` 用于 wrap 房间钥（Web、`chatroom_client.py`、`_group_oneshot` 三端一致）。
  中继只透传不验；未绑定/验签失败的公钥被忽略（不分发房间钥），防恶意中继替换公钥后解包 `key-dist` / 读 `ctext`。
- **重连免重贴链接**：已在成员表的成员断线/刷新重连豁免 `invite` 校验（身份由 `join_secret` 凭据校验兜底），
  前端 join 优先用本机记住的入门密码；群主改/设密码只挡新加入者，不再把现有成员锁在群外。
- **踢出即封禁**：`kick` 同时把该 `user_id` 记入 `banned`（持久化）；被踢者重新 join 直接拒绝
  （`error=banned`），仅群主 `unban` 解除（改/清 invite 不自动解封）。封禁名单随 `joined` 下发、仅群主可见可解封。
- **语音计费/充值数据**：账本/审计/订单/门户配置在 VPS 上为 `0600`（目录 `0700`，仅 root/服务进程可读）；
  审计日志与发放备注不落兑换码明文（只存 `sha256("voice-code:"+code)[:16]` 的 `code_tag`）；
  订单号 `VO`+16 hex（64-bit 熵，原 8 hex 可枚举）；`GET /voice-pay/api/order` 每 IP 90 次/60 秒限速；
  `/api/health` 仅 `{ok:true}`；nginx 用 `$remote_addr` 覆盖 `X-Forwarded-For`、门户优先读 `X-Real-IP`
  （防伪造 XFF 绕过限速）；管理员口令仅在 `/etc/default/voice-code-portal`（0600）。
- **群名防抢注**：群弹窗新增「新建群（随机名）」按钮：新建群自动给群名加 6 hex 随机后缀（如 `team-3f9a1c`），
  防常见群名被抢先占用/猜测；之后用「复制邀请链接」（含实际群名+进群密码）拉人。粘贴邀请链接或输入已有
  开放群名仍按原名进入。注意：开放群（清空密码）或空群释放后同名重建仍按设计可被任何人加入/成为群主。
- **公开部署必须配令牌**：公网部署请给 `chatroom-relay` 与 `ws-signal` 都设 `SECUREDM_TOKEN_FILE`（同 `l4_token`），
  否则 `/chat`、`/ws` 匿名可连（群聊仍受邀请码门禁、语音受成员签名校验，但不该把入口裸奔）；客户端已自动带令牌。
- **显式离群与切换会话分离 + 多群后台常连（方案 C）**：切到私信或切换群只软关闭旧群 WebSocket，不发送 `leave`；
  服务端仅标记离线并在 `CHATROOM_OFFLINE_DROP_SEC`（默认 90 秒）内保留成员身份，界面标「已加入·后台」。
  在宽限内，前端由后台连接池为每个已加入群保活一条 WebSocket（每群至多一条，绝不并发同群双连），
  每 25 秒心跳，实时收消息、更新会话预览、计入群未读角标与标题/托盘总数；私信未读每 5 秒按 `last_ts` 增量计入。
  含当前群在内同时保活上限默认 8（设置面板可调 2–20），超出按最久未活动淘汰，被淘汰群仍可随时点开并通过
  `since_seq` 增量补齐历史。只有点击群标题栏的「离开群」或菜单「离开当前群」才发 `leave` 立即移除成员并从本地会话列表清除。
- **提醒分级与隐私**：内置提示音由本机内存合成 WAV（`/dm/api/builtin_chime`，无外部资产/无网络），私信默认响、普通群默认只记未读不响、群内 `@我` 强提醒并让标题栏短暂闪烁；系统通知正文默认**隐藏**（`notify_settings.json` 的 `preview=false`，防锁屏泄漏），开启后按会话 `tag` 聚合、点击直达会话。设置面板可分别关闭内置提示音/私信/普通群声音，或勾选「全部静音（含 @我）」彻底静音（仍计未读角标）。所有配置仅本机生效，不引入云推送。
- **本地徽标与聊天记录导出**：会话徽标按 `user_id`/`room` 哈希确定性生成，可选本地 emoji/颜色，全部存 `localStorage`，不上传、不同步、不广播。支持导出当前会话（JSON/TXT）与全部私信备份（JSON），浏览器直接下载明文文件到本机，不经服务器；群聊仅覆盖当前已打开群从中继同步的历史（≤500 条）。
- **全员离开即释放**：显式离开/离线超时后群无人，超过 `CHATROOM_EMPTY_PURGE_SEC`（默认 30 秒）整个房间被释放
  （内存与 state 中移除：历史、邀请码、join 凭据、封禁名单全部清空）；同名群再被 join 时按全新群重建
  （首入者成为群主并拿新 invite）。被踢者因此在群释放后可重建/进入同名新群并成为群主（设计如此）。
- 公网托管 Web UI 入口已于 2026-12-19 下线（`/ui/*` 404、`/go/*` 410）；本机 hub 只经 127.0.0.1/客户端壳访问。
- 语音/视频信令（`ws_signal_server.py`）明文转发，无身份鉴权（WebRTC 媒体为 DTLS-SRTP）。
- 中继 `read`/`members` 仅允许已加入该群（持邀请码）的连接读取；群聊历史与 `invite` 落盘文件权限 0600。
- 默认只监听回环地址；对外开放只经 HTTPS 反代（并设置令牌），阅读 [`SECURITY.md`](SECURITY.md)。
- 本仓库只收录源代码与构建所需资源，不含部署凭据、本机路径或运营数据。

## 许可

GNU Affero General Public License v3.0（`LICENSE`，SPDX: `AGPL-3.0-only`），与同作者其它仓库一致。
