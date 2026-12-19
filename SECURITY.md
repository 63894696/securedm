# 安全说明

## 报告问题

请勿开公开 issue。使用本仓库的 GitHub 私密漏洞报告（Security → Report a vulnerability），
或在作者 GitHub 主页所列联系方式私信。

## 信任边界

- **传输**：SimpleX SMP/XFTP 负责加密与转发，服务端只见密文与路由元数据。
- **本机**：`securedm_web.py` 只监听 `127.0.0.1`（默认）。身份库、令牌与账本都在本机用户目录下。
- **群聊**：房间钥按成员逐个封装分发（suite=2：X25519 ECDH + HKDF + AES-256-GCM；群主轮换），
  中继（`chatroom_relay.py`）只做定序与转发、不持有房间钥。Web UI（`securedm_web.py`）与 `chatroom_client.py`
  与 agent/席位短连接（`_group_oneshot`）均已接入 E2E。中继仍可见成员表/seq/时间等元数据；
  同 user_id 重连需持 join_secret 哈希凭据（防顶号），消息另行 Ed25519 验签。
  成员加入/离开即轮换房间钥（新人读不到旧 epoch）；中继只存 invite/join_secret 的 SHA-256（邀请码明文仅群主一次），
  不存储/转发 mentions；群聊密文落盘 0600。中继仍不可避免看到房间号/在线成员/seq/到达时间/密文大小。
  已在成员表的成员重连豁免 invite（凭 join_secret 校验身份），群主改密码不会锁住现有成员；
  被踢出的 user_id 记入持久封禁名单（仅群主可解封，改/清邀请码不自动解封）；群全员离开超过宽限后
  房间整体释放（历史/邀请码/凭据/封禁随群清空），同名群重建为新群。
  群 E2E 的 `e2e_x25519` 必须由成员 Ed25519 身份签名（`canon({type:"e2e-key",room,user_id,x25519})`，
  指纹==user_id）才用于 wrap 房间钥；中继替换成员公钥无法让其解包 key-dist（未签名/验签败的公钥被忽略）。
- **页面密码学**：群聊 E2E 与身份签名依赖 WebCrypto + Ed25519（浏览器仅在 HTTPS/localhost 提供）；
  非安全上下文（如局域网 HTTP）或旧浏览器 **fail-closed 停止加载**，不降级到明文/无签名。
- **语音频道**：`voice-*` join 需群成员身份签名（chatroom state 的 claims/members 且不在 banned，
  指纹==user_id，peer 绑定，时间窗）；跨房 signal 不能注入 voice 房，未 join 连接不能发 signal；
  客户端仅接受已认证公告 peer 的信令后才对其实例 addTrack。公网部署应为 ws-signal 配置 `SECUREDM_TOKEN_FILE`。
- **群名/开放面**：新建群按钮自动加随机后缀防抢注；粘贴链接/输入已有群名照旧。公开部署 `chatroom-relay` 与
  `ws-signal` 都应配置 `SECUREDM_TOKEN_FILE`（两者都未配置时 `/chat`、`/ws` 匿名可连）。
- **计费/充值门户**：数据文件 `0600`（目录 `0700`）；审计/备注只存兑换码哈希 `code_tag`；订单号 64-bit 随机；
  `GET /api/order` 限速 90/60s/IP；`/api/health` 最小化；nginx 覆盖 XFF、门户优先信 `X-Real-IP`。
- **1:1 通话**：每次通话随机 `call` 会话 id（offer/answer/ice/end/busy/… 均绑定并校验，伪造/跨会话丢弃）；
  通话房 `call-<随机>` 不可预猜预加入；默认 ICE 为与信令同主的自建 STUN（无第三方 STUN 泄露 IP），
  TURN 通过 `SECUREDM_ICE_SERVERS`/`securedm_network.json` 的 `ice_servers` 配置。
- **桌面壳**：Tauri 壳以 WebView 加载本机服务，不引入远程内容。
- **本机落盘边界**：SimpleX 库默认明文 SQLite（设口令后 SQLCipher；未加密时 UI 底部常驻警告条）；
  localStorage 保存群房间钥账本、X25519 私钥、join 凭据、邀请码、`dm_token` 与身份 JWK（明文）；
  下载文件明文。设备或浏览器 profile 被他人读取不在网络威胁模型内——请启用整盘加密与聊天库口令。

## 已知设计取舍

这些是有意的取舍，不是未修复的漏洞；部署前请按自己的威胁模型评估：

1. **令牌缺失即放行**：未配置 `L4_TOKEN` 或令牌文件时，本机接口不做令牌校验。
   面向单用户本机使用；对外开放监听（`DM_HOST=0.0.0.0`）时必须配置令牌。
2. **令牌比较非常量时间**：令牌比对使用普通字符串比较，本机模型下不视为主要风险。
3. **CORS 允许任意来源**，且支持 `?token=` 查询参数，便于桌面壳与手机端接入；
   代价是令牌可能出现在 URL、浏览器历史或 Referer 中。请勿把带令牌的链接发给他人。
4. **令牌文件权限**由部署方保证（建议 0600）；代码不强制收紧权限。

## 部署建议

- 不要把 `DM_HOST` 设为 `0.0.0.0` 后直接暴露到公网；需要远程访问时用 VPN/Tailscale，
  或在前置反向代理上终结 TLS 并加认证。
- `SECUREDM_OPEN_API` 默认关闭；打开后本机 agent 可经接口读取明文，仅在你信任本机进程时启用。
- 语音账本与兑换码是本地文件，备份与访问控制由部署方负责。
