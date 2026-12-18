# 密信中继鉴权说明（普通用户零配置；token 为可选运维增强）

> **重要（2026-12-19 方案1）**：普通用户**不需要任何 token**。
> 中继默认完全开放（不设 `_ACCESS_TOKEN`、不建 token 表），
> 滥用防护由「强制群邀请码 + per-IP 限流 + 语音额度」承担。
> 下面的 `relay_tokens.py` 只在**运维需要可吊销鉴权**时启用
> （例如给远程 peer / 机器人 / 自建中继签发），属可选增强，不是普通用户流程。
> 方案决策见 `docs/securedm-relay-auth-reconsideration-2026-12-19.md`。

## 背景（历史）

公网中继（`ws_signal_server.py` 18810 / `chatroom_relay.py` 18811）
原来只认服务器自己的 `l4_token`；每台客户端各自生成 token → 必然 401。
现在改为**服务端签发的一机一 token 表**：管理员给每台设备签一枚 token，
用户在密信启动页的令牌输入框粘贴即可（无账号、无配对码、无新 UI）。

## 服务端文件

- `relay_tokens.py`：token 表管理 CLI。
- 令牌表默认 `~/.local/share/aureon/relay_tokens.json`，可用 `RELAY_TOKEN_FILE` 覆盖。
  权限 0600，原子写盘（tmp + os.replace）。

## 签发流程（管理员在 VPS 上）

```bash
# 1. 给一台设备签 token（token 只在这次打印，妥善交给用户）
python3 relay_tokens.py mint --device alice-win --note "张三的 Windows 本机"

# 2. 查看所有设备与状态
python3 relay_tokens.py list

# 3. 校验某 token 是否有效（调试）
python3 relay_tokens.py verify rt_xxxxxxxx...
```

把 `mint` 输出的 token 通过带外渠道发给用户，用户在密信启动页「令牌」框粘贴，
页面会以 `?token=` 打开并写入本地存储；以后 join 自动带这枚 token。

## 吊销

```bash
python3 relay_tokens.py revoke alice-win      # 按设备名
# 或
python3 relay_tokens.py revoke rt_xxxx         # 按 token 前缀
```

吊销后该设备下次 join 立即收到 `unauthorized`（关码 4001），前端会显示明确提示。
`revoke` 幂等；重复吊销返回空。

## 兼容与开关

- 服务端若设置了 `SECUREDM_TOKEN_FILE` / `TOKEN_FILE`（即旧 `_ACCESS_TOKEN`），
  旧共享 token 仍被接受，便于本机测试与平滑过渡。
- **既没有旧 `_ACCESS_TOKEN`、token 表文件也不存在**时，校验完全跳过（保持改造前的开放行为）。
  公网部署请至少 mint 一枚 token 让表文件存在，否则中继是开放的。
- 注意：把最后一个 token revoke 掉后表文件仍存在（内容是空表），校验依然开启，
  所有 join 都会被拒绝——这是预期行为，避免"吊销失效"。

## 服务端部署

两个中继进程需能读到同一个 `RELAY_TOKEN_FILE`（默认路径相同即可）。
若用 systemd，在 unit 或 EnvironmentFile 里加：

```ini
Environment=RELAY_TOKEN_FILE=/opt/securedm/relay_tokens.json
```

manifest 中两个服务共用一份表；mint/revoke 对两个中继同时生效。

## 验证清单

1. mint 一枚 token → 用户粘贴 → 私信语音/视频/共享屏幕发起成功，进群不再刷 unauthorized。
2. 另一台未签发的机器 → join 401，前端显示"中继令牌不匹配"。
3. revoke 第一台 → 该机下次 join 401；其他已签发机器不受影响。
4. 确认两中继读同一份表（在 A 上 mint，B 的群聊 join 也通过）。
