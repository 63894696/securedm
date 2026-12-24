# -*- coding: utf-8 -*-
"""SecureDM UI English pack — Chinese source string -> English.

Used by securedm_web.py (injected as SECUREDM_EN). Keys must match UI Chinese exactly.
Longer keys are preferred during substring replace.
"""
from __future__ import annotations

import json

# fmt: off
EN: dict[str, str] = {
    "密信": "SecureDM",
    "私信 · 本机": "DM · Local",
    "设置": "Settings",
    "关闭": "Close",
    "会话": "Chats",
    "私信 + 群": "DMs + Groups",
    "全部": "All",
    "私信": "DMs",
    "群": "Groups",
    "筛选会话…": "Filter chats…",
    "+ 邀请": "+ Invite",
    "+ 添加": "+ Add",
    "+ 群": "+ Group",
    "更多": "More",
    "删除私信": "Delete DM",
    "忽略并删除": "Ignore & delete",
    "离开当前群": "Leave this group",
    "离开群": "Leave group",
    "只有点击此按钮（或菜单中的「离开当前群」）才会真正退群": "Only this button (or Leave this group in the menu) actually leaves the group",
    "已加入": "Joined",
    "已加入·后台": "Joined · background",
    "切换会话不会退群；服务端离线宽限约90秒，点「离开群」才立即退群": "Switching chats does not leave the group; offline grace ~90s, click Leave group to leave immediately",
    "后台常连：实时收消息并计未读；点「离开群」才退群": "Kept alive in background: live messages & unread counts; click Leave group to leave",
    "后台群常连上限": "Background group connections limit",
    "已加入的群后台保持连接，实时收消息并显示未读角标（私信未读同样每 5 秒刷新）。含当前群在内同时最多保活 N 条连接，超出时按最久未活动淘汰，仍可随时点开。默认 8，范围 2–20。": "Joined groups stay connected in the background for live messages and unread badges (DM unread also refreshes every 5s). At most N connections including the active group; least recently used is evicted when full. Default 8, range 2–20.",
    "保存上限": "Save limit",
    "请输入 2–20 的整数": "Enter an integer from 2 to 20",
    "来信提醒与铃声": "Notifications & sound",
    "分级提醒：私信默认轻提示音；普通群默认只记未读不响；群内 @我 强提醒。内置音本地合成，不联网。": "Tiered alerts: DM plays a soft chime; ordinary groups show unread silently; @mentions get a strong alert. Built-in chime is generated locally, no network.",
    "内置提示音": "Built-in chime",
    "全部静音（含 @我，仍计未读）": "Mute all (including @mentions; unread badges still count)",
    "系统通知显示消息正文（默认关，锁屏隐私）": "Show message text in system notifications (off by default for lock-screen privacy)",
    "普通群消息响": "Sound for ordinary group messages",
    "使用内置提示音（私信默认响，群默认不响）": "Using built-in chime (DM on, ordinary groups silent)",
    "密信 · @我": "SecureDM · @me",
    "密信 · 群内 @我": "SecureDM · @mention",
    "你在群聊中被 @ 了": "You were @mentioned in a group",
    "你有一条新群消息": "You have a new group message",
    "你有一条新私信": "You have a new DM",
    "本地徽标（不同步给任何人）": "Local badge (never synced)",
    "仅存本机，不上传、不广播": "Stored locally only; never uploaded or broadcast",
    "点击设置本地徽标": "Click to set local badge",
    "导出当前会话(JSON)": "Export current chat (JSON)",
    "导出当前会话(TXT)": "Export current chat (TXT)",
    "本机聊天记录备份": "Local chat backup",
    "导出全部私信备份(JSON)": "Export all DMs backup (JSON)",
    "密信无云端备份，本地库丢失即不可恢复。可把全部私信导出为 JSON 存档；群聊仅导出当前已打开群从中继同步的历史（≤500 条）。导出文件为明文，请自行妥善保存或加密。": "SecureDM has no cloud backup; if the local DB is lost it cannot be recovered. Export all DMs as JSON; group export covers only the currently open group's synced relay history (≤500 messages). Exported files are plaintext — store or encrypt them yourself.",
    "搜": "Find",
    "语音频道": "Voice channel",
    "成员": "Members",
    "搜索本会话消息…": "Search this chat…",
    "上一条": "Previous",
    "下一条": "Next",
    "您的加密语音通信时长剩余：…": "Encrypted voice minutes remaining: …",
    "兑换码 VX-…": "Code VX-…",
    "兑换": "Redeem",
    "充值": "Top up",
    "选择左侧会话开始": "Select a chat on the left",
    "私信：邀请/添加 · 群聊：点「+ 群」加入群": "DM: invite/add · Group: tap “+ Group” to join",
    "引用": "Quote",
    "取消引用": "Clear quote",
    "不过期": "No expiry",
    "阅后即焚 · 30秒": "Disappearing · 30s",
    "阅后即焚 · 5分": "Disappearing · 5m",
    "阅后即焚 · 1时": "Disappearing · 1h",
    "阅后即焚 · 8时": "Disappearing · 8h",
    "阅后即焚 · 1天": "Disappearing · 1d",
    "阅后即焚 · 1周": "Disappearing · 1w",
    "发 E2E 加密消息…": "Send E2E encrypted message…",
    "发送": "Send",
    "发送文件": "Send file",
    "语音通话": "Voice call",
    "视频通话": "Video call",
    "未连接": "Not connected",
    "群主控": "Owner controls",
    "麦序模式": "Floor queue",
    "下一位": "Next speaker",
    "收回麦": "Take floor back",
    "收回画面": "Revoke video",
    "进频静音": "Join muted",
    "按住说话": "Push to talk",
    "快捷键 Ctrl+M 切麦": "Shortcut Ctrl+M toggles mic",
    "🎤 静音": "🎤 Mute",
    "✋ 举手": "✋ Raise hand",
    "📷 出镜": "📷 Camera",
    "🖥️ 投屏": "🖥️ Screen share",
    "离开频道": "Leave channel",
    "呼叫中…": "Calling…",
    "📷 关视频": "📷 Cam off",
    "🔄 切换摄像头": "🔄 Switch camera",
    "🖥️ 共享屏幕": "🖥️ Share screen",
    "挂断": "Hang up",
    "📁 选文件": "📁 Choose file",
    "文件绝对路径(或点「选文件」)": "Absolute file path (or Choose file)",
    "签名发送": "Send signed",
    "发文件": "Send file",
    "下载到:": "Download to:",
    "改目录": "Change folder",
    "一次性邀请链接": "One-time invite link",
    "复制": "Copy",
    "添加联系人": "Add contact",
    "连接": "Connect",
    "取消": "Cancel",
    "群聊": "Group chat",
    "进入群聊": "Join group",
    "保存": "Save",
    "保存密码": "Save password",
    "复制邀请链接": "Copy invite link",
    "自定义 ID(显示名)": "Custom ID (display name)",
    "聊天记录口令加密": "Chat database passphrase",
    "设置口令": "Set passphrase",
    "解锁": "Unlock",
    "变更口令": "Change passphrase",
    "两步验证(2FA)": "Two-factor auth (2FA)",
    "生成 2FA 密钥": "Generate 2FA secret",
    "启用 2FA": "Enable 2FA",
    "关闭 2FA": "Disable 2FA",
    "拒收名单(反轰炸)": "Block list (anti-flood)",
    "移出": "Remove",
    "来信铃声": "Incoming ringtone",
    "私信响": "DM ringtone",
    "群消息响": "Group ringtone",
    "清空(不响)": "Clear (silent)",
    "查看能力清单": "View capability list",
    "永久删除(不归档)": "Permanently delete (no archive)",
    "新建用户ID": "Create new user ID",
    "生成私信邀请": "Create DM invite",
    "创建或加入群聊": "Create or join a group",
    "在当前会话搜索": "Search current chat",
    "进入语音频道(进频即聊)": "Enter voice channel",
    "在系统浏览器打开充值页": "Open top-up page in system browser",
    "当前上下文": "Current context",
    "暂无会话": "No chats yet",
    "邀请私信或点 + 群": "Invite for DM or tap + Group",
    "暂无成员": "No members",
    "接听": "Answer",
    "拒绝": "Decline",
    "禁言": "Mute member",
    "已复制": "Copied",
    "加载失败": "Load failed",
    "阅后即焚": "Disappearing",
    "🔥 阅后即焚": "🔥 Disappearing",
    "将在 ": "Expires in ",
    " 后消失": "",
    "正在消失…": "Expiring…",
    "（阅后即焚 · 已消失）": "(Disappearing · gone)",
    "打开本会话后开始计时 · ": "Timer starts when this chat is opened · ",
    " 后消失": " then disappears",
    "阅后即焚消息:打开会话即开始倒计时,到点双方删除。防不住截图。": "Disappearing message: timer starts when the chat is opened; both sides delete when it ends. Screenshots not prevented.",
    "阅后即焚消息:倒计时结束后将消失。防不住截图。": "Disappearing message: will vanish when the timer ends. Screenshots not prevented.",
    "将在 ": "Expires in ",
    "秒": "s",
    "分": "m",
    "分钟": " min",
    "时": "h",
    "小时": " hours",
    "天": "d",
    "已撤回 · 内容已回到输入框,可编辑后重发": "Recalled · text restored to the input",
    "撤回": "Recall",
    "撤回失败": "Recall failed",
    "请输入兑换码": "Enter a redeem code",
    "已兑换，剩余约 ": "Redeemed. Remaining ~",
    "兑换失败": "Redeem failed",
    "语音频道额度不足。私信与文字群仍可用。": "Not enough voice minutes. DMs and text groups still work.",
    "请在上方「加密语音通信时长剩余」旁填兑换码，兑换后再点「语音频道」。": "Enter a redeem code next to the minutes bar, then open Voice channel again.",
    "时长不足 ": "Low balance ",
    "，请尽快兑换/充值（用尽后约 5 分钟仅可收听）": " — top up soon (after depletion ~5 min listen-only)",
    "时长已用尽 · 约 ": "Minutes exhausted · ~",
    "仅可收听，请兑换": " listen-only — please redeem",
    "时长已用尽，仅可收听；请先兑换再开麦": "Minutes exhausted — listen-only; redeem before unmuting",
    "私信与文字群仍可用。": "DMs and text groups still work.",
    "E2E 私信": "E2E direct message",
    "私信 · ": "DM · ",
    "重连中": "Reconnecting",
    "已连接": "Connected",
    "未连接信令": "Signaling offline",
    "在线": "Online",
    "离线": "Offline",
    "你": "You",
    "对方": "Peer",
    "群主": "Owner",
    "已禁言": "Muted",
    "举手中": "Hand raised",
    "持麦": "On floor",
    "静音中": "Muted",
    "开麦": "Unmute",
    "静音": "Mute",
    "出镜中": "Camera on",
    "投屏中": "Sharing screen",
    "等待你接听": "waiting for you",
    "视频通话": "Video call",
    "语音通话": "Voice call",
    "一次性(私聊)": "One-time (DM)",
    "匿名一次性": "Anonymous one-time",
    "长期有效(公共二维码)": "Long-lived (public QR)",
    "链接过长,请复制粘贴": "Link too long — please copy & paste",
    "发给对方,在其 SimpleX/SecureDM 里\"通过链接连接\"接受即建立 E2E 联系": "Send to the other party; they connect via link in SimpleX/SecureDM to establish E2E.",
    "粘贴对方发给你的一次性邀请链接(对方点「+ 邀请」生成的)": "Paste the one-time invite they created with “+ Invite”.",
    "粘贴邀请链接,例如 simplex://… 或 https://simplex.chat/invitation#…": "Paste invite link, e.g. simplex://… or https://simplex.chat/invitation#…",
    "填群名和昵称即可；也可粘贴邀请链接（mixin://g/群名#k=进群密码）。每群最多 ": "Enter group name and nickname, or paste an invite (mixin://g/group#k=password). Max ",
    " 人；有人在时后进可拉历史；": " members; late joiners can pull history while someone is present; ",
    "全员离开后消息会清空": "messages clear when everyone leaves",
    "粘贴邀请链接（可选，自动拆出群名与密码）": "Paste invite (optional — extracts group name & password)",
    "群名(如 lobby，最多32字)": "Group name (e.g. lobby, max 32)",
    "你在群里的显示名(最多24字)": "Your display name in the group (max 24)",
    "进群密码(可选；留空=无密码，最多64字)": "Join password (optional; empty = no password, max 64)",
    "群主 · 进群密码 ": "Owner · join password ",
    "进群密码(清空后点保存=取消密码)": "Join password (clear + save = remove password)",
    "有密码：保存后复制邀请链接发给对方。取消密码：清空输入框再点「保存密码」。无密码群也可复制链接。": "With password: save, then copy invite link. To remove password: clear the field and Save. Open groups can still copy a link.",
    "你的显示名(对方看到,最多24字)": "Your display name (visible to peers, max 24)",
    "设置口令(≥4 位)": "Set passphrase (≥4 chars)",
    "再输一遍确认(防首次打错)": "Confirm passphrase",
    "输入口令解锁": "Enter passphrase to unlock",
    "忘记口令?": "Forgot passphrase?",
    "(原聊天记录将无法查看)": " (old chat history will be inaccessible)",
    "变更口令(需先验证旧口令):": "Change passphrase (verify old first):",
    "旧口令": "Old passphrase",
    "新口令(≥4 位)": "New passphrase (≥4)",
    "再输一遍新口令": "Confirm new passphrase",
    "设口令后,聊天记录库以 SQLCipher 加密;每次启动需输入口令解锁,口令错进不去(同官方)。请务必记牢,丢失无法恢复。": "After setting a passphrase, the chat DB is SQLCipher-encrypted. Each launch needs the passphrase (wrong passphrase blocks access, same as official apps). Remember it—loss is unrecoverable.",
    "在口令之上再加一道动态码(口令=你知道的 + 验证器=你持有的)。用 Google Authenticator / 2FAS 等扫码或手输密钥。": "Add a TOTP code on top of the passphrase (something you know + something you have). Scan or type the secret in Google Authenticator / 2FAS / etc.",
    "⚠ 与 SimpleX 官方客户端目前仅互通文字；语音/视频/文件/群聊请双方都用本应用。": "⚠ Interop with official SimpleX apps is text-only for now; voice/video/files/groups need both sides on SecureDM.",
    "加密语音时长：月赠可累积；充值可用至活动截止日": "Encrypted voice minutes: monthly grant stacks; topped-up balance lasts until campaign end",
    "阅后即焚(SimpleX):双方气泡都会标「阅后即焚」。发送方从发出起倒计时;接收方打开会话后才开始倒计时。防不住截图。": "Disappearing messages (SimpleX): both bubbles show the badge. Sender timer starts on send; recipient timer starts when the chat is opened. Screenshots not prevented.",
    "开启后仅麦序持有人可说话，由群主点名/下一位": "Only the floor holder may speak; owner advances the queue",
    "强制结束当前出镜/投屏": "Force-end current camera/screen share",
    "勾选后进入频道默认静音，需手动或快捷键开麦": "Join muted by default; unmute manually or via shortcut",
    "按住空格说话，松开静音（输入框内除外）": "Hold Space to talk, release to mute (except in text fields)",
    "麦序模式下举手排队": "Raise hand to queue (floor mode)",
    "向频道出镜(全频道同时仅一路视频)": "Broadcast camera (one video at a time in the channel)",
    "向频道投屏(全频道同时仅一路视频)": "Share screen (one video at a time in the channel)",
    "切换前后摄像头": "Switch front/rear camera",
    "打开文件夹选择要发送的文件": "Pick a file to send",
    "勾选后自动建立签名信任并附签名清单,对方能看到「✓ 已验证来自 你」;无需再去联系人区点钥匙": "Attach a signature manifest so peers see “✓ verified from you”",
    "自定义下载保存目录(桌面壳)": "Custom download folder (desktop shell)",
    "群聊暂不内嵌发图/附件（避免中继膨胀）。请贴网盘链接；大图演示可用语音频道「投屏」。": "Groups don’t embed images/attachments yet (relay size). Paste a cloud link, or use voice-channel screen share for demos.",
    "进频默认可静音；Ctrl+M 切麦。网状语音建议 ≤12 人（更稳）；硬上限与群相同（最多 30 人）。关窗约 10–20 秒内从名单消失。": "You can join muted; Ctrl+M toggles mic. Mesh voice works best ≤12; hard cap matches the group (30). Closing the window removes you from the roster in ~10–20s.",
    "中文": "中文",
    "English": "English",
    "语言": "Language",
    "请在系统浏览器打开：\n": "Open in your system browser:\n",
    "(已尝试复制到剪贴板)": "(tried to copy to clipboard)",
    "无法解析群邀请链接": "Could not parse group invite link",
    "群消息暂不支持引用回复": "Quote-reply is not supported in groups yet",
    "群消息暂不支持协议撤回": "Protocol recall is not supported in groups yet",
    "消息尚未确认,稍后再试": "Message not confirmed yet — try again shortly",
    "已超过 2 分钟撤回时限(与微信/QQ 一致)": "Past the 2-minute recall window",
    "托管密信未开放文件传输(VPS 不做文件保存)。": "Hosted SecureDM has file transfer disabled (VPS does not store files).",
    "当前不是群会话": "Not a group chat",
    "群未连接": "Group not connected",
    "确定踢出该成员？": "Remove this member?",
    "确定把群主转让给该成员？转让后你将失去踢人/禁言/设密钥权限。": "Transfer ownership to this member? You will lose kick/mute/password controls.",
    "清空密码并保存后，任何人都能用群名进入。确定取消进群密码？": "Clearing the password lets anyone join by group name. Remove join password?",
    "当前不在群里": "You are not in a group",
    "本群已设进群密码，但本机未记住密码明文。请在上方输入框填入当前密码后再复制（或重新保存一次）。": "This group has a join password, but this device did not keep the plaintext. Enter the current password above before copying (or save it again).",
    "进群身份初始化失败:": "Failed to init group identity:",
    "\n若在平板用 HTTP 局域网打开,请硬刷新后再试。": "\nIf you opened via LAN HTTP on a tablet, hard-refresh and retry.",
    "自定义下载目录需要桌面壳的原生对话框。\n当前下载目录见上方显示。": "Custom download folder needs the desktop shell dialog.\nCurrent folder is shown above.",
    "设置失败:": "Failed to set:",
    "选择目录调用失败:": "Folder picker failed:",
    "选文件调用失败:": "File picker failed:",
    "「选文件」需要桌面壳的原生对话框。\n当前页未检测到壳桥(window.__TAURI__)。\n请用桌面壳打开,或手动把文件绝对路径填进输入框。": "“Choose file” needs the desktop shell.\nNo shell bridge (window.__TAURI__) detected.\nUse the desktop app, or paste an absolute path.",
    "浏览器无法获取文件完整路径。\n请改用桌面壳(📁 选文件),或手动把文件绝对路径填进输入框。\n已选:": "Browsers cannot expose full file paths.\nUse the desktop shell (📁 Choose file) or paste an absolute path.\nSelected:",
    "浏览选文件需要桌面壳。也可直接粘贴本机音频绝对路径。": "Browsing files needs the desktop shell. You can also paste an absolute audio path.",
    "选文件失败:": "File pick failed:",
    "将永久删除本地密信数据,不可恢复。继续?": "Permanently delete local SecureDM data? This cannot be undone. Continue?",
    "将归档并重建空库。继续?": "Archive and rebuild an empty database. Continue?",
    "新建用户ID将放弃当前加密的聊天记录(无法查看),并以全新身份重新开始。\n\n确定继续?": "Creating a new user ID abandons the current encrypted chat history.\n\nContinue?",
    "再次确认:原聊天记录将无法恢复。仍要新建用户ID?": "Confirm again: old history cannot be recovered. Still create a new user ID?",
    "生成邀请失败:": "Failed to create invite:",
    "未知错误": "Unknown error",
    "先粘贴邀请链接": "Paste an invite link first",
    "已建立联系": "Contact connected",
    "添加失败:": "Failed to add:",
    "先在左侧选中一个私信联系人": "Select a DM contact on the left first",
    "确定删除联系人「": "Delete contact “",
    "」?\n仅删除,不加入拒收名单。": "”?\nDelete only — not added to the block list.",
    "删除失败:": "Delete failed:",
    "忽略并删除「": "Ignore and delete “",
    "」?\n将加入本机拒收名单,对方再连会被拒绝。": "”?\nThey will be added to the local block list and future connects will be refused.",
    "失败:": "Failed:",
    "跳过设口令 = 聊天记录以明文存盘(任何能读到本机文件的人都能看)。\n\n确定跳过?": "Skipping passphrase keeps chat data in plaintext on disk.\n\nSkip anyway?",
    "请先选择套餐和支付方式": "Please select a package and payment method first",
    "加密私信": "Encrypted DM",
    "SecureDM · 加密私信": "SecureDM · Encrypted DM",
    "未找到本机令牌。请粘贴完整启动链接中的 token，或打开带 ?token= 的公网/本机地址。": "No local token found. Paste the token from your launch link, or open a URL with ?token=.",
    "粘贴 token，例如 8x_…": "Paste token, e.g. 8x_…",
    "进入密信": "Enter SecureDM",
    "已启用": "Enabled",
    "未启用": "Disabled",
    "已设口令": "Passphrase set",
    "未加密": "Unencrypted",
    "有密码": "Password on",
    "无密码": "No password",
    "HTTP 端口": "HTTP port",
    "群聊端口": "Group port",
    "保存端口": "Save ports",
    "改 HTTP 端口后需重启密信才会监听新端口;当前监听端口见下方。": "Restart SecureDM after changing the HTTP port; current listen port is shown below.",
    "刷新状态": "Refresh status",
    "默认不响。由本机 agent 或下方填入音频绝对路径后才播放(wav/mp3/ogg 等)。不用我们自带铃声文件。": "Silent by default. Play only after an agent or you set an absolute audio path (wav/mp3/ogg). No bundled ringtone file.",
    "浏览…": "Browse…",
    "用系统对话框选音频": "Pick audio via system dialog",
    "试听": "Preview",
    "忽略并删除后写入本机名单;同名再连会被拒。短时密集来信会自动静音会话(默认 60 秒内 ≥20 条静音 5 分钟)。": "Ignore & delete adds them to the local block list. Burst inbound mail auto-mutes the chat (default ≥20 in 60s → mute 5 min).",
    "刷新名单": "Refresh list",
    "移出拒收:输入显示名": "Unblock: enter display name",
    "危险区 · 清空本地数据库": "Danger · wipe local database",
    "停止本机身份并重建空库。默认归档旧文件;勾选「永久删除」则不可恢复。": "Stop this identity and rebuild an empty DB. Default archives old files; permanent delete cannot be undone.",
    "输入「清空」以确认": "Type 清空 to confirm",
    "一键清空本地库": "Wipe local database",
    "🔒 聊天记录已加密": "🔒 Chat history is encrypted",
    "输入口令解锁;启用 2FA 的话还需验证器 6 位动态码。": "Enter passphrase to unlock; if 2FA is on, also enter the 6-digit authenticator code.",
    "口令": "Passphrase",
    "2FA 动态码(如已启用)": "2FA code (if enabled)",
    "设口令并加密": "Set passphrase & encrypt",
    "跳过(明文)": "Skip (plaintext)",
    "再输一遍确认": "Confirm again",
    "🔐 首次启动 · 给聊天记录加把锁": "🔐 First launch · lock your chat history",
    "建议现在设一个口令:聊天记录库将用 SQLCipher 加密落盘,每次启动需口令解锁。": "Set a passphrase now: the chat DB will be SQLCipher-encrypted on disk; each launch needs the passphrase.",
    "跳过 = 聊天记录以明文存盘": "Skip = chat history stored in plaintext",
    "(官方 SimpleX 也是这套取舍)。": "(same trade-off as official SimpleX).",
    "关于": "About",
    "会话与密钥只存在本机；网站不存你的会话明文。": "Chats and keys stay on this device; the website does not store your message plaintext.",
    "官网：": "Website: ",
    "充值：": "Top-up: ",
    "数据目录：": "Data folder: ",
    "网络": "Network",
    "私信走 SimpleX SMP/XFTP。网络不通时可改服务器或走 SOCKS5（仅 host:port）。留空 SOCKS = 直连。": "DMs use SimpleX SMP/XFTP. If the network fails, change servers or use SOCKS5 (host:port only). Empty SOCKS = direct.",
    "SMP 服务器": "SMP server",
    "XFTP 服务器（文件）": "XFTP server (files)",
    "SOCKS5 代理（可选）": "SOCKS5 proxy (optional)",
    "保存网络设置": "Save network settings",
    "恢复默认": "Reset defaults",
    "恢复默认 SMP/XFTP，并关闭 SOCKS？": "Reset SMP/XFTP to defaults and turn SOCKS off?",
    "127.0.0.1:1080 或留空": "127.0.0.1:1080 or leave empty",
    "偏好": "Preferences",
    "对齐 SimpleX 本机常规选项。默认关闭；打开后立即生效（身份已启动时）。": "Local SimpleX-style preferences. Off by default; takes effect immediately when identity is running.",
    "自动接受通过「长期地址」连入的联系人": "Auto-accept contacts who connect via your long-term address",
    "不影响一次性邀请；等同官方 /auto_accept": "Does not affect one-time invites; same as official /auto_accept",
    "自动下载对方发来的私信文件": "Auto-download incoming DM files",
    "仍受「托管禁文件」策略限制；大文件会占磁盘": "Still blocked when hosted file transfer is disabled; large files use disk",
    "打开后,本机 agent 可经 /dm/rpc 使用私信、群聊、文件、通话信令与安全设置(需 L4 token)。关掉则 agent 调不通。默认关闭。": "When on, local agents can use DMs, groups, files, call signaling and security settings via /dm/rpc (L4 token). Off by default.",
    "正在恢复本机登录…": "Restoring local session…",
    "启动 SecureDM(初始化身份)": "Start SecureDM (init identity)",
    "启动 SecureDM（初始化身份）": "Start SecureDM (init identity)",
    "未初始化 — 点击启动": "Not initialized — tap to start",
    "点击初始化身份": "Tap to initialize identity",
    "正在初始化…": "Initializing…",
    "正在初始化身份…": "Setting up identity…",
    "初始化失败": "Setup failed",
    "初始化失败 — 点击重试": "Setup failed — tap to retry",
    "点击重试初始化": "Tap to retry setup",
    "重试初始化": "Retry setup",
    "用户": "User",
    "全员离开后清空": "Clears when everyone leaves",
    "群内无人后约30秒清空历史消息": "History clears ~30s after the group is empty",
    "群聊": "Group chat",
    "开放 API(本机 agent)": "Open API (local agent)",
    "允许本机 agent 使用开放 API": "Allow local agents to use Open API",
    "已开启": "On",
    "已关闭": "Off",
    "已保存": "Saved",
    "读取失败": "Failed to load",
    "连接信令…": "Connecting signaling…",
    "已进频道(已静音) · Ctrl+M 开麦": "Joined (muted) · Ctrl+M to unmute",
    "已进频道,等待其他人…": "Joined, waiting for others…",
    "密信 · 恢复会话": "SecureDM · Restore session",
    "SecureDM · 加密私信": "SecureDM · Encrypted DM",
    "错误": "Error",
    "进频默认可静音；Ctrl+M 切麦。网状语音建议 ≤12 人（更稳）；硬上限与群相同（最多 30 人）。关窗约 10–20 秒内从名单消失。": "Join muted by default; Ctrl+M toggles mic. Mesh voice works best ≤12 peers; hard cap matches the group (max 30). Closing the window removes you from the roster in ~10–20s.",
    "进入语音频道失败: ": "Failed to join voice channel: ",
    "未配置铃声 — 来信不响": "No ringtone set — incoming silent",
    "未设置铃声—来信不响": "No ringtone set — incoming silent",
    "文件不存在: ": "File missing: ",
    "已配置: ": "Configured: ",
    "例如 C:\\Sounds\\ping.wav": "e.g. C:\\Sounds\\ping.wav",
    "清空": "Clear",
    "你是群主": "you are owner",
    "(已设密码)": "(password set)",
    "(无密码)": "(no password)",
    "暂无历史(或都已在本地)": "No history yet (or already local)",
    "暂无历史（或都已在本地）": "No history yet (or already local)",
    "您的加密语音通信时长剩余：门禁关闭(免费试用)": "Encrypted voice minutes: gate off (free trial)",
    "即将用尽，请提前兑换": "Running low — redeem soon",
    "语音呼叫中…": "Voice calling…",
    "视频呼叫中…": "Video calling…",
    "等待对方接听…": "Waiting for answer…",
    "视频源不可用,已切换为语音通话": "Camera unavailable — switched to voice",
    "呼叫失败:": "Call failed:",
    "未接听": "Missed",
    "已拒绝来电": "Call declined",
    "请先离开语音频道，再打私信电话": "Leave the voice channel before placing a DM call",
    "请先结束私信通话，再进语音频道": "End the DM call before joining voice channel",
    "先选中联系人": "Select a contact first",
    "已在通话中": "Already in a call",
    "需进群密码": "join password required",
    "对方已挂断": "Peer hung up",
    "对方忙线中": "Peer is busy",
    "对方拒绝了来电": "Peer declined",
    "对方未接听": "Peer did not answer",
    "已接通(E2E 加密通话)": "Connected (E2E encrypted)",
    "接听中…": "Answering…",
    "已接听,建立连接中…": "Answered — connecting…",
    "对方已上线": "Peer is online",
}
# fmt: on

# HTML 块级文案(含 <code> 等),避免被拆成多个文本节点后半英半中
BLOCKS: dict[str, dict[str, str]] = {
    "open_api_help": {
        "zh": "打开后,本机 agent 可经 <code>/dm/rpc</code> 使用私信、群聊、文件、通话信令与安全设置(需 L4 token)。关掉则 agent 调不通。默认关闭。",
        "en": "When enabled, local agents can use DMs, groups, files, call signaling and security settings via <code>/dm/rpc</code> (L4 token required). If off, agents cannot call in. Off by default.",
    },
    "auth_recover_help": {
        "zh": "未找到本机令牌。请粘贴完整启动链接中的 token，或打开带 <code>?token=</code> 的公网/本机地址。",
        "en": "No local token found. Paste the token from your launch link, or open a URL with <code>?token=</code>.",
    },
}


def en_json() -> str:
    items = sorted(EN.items(), key=lambda kv: (-len(kv[0]), kv[0]))
    return json.dumps(dict(items), ensure_ascii=False, indent=None)


def blocks_json() -> str:
    return json.dumps(BLOCKS, ensure_ascii=False, indent=None)


def js_bootstrap() -> str:
    """Return JS snippet: SECUREDM_EN + t/setLang/translateTree (exact-match only)."""
    payload = en_json()
    blocks = blocks_json()
    return f"""
const SECUREDM_EN = {payload};
const SECUREDM_I18N_BLOCKS = {blocks};
function _detectSystemLang(){{
  try{{
    const nav = (navigator.languages && navigator.languages[0]) || navigator.language || navigator.userLanguage || 'zh';
    return String(nav).toLowerCase().startsWith('en') ? 'en' : 'zh';
  }}catch(e){{ return 'zh'; }}
}}
let LANG = 'zh';
try {{
  const s = localStorage.getItem('securedm_lang');
  if (s === 'en' || s === 'zh') LANG = s;
  else LANG = _detectSystemLang();
}} catch (e) {{ LANG = _detectSystemLang(); }}
function t(s) {{
  // 仅整句精确匹配,禁止子串替换(否则「设置/关闭/私信」会嵌进长句变成中英夹杂)
  if (s == null) return s;
  if (LANG !== 'en') return s;
  const k = String(s);
  if (Object.prototype.hasOwnProperty.call(SECUREDM_EN, k)) return SECUREDM_EN[k];
  const trim = k.trim();
  if (trim !== k && Object.prototype.hasOwnProperty.call(SECUREDM_EN, trim)) {{
    return k.replace(trim, SECUREDM_EN[trim]);
  }}
  return k;
}}
function _i18nTrAttr(el, attr) {{
  const v = el.getAttribute(attr);
  if (!v || !/[\\u4e00-\\u9fff]/.test(v)) return;
  const key = 'i18n' + attr;
  if (!el.dataset[key]) el.dataset[key] = v;
  el.setAttribute(attr, t(el.dataset[key]));
}}
function _i18nRestoreAttr(el, attr) {{
  const key = 'i18n' + attr;
  if (el.dataset[key]) el.setAttribute(attr, el.dataset[key]);
}}
function applyI18nBlocks() {{
  document.querySelectorAll('[data-i18n-block]').forEach((el) => {{
    const k = el.getAttribute('data-i18n-block');
    const pack = SECUREDM_I18N_BLOCKS[k];
    if (!pack) return;
    el.innerHTML = (LANG === 'en' ? pack.en : pack.zh) || '';
  }});
}}
function translateTree(root) {{
  const base = root || document.body;
  if (!base) return;
  applyI18nBlocks();
  const walk = (node) => {{
    if (!node) return;
    if (node.nodeType === 3) {{
      const raw = node.nodeValue;
      if (!raw || !/[\\u4e00-\\u9fff]/.test(raw)) return;
      // 父级已是 data-i18n-block 则跳过,避免与整块文案打架
      try {{ if (node.parentElement && node.parentElement.closest('[data-i18n-block]')) return; }} catch (e) {{}}
      if (node._i18nZh == null) node._i18nZh = raw;
      node.nodeValue = (LANG === 'en') ? t(node._i18nZh) : node._i18nZh;
      return;
    }}
    if (node.nodeType !== 1) return;
    const tag = (node.tagName || '').toLowerCase();
    if (tag === 'script' || tag === 'style') return;
    if (tag === 'textarea' || tag === 'code' || tag === 'pre') return;
    if (node.id === 'inviteLink' || node.id === 'acceptLink' || node.id === 'vxCode') return;
    ['placeholder', 'title', 'aria-label'].forEach((a) => {{
      if (LANG === 'en') _i18nTrAttr(node, a);
      else _i18nRestoreAttr(node, a);
    }});
    const kids = node.childNodes;
    for (let i = 0; i < kids.length; i++) walk(kids[i]);
  }};
  walk(base);
  document.documentElement.lang = LANG === 'en' ? 'en' : 'zh-CN';
  try {{
    if (typeof syncTrayUnread === 'function') syncTrayUnread();
    else {{
      const m = String(document.title || '').match(/^\\((\\d+)\\)\\s/);
      document.title = m ? ('('+m[1]+') '+t('密信')) : t(document.title.indexOf('恢复')>=0 || document.title.indexOf('Restore')>=0 ? '密信 · 恢复会话' : '密信');
    }}
  }} catch (e) {{}}
  document.querySelectorAll('.lang-switch').forEach((sw) => {{
    sw.querySelectorAll('button').forEach((btn) => {{
      const lab = (btn.textContent || '').trim().toLowerCase();
      const isEn = lab === 'en' || lab === 'english';
      const isZh = lab === '中文' || lab === 'zh' || lab === 'chinese';
      if (isEn) btn.classList.toggle('on', LANG === 'en');
      else if (isZh) btn.classList.toggle('on', LANG === 'zh');
    }});
  }});
}}
function setLang(l) {{
  LANG = (l === 'en') ? 'en' : 'zh';
  try {{ localStorage.setItem('securedm_lang', LANG); }} catch (e) {{}}
  translateTree(document.body);
  try {{ if (typeof renderSessionList === 'function') renderSessionList(); }} catch (e) {{}}
  try {{ if (typeof _gvRenderPeers === 'function') _gvRenderPeers(); }} catch (e) {{}}
  try {{ if (typeof _gvRefreshCapHint === 'function') _gvRefreshCapHint(); }} catch (e) {{}}
  try {{ if (typeof loadOpenApiSettings === 'function') loadOpenApiSettings(); }} catch (e) {{}}
  try {{ if (typeof loadNotifySettings === 'function') loadNotifySettings(); }} catch (e) {{}}
  try {{ if (typeof _paintSignalStatus === 'function') _paintSignalStatus(); }} catch (e) {{}}
  try {{ if (typeof syncTrayUnread === 'function') syncTrayUnread(); }} catch (e) {{}}
  try {{
    if (typeof gvState !== 'undefined' && gvState && gvState.plan && typeof _gvApplyPlan === 'function') {{
      _gvApplyPlan(gvState.plan);
    }}
  }} catch (e) {{}}
  try {{
    const cs = document.getElementById('callStatus');
    if (cs && cs.dataset && cs.dataset.i18nStatus && typeof setCallStatus === 'function') {{
      setCallStatus(cs.dataset.i18nStatus);
    }}
  }} catch (e) {{}}
  try {{
    const gs = document.getElementById('gvStatus');
    if (gs && gs.dataset && gs.dataset.i18nStatus && typeof _gvSetStatus === 'function') {{
      _gvSetStatus(gs.dataset.i18nStatus);
    }}
  }} catch (e) {{}}
  try {{
    if (typeof gState !== 'undefined' && gState && gState.uiBound && gState.room) {{
      if (typeof setGroupRoomTitle === 'function') setGroupRoomTitle(gState.room);
      if (typeof setGroupConnectedSub === 'function') {{
        const extra = gState.lastSeq ? ((LANG==='en'?('History to #'+gState.lastSeq):('历史至 #'+gState.lastSeq))) : '';
        setGroupConnectedSub(extra);
      }}
      if (typeof renderGroupMembers === 'function') renderGroupMembers();
    }}
  }} catch (e) {{}}
}}
let _i18nMo = null;
function _i18nWatch() {{
  if (_i18nMo) try {{ _i18nMo.disconnect(); }} catch (e) {{}}
  _i18nMo = new MutationObserver(() => {{
    if (LANG !== 'en') return;
    if (_i18nMo._busy) return;
    _i18nMo._busy = true;
    requestAnimationFrame(() => {{ try {{ translateTree(document.body); }} catch (e) {{}} _i18nMo._busy = false; }});
  }});
  try {{
  _i18nMo.observe(document.body, {{ childList: true, subtree: true }});
  }} catch (e) {{}}
}}
(function(){{
  const _a = window.alert.bind(window);
  const _c = window.confirm.bind(window);
  window.alert = function(msg){{ return _a(typeof t==='function' ? t(String(msg==null?'':msg)) : msg); }};
  window.confirm = function(msg){{ return _c(typeof t==='function' ? t(String(msg==null?'':msg)) : msg); }};
}})();
"""


if __name__ == "__main__":
    print(len(EN), "entries")
