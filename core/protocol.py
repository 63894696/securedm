# -*- coding: utf-8 -*-
"""跨端协议常量（单一事实来源）。

所有客户端（桌面 Win/Linux、Android）必须对齐这些值。
本文件由 conformance 测试校验，防止各端协议漂移。

来源：securedm_groupchat_e2e.py / securedm_web.py 内嵌 GroupE2E。
"""
from __future__ import annotations

# ── 群聊 E2E 套件 ──────────────────────────────────────────────
SUITE_RUST = 0x01          # X25519 + ML-KEM / XChaCha20-Poly1305 (conduit 原生)
SUITE_WEB_AESGCM = 0x02    # X25519 + AES-256-GCM，与 WebCrypto 逐字节互通（推荐/默认）
SUPPORTED_SUITES = (SUITE_RUST, SUITE_WEB_AESGCM)

# ── 房间钥派生参数（suite=2）───────────────────────────────────
HKDF_HASH = "sha256"
HKDF_SALT = b"\x00" * 32
HKDF_INFO = b"securedm-roomkey-v1"
AES_GCM_KEY_BITS = 256

# ── key-dist / 消息信封字段 ───────────────────────────────────
MSG_KIND_CTEXT = "ctext"        # 密文正文（唯一允许上线的正文形式）
MSG_KIND_KEYDIST = "key-dist"   # 定向房间钥分发
E2E_KEY_TYPE = "e2e-key"        # join 时公钥签名的 type 字段
JOIN_CLAIM_PREFIX = "join-claim:"  # 防顶号凭据签名前缀

# ── 连接/房间 ─────────────────────────────────────────────────
VOICE_ROOM_PREFIX = "voice-"
INBOX_ROOM_PREFIX = "inbox-"
CALL_ROOM_PREFIX = "call-"

# ── 协议版本（用于 conformance 标记；非 MCP 协议）────────────
SECUREDM_PROTOCOL = "securedm-2"

# ── Web 端 suite=2 公告 ───────────────────────────────────────
ANNOUNCE_SUITES = (SUITE_WEB_AESGCM,)  # 端上当前只公告 suite=2
