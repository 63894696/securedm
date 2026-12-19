# -*- coding: utf-8 -*-
"""A1: e2e_x25519 身份绑定 回归测试（Python 客户端验证 + canonical 一致性）"""
from __future__ import annotations

import base64
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _cc():
    spec = importlib.util.spec_from_file_location("chatroom_client", ROOT / "chatroom_client.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["chatroom_client"] = mod
    spec.loader.exec_module(mod)
    return mod


def _member(bob, xpub_bytes, *, sign_room="room-x", sig_identity=None):
    xp = base64.b64encode(xpub_bytes).decode()
    ident = sig_identity or bob
    sig = ident.sign(_canonical({
        "type": "e2e-key", "room": sign_room,
        "user_id": bob.user_id, "x25519": xp,
    }))
    return {
        "user_id": bob.user_id,
        "display_name": "Bob",
        "pubkey": base64.b64encode(bob.pub_bytes).decode(),
        "e2e_x25519": xp,
        "e2e_x25519_sig": sig,
    }


cc = _cc()
_canonical = cc._canonical


def test_chatroom_client_accepts_signed_e2e_key():
    bob = cc.Identity.generate()
    client = cc.ChatClient("ws://example.invalid", "room-x", "N", cc.Identity.generate())
    m = _member(bob, bytes(range(32)))
    client._collect_e2e_pub(m["user_id"], "", m["e2e_x25519"],
                            pubkey=m["pubkey"], e2e_x25519_sig=m["e2e_x25519_sig"])
    ent = client.member_pubs.get(bob.user_id)
    assert ent and ent.get("x25519") == bytes(range(32))


def test_chatroom_client_rejects_tampered_pub_or_sig():
    bob = cc.Identity.generate()
    eve = cc.Identity.generate()
    client = cc.ChatClient("ws://example.invalid", "room-x", "N", cc.Identity.generate())
    m = _member(bob, bytes(range(32)))
    # 1) 中继把 e2e_x25519 换成 Eve 的公钥，保留 Bob 的 pubkey/sig
    swapped = dict(m, e2e_x25519=base64.b64encode(bytes([9] * 32)).decode())
    client._collect_e2e_pub(bob.user_id, "", swapped["e2e_x25519"],
                            pubkey=swapped["pubkey"], e2e_x25519_sig=swapped["e2e_x25519_sig"])
    assert bob.user_id not in client.member_pubs
    # 2) 中继连 pubkey 一起换 Eve 的：指纹 != user_id
    forged = dict(m, pubkey=base64.b64encode(eve.pub_bytes).decode())
    client._collect_e2e_pub(bob.user_id, "", forged["e2e_x25519"],
                            pubkey=forged["pubkey"], e2e_x25519_sig=forged["e2e_x25519_sig"])
    assert bob.user_id not in client.member_pubs
    # 3) 缺签名/缺 pubkey 一律拒绝(不回落明文/不参与分发)
    client._collect_e2e_pub(bob.user_id, "", m["e2e_x25519"])
    assert bob.user_id not in client.member_pubs


def test_canonical_matches_js_schema():
    # 与 securedm_web.py canon() 的字段/序一致（sort_keys、紧凑、UTF-8、无空格）
    b = _canonical({"type": "e2e-key", "room": "r1", "user_id": "u1", "x25519": "abc+/="})
    assert b == b'{"room":"r1","type":"e2e-key","user_id":"u1","x25519":"abc+/="}'
