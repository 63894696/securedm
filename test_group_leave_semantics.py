# -*- coding: utf-8 -*-
"""方案 B：显式离群语义回归测试。

- 换群/切私信只 soft 关闭旧群 socket，不发 leave（服务端保留成员身份 90 秒宽限）。
- 只有显式「离开群」才发 leave，立即移除成员并清本地会话。
- 「已加入·后台」标记与服务端离线宽限对齐，超时后自动不再显示。
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _src():
    return (ROOT / "securedm_web.py").read_text(encoding="utf-8").replace("\r\n", "\n")


def _js_fn(src: str, name: str) -> str:
    marker = "function " + name + "("
    i = src.index(marker)
    if i >= 6 and src[i - 6:i] == "async ":
        i -= 6
    j = src.index("{", i)
    depth = 0
    quote = None
    k = j
    while k < len(src):
        c = src[k]
        if quote:
            if c == "\\":
                k += 2
                continue
            if c == quote:
                quote = None
        else:
            if c in "'\"`":
                quote = c
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return src[i:k + 1]
        k += 1
    raise AssertionError("unterminated JS function: " + name)


HARNESS = r"""
const assert = require('assert');
let store = {};
const gPool = {};
const JOINED_ROOMS_KEY = 'securedm_joined_rooms';
const JOINED_BG_WINDOW_MS = 85000;
const localStorage = {
  getItem: k => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: k => { delete store[k]; },
};
const RealDate = Date;
let now = 1700000000000;
globalThis.Date = class extends RealDate {
  constructor(...a) { super(...(a.length ? a : [now])); }
  static now() { return now; }
};
const allWS = [];
globalThis.WebSocket = class FakeWS {
  constructor(url) {
    this.url = url; this.readyState = 0; this.sent = [];
    this.onopen = null; this.onmessage = null; this.onclose = null; this.onerror = null;
    allWS.push(this);
  }
  send(s) {
    const o = JSON.parse(s);
    this.sent.push(o);
    if (o.type === 'leave') leaves.push(o);
  }
  close(code) {
    this.readyState = 3;
    if (this.onclose) this.onclose({ code: code || 1000 });
  }
};
const leaves = [];
const TOKEN = 'tok';
const GROUP_LIMITS = { room: 32, name: 32, invite: 128 };
let _sessionLeader = true;
const gvState = { active: false, chatRoom: '' };
const noop = () => {};
function setCtx() {}
function setGroupConnectedSub() {}
function requestGroupHistory() {}
function renderSessionList() {}
function renderGroupMembers() {}
function appendGroupSys() {}
function clearUnread() {}
function saveGroupRooms() {}
function loadGroupRooms() { return [{ room: 'A' }, { room: 'B' }]; }
function upsertGroupRoom() {}
function persistDraft() {}
function clearReply() {}
function toggleChatSearch() {}
function restoreDraft() {}
function refreshTaskRail() {}
function setGroupRoomTitle() {}
function _gvShowHeadPlan() {}
function gvRefreshPlan() {}
function setComposerMode() {}
function hideTaskRail() {}
function esc(x) { return String(x == null ? '' : x); }
function t(x) { return x; }
function leaveGroupVoice() {}
function _isQuietPresence() { return false; }
function _prepareGroupMsg(m) { return m; }
function appendGroupMsg() {}
function playIncoming() {}
function _isMentionMe() { return false; }
function _setChatBadge() {}
function bumpUnread() {}
function _groupE2EOnJoined() {}
function _gvLocalHistoryHigh() { return 0; }
function _markGroupReplaced() {}
function _closeBgGroup() {}
function _maybeSendNewMemberKey() {}
function _rotateRoomKey() {}
function _hasSubtle() { return false; }
function _gb64() { return ''; }
function _groupJoinSecret() { return 'sec'; }
function loadRoomInviteKeys() { return {}; }
function _clipStr(s, n) { return String(s || '').slice(0, n); }
async function groupSign() { return ''; }
async function ensureGroupIdentity() {}
function chatroomWsUrl() { return 'ws://test/chat'; }
const gState = {
  ws: null, wsRoom: '', room: '', id: { user_id: 'u1', pubRaw: null },
  displayName: 'U1', pendingInvite: '', inviteKey: '', members: {}, lastSeq: 0,
  uiBound: true, msgIds: new Set(), reconnectTimer: null, switching: false,
  connGen: 0, owner: '', muted: new Set(), hasInvite: false, banned: [],
  replaced: false, announcedJoin: false, historyAnnounced: false,
  joinBurst: 0, joinBurstAt: 0, joinedRooms: loadJoinedRooms(),
};
let cur = null;
const _rendered = new Map();
const document = {
  getElementById: id => {
    if (id === 'chatHead') return { classList: { add() {}, remove() {} } };
    return { style: {}, textContent: '', innerHTML: '', classList: { remove() {}, toggle() {} } };
  }
};
function alert() {}

__EXTRACTED__

(async () => {
  // 进群 A：连上并收到 joined
  await openGroupChat('A');
  let wsA = allWS[allWS.length - 1];
  wsA.readyState = 1;
  await wsA.onopen();
  await wsA.onmessage({ data: JSON.stringify({ type: 'joined', room: 'A', members: [], owner: 'u1' }) });
  assert.strictEqual(leaves.length, 0, 'joined 不应发 leave');
  assert.ok(isJoinedRoomBg('A'), 'joined 后应标记 A 为已加入');

  // 换群 A -> B：soft 关闭旧 socket，不发 leave
  now += 5000;
  await openGroupChat('B');
  assert.strictEqual(leaves.length, 0, '换群不得发送 leave 帧');
  assert.ok(isJoinedRoomBg('A'), '换群后 A 在离线宽限内仍应保持「已加入·后台」');
  let wsB = allWS[allWS.length - 1];
  wsB.readyState = 1;
  await wsB.onopen();
  await wsB.onmessage({ data: JSON.stringify({ type: 'joined', room: 'B', members: [], owner: 'u1' }) });
  assert.strictEqual(leaves.length, 0, 'B joined 不应发 leave');

  // 90 秒宽限过后，A 的后台标记自动失效
  now += 90000;
  assert.ok(!isJoinedRoomBg('A'), '超过服务端离线宽限后 A 不应再标「已加入·后台」');

  // 显式离开当前群 B：必须发 leave，且清除本地会话与标记
  cur = { kind: 'group', room: 'B' };
  gState.room = 'B';
  leaveCurrentGroup();
  assert.strictEqual(leaves.length, 1, '显式离开应发送 1 条 leave 帧');
  assert.strictEqual(leaves[0].type, 'leave');
  assert.strictEqual(leaves[0].room, 'B');
  assert.strictEqual(leaves[0].user_id, 'u1');
  assert.strictEqual(gState.room, '');
  assert.ok(!isJoinedRoomBg('B'), '显式离开后应清除后台标记');
  console.log('PLAN_B_JS_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""


def test_group_switch_does_not_leave_but_explicit_leave_does():
    src = _src()
    fns = [
        "loadJoinedRooms", "saveJoinedRooms", "markJoinedRoom",
        "unmarkJoinedRoom", "isJoinedRoomBg", "_closeGroupWs",
        "connectGroupWs", "openGroupChat", "leaveCurrentGroup",
    ]
    js = HARNESS.replace("__EXTRACTED__", "\n\n".join(_js_fn(src, name) for name in fns))
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
        fh.write(js)
        path = Path(fh.name)
    try:
        out = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, f"node harness failed:\n{out.stdout}\n{out.stderr}"
        assert "PLAN_B_JS_OK" in out.stdout
    finally:
        path.unlink(missing_ok=True)


def test_plan_b_wiring_and_i18n():
    s = _src()
    # 换群路径必须 soft 关闭；显式离开路径保持发 leave
    assert "if(gState.ws) _closeGroupWs(true);" in s
    assert "_closeGroupWs(false); // 显式离开：发 leave，服务端立即移除成员" in s
    assert "JOINED_BG_WINDOW_MS=85000" in s
    assert 'id="groupLeaveBtn"' in s
    assert "onclick=\"leaveCurrentGroup()\"" in s
    assert "已加入·后台" in s
    assert "function pauseGroupSession()" in s
    # 服务端保留 leave 立即移除 / 断线宽限语义
    relay = (ROOT / "chatroom_relay.py").read_text(encoding="utf-8")
    assert 'elif mtype == "leave":' in relay
    assert "_OFFLINE_DROP_SEC = int(os.environ.get(\"CHATROOM_OFFLINE_DROP_SEC\", \"90\"))" in relay
    # 英文翻译包同步
    pack = (ROOT / "securedm_i18n_pack.py").read_text(encoding="utf-8")
    assert '"离开群": "Leave group"' in pack
    assert '"已加入": "Joined"' in pack
    assert '"已加入·后台": "Joined · background"' in pack
