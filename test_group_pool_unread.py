# -*- coding: utf-8 -*-
"""方案 C：多群 WS 常连池 + 群/私信未读角标 回归测试（Node VM 实跑提取的 JS）。"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from test_group_leave_semantics import _js_fn, _src

ROOT = Path(__file__).resolve().parent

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
let now = 1700000000000;
const RealDate = Date;
globalThis.Date = class extends RealDate {
  constructor(...a) { super(...(a.length ? a : [now])); }
  static now() { return now; }
};
const allWS = [];
const leaves = [];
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
const TOKEN = 'tok';
const GROUP_LIMITS = { room: 32, name: 24, invite: 64 };
let _sessionLeader = true;
const document = { title: '' };
const _unread = { dm: {}, group: {} };
let cur = null;
let _titleFlashTimer = null;
let previewSaved = {};
function loadGroupRooms() {
  try { return JSON.parse(localStorage.getItem('chatroom_rooms') || '[]'); } catch (e) { return []; }
}
function saveGroupRooms(list) { localStorage.setItem('chatroom_rooms', JSON.stringify(list)); previewSaved = list; }
function upsertGroupRoom() {}
function renderSessionList() {}
function syncTrayUnread() { document.title = unreadTotal() > 0 ? '(' + unreadTotal() + ') 密信' : '密信'; }
function playIncoming() {}
function _isMentionMe() { return false; }
function t(s) { return s; }
function _prepareGroupMsg(m, room) { m._text = m.body && m.body.text ? m.body.text : 'x'; return m; }
function _hasSubtle() { return false; }
function _gb64(b) { return ''; }
function _clipStr(s, n) { return String(s || '').slice(0, n); }
function _groupJoinSecret() { return 'sec'; }
function loadRoomInviteKeys() { return {}; }
function saveRoomInviteKey() {}
async function groupSign() { return ''; }
function chatroomWsUrl() { return 'ws://test/chat'; }
function _markGroupReplaced() {}
function _memberE2EKeyOk() { return false; }
async function _distributeRoomKey() {}
const GroupE2E = { curKey: () => null };
const gState = {
  ws: null, wsRoom: '', room: '', id: { user_id: 'u1', pubRaw: null },
  displayName: 'U1', pendingInvite: '', inviteKey: '', members: {}, lastSeq: 0,
  uiBound: true, msgIds: new Set(), reconnectTimer: null, switching: false,
  connGen: 0, owner: '', muted: new Set(), hasInvite: false, banned: [],
  replaced: false, announcedJoin: false, historyAnnounced: false,
  joinBurst: 0, joinBurstAt: 0, joinedRooms: loadJoinedRooms(),
};
saveGroupRooms([{ room: 'A' }, { room: 'B' }, { room: 'C' }, { room: 'D' }, { room: 'E' }]);

__EXTRACTED__

(async () => {
  // 群 A 前台连接，B/C/D/E 在 85 秒宽限内
  markJoinedRoom('A'); markJoinedRoom('B'); markJoinedRoom('C'); markJoinedRoom('D'); markJoinedRoom('E');
  gState.room = 'A';
  const wsA = new WebSocket(chatroomWsUrl());
  wsA.readyState = 1;
  gState.ws = wsA; gState.wsRoom = 'A';
  localStorage.setItem('securedm_group_ws_cap', '4');
  assert.strictEqual(groupWsCap(), 4);

  _syncGroupPool();
  // 含前台 A 共 4 条：3 个后台群常连，最久未活动的 1 个被淘汰
  assert.strictEqual(_activeWsSlots(), 4, '前台1 + 后台3 = 4 条 WS');
  const liveRooms = Object.keys(gPool);
  assert.strictEqual(liveRooms.length, 3, '后台池应恰有 3 条连接');
  assert.ok(liveRooms.indexOf('E') >= 0, '新加入的 E 应胜出');
  const B = liveRooms[0];
  assert.strictEqual(typeof gPool[B].ws.onopen, 'function');
  await gPool[B].ws.onopen();
  const joinB = gPool[B].ws.sent.find(x => x.type === 'join');
  assert.ok(joinB && joinB.room === B && joinB.user_id === 'u1', '后台 join 应携带房间与身份');
  gPool[B].ws.readyState = 1;
  await gPool[B].ws.onmessage({ data: JSON.stringify({ type: 'joined', room: B, members: [], owner: 'u2' }) });
  assert.strictEqual(leaves.length, 0, '后台保活不得发送 leave');

  // 后台群收到他人消息 → 未读 +1 + 预览更新
  await gPool[B].ws.onmessage({ data: JSON.stringify({
    type: 'msg', room: B, user_id: 'u2', body: { kind: 'ctext', text: 'hello B' },
  }) });
  assert.strictEqual(_unread.group[B], 1, '后台群消息应计入群未读');
  assert.strictEqual(previewSaved.find(x => x.room === B).preview, 'hello B');

  // 私信未读与群未读并存，总数正确
  bumpUnread('dm', 'dm-user', 1);
  assert.strictEqual(_unread.dm['dm-user'], 1, '私信未读应单独计数');
  assert.strictEqual(unreadTotal(), 2, '群与私信未读合计为 2');
  await new Promise(r => setTimeout(r, 0));
  assert.ok(document.title.indexOf('(2)') === 0, '标题应显示总未读');

  // 当前前台群 A 收到消息不清未读（A 为 active）
  cur = { kind: 'group', room: 'A' };
  bumpUnread('group', 'A', 1);
  assert.strictEqual(_unread.group.A, undefined, '当前打开的群不应计未读');

  // 显式从后台池离开 B：发 leave 并清标记
  _closeBgGroup(B, 'leave');
  assert.strictEqual(leaves.length, 1, '显式离开后台群应发 leave');
  assert.strictEqual(leaves[0].room, B);
  assert.ok(!isJoinedRoomBg(B), '离开后不应标已加入');

  // 本地上限设置生效
  localStorage.setItem('securedm_group_ws_cap', '15');
  assert.strictEqual(groupWsCap(), 15);
  console.log('PLAN_C_JS_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""


def test_group_pool_live_unread_and_cap():
    src = _src()
    fns = [
        "loadJoinedRooms", "saveJoinedRooms", "markJoinedRoom",
        "unmarkJoinedRoom", "isJoinedRoomBg", "groupWsCap", "_isBgLive",
        "_closeBgGroup", "_activeWsSlots", "_evictBgIfNeeded", "_syncGroupPool",
        "bumpUnread", "clearUnread", "unreadTotal", "syncTrayUnread",
        "_bgE2EOnJoined", "_bgMaybeSendNewMemberKey", "_openBgGroup",
    ]
    js = HARNESS.replace("__EXTRACTED__", "\n\n".join(_js_fn(src, name) for name in fns))
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
        fh.write(js)
        path = Path(fh.name)
    try:
        out = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, f"node harness failed:\n{out.stdout}\n{out.stderr}"
        assert "PLAN_C_JS_OK" in out.stdout
    finally:
        path.unlink(missing_ok=True)


def test_plan_c_wiring_and_i18n():
    s = _src()
    assert "const gPool={};" in s
    assert "function _openBgGroup(room){" in s
    assert "function _syncGroupPool(){" in s
    assert "if(gPool[room]) _closeBgGroup(room,'soft');" in s
    assert "loadContacts(); // 私信未读:无论当前在私信还是群" in s
    assert "},25000);" in s
    assert 'id="groupWsCap"' in s
    assert "function saveGroupWsCap()" in s
    pack = (ROOT / "securedm_i18n_pack.py").read_text(encoding="utf-8")
    assert '"后台群常连上限": "Background group connections limit"' in pack
    assert '"后台常连：实时收消息并计未读；点「离开群」才退群"' in pack
    rd = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "多群后台常连（方案 C）" in rd
