# -*- coding: utf-8 -*-
"""本地确定性徽标 + 本地标签色/emoji 回归测试（纯本地，不上传不同步）。"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from test_group_leave_semantics import _js_fn, _src

ROOT = Path(__file__).resolve().parent

HARNESS = r"""
const assert = require('assert');
let store = {};
const localStorage = {
  getItem: k => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: k => { delete store[k]; },
};
const BADGE_KEY = 'securedm_session_badges';
const BADGE_COLORS = ['#2f8f83','#c98a4b','#6b7f9e','#9b6f8e','#6d8c5a','#b06a5b','#4f8296','#8c7a52'];
const BADGE_EMOJIS = ['','🔒','💬','📌','⭐','🎯','🧩','🌿','🔥','🎨','🛠️','📚'];
function esc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
function t(s){ return s; }
function renderSessionList(){}
__EXTRACTED__

// 确定性：同一会话每次得到相同底色与首字
const a1 = _badgeHtml('dm', 42, 'Alice');
const a2 = _badgeHtml('dm', 42, 'Alice');
assert.strictEqual(a1, a2);
assert.ok(a1.indexOf('>A<') > 0, '默认取显示名首字符');
assert.ok(a1.indexOf('class="cbadge"') > 0, '私信为圆形');
const g1 = _badgeHtml('group', 'team-1', 'team-1');
assert.ok(g1.indexOf('class="cbadge g"') > 0, '群为圆角方形');
assert.ok(g1.indexOf('>T<') > 0, '首字符大写');

// 自定义 emoji 与颜色只落 localStorage，受白名单约束
setBadgePref('dm:42', { emoji: '⭐', color: 3 });
assert.ok(loadBadgePrefs()['dm:42']);
const a3 = _badgeHtml('dm', 42, 'Alice');
assert.ok(a3.indexOf('⭐') > 0, '自定义 emoji 生效');
assert.ok(a3.indexOf(BADGE_COLORS[3]) > 0, '自定义颜色生效');

// 非白名单 emoji 被忽略，防注入
setBadgePref('dm:42', { emoji: '<img src=x onerror=alert(1)>' });
const a4 = _badgeHtml('dm', 42, 'Alice');
assert.ok(a4.indexOf('<img') < 0, '非法 emoji 不得进 DOM');
assert.ok(a4.indexOf('>A<') > 0, '回落首字符');

// 清空自定义
setBadgePref('dm:42', { emoji: '', color: '' });
assert.ok(!loadBadgePrefs()['dm:42'], '清空后不留配置项');
console.log('LOCAL_BADGES_OK');
"""


def test_local_badges_deterministic_and_safe():
    src = _src()
    fns = ["_badgeHash", "loadBadgePrefs", "saveBadgePrefs", "_badgeHtml",
           "_setChatBadge", "openBadgePicker", "setBadgePref"]
    js = HARNESS.replace("__EXTRACTED__", "\n\n".join(_js_fn(src, name) for name in fns))
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
        fh.write(js)
        path = Path(fh.name)
    try:
        out = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, f"node harness failed:\n{out.stdout}\n{out.stderr}"
        assert "LOCAL_BADGES_OK" in out.stdout
    finally:
        path.unlink(missing_ok=True)


def test_badge_wiring_and_i18n():
    s = _src()
    assert "const BADGE_KEY='securedm_session_badges';" in s
    assert "function _badgeHtml(kind, id, name){" in s
    assert "function openBadgePicker(ev, key){" in s
    assert 'id="chatBadge"' in s
    assert "_setChatBadge('dm'" in s
    assert "_setChatBadge('group'" in s
    pack = (ROOT / "securedm_i18n_pack.py").read_text(encoding="utf-8")
    assert '"本地徽标（不同步给任何人）": "Local badge (never synced)"' in pack
