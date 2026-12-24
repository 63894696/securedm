# -*- coding: utf-8 -*-
"""本地聊天记录导出/备份 回归测试（Node VM 实跑 + 静态断言）。"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from test_group_leave_semantics import _js_fn, _src

ROOT = Path(__file__).resolve().parent

HARNESS = r"""
const assert = require('assert');
const downloads = [];
globalThis.Blob = class FakeBlob {
  constructor(parts, opts){ this.parts = parts; this.type = opts && opts.type || ''; }
};
globalThis.URL = { createObjectURL: b => { downloads.push(b); return 'blob:fake'; }, revokeObjectURL: () => {} };
const document = {
  body: { appendChild: () => {} },
  createElement: tag => ({ tag, href: '', download: '', click() { this.clicked = true; downloads[downloads.length-1].name = this.download; } }),
  getElementById: id => ({ style: {}, textContent: '' }),
};
let cur = null;
let _dmContacts = [];
const gState = { room: '', exportLog: [] };
function _parseMsgTs(ts){ return Number(ts) || NaN; }
function _fmtClock(ms){ const d=new Date(ms); return String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0'); }
function alert(m){ throw new Error('unexpected alert: ' + m); }
const history = {
  '7': [
    { id: 1, dir: 'them', text: 'hello', ts: 1766600000000 },
    { id: 2, dir: 'me', text: 'hi', ts: 1766600060000 },
  ],
};
async function api(url){
  const m = /contact=(\d+)/.exec(url);
  return { ok: true, output: { messages: (m && history[m[1]]) || [] } };
}
__EXTRACTED__

(async () => {
  // 私信 JSON 导出
  cur = { kind: 'dm', contact_id: 7, display_name: 'Alice' };
  await exportCurrentChat('json');
  assert.strictEqual(downloads.length, 1);
  assert.ok(downloads[0].name.indexOf('securedm-dm-Alice-') === 0, downloads[0].name);
  const j = JSON.parse(downloads[0].parts.join(''));
  assert.strictEqual(j.kind, 'dm');
  assert.strictEqual(j.messages.length, 2);
  assert.strictEqual(j.messages[0].text, 'hello');

  // 私信 TXT 导出
  await exportCurrentChat('txt');
  assert.strictEqual(downloads.length, 2);
  assert.ok(downloads[1].name.endsWith('.txt'));
  assert.ok(downloads[1].parts.join('').indexOf('我: hi') > 0);

  // 群聊导出仅含当前已同步历史
  cur = { kind: 'group', room: 'team-1' };
  gState.room = 'team-1';
  gState.exportLog = [{ seq: 3, user_id: 'u2', display_name: 'Bob', text: 'secret', ts: 1766600100000 }];
  await exportCurrentChat('json');
  const gj = JSON.parse(downloads[2].parts.join(''));
  assert.strictEqual(gj.kind, 'group');
  assert.strictEqual(gj.messages.length, 1);
  assert.strictEqual(gj.messages[0].text, 'secret');

  // 全部私信备份
  _dmContacts = [{ contact_id: 7, display_name: 'Alice' }, { contact_id: 8, display_name: 'Bob' }];
  await exportAllDmBackup();
  const bj = JSON.parse(downloads[3].parts.join(''));
  assert.strictEqual(bj.kind, 'dm-backup');
  assert.strictEqual(bj.contacts.length, 2);
  assert.strictEqual(bj.contacts[0].messages.length, 2);
  assert.strictEqual(bj.contacts[1].messages.length, 0);
  console.log('LOCAL_EXPORT_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""


def test_local_export_behavior():
    src = _src()
    fns = ["_downloadLocalFile", "_safeFileName", "_fmtExportTs",
           "exportCurrentChat", "exportAllDmBackup"]
    js = HARNESS.replace("__EXTRACTED__", "\n\n".join(_js_fn(src, name) for name in fns))
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
        fh.write(js)
        path = Path(fh.name)
    try:
        out = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, f"node harness failed:\n{out.stdout}\n{out.stderr}"
        assert "LOCAL_EXPORT_OK" in out.stdout
    finally:
        path.unlink(missing_ok=True)


def test_export_wiring_i18n_readme():
    s = _src()
    assert "function _recordGroupExport(mm){" in s
    assert "onclick=\"closeMoreMenu();exportCurrentChat('json')\"" in s
    assert "onclick=\"closeMoreMenu();exportCurrentChat('txt')\"" in s
    assert "onclick=\"exportAllDmBackup()\"" in s
    assert "function _downloadLocalFile(name, text, mime){" in s
    pack = (ROOT / "securedm_i18n_pack.py").read_text(encoding="utf-8")
    assert '"本机聊天记录备份": "Local chat backup"' in pack
    rd = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "本地徽标与聊天记录导出" in rd
