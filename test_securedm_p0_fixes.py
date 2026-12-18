"""SecureDM P0 修复回归门禁(2026-12-19)。

覆盖四项修复:
  1. 中继 unauthorized 可见 + 停止自动重连刷屏
  2. 联系人级 timedMessages 持久偏好导致收发显示不一致
  3. 「方向+全文」去重吞掉同文消息
  4. 文件接收只凭事件、不核验落盘

运行: python -m pytest test_securedm_p0_fixes.py -q
不启动 SimpleX / 中继服务。
"""
from __future__ import annotations

import asyncio
import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "securedm_web.py"
RUNTIME = ROOT / "simplex_runtime.py"
INTEGRITY = ROOT / "simplex_integrity.py"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_source_files_compile():
    import py_compile
    for p in (WEB, RUNTIME, INTEGRITY):
        py_compile.compile(str(p), doraise=True)


def test_page_js_syntax():
    if not shutil.which("node"):
        pytest.skip("node 不可用")
    src = _read(WEB)
    m = re.search(r'_PAGE = r"""(.*?)"""\n', src, re.S)
    assert m, "找不到 _PAGE 模板"
    js = "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", m.group(1), re.S))
    js = js.replace(
        "const __WS_HOST__ = '__WS_HOST_VALUE__';",
        "const __WS_HOST__ = 'wss://example.invalid/ws';",
    ).replace(
        "const __CHATROOM_HOST__ = '__CHATROOM_HOST_VALUE__';",
        "const __CHATROOM_HOST__ = 'wss://example.invalid/chat';",
    )
    for ph, val in (
        ("__APP_BASE_VALUE__", "/"), ("__HOSTED_VALUE__", "0"),
        ("__ALLOW_FILES_VALUE__", "1"), ("__GROUP_MAX_MEMBERS_VALUE__", "30"),
    ):
        js = js.replace(ph, val)
    r = subprocess.run(["node", "--check", "-"], input=js, capture_output=True,
                       text=True, encoding="utf-8")
    assert r.returncode == 0, f"JS syntax error:\n{r.stderr}"


def test_unauthorized_is_visible_and_stops_reconnect():
    src = _read(WEB)
    assert "msg.error==='unauthorized'" in src
    assert "_relayAuthFailed('中继令牌不匹配" in src
    assert "if(window._relayAuthFailed){" in src
    assert "gState.authFailed=true;" in src
    assert "msg.error==='invite-required'" in src
    assert "msg.error==='room-full'" in src
    assert "ev.code===4001||ev.code===4003" in src


def test_reset_timed_prefs_logic():
    spec = importlib.util.spec_from_file_location("_sd_runtime", RUNTIME)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["_sd_runtime"] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        pass

    sent: list[str] = []

    class FakeAPI:
        async def send_chat_cmd(self, cmd):
            sent.append(cmd)
            return {"type": "ok"}

    class FakeRT:
        def _require_client(self):
            class C:
                api = FakeAPI()
            return C()

    rt = FakeRT()
    rt._timed_pref_ok = {(7, 30), (7, 60), (9, 45)}  # type: ignore[attr-defined]
    method = mod.SimplexRuntime.reset_timed_prefs
    asyncio.run(method(rt, 7))  # type: ignore[arg-type]
    assert len(sent) == 1 and "/_set prefs @7" in sent[0]
    assert '"allow":"no"' in sent[0]
    assert rt._timed_pref_ok == {(9, 45)}

    class BadAPI:
        async def send_chat_cmd(self, cmd):
            raise RuntimeError("boom")

    class BadRT:
        def _require_client(self):
            class C:
                api = BadAPI()
            return C()

    rt2 = BadRT()
    rt2._timed_pref_ok = {(7, 30)}  # type: ignore[attr-defined]
    asyncio.run(method(rt2, 7))  # type: ignore[arg-type]
    assert rt2._timed_pref_ok == set()


def test_plain_send_resets_timed_prefs():
    src = _read(RUNTIME)
    m = re.search(r"async def _a_send\(.*?(?=\n    async def |\n    def )", src, re.S)
    assert m and "await self.reset_timed_prefs(contact_id)" in m.group(0)


def test_dedup_by_item_id_not_text():
    src = _read(WEB)
    assert "_rendered.has('srv_'+m.id)" in src
    assert "v.getAttribute('data-opt')==='1'" in src
    assert "此处不再 _rendered.set('txt_'+dir+'_'+text, node)" in src
    assert "const optKey='txt_me_'+t+'_'+nowTs;" in src


def test_receive_verifies_disk_and_size():
    src = _read(RUNTIME)
    m = re.search(r"async def _on_done\(.*?(?=\n        @client\.on_event\(\"rcvFileError\")", src, re.S)
    assert m, "找不到 _on_done"
    body = m.group(0)
    assert "candidate.is_file()" in body
    assert "actual_size != expect" in body
    assert "hashlib.sha256()" in body
    assert '"ok": False' in body


def test_receive_api_rechecks_path_and_verify_uses_exact_path():
    web = _read(WEB)
    m = re.search(r"def api_receive_file\(.*?(?=\ndef _download_dir_path)", web, re.S)
    assert m
    body = m.group(0)
    assert "not Path(saved).is_file()" in body
    assert 'r["ok"] = False' in body
    assert 'out["sha256"]' in body
    m2 = re.search(r"def simplex_verify_file_by_manifest\(.*?(?=\n# ─)", _read(INTEGRITY), re.S)
    assert m2 and "if path:" in m2.group(0)
    assert '"path": path' in web
