# -*- coding: utf-8 -*-
"""A3: 1:1 通话信令会话绑定 + 随机通话房名 + 默认自建 STUN 的静态回归断言"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _src():
    return (ROOT / "securedm_web.py").read_text(encoding="utf-8").replace("\r\n", "\n")


def test_call_signals_bound_to_random_call_id():
    s = _src()
    assert "function _newCallId()" in s
    assert "let wsSig=null, wsReady=false, myPeerId=null, currentRoom=null, _wsManualClose=false, _callId='', _callPeer='';" in s
    # 发出侧：非 gv 信令自动附带 call/from
    assert "if(!out.call && _callId) patch.call = _callId;" in s
    # 通话房名随机(不可猜/不可预加入)；offer 携带 call+room
    assert "currentRoom = 'call-' + _callId;" in s
    assert "sendSig({type:'offer', sdp:pc.localDescription.sdp, video, from: me, call:_callId, room:currentRoom}, _inboxRoom(peerName));" in s
    # 接收侧：offer 必须带 call；其余信令必须匹配当前 _callId；answer 校验 from
    assert "if(!sig.call||typeof sig.call!=='string'||sig.call.length<16)return;" in s
    assert "if(!_callId || sig.call!==_callId) return;" in s
    assert "if(sig.from && _callPeer && sig.from!==_callPeer) return;" in s
    # 被叫接受来电时使用 offer 的 room/call
    assert "_callId = sig.call || _callId;" in s
    assert "currentRoom = (sig.room && String(sig.room).startsWith('call-')) ? sig.room : _callRoom(me, callerName);" in s
    # 结束/拒接清理
    assert "callState='idle'; _callId=''; _callPeer='';" in s
    assert "if(room) sendSig({type: timeout?'noanswer':'reject', from:_callMeName(), call:(offer&&offer.call)||_callId}, room);" in s


def test_default_ice_is_self_hosted_stun_not_google():
    s = _src()
    assert "stun.l.google.com" not in s
    assert 'ice_servers = [{"urls": f"stun:{_ice_host}:3478"}]' in s
