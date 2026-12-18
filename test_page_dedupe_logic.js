// 渲染层去重逻辑测试：从 securedm_web.py 抽真实循环代码，用最小桩跑重复消息场景。
// 目的：确认多条连续重复文本全部渲染/不丢不增。
const fs = require('fs');
const path = require('path');
let globalSeq = 0;

const SEC = path.join(__dirname, 'securedm_web.py');
const src = fs.readFileSync(SEC, 'utf8');

// 抽取真实去重循环代码块（服务端消息只按 itemId 去重... 到 注意:此处不再 ...）；
const startMark = "(r.output.messages||[]).forEach(m=>{";
const start = src.indexOf(startMark);
if (start < 0) throw new Error('未找到去重循环起点');
// 找到与其配对的结尾 "  });"：从 start 起扫描花括号
let depth = 0, i = start, end = -1;
for (; i < src.length; i++) {
  const ch = src[i];
  if (ch === '{') depth++;
  if (ch === '}') {
    depth--;
    if (depth === 0) {
      // 后面应是 );  即断言行尾
      const rest = src.slice(i + 1, i + 4);
      if (rest.trim().startsWith(')')) { end = i + 1; break; }
    }
  }
}
if (end < 0) throw new Error('未找到去重循环终点');
const loopSrc = src.slice(start, end + 1);
console.log('抽取循环代码长度:', loopSrc.length, 'bytes');

// 构造最小执行环境
function makeEnv() {
  const rendered = new Map();
  const children = [];
  const box = { appendChild(n) { children.push(n); }, children };
  let _lastDay = '';
  function _appendDaySep() { return ''; }
  function _msgNode(m) {
    const n = {
      m, dataset: {}, _attrs: {},
      getAttribute(k) { return this._attrs[k] ?? null; },
      removeAttribute(k) { delete this._attrs[k]; },
      setAttribute(k, v) { this._attrs[k] = v; },
    };
    return n;
  }
  function _attachMsgActions() {}
  function attachTimedUi() {}
  return { rendered, children, box, _appendDaySep, _msgNode, _attachMsgActions, attachTimedUi };
}

async function run() {
  const env = makeEnv();
  const { rendered, children, box, _appendDaySep, _msgNode, _attachMsgActions, attachTimedUi } = env;
  let _lastDay = '', _newThem = false, isRefresh = false;

  // 模拟发送端：把真实代码块包成函数
  const runner = new Function(
    '_rendered', 'box', '_appendDaySep', '_msgNode', '_attachMsgActions', 'attachTimedUi',
    'isRefresh', 'r', '_lastDay', '_newThem',
    `let __lastDay = _lastDay; let __newThem = _newThem;
     ${loopSrc}
     return {_lastDay: __lastDay, _newThem: __newThem};`
  );

  // 场景1：服务端 snapshot 含 8 条（含 3 条连续重复文本 + 后面重复）
  const texts = ['重复消息', '重复消息', '重复消息', '唯一消息-1', '重复消息', '唯一消息-2', '唯一消息-2', '重复消息'];
  const messages = texts.map((t, i) => ({ id: 100 + i, dir: 'them', text: t, ts: 1766000000 + i }));
  runner(rendered, box, _appendDaySep, _msgNode, _attachMsgActions, attachTimedUi,
         false, { output: { messages } }, _lastDay, _newThem);
  console.log('场景1 服务端快照 8 条(含连续重复) -> DOM 节点数:', children.length);
  if (children.length !== 8) throw new Error('场景1 丢消息! 期望 8 实际 ' + children.length);
  // 同 id 再刷新一遍不应重复
  runner(rendered, box, _appendDaySep, _msgNode, _attachMsgActions, attachTimedUi,
         true, { output: { messages } }, _lastDay, _newThem);
  console.log('场景1b 刷新同 8 条 -> DOM 节点数(应仍 8):', children.length);
  if (children.length !== 8) throw new Error('场景1b 重复渲染! ' + children.length);

  // 场景2：我(me)先乐观插入两条同文，服务端回显两条同文
  const env2 = makeEnv();
  const r2rendered = env2.rendered, r2children = env2.children, r2box = env2.box;
  // 模拟 sendMsg 的乐观插入（与源码一致）
  const nowTs = String(Date.now());
  const mkOpt = (text, ts) => {
    const n = { _attrs: { 'data-opt': '1' }, dataset: { text, ts }, getAttribute(k) { return this._attrs[k] ?? null; }, removeAttribute(k) { delete this._attrs[k]; }, setAttribute(k, v) { this._attrs[k] = v; } };
    return n;
  };
  // 两条完全相同的乐观文本（ts 不同，模拟两次发送）
  const k1 = 'txt_me_' + '同文' + '_' + nowTs;
  const k2 = 'txt_me_' + '同文' + '_' + (nowTs + '1');
  r2rendered.set(k1, mkOpt('同文', nowTs)); r2box.appendChild(r2rendered.get(k1));
  r2rendered.set(k2, mkOpt('同文', nowTs + '1')); r2box.appendChild(r2rendered.get(k2));
  // 服务端回显两条同文（id 2001, 2002）
  const echo = [{ id: 2001, dir: 'me', text: '同文', ts: 1766000000 }, { id: 2002, dir: 'me', text: '同文', ts: 1766000001 }];
  const runner2 = new Function(
    '_rendered', 'box', '_appendDaySep', '_msgNode', '_attachMsgActions', 'attachTimedUi',
    'isRefresh', 'r', '_lastDay', '_newThem',
    `let __lastDay = _lastDay; let __newThem = _newThem;
     ${loopSrc}
     return {_lastDay: __lastDay, _newThem: __newThem};`
  );
  runner2(r2rendered, r2box, env2._appendDaySep, env2._msgNode, env2._attachMsgActions, env2.attachTimedUi,
          false, { output: { messages: echo } }, '', false);
  // 乐观两条应原地转正（不新增节点）；若 _rendered 里找不到，会新建 -> 节点数变 4
  console.log('场景2 两乐观+两回显 -> DOM 节点数(期望 2):', r2children.length);
  if (r2children.length !== 2) throw new Error('场景2 节点数异常: ' + r2children.length);
  const r2len = r2rendered.size;
  console.log('场景2 _rendered 条目数(期望 2 = srv_2001,srv_2002):', r2len);
  if (r2len !== 2) throw new Error('场景2 _rendered 残留: ' + JSON.stringify([...r2rendered.keys()]));

  // 场景3：同一毫秒连发两条同文（nowTs 相同，仅 _optimisticSeq 不同）→ 应各自成键
  const env3 = makeEnv();
  const r3r = env3.rendered, r3c = env3.children, r3b = env3.box;
  const sameTs = '1766000000000';
  const ka = 'txt_me_' + '同文' + '_' + sameTs + '_' + (++globalSeq);
  const kb = 'txt_me_' + '同文' + '_' + sameTs + '_' + (++globalSeq);
  r3r.set(ka, mkOpt('同文', sameTs)); r3b.appendChild(r3r.get(ka));
  r3r.set(kb, mkOpt('同文', sameTs)); r3b.appendChild(r3r.get(kb));
  if (r3r.size !== 2) throw new Error('场景3 同毫秒 key 冲突: ' + JSON.stringify([...r3r.keys()]));
  const echo3 = [{ id: 3001, dir: 'me', text: '同文', ts: 1766000000 }, { id: 3002, dir: 'me', text: '同文', ts: 1766000001 }];
  runner2(r3r, r3b, env3._appendDaySep, env3._msgNode, env3._attachMsgActions, env3.attachTimedUi,
          false, { output: { messages: echo3 } }, '', false);
  console.log('场景3 同毫秒连发两条同文 -> DOM 节点数(期望 2):', r3c.length, '_rendered:', r3r.size);
  if (r3c.length !== 2 || r3r.size !== 2) throw new Error('场景3 异常');

  console.log('ALL JS RENDER DEDUPE TESTS PASSED');
}
run().catch(e => { console.error(e); process.exit(1); });
