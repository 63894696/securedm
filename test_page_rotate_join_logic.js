// 加入即轮换仿真：用 securedm_web.py 里真实的 GroupE2E + 分发/轮换/解密函数
const fs = require('fs');
const path = require('path');
const src = fs.readFileSync(path.join(__dirname, 'securedm_web.py'), 'utf8').replace(/\r\n/g, '\n');
const block = src.slice(src.indexOf('const GroupE2E=(()=>{'), src.indexOf('function appendGroupSys(t, opts){'));
function cut(startMarker) {
  const i = src.indexOf(startMarker);
  if (i < 0) throw new Error('missing ' + startMarker);
  const j = src.indexOf('\n}', i) + 2;
  return src.slice(i, j);
}
const canonSrc = cut('function canon(o){');
const signSrc = cut('async function groupSign(obj){');
const ROOM = 'rot-room';
let SEQ = 0;

async function makeId(label) {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const dg = new Uint8Array(await crypto.subtle.digest('SHA-256', pubRaw));
  let s = ''; dg.forEach(b => s += String.fromCharCode(b));
  const uid = btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '').slice(0, 16);
  return { priv: kp.privateKey, pub: kp.publicKey, pubRaw, user_id: uid, enc: new TextEncoder(), soft: false, label };
}

function makeClient(id) {
  const ls = {};
  const localStorage = {
    getItem: k => (Object.prototype.hasOwnProperty.call(ls, k) ? ls[k] : null),
    setItem: (k, v) => { ls[k] = String(v); },
    removeItem: k => { delete ls[k]; },
  };
  const gState = {
    id, room: ROOM, owner: '', displayName: id.label, members: {},
    ws: { readyState: 1, sends: [], send(s) { this.sends.push(JSON.parse(s)); } },
  };
  const f = new Function('gState', 'localStorage', 'crypto', 'TextEncoder',
    block + '\n' + canonSrc + '\n' + signSrc +
    '\nreturn {GroupE2E,_gb64,_groupVerifyMsg,_distributeRoomKey,_groupE2EOnJoined,_rotateRoomKey,_maybeSendNewMemberKey,_prepareGroupMsg,groupSign,canon,setGroupConnectedSub:()=>{}};');
  const api = f(gState, localStorage, globalThis.crypto, TextEncoder);
  return { id, gState, api };
}

function sealBy(cli, text) {
  const cur = cli.api.GroupE2E.curKey(ROOM);
  return cli.api.GroupE2E.sealMsg(cur.key, text).then(e => ({
    msg: { seq: ++SEQ, user_id: cli.id.user_id, display_name: cli.id.label, ts: 1,
           body: { kind: 'ctext', suite: 2, epoch: cur.epoch, room: ROOM, nonce: e.nonce, ct: e.ct } },
  }));
}

async function deliverTo(target, post) {
  const mm = await target.api._prepareGroupMsg({ ...post, seq: ++SEQ, ts: 1 }, ROOM);
  return mm;
}

(async () => {
  const A = makeClient(await makeId('A'));
  const B = makeClient(await makeId('B'));
  const C = makeClient(await makeId('C'));
  const D = makeClient(await makeId('D'));
  const all = [A, B, C, D];
  for (const c of all) c.gState.owner = A.id.user_id;

  // 初始成员 A(owner),B；e2e_x25519 带身份签名绑定(e2e-key)
  const xpub = c => c.api.GroupE2E.x25519Pub();
  const mInfo = new Map();
  for (const c of all) {
    const xp = xpub(c);
    const sig = await c.api.groupSign({ type: 'e2e-key', room: ROOM, user_id: c.id.user_id, x25519: xp });
    mInfo.set(c.id.user_id, { user_id: c.id.user_id, display_name: c.id.label, online: true,
      pubkey: Buffer.from(c.id.pubRaw).toString('base64'), e2e_x25519: xp, e2e_x25519_sig: sig });
  }
  const member = c => mInfo.get(c.id.user_id);
  for (const c of all) {
    c.gState.members = {};
    for (const m of [A, B]) c.gState.members[m.id.user_id] = member(m);
  }

  async function pump() {
    let n = 0;
    for (const srcCli of all) {
      const q = srcCli.gState.ws.sends.splice(0);
      for (const post of q) {
        if (post.to_user_id) {
          const target = all.find(x => x.id.user_id === post.to_user_id);
          if (target) await deliverTo(target, post);
        } else {
          for (const t of all) if (t !== srcCli) await deliverTo(t, post);
        }
        n++;
      }
    }
    // 可能出现新的 post（本轮分发不产生递归 post，一轮足够）
    return n;
  }

  // 1) 群主首入建 epoch0 分发给 B
  await A.api._groupE2EOnJoined(); await pump();
  const e0A = A.api.GroupE2E.curKey(ROOM), e0B = B.api.GroupE2E.curKey(ROOM);
  console.log('step1 epoch A/B:', e0A.epoch, e0B.epoch, 'keyeq', B.api.GroupE2E.b64e(e0A.key) === B.api.GroupE2E.b64e(e0B.key));
  if (e0A.epoch !== 0 || e0B.epoch !== 0) throw new Error('epoch0 setup failed');

  // 老消息(epoch 0)
  const oldSealed = await sealBy(A, 'old-secret');
  const decB = await deliverTo(B, oldSealed.msg);
  console.log('step1 B decrypt old:', decB._decryptOk, decB._text);
  if (!decB._decryptOk || decB._text !== 'old-secret') throw new Error('B should read old');

  // 2) C 新成员加入 → owner 轮换 + 分发给 B,C
  for (const c of all) c.gState.members[C.id.user_id] = member(C);
  await A.api._maybeSendNewMemberKey(C.id.user_id, 'member-joined'); await pump();
  const curA = A.api.GroupE2E.curKey(ROOM), curB = B.api.GroupE2E.curKey(ROOM), curC = C.api.GroupE2E.curKey(ROOM);
  console.log('step2 epoch A/B/C:', curA.epoch, curB.epoch, curC.epoch);
  if (!(curA.epoch === 1 && curB.epoch === 1 && curC.epoch === 1)) throw new Error('join should rotate to 1');
  console.log('C has epoch0 key?', C.api.GroupE2E.getRoomKey(ROOM, 0) !== null, '| B has epoch0 key?', B.api.GroupE2E.getRoomKey(ROOM, 0) !== null);
  if (C.api.GroupE2E.getRoomKey(ROOM, 0) !== null) throw new Error('C must NOT get epoch0 key');
  if (B.api.GroupE2E.getRoomKey(ROOM, 0) === null) throw new Error('B keeps epoch0 key');
  const decC_old = await deliverTo(C, oldSealed.msg);
  const decB_old = await deliverTo(B, oldSealed.msg);
  console.log('step2 C decrypt old:', decC_old._decryptOk, JSON.stringify(decC_old._text));
  console.log('step2 B decrypt old:', decB_old._decryptOk, decB_old._text);
  if (decC_old._decryptOk) throw new Error('C read old history!');
  if (!decB_old._decryptOk) throw new Error('B lost old');
  // 新 epoch 消息 C 可解
  const newSealed = await sealBy(B, 'new-msg');
  const decC_new = await deliverTo(C, newSealed.msg);
  const decA_new = await deliverTo(A, newSealed.msg);
  console.log('step2 C/A decrypt new:', decC_new._decryptOk, decC_new._text, '/', decA_new._decryptOk, decA_new._text);
  if (!decC_new._decryptOk || decC_new._text !== 'new-msg') throw new Error('C must read new epoch');
  if (!decA_new._decryptOk) throw new Error('A must read new epoch');

  // 3) member-online: B 重连 → 只补发当前钥，不轮换
  const before = A.api.GroupE2E.curKey(ROOM).epoch;
  await A.api._maybeSendNewMemberKey(B.id.user_id, 'member-online'); await pump();
  const after = A.api.GroupE2E.curKey(ROOM).epoch;
  console.log('step3 member-online epoch before/after:', before, after);
  if (after !== before) throw new Error('member-online must not rotate');

  // 4) 非群主收到 member-joined：不轮换、不发钥
  D.gState.members[D.id.user_id] = member(D); // 让 D 看到自己
  for (const c of all) c.gState.members[D.id.user_id] = member(D);
  await B.api._maybeSendNewMemberKey(D.id.user_id, 'member-joined'); await pump();
  const eD = D.api.GroupE2E.curKey(ROOM);
  console.log('step4 non-owner did nothing, D curKey:', eD ? eD.epoch : null);
  if (eD !== null) throw new Error('non-owner must not send key to new member');

  // 5) 群主重连 _groupE2EOnJoined 发现 D 没拿到当前 epoch → 轮换到新 epoch 并发给所有 e2e 成员
  await A.api._groupE2EOnJoined(); await pump();
  const fA = A.api.GroupE2E.curKey(ROOM), fD = D.api.GroupE2E.curKey(ROOM);
  console.log('step5 owner-reconnect epoch A/D:', fA.epoch, fD && fD.epoch);
  if (!fD || fD.epoch !== fA.epoch) throw new Error('owner reconnect should rotate & give D new epoch');
  if (D.api.GroupE2E.getRoomKey(ROOM, 0) !== null || D.api.GroupE2E.getRoomKey(ROOM, 1) !== null) throw new Error('D got old epochs!');
  // 6) MITM：把 D 的 e2e_x25519 换成 C 的公钥(保留 D 的 pubkey/sig) → 验证失败，群主不分发
  const evil = Object.assign({}, member(D), { e2e_x25519: xpub(C) });
  A.gState.members[D.id.user_id] = evil;
  A.gState.ws.sends.splice(0);
  const curKeyNow = A.api.GroupE2E.curKey(ROOM);
  await A.api._distributeRoomKey(ROOM, curKeyNow.epoch, curKeyNow.key, [D.id.user_id]);
  const leaked = A.gState.ws.sends.filter(x => x.body && x.body.kind === 'key-dist');
  console.log('step6 tampered e2e_x25519 key-dist sent:', leaked.length);
  if (leaked.length !== 0) throw new Error('tampered member e2e_x25519 must be rejected');
  console.log('ALL ROTATE-ON-JOIN SIM TESTS PASSED (incl e2e-key binding)');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
