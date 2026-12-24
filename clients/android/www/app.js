/* SecureDM Android P0 (route A): thin WebView client → user-owned hub.
 * 凭据只经 SecureDmBridge 存本机 Keystore 加密首选项，不进 localStorage。
 */
(function () {
  const $ = id => document.getElementById(id);
  let CFG = { url: '', token: '' };
  let cur = null;              // {contact_id, display_name}
  let lastSeen = {};           // contact_id -> last_ts
  let unread = {};             // contact_id -> count
  let contacts = [];
  let pollTimer = null;
  let lastNotifyAt = 0;

  const BRIDGE = () => window.SecureDmBridge || null;

  function setMsg(el, text, cls) {
    if (!el) return;
    el.textContent = text || '';
    el.className = cls || 'muted';
  }

  function badgeColor(key) {
    const colors = ['#2f8f83','#c98a4b','#6b7f9e','#9b6f8e','#6d8c5a','#b06a5b','#4f8296','#8c7a52'];
    let h = 2166136261;
    for (let i = 0; i < key.length; i++) { h ^= key.charCodeAt(i); h = Math.imul(h, 16777619); }
    return colors[(h >>> 0) % colors.length];
  }
  function badgeHtml(name, id) {
    const ch = (String(name || '').trim().replace(/^\s+/, '')[0] || '信').toUpperCase();
    return '<span class="cbadge" style="background:' + badgeColor('dm:' + id) + '">' +
      String(ch).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])) + '</span>';
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g,
      c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  async function api(path, opts) {
    const o = opts || {};
    const url = CFG.url.replace(/\/+$/, '') + path + (path.indexOf('?') >= 0 ? '&' : '?') + 'token=' + encodeURIComponent(CFG.token);
    const r = await fetch(url, {
      method: o.method || 'GET',
      headers: o.body ? { 'Content-Type': 'application/json' } : {},
      body: o.body ? JSON.stringify(o.body) : undefined,
    });
    return r.json();
  }

  function notifyIncoming() {
    const now = Date.now();
    if (now - lastNotifyAt < 1200) return;
    lastNotifyAt = now;
    const b = BRIDGE();
    // 隐私默认：系统通知不显示正文，只提示「你有一条新私信」
    if (b && b.notify) b.notify('密信 · 新私信', '你有一条新私信');
  }

  function showView(which) {
    $('setupView').hidden = which !== 'setup';
    $('listView').hidden = which !== 'list';
    $('chatView').hidden = which !== 'chat';
    $('composer').hidden = which !== 'chat';
    $('btnBack').hidden = which !== 'chat';
    $('headSub').textContent = CFG.url ? CFG.url.replace(/^https?:\/\//, '') : '本机 hub';
  }

  async function loadConfig() {
    const b = BRIDGE();
    console.log('SecureDM bridge:', !!b, b ? Object.keys(b).join(',') : 'none');
    if (b && b.getConfig) {
      try {
        const raw = await b.getConfig();
        CFG = typeof raw === 'string' ? JSON.parse(raw) : raw;
      } catch (e) { console.log('getConfig err', e); CFG = { url: '', token: '' }; }
    }
    console.log('SecureDM config:', CFG.url, CFG.token ? 'token-present' : 'no-token');
    if (CFG.url) { $('hubUrl').value = CFG.url; $('hubToken').value = CFG.token || ''; }
  }

  async function connect(save) {
    const url = $('hubUrl').value.trim().replace(/\/+$/, '');
    const token = $('hubToken').value.trim();
    if (!url || !token) { setMsg($('setupMsg'), '请填写 Hub 地址与令牌', 'err'); return; }
    CFG = { url, token };
    try {
      const r = await api('/dm/api/status');
      if (!r || !r.ok) throw new Error((r && (r.error || r.diagnosable)) || '鉴权失败');
      if (r.output && r.output.running === false) {
        const s = await api('/dm/api/setup', { method: 'POST', body: { display_name: 'android-dev' } });
        if (!s || !s.ok) throw new Error((s && (s.error || s.diagnosable)) || 'hub 初始化失败');
      }
      if (save) {
        const b = BRIDGE();
        if (b && b.saveConfig) await b.saveConfig(url, token);
      }
      setMsg($('setupMsg'), '已连接：' + url, 'ok');
      showView('list');
      await refreshContacts();
      startPoll();
    } catch (e) {
      showView('setup');
      setMsg($('setupMsg'), '连接失败：' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  function renderContacts() {
    const box = $('contacts');
    box.innerHTML = '';
    if (!contacts.length) {
      box.innerHTML = '<div class="card muted">暂无私信联系人。点「生成私信邀请」发给对方，或「添加联系人」粘贴邀请链接。</div>';
      return;
    }
    contacts.forEach(ct => {
      const id = ct.contact_id;
      const d = document.createElement('div');
      d.className = 'citem';
      const u = unread[id] || 0;
      d.innerHTML = badgeHtml(ct.display_name, id) +
        '<div class="meta"><div class="nm">' + esc(ct.display_name || ('联系人' + id)) + '</div>' +
        '<div class="pv">' + esc(ct.preview || (ct.ready ? '已就绪' : '连接中')) + '</div></div>' +
        (u ? '<span class="ubadge">' + (u > 99 ? '99+' : u) + '</span>' : '');
      d.onclick = () => openChat({ contact_id: id, display_name: ct.display_name || ('联系人' + id) });
      box.appendChild(d);
    });
  }

  async function refreshContacts() {
    try {
      const r = await api('/dm/api/contacts');
      if (!r || !r.ok) return;
      const list = r.output || [];
      let hasNew = false;
      list.forEach(ct => {
        const id = ct.contact_id, ts = Number(ct.last_ts || 0) || 0;
        const prev = lastSeen[id];
        if (prev != null && ts > prev && !(cur && String(cur.contact_id) === String(id))) {
          unread[id] = (unread[id] || 0) + 1;
          hasNew = true;
        }
        if (ts) lastSeen[id] = ts;
        else if (lastSeen[id] == null) lastSeen[id] = 0;
      });
      contacts = list;
      renderContacts();
      if (hasNew && !cur) notifyIncoming();
    } catch (e) {}
  }

  async function openChat(ct) {
    cur = ct;
    delete unread[ct.contact_id];
    $('chatName').textContent = ct.display_name;
    showView('chat');
    await loadHistory();
  }

  async function loadHistory() {
    if (!cur) return;
    try {
      const r = await api('/dm/api/history?contact=' + encodeURIComponent(cur.contact_id));
      const box = $('msgs');
      box.innerHTML = '';
      if (!r || !r.ok) { box.innerHTML = '<div class="card err">' + esc((r && r.error) || '加载失败') + '</div>'; return; }
      (r.output.messages || []).forEach(m => {
        const d = document.createElement('div');
        d.className = 'm' + (m.dir === 'me' ? ' me' : '');
        d.textContent = m.text || '';
        const ts = document.createElement('span');
        ts.className = 'ts';
        ts.textContent = m.ts ? new Date(Number(m.ts) > 1e12 ? Number(m.ts) : Number(m.ts) * 1000).toLocaleString() : '';
        d.appendChild(ts);
        box.appendChild(d);
      });
      box.scrollTop = box.scrollHeight;
    } catch (e) {}
  }

  async function send() {
    const inp = $('in');
    const text = inp.value.trim();
    if (!text || !cur) return;
    inp.value = '';
    try {
      const r = await api('/dm/api/send', { method: 'POST', body: { contact: String(cur.contact_id), text } });
      if (!r || !r.ok) { setMsg($('setupMsg'), '发送失败：' + ((r && (r.error || r.diagnosable)) || '未知'), 'err'); return; }
      await loadHistory();
    } catch (e) { setMsg($('setupMsg'), '发送异常：' + e, 'err'); }
  }

  function startPoll() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(() => {
      if (!CFG.url || !CFG.token) return;
      if (cur) loadHistory();
      else refreshContacts();
    }, 5000);
  }

  $('btnConnect').onclick = () => connect(true);
  $('btnSettings').onclick = () => { cur = null; showView('setup'); };
  $('btnBack').onclick = () => { cur = null; showView('list'); renderContacts(); refreshContacts(); };
  $('btnRefresh').onclick = () => refreshContacts();
  $('btnSend').onclick = send;
  $('in').addEventListener('keydown', e => { if (e.key === 'Enter') send(); });
  $('btnLock').onclick = async () => {
    const b = BRIDGE();
    if (b && b.lock) await b.lock();
  };
  $('btnInvite').onclick = async () => {
    try {
      const r = await api('/dm/api/create_invite', { method: 'POST', body: '{}' });
      const link = r && r.output && (r.output.invitation || r.output.invite || r.output.link || r.output.uri);
      if (link) prompt('复制邀请链接发给对方', link);
      else alert('生成邀请失败：' + ((r && (r.error || r.diagnosable)) || '未知'));
    } catch (e) { alert('生成邀请异常：' + e); }
  };
  $('btnAdd').onclick = async () => {
    const link = prompt('粘贴对方发来的邀请链接');
    if (!link) return;
    try {
      const r = await api('/dm/api/accept_invite', { method: 'POST', body: { invite: link.trim() } });
      if (r && r.ok) { await refreshContacts(); alert('已提交邀请'); }
      else alert('添加失败：' + ((r && (r.error || r.diagnosable)) || '未知'));
    } catch (e) { alert('添加异常：' + e); }
  };

  (async () => {
    await loadConfig();
    if (CFG.url && CFG.token) await connect(false);
    else showView('setup');
  })();
})();
