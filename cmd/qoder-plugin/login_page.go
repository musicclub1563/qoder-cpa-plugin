package main

import "strings"

func buildLoginShell() shellPage {
	script := strings.ReplaceAll(loginScriptTemplate, "{{PLUGIN_ID}}", pluginID)
	body := strings.ReplaceAll(loginBodyTemplate, "{{LOGO}}", pluginLogoDataURI())
	return newShellPage("Qoder 登录", panelCSS+loginCSS, script, body)
}

const loginCSS = `
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 14px}
.login-card{width:min(440px,100%);background:var(--surface);border:1px solid var(--border);border-radius:18px;box-shadow:var(--shadow);padding:22px 22px 20px;display:flex;flex-direction:column;gap:13px}
.login-head{display:flex;align-items:center;gap:11px}
.login-head img{width:40px;height:40px;border-radius:10px;border:1px solid var(--border);padding:4px;object-fit:contain}
.login-head h1{margin:0;font-size:18px}
.login-head p{margin:2px 0 0;font-size:12.5px;color:var(--text-2)}
`

const loginBodyTemplate = `<div class="login-wrap">
  <main class="login-card">
    <div class="login-head">
      <img src="{{LOGO}}" alt="Qoder">
      <div><h1>Qoder 账号登录</h1><p id="loginSub">正在检查登录状态…</p></div>
    </div>
    <div id="missingState" hidden>
      <div class="statusbox err">缺少登录状态 state。请从 CPA 管理中心 OAuth 页面或“Qoder 控制面板 → 添加凭证”发起登录。</div>
    </div>
    <div id="keyPane" hidden>
      <p class="hint" style="margin:0 0 8px">该页面独立于管理中心打开，需要输入管理密钥以提交登录结果。</p>
      <div class="field"><label for="keyInput">管理密钥 (Management Key)</label><input id="keyInput" type="password" autocomplete="off"></div>
      <div class="statusbox err" id="keyError" hidden style="margin-top:8px"></div>
      <div class="row" style="margin-top:10px"><button class="pill primary grow" id="keySubmit" type="button">继续</button></div>
    </div>
    <div id="formPane" hidden>
      <div class="dlg-tabs" id="loginTabs" style="display:flex;gap:4px;background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:3px">
        <button type="button" data-mode="oauth" class="active" style="flex:1;border:none;background:var(--surface);padding:7px;border-radius:8px;font-weight:600;cursor:pointer">浏览器授权</button>
        <button type="button" data-mode="pat" style="flex:1;border:none;background:transparent;padding:7px;border-radius:8px;font-weight:600;cursor:pointer;color:var(--text-2)">PAT 导入</button>
      </div>
      <div id="oauthPane" style="margin-top:12px">
        <div class="field"><label for="oauthRegion">选择 Qoder 区域</label>
          <select id="oauthRegion"><option value="cn">国内版 qoder.com.cn</option><option value="global">国际版 qoder.com</option></select>
        </div>
        <div class="row" style="margin-top:11px"><button class="pill primary" id="oauthBtn" type="button">获取 Qoder 授权链接</button></div>
        <div id="oauthLinkBox" hidden style="margin-top:10px">
          <p class="hint" style="margin:0 0 8px">若浏览器未自动打开，请点击下方链接完成 Qoder 授权，然后回到本页等待自动完成。</p>
          <a id="oauthLink" class="pill secondary" href="#" target="_blank" rel="noopener noreferrer">打开 Qoder 授权页面</a>
        </div>
      </div>
      <div id="patPane" hidden style="margin-top:12px">
        <div class="field"><label for="patRegion">选择 Qoder 区域</label>
          <select id="patRegion"><option value="">自动识别（默认国内）</option><option value="cn">国内版 qoder.com.cn</option><option value="global">国际版 qoder.com</option></select>
        </div>
        <div class="field" style="margin-top:10px"><label for="patInput">Qoder PAT</label>
          <textarea id="patInput" placeholder="粘贴在 Qoder 控制台 → 设置 → API Token 创建的 PAT，支持 cn: / global: 前缀"></textarea>
        </div>
        <div class="row" style="margin-top:11px"><button class="pill primary" id="patBtn" type="button">校验并连接</button></div>
      </div>
      <div class="statusbox" id="loginStatus" hidden style="margin-top:12px"></div>
    </div>
    <div id="donePane" hidden>
      <div class="statusbox ok">Qoder 凭证已连接并写入 CLIProxyAPI，可以关闭此页面了。</div>
    </div>
  </main>
</div>`

const loginScriptTemplate = `
(function () {
  'use strict';
  var STORAGE_AUTH = 'cli-proxy-auth';
  var OBFUSCATED = 'enc::v3::';
  var OBFUSCATED_V2 = 'enc::v2::';
  var OBFUSCATED_LEGACY = 'enc::v1::';
  var SALT = 'cli-proxy-api-webui::secure-storage';
  var params = new URLSearchParams(window.location.search);
  var state = (params.get('state') || '').trim();
  // Portal deep links (Qoder国内 / Qoder国际) preset the region; the generic
  // link and panel flows leave it selectable.
  var regionParam = (params.get('region') || '').toLowerCase();
  if (regionParam === 'intl' || regionParam === 'international' || regionParam === 'qoder-ai') regionParam = 'global';
  if (regionParam !== 'global' && regionParam !== 'cn') regionParam = '';
  var base = window.location.pathname.split('/v0/resource/')[0];
  var api = base + '/v0/management/plugins/qoder/';
  var hostApi = base + '/v0/management/';
  var memoryKey = '';
  var pollTimer = null;

  // The CPA plugin host HTML-escapes string values in management JSON bodies
  // (& -> &amp;). Decode once after parsing so the OAuth URL stays usable.
  function decodeHtmlEntities(text) {
    return String(text).replace(/&(amp|lt|gt|quot|#34|#39|#x27);/g, function (match, code) {
      switch (code) {
        case 'amp': return '&';
        case 'lt': return '<';
        case 'gt': return '>';
        case 'quot': case '#34': return '"';
        case '#39': case '#x27': return "'";
        default: return match;
      }
    });
  }
  function decodeDeep(value) {
    if (typeof value === 'string') return decodeHtmlEntities(value);
    if (Array.isArray(value)) {
      for (var i = 0; i < value.length; i++) value[i] = decodeDeep(value[i]);
      return value;
    }
    if (value && typeof value === 'object') {
      for (var key in value) {
        if (Object.prototype.hasOwnProperty.call(value, key)) value[key] = decodeDeep(value[key]);
      }
      return value;
    }
    return value;
  }

  function $(id) { return document.getElementById(id); }
  function storedKey() {
    try {
      var raw = window.localStorage.getItem(STORAGE_AUTH);
      if (!raw) return '';
      var text = raw;
      var legacy = raw.indexOf(OBFUSCATED_LEGACY) === 0;
      var v2 = raw.indexOf(OBFUSCATED_V2) === 0;
      var v3 = raw.indexOf(OBFUSCATED) === 0;
      if (legacy || v2 || v3) {
        var binary = window.atob(raw.slice(v3 ? OBFUSCATED.length : OBFUSCATED_V2.length));
        var salt = new TextEncoder().encode(SALT + '|' + window.location.host + (legacy ? '|' + navigator.userAgent : ''));
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i) ^ salt[i % salt.length];
        text = new TextDecoder().decode(bytes);
      }
      var parsed = JSON.parse(text);
      var st = parsed && parsed.state ? parsed.state : parsed;
      return st && typeof st.managementKey === 'string' ? st.managementKey.trim() : '';
    } catch (e) { return ''; }
  }
  function currentKey() { return memoryKey || storedKey(); }
  function showPane() {
    $('missingState').hidden = !!state;
    if (!state) { $('loginSub').textContent = '无法开始登录'; return; }
    if (!currentKey()) { $('keyPane').hidden = false; $('formPane').hidden = true; $('loginSub').textContent = '需要管理密钥'; return; }
    $('keyPane').hidden = true;
    $('formPane').hidden = false;
    if (regionParam === 'global') {
      $('loginSub').textContent = 'Qoder 国际版 · 选择一种方式连接账号';
    } else if (regionParam === 'cn') {
      $('loginSub').textContent = 'Qoder 国内版 · 选择一种方式连接账号';
    } else {
      $('loginSub').textContent = '选择一种方式连接 Qoder 账号';
    }
  }
  $('keySubmit').addEventListener('click', function () {
    var v = $('keyInput').value.trim();
    if (!v) return;
    memoryKey = v;
    $('keyError').hidden = true;
    showPane();
  });
  $('keyInput').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') $('keySubmit').click(); });

  function request(path, options) {
    var key = currentKey();
    if (!key) { showPane(); return Promise.reject({ needKey: true }); }
    options = options || {};
    options.headers = options.headers || {};
    options.headers.Authorization = 'Bearer ' + key;
    options.cache = 'no-store';
    options.credentials = 'omit';
    var url = path.charAt(0) === '/' ? hostApi + path.slice(1) : api + path;
    return window.fetch(url, options).then(function (resp) {
      if (resp.status === 401) {
        memoryKey = '';
        $('keyError').hidden = false;
        $('keyError').textContent = '管理密钥无效，请重新输入。';
        showPane();
        throw { needKey: true };
      }
      return resp.text().then(function (text) {
        var data = null;
        try { data = JSON.parse(text); } catch (e) {}
        if (!resp.ok) {
          var msg = data && (data.error || data.message) ? (data.error || data.message) : (text || ('HTTP ' + resp.status));
          throw { message: decodeHtmlEntities(String(msg)).slice(0, 400) };
        }
        return decodeDeep(data);
      });
    });
  }
  function setStatus(text, kind) {
    var box = $('loginStatus');
    box.hidden = !text;
    box.className = 'statusbox' + (kind ? ' ' + kind : '');
    box.textContent = text;
  }
  function stopPolling() { if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } }
  function pollStatus() {
    stopPolling();
    var tries = 0;
    pollTimer = setInterval(function () {
      tries++;
      if (tries > 100) { stopPolling(); setStatus('等待授权超时，请重新发起登录。', 'err'); return; }
      request('/get-auth-status?state=' + encodeURIComponent(state), { method: 'GET' }).then(function (data) {
        if (data && data.status === 'ok') {
          stopPolling();
          $('formPane').hidden = true;
          $('donePane').hidden = false;
          $('loginSub').textContent = '登录完成';
        } else if (data && data.status === 'error') {
          stopPolling();
          setStatus('登录失败：' + (data.error || '未知错误'), 'err');
        } else if (tries % 4 === 0) {
          setStatus('等待浏览器完成 Qoder 授权…', '');
        }
      }).catch(function (err) {
        if (!err || !err.needKey) {
          stopPolling();
          setStatus('检查登录状态失败：' + (err && err.message ? err.message : err), 'err');
        }
      });
    }, 1500);
  }

  $('loginTabs').addEventListener('click', function (ev) {
    var btn = ev.target.closest('button');
    if (!btn) return;
    var mode = btn.getAttribute('data-mode');
    var buttons = $('loginTabs').querySelectorAll('button');
    for (var i = 0; i < buttons.length; i++) {
      var active = buttons[i] === btn;
      buttons[i].className = active ? 'active' : '';
      buttons[i].style.background = active ? 'var(--surface)' : 'transparent';
      buttons[i].style.color = active ? 'var(--text)' : 'var(--text-2)';
    }
    $('oauthPane').hidden = mode !== 'oauth';
    $('patPane').hidden = mode !== 'pat';
    setStatus('', '');
  });

  $('oauthBtn').addEventListener('click', function () {
    var btn = $('oauthBtn');
    var region = $('oauthRegion').value || 'cn';
    stopPolling();
    setStatus('正在向 Qoder 申请授权链接…', '');
    btn.disabled = true;
    request('connect', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state: state, method: 'oauth', region: region })
    }).then(function (data) {
      btn.disabled = false;
      if (!data || !data.url) throw { message: 'Qoder 未返回授权链接' };
      $('oauthLink').href = data.url;
      $('oauthLinkBox').hidden = false;
      try { window.open(data.url, '_blank', 'noopener'); } catch (e) {}
      setStatus('已打开 Qoder 授权页面，请在浏览器内完成授权，本页面会自动继续。', '');
      pollStatus();
    }).catch(function (err) {
      btn.disabled = false;
      if (!err || !err.needKey) setStatus('发起授权失败：' + (err && err.message ? err.message : err), 'err');
    });
  });

  $('patBtn').addEventListener('click', function () {
    var btn = $('patBtn');
    var pat = $('patInput').value.trim();
    if (!pat) { setStatus('请粘贴 Qoder PAT。', 'err'); return; }
    btn.disabled = true;
    setStatus('正在校验 PAT…', '');
    request('connect', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state: state, method: 'pat', pat: pat, region: $('patRegion').value || '' })
    }).then(function () {
      return request('/get-auth-status?state=' + encodeURIComponent(state), { method: 'GET' });
    }).then(function (data) {
      btn.disabled = false;
      if (!data || data.status !== 'ok') throw { message: (data && data.error) || 'CPA 未能保存凭证' };
      $('formPane').hidden = true;
      $('donePane').hidden = false;
      $('loginSub').textContent = '登录完成';
    }).catch(function (err) {
      btn.disabled = false;
      if (!err || !err.needKey) setStatus('PAT 连接失败：' + (err && err.message ? err.message : err), 'err');
    });
  });

  if (regionParam) {
    if ($('oauthRegion')) { $('oauthRegion').value = regionParam; $('oauthRegion').disabled = true; }
    if ($('patRegion')) { $('patRegion').value = regionParam; $('patRegion').disabled = true; }
  }
  showPane();
})();
`
