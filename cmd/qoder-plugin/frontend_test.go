package main

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func inlineScript(t *testing.T, page shellPage) string {
	t.Helper()
	body := string(page.Body)
	start := strings.Index(body, "<script>")
	end := strings.LastIndex(body, "</script>")
	if start < 0 || end <= start {
		t.Fatal("page has no inline script")
	}
	return body[start+len("<script>") : end]
}

func TestShellCSPHashMatchesInlineScript(t *testing.T) {
	for name, page := range map[string]shellPage{"panel": panelShell, "login": loginShell} {
		script := inlineScript(t, page)
		sum := sha256.Sum256([]byte(script))
		hash := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
		if !strings.Contains(page.Header, "'"+hash+"'") {
			t.Fatalf("%s CSP does not admit its own script hash %s", name, hash)
		}
		if strings.Count(string(page.Body), "<script>") != 1 {
			t.Fatalf("%s page embeds more than one script", name)
		}
	}
}

func TestPanelShellIsStatic(t *testing.T) {
	first := buildPanelShell().Body
	second := buildPanelShell().Body
	if string(first) != string(second) {
		t.Fatal("panel shell bytes differ between builds")
	}
	if strings.Contains(string(first), "{{") {
		t.Fatal("unreplaced template placeholder in panel shell")
	}
	if !strings.Contains(string(first), pluginID) {
		t.Fatalf("panel shell missing plugin id %q", pluginID)
	}
}

func TestInlineScriptSyntaxWithNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; skipping JS syntax check")
	}
	dir := t.TempDir()
	for name, page := range map[string]shellPage{"panel": panelShell, "login": loginShell} {
		file := filepath.Join(dir, name+".js")
		if err := os.WriteFile(file, []byte(inlineScript(t, page)), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, "--check", file).CombinedOutput()
		if err != nil {
			t.Fatalf("%s inline script has a syntax error: %v\n%s", name, err, out)
		}
	}
}

// stubDOMHarness lets a shell script run under Node with just enough browser
// API to exercise its top-level boot logic. It exists because a syntax check
// cannot catch a script that queries DOM nodes before the body was parsed.
const stubDOMHarness = `'use strict';
global.setInterval = function () { return 0; };
global.clearInterval = function () {};
const elements = {};
function makeEl(id) {
  return {
    id: id, hidden: false, textContent: '', innerHTML: '', value: '', className: '', href: '', disabled: false, open: false, listeners: 0,
    style: {}, dataset: {},
    addEventListener: function () { this.listeners++; },
    querySelectorAll: function () { return []; },
    querySelector: function () { return makeEl(id + '-child'); },
    showModal: function () { this.open = true; },
    close: function () { this.open = false; },
    setAttribute: function () {},
    getAttribute: function () { return ''; },
    closest: function () { return null; },
    focus: function () {},
  };
}
const store = {};
const windowStub = {
  location: { pathname: '/v0/resource/plugins/cpa-qoder/' + process.env.PAGE, search: '?state=teststate', host: 'example.test' },
  localStorage: { getItem: function (k) { return Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null; } },
  fetch: function () { return Promise.reject(new Error('offline')); },
  matchMedia: function () { return { matches: false }; },
  open: function () {},
  parent: null,
};
global.window = windowStub;
global.localStorage = windowStub.localStorage;
global.fetch = windowStub.fetch;
global.document = {
  readyState: 'complete', hidden: false,
  documentElement: { lang: '', setAttribute: function () {}, getAttribute: function () { return null; } },
  getElementById: function (id) { return elements[id] || (elements[id] = makeEl(id)); },
  querySelectorAll: function () { return []; },
  querySelector: function (sel) { return makeEl(sel); },
  addEventListener: function () {},
};
`

const stubDOMVerify = `
setTimeout(function () {
  if (process.env.PAGE === 'login') {
    const sub = elements['loginSub'] ? elements['loginSub'].textContent : '';
    if (!sub || sub === '正在检查登录状态…') { console.error('login script stopped before showPane'); process.exit(1); }
    if (!elements['keyPane'] || elements['keyPane'].hidden !== false) { console.error('keyPane was not shown'); process.exit(1); }
    if (!elements['keySubmit'] || elements['keySubmit'].listeners < 1) { console.error('keySubmit listener not bound'); process.exit(1); }
    console.log('OK login: ' + sub);
  } else {
    if (!elements['keyForm'] || elements['keyForm'].listeners < 1) { console.error('panel keyForm listener not bound'); process.exit(1); }
    if (!elements['keyDialog'] || elements['keyDialog'].open !== true) { console.error('keyDialog was not opened'); process.exit(1); }
    if (!elements['patSubmit'] || elements['patSubmit'].listeners < 1) { console.error('patSubmit listener not bound'); process.exit(1); }
    console.log('OK panel: key prompt opened');
  }
  process.exit(0);
}, 60);
`

func TestInlineScriptBootsWithStubDOM(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; skipping DOM boot check")
	}
	dir := t.TempDir()
	pages := []struct {
		name string
		page shellPage
	}{
		{"login", loginShell},
		{"panel", panelShell},
	}
	for _, item := range pages {
		file := filepath.Join(dir, item.name+".boot.js")
		content := stubDOMHarness + "\n" + inlineScript(t, item.page) + "\n" + stubDOMVerify
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(node, file)
		cmd.Env = append(os.Environ(), "PAGE="+item.name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s script failed to boot in stub DOM: %v\n%s", item.name, err, out)
		}
		if !strings.Contains(string(out), "OK "+item.name) {
			t.Fatalf("%s script boot output unexpected: %s", item.name, out)
		}
	}
}

// flowHarness runs a page with a stored management key and a mocked fetch so
// the whole browser flow can be exercised under Node. It reproduces the CPA
// host behaviour that matters here: management JSON bodies have every string
// value HTML-escaped (& -> &amp;) before the browser sees them.
const flowHarness = `'use strict';
global.setInterval = function () { return 0; };
global.clearInterval = function () {};
const elements = {};
const store = {};
const opened = [];
const requests = [];
function makeEl(id) {
  return {
    id: id, hidden: false, textContent: '', innerHTML: '', value: '', className: '', href: '', disabled: false, open: false,
    listeners: {}, style: {}, dataset: {}, _children: {},
    addEventListener: function (type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    click: function () {
      const self = this;
      (this.listeners.click || []).forEach(function (fn) { fn({ currentTarget: self, target: self, preventDefault: function () {} }); });
    },
    querySelectorAll: function () { return []; },
    querySelector: function (sel) { if (!this._children[sel]) this._children[sel] = makeEl(id + ':' + sel); return this._children[sel]; },
    showModal: function () { this.open = true; },
    close: function () { this.open = false; },
    setAttribute: function () {},
    getAttribute: function () { return ''; },
    closest: function () { return null; },
    focus: function () {},
  };
}
function stubResponse(body) {
  return { ok: true, status: 200, text: function () { return Promise.resolve(body); } };
}
const windowStub = {
  location: { pathname: '/v0/resource/plugins/cpa-qoder/' + process.env.PAGE, search: process.env.SEARCH || '?state=flowtest', host: 'cpa.test' },
  localStorage: { getItem: function (k) { return store[k] === undefined ? null : store[k]; } },
  fetch: function (url, options) {
    requests.push({ url: String(url), body: options && options.body ? String(options.body) : '' });
    const target = String(url);
    if (target.indexOf('connect') >= 0) return Promise.resolve(stubResponse(process.env.CONNECT_BODY || '{}'));
    if (target.indexOf('view') >= 0) return Promise.resolve(stubResponse(process.env.VIEW_BODY || '{}'));
    return Promise.resolve(stubResponse('{}'));
  },
  matchMedia: function () { return { matches: false }; },
  open: function (url) { opened.push(url); },
  parent: null,
};
global.window = windowStub;
global.localStorage = windowStub.localStorage;
global.fetch = windowStub.fetch;
store['cli-proxy-auth'] = JSON.stringify({ state: { managementKey: 'test-key' } });
global.document = {
  readyState: 'complete', hidden: false,
  documentElement: { lang: '', setAttribute: function () {}, getAttribute: function () { return null; } },
  getElementById: function (id) { return elements[id] || (elements[id] = makeEl(id)); },
  querySelectorAll: function () { return []; },
  querySelector: function (sel) { return makeEl(sel); },
  addEventListener: function () {},
};
`

const loginFlowVerify = `
setTimeout(function () {
  elements['oauthBtn'].click();
  setTimeout(function () {
    var want = 'https://qoder.com/device/selectAccounts?challenge=abc&challenge_method=S256&client_id=xyz&machine_id=mid&nonce=n';
    if (opened.length !== 1) { console.error('window.open not called: ' + JSON.stringify(opened)); process.exit(1); }
    if (opened[0] !== want) { console.error('opened URL not decoded: ' + opened[0]); process.exit(1); }
    if (elements['oauthLink'].href !== want) { console.error('link href not decoded: ' + elements['oauthLink'].href); process.exit(1); }
    if (!requests.length || requests[0].url.indexOf('/plugins/qoder/connect') < 0) { console.error('connect route not used: ' + JSON.stringify(requests)); process.exit(1); }
    console.log('OK login flow');
    process.exit(0);
  }, 80);
}, 40);
`

const panelFlowVerify = `
setTimeout(function () {
  if (elements['hdrVersion'].textContent !== 'v0.1.2') { console.error('version not rendered: ' + elements['hdrVersion'].textContent); process.exit(1); }
  var stats = elements['hdrStats'].innerHTML || '';
  if (stats.indexOf('共 <b>1</b> 个凭证') < 0) { console.error('header stats missing: ' + stats); process.exit(1); }
  var cards = elements['cards'].innerHTML || '';
  if (cards.indexOf('title="A&amp;B"') < 0) { console.error('label not decoded before esc: ' + cards.slice(0, 500)); process.exit(1); }
  if (cards.indexOf('A&amp;amp;B') >= 0) { console.error('label double-escaped'); process.exit(1); }
  if (cards.indexOf('今日已签') < 0) { console.error('check-in chip missing'); process.exit(1); }
  if (elements['mRemaining'].textContent !== '90') { console.error('remaining metric wrong: ' + elements['mRemaining'].textContent); process.exit(1); }
  if (elements['keyDialog'].open === true) { console.error('key dialog opened despite stored key'); process.exit(1); }
  var tbody = elements['statsTable'] && elements['statsTable']._children['tbody'];
  if (!tbody || tbody.innerHTML.indexOf('A&amp;B 账号') < 0) { console.error('stats table not rendered: ' + (tbody ? tbody.innerHTML.slice(0, 200) : 'missing')); process.exit(1); }
  var modelsBody = elements['modelsTable'] && elements['modelsTable']._children['tbody'];
  if (!modelsBody || modelsBody.innerHTML.indexOf('qoder-ai/Qwen3.8-Max') < 0 || modelsBody.innerHTML.indexOf('qmodel_38max') < 0) { console.error('models table not rendered: ' + (modelsBody ? modelsBody.innerHTML.slice(0, 300) : 'missing')); process.exit(1); }
  console.log('OK panel flow');
  process.exit(0);
}, 180);
`

const sanitizedViewBody = `{"generated_at":"2026-12-26T06:00:00Z","totals":{"accounts":1,"online":1,"cn":0,"global":1,"disabled":0,"remaining":90,"used":10,"total":100,"checked_today":1,"claimable":0,"quota_ok":1,"quota_errors":0},"schedule":{"enabled":true,"time":"09:00","next_run_text":"12-27 09:00","last_auto_ok":0,"last_auto_total":0},"accounts":[{"auth_index":"a1","file_name":"qoder-oauth-a.json","label":"A&amp;B 账号","nickname":"A&amp;B","uid":"u1","auth_method":"oauth","region":"global","status":"正常","status_key":"active","disabled":false,"user_tag":"Free","plan":"Free","quota":{"user_quota":{"total":100,"used":10,"remaining":90,"percentage":0.1,"unit":"credits"},"used":10,"total":100,"remaining":90,"is_quota_exceeded":false,"expires_at":"2027-01-01 00:00"},"checkin":{"status":"checked","ok":true,"already":true,"claimed":1,"claimable":0,"message":"今日已签到"},"models":[{"key":"auto","name":"Auto","credits":"1x"}]}],"models":[{"id":"Qwen3.8-Max","key":"qmodel_38max","name":"Qwen3.8-Max","credits":"2x","regions":["global"],"call_names":["qoder-ai/Qwen3.8-Max"],"accounts":1}],"config":{"plugin_id":"cpa-qoder","plugin_version":"0.1.2","auto_checkin":true,"checkin_time":"09:00","cn_model_prefix":true,"intl_model_prefix":true,"checkin_config":["plugins:","  configs:","    cpa-qoder:"]}}`

const sanitizedConnectBody = `{"status":"authorization_required","url":"https://qoder.com/device/selectAccounts?challenge=abc&amp;challenge_method=S256&amp;client_id=xyz&amp;machine_id=mid&amp;nonce=n"}`

func TestFlowsDecodeHostEscapedJSON(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; skipping flow check")
	}
	dir := t.TempDir()
	run := func(name, verify string, env ...string) {
		t.Helper()
		page := loginShell
		if name == "panel" {
			page = panelShell
		}
		file := filepath.Join(dir, name+".flow.js")
		content := flowHarness + "\n" + inlineScript(t, page) + "\n" + verify
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(node, file)
		cmd.Env = append(append(os.Environ(), "PAGE="+name), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s flow failed: %v\n%s", name, err, out)
		}
		if !strings.Contains(string(out), "OK "+name+" flow") {
			t.Fatalf("%s flow output unexpected: %s", name, out)
		}
	}
	run("login", loginFlowVerify, "CONNECT_BODY="+sanitizedConnectBody)
	run("panel", panelFlowVerify, "VIEW_BODY="+sanitizedViewBody)
}

const loginPortalVerify = `
setTimeout(function () {
  var sub = elements['loginSub'] ? elements['loginSub'].textContent : '';
  if (sub.indexOf('国际版') < 0) { console.error('loginSub missing portal label: ' + sub); process.exit(1); }
  if (elements['oauthRegion'].value !== 'global' || elements['oauthRegion'].disabled !== true) { console.error('oauthRegion not locked: ' + elements['oauthRegion'].value + '/' + elements['oauthRegion'].disabled); process.exit(1); }
  if (elements['patRegion'].value !== 'global' || elements['patRegion'].disabled !== true) { console.error('patRegion not locked'); process.exit(1); }
  elements['oauthBtn'].click();
  setTimeout(function () {
    if (!requests.length || requests[0].body.indexOf('"region":"global"') < 0) { console.error('connect did not carry locked region: ' + JSON.stringify(requests)); process.exit(1); }
    console.log('OK portal');
    process.exit(0);
  }, 80);
}, 40);
`

func TestLoginPortalRegionPreset(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; skipping portal preset check")
	}
	file := filepath.Join(t.TempDir(), "portal.flow.js")
	content := flowHarness + "\n" + inlineScript(t, loginShell) + "\n" + loginPortalVerify
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, file)
	cmd.Env = append(os.Environ(),
		"PAGE=login",
		"SEARCH=?state=flowtest&region=global",
		"CONNECT_BODY="+sanitizedConnectBody,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("portal preset flow failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK portal") {
		t.Fatalf("portal preset output unexpected: %s", out)
	}
}
