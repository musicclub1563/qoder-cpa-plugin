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
