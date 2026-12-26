package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

type shellPage struct {
	Body   []byte
	Policy string
	Header string
}

func newShellPage(title, css, script, body string) shellPage {
	sum := sha256.Sum256([]byte(script))
	policy := "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; connect-src 'self'; base-uri 'none'; form-action 'none'"
	page := `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="` + policy + `">
<meta name="referrer" content="no-referrer">
<title>` + title + `</title>
<style>
` + css + `</style>
</head>
<body>
` + body + `
<script>` + script + `</script>
</body>
</html>
`
	return shellPage{Body: []byte(page), Policy: policy, Header: policy + "; frame-ancestors 'self'"}
}

func serveShell(page shellPage) ([]byte, error) {
	return okEnvelope(pluginapi.ManagementResponse{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":            []string{"text/html; charset=utf-8"},
			"Cache-Control":           []string{"no-cache"},
			"Content-Security-Policy": []string{page.Header},
			"Referrer-Policy":         []string{"no-referrer"},
			"X-Content-Type-Options":  []string{"nosniff"},
		},
		Body: page.Body,
	})
}

func buildPanelShell() shellPage {
	script := strings.ReplaceAll(panelScriptTemplate, "{{PLUGIN_VERSION}}", pluginVersion)
	script = strings.ReplaceAll(script, "{{PLUGIN_ID}}", pluginID)
	body := strings.ReplaceAll(panelBodyTemplate, "{{LOGO}}", pluginLogoDataURI())
	return newShellPage("Qoder 控制面板", panelCSS, script, body)
}

const panelCSS = `:root{
  color-scheme:light;
  --bg:#f6f5f1;--surface:#ffffff;--surface-2:#faf9f5;--surface-3:#f0eee8;
  --text:#1f1d1a;--text-2:#6b655d;--text-3:#a29c95;
  --border:#e6e3dc;--border-2:#d6d2c9;
  --accent:#10b981;--accent-2:#059669;--accent-soft:rgba(16,185,129,.12);
  --amber:#d97706;--amber-soft:rgba(217,119,6,.12);--amber-text:#92400e;
  --danger:#dc2626;--danger-soft:rgba(220,38,38,.1);
  --blue:#2563eb;--blue-soft:rgba(37,99,235,.1);
  --mono:ui-monospace,"SF Mono","Cascadia Mono","JetBrains Mono",Menlo,Consolas,monospace;
  --shadow:0 1px 2px rgb(0 0 0 / .05),0 8px 24px -18px rgb(0 0 0 / .25);
  --radius:14px;
}
html[data-panel-theme="dark"]{
  color-scheme:dark;
  --bg:#14130f;--surface:#1d1b17;--surface-2:#232019;--surface-3:#2a2620;
  --text:#f6f4f1;--text-2:#c9c3bb;--text-3:#8f887f;
  --border:#3a3530;--border-2:#4a453f;
  --accent:#34d399;--accent-2:#10b981;--accent-soft:rgba(52,211,153,.14);
  --amber:#f59e0b;--amber-soft:rgba(245,158,11,.14);--amber-text:#fcd34d;
  --danger:#f87171;--danger-soft:rgba(248,113,113,.14);
  --blue:#60a5fa;--blue-soft:rgba(96,165,250,.14);
  --shadow:0 1px 3px rgb(0 0 0 / .35);
}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
button{font:inherit;color:inherit}
.wrap{max-width:1360px;margin:0 auto;padding:22px 24px 56px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:16px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px;min-width:0}
.brand img{width:42px;height:42px;border-radius:11px;object-fit:contain;background:var(--surface);border:1px solid var(--border);padding:4px}
.brand h1{margin:0;font-size:20px;letter-spacing:-.01em;display:flex;align-items:center;gap:8px}
.brand h1 .ver{font-size:11px;font-weight:600;color:var(--text-2);background:var(--surface-3);border:1px solid var(--border);border-radius:999px;padding:1px 8px;letter-spacing:0}
.brand .sub{margin:2px 0 0;color:var(--text-2);font-size:12.5px;display:flex;flex-wrap:wrap;gap:4px 10px}
.brand .sub b{color:var(--text);font-weight:600}
.top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.runpill{display:inline-flex;align-items:center;gap:7px;height:34px;padding:0 12px;border-radius:999px;background:var(--surface);border:1px solid var(--border);font-size:12.5px;color:var(--text-2)}
.runpill i{width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.runpill.off i{background:var(--text-3);box-shadow:none}
.pill{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:34px;padding:0 14px;border-radius:999px;border:1px solid transparent;font-size:13px;font-weight:600;cursor:pointer;white-space:nowrap;transition:background .15s,border-color .15s,transform .1s,opacity .15s;background:var(--surface);color:var(--text)}
.pill:active:not(:disabled){transform:scale(.97)}
.pill:disabled{opacity:.55;cursor:progress}
.pill.primary{background:var(--text);color:var(--surface);border-color:var(--text)}
.pill.secondary{border-color:var(--border-2)}
.pill.ghost{background:transparent;border-color:transparent;color:var(--text-2);padding:0 10px}
.pill.success{background:var(--accent-soft);color:var(--accent-2);border-color:transparent}
.pill.danger{background:var(--danger-soft);color:var(--danger)}
.pill.sm{height:30px;padding:0 11px;font-size:12.5px}
.pill:hover:not(:disabled){border-color:var(--border-2)}
.pill.primary:hover:not(:disabled){opacity:.9}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--border);margin-bottom:18px;flex-wrap:wrap}
.tab{background:none;border:none;padding:10px 14px;font-size:13.5px;font-weight:600;color:var(--text-2);cursor:pointer;border-bottom:2px solid transparent;margin-bottom:-1px;display:inline-flex;align-items:center;gap:7px}
.tab .count{font-size:11px;font-weight:700;background:var(--surface-3);border:1px solid var(--border);border-radius:999px;padding:0 7px;line-height:17px;color:var(--text-2)}
.tab.active{color:var(--text);border-bottom-color:var(--text)}
.tab.active .count{background:var(--accent-soft);color:var(--accent-2);border-color:transparent}
.alert{margin:0 0 14px;padding:10px 13px;border:1px solid color-mix(in srgb,var(--danger) 28%,transparent);border-radius:11px;background:var(--danger-soft);color:var(--danger);font-size:13px;overflow-wrap:anywhere}
.metrics{display:grid;grid-template-columns:1.15fr 1fr 1fr 1fr;gap:12px;margin-bottom:16px}
.metric{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:15px 16px;box-shadow:var(--shadow);min-width:0}
.metric label{display:block;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--text-3);margin-bottom:7px}
.metric .big{font-size:26px;font-weight:750;letter-spacing:-.02em;line-height:1.15;display:flex;align-items:baseline;gap:5px;flex-wrap:wrap}
.metric .big small{font-size:13px;font-weight:600;color:var(--text-2)}
.metric .sub{margin-top:7px;color:var(--text-2);font-size:12px;min-height:18px;overflow-wrap:anywhere}
.metric .sub b{color:var(--text)}
.bar{height:5px;border-radius:999px;background:var(--surface-3);margin-top:11px;overflow:hidden}
.bar span{display:block;height:100%;width:0;border-radius:999px;background:var(--accent);transition:width .35s ease}
.bar.amber span{background:var(--amber)}
.bar.red span{background:var(--danger)}
.dots{display:flex;flex-wrap:wrap;gap:5px;margin-top:12px;min-height:10px}
.dots i{width:9px;height:9px;border-radius:50%;background:var(--accent);display:block}
.dots i.warn{background:var(--amber)}
.dots i.bad{background:var(--danger)}
.dots i.off{background:var(--border-2)}
.toolbar{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin-bottom:14px}
.seg{display:inline-flex;background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:3px;gap:2px}
.seg button{border:none;background:transparent;border-radius:999px;padding:5px 11px;font-size:12.5px;font-weight:600;color:var(--text-2);cursor:pointer;display:inline-flex;align-items:center;gap:5px}
.seg button b{font-weight:700;font-size:11px;opacity:.8}
.seg button.active{background:var(--text);color:var(--surface)}
.toolbar input[type=search]{flex:1;min-width:190px;max-width:340px;height:34px;padding:0 13px;border:1px solid var(--border);border-radius:999px;background:var(--surface);color:var(--text);font:inherit;font-size:13px;outline:none}
.toolbar input[type=search]:focus{border-color:var(--border-2);box-shadow:0 0 0 3px var(--accent-soft)}
.toolbar .spacer{flex:1}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:14px 15px 12px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:10px;min-width:0}
.card-top{display:flex;justify-content:space-between;align-items:flex-start;gap:10px}
.card-id{min-width:0}
.card-name{font-weight:700;font-size:14.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.card-tags{display:flex;gap:5px;margin-top:4px;flex-wrap:wrap}
.tag{display:inline-flex;align-items:center;height:19px;padding:0 7px;border-radius:999px;font-size:11px;font-weight:600;background:var(--surface-3);color:var(--text-2);white-space:nowrap}
.tag.cn{background:var(--blue-soft);color:var(--blue)}
.tag.global{background:var(--amber-soft);color:var(--amber-text)}
.tag.pat{background:var(--accent-soft);color:var(--accent-2)}
.tag.oauth{background:var(--surface-3);color:var(--text-2)}
.status{display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 9px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap;flex-shrink:0}
.status::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.status.ok{background:var(--accent-soft);color:var(--accent-2)}
.status.warn{background:var(--amber-soft);color:var(--amber-text)}
.status.bad{background:var(--danger-soft);color:var(--danger)}
.status.off{background:var(--surface-3);color:var(--text-3)}
.qrow{display:flex;flex-direction:column;gap:4px}
.qhead{display:flex;justify-content:space-between;font-size:12px;color:var(--text-2);gap:8px}
.qhead b{color:var(--text);font-weight:650;font-family:var(--mono);font-size:11.5px}
.qbar{height:4px;border-radius:999px;background:var(--surface-3);overflow:hidden}
.qbar span{display:block;height:100%;border-radius:999px;background:var(--accent)}
.qbar.warn span{background:var(--amber)}
.qbar.bad span{background:var(--danger)}
.card-meta{display:flex;flex-wrap:wrap;gap:3px 12px;font-size:11.5px;color:var(--text-2);border-top:1px dashed var(--border);padding-top:9px}
.card-meta span b{color:var(--text);font-weight:600}
.card-err{font-size:12px;color:var(--danger);background:var(--danger-soft);border-radius:8px;padding:6px 9px;overflow-wrap:anywhere}
.card-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.check-chip{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;padding:3px 9px;border-radius:999px;background:var(--surface-3);color:var(--text-2)}
.check-chip.ok{background:var(--accent-soft);color:var(--accent-2)}
.check-chip.claim{background:var(--amber-soft);color:var(--amber-text)}
.check-chip.err{background:var(--danger-soft);color:var(--danger)}
.card-actions{display:flex;gap:6px;flex-wrap:wrap}
.empty{padding:44px 16px;text-align:center;color:var(--text-2);background:var(--surface);border:1px dashed var(--border-2);border-radius:var(--radius)}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;box-shadow:var(--shadow);margin-bottom:14px}
.panel h3{margin:0 0 12px;font-size:14.5px}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}
.kv div{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:10px 12px}
.kv label{display:block;font-size:11px;color:var(--text-3);font-weight:700;letter-spacing:.06em;text-transform:uppercase;margin-bottom:3px}
.kv b{font-size:15px;font-weight:700}
.kv small{display:block;color:var(--text-2);font-size:12px;margin-top:2px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--border);vertical-align:middle}
th{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--text-3);font-weight:700}
tr:last-child td{border-bottom:none}
td.num,th.num{text-align:right;font-family:var(--mono);font-size:12px}
.table-wrap{overflow-x:auto}
pre.code{margin:8px 0 0;padding:11px 13px;background:var(--surface-2);border:1px solid var(--border);border-radius:10px;font-family:var(--mono);font-size:12px;color:var(--text-2);overflow-x:auto}
.muted{color:var(--text-2)}
.mini-bar{display:inline-block;width:76px;height:5px;border-radius:999px;background:var(--surface-3);overflow:hidden;vertical-align:middle;margin-right:6px}
.mini-bar span{display:block;height:100%;background:var(--accent)}
dialog{border:none;border-radius:16px;padding:0;background:var(--surface);color:var(--text);box-shadow:0 24px 64px -16px rgb(0 0 0 / .45);width:min(520px,calc(100vw - 32px));max-height:calc(100vh - 48px)}
dialog::backdrop{background:rgb(15 14 12 / .45);backdrop-filter:blur(2px)}
.dlg-head{display:flex;align-items:center;justify-content:space-between;padding:16px 18px 0}
.dlg-head h2{margin:0;font-size:16px}
.dlg-body{padding:14px 18px 18px;display:flex;flex-direction:column;gap:12px}
.dlg-body p{margin:0;font-size:13px;color:var(--text-2)}
.dlg-tabs{display:flex;gap:4px;background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:3px}
.dlg-tabs button{flex:1;border:none;background:transparent;padding:7px 8px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;color:var(--text-2)}
.dlg-tabs button.active{background:var(--surface);color:var(--text);box-shadow:var(--shadow)}
.field label{display:block;font-size:12px;font-weight:600;margin-bottom:5px;color:var(--text-2)}
textarea,select,input[type=text],input[type=password]{width:100%;border:1px solid var(--border-2);border-radius:9px;background:var(--surface);color:var(--text);font:inherit;font-size:13.5px;padding:9px 11px;outline:none}
textarea{min-height:112px;resize:vertical;font-family:var(--mono);font-size:12px;line-height:1.55}
textarea:focus,select:focus,input:focus{border-color:var(--text-2);box-shadow:0 0 0 3px var(--accent-soft)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row .grow{flex:1}
.hint{font-size:12px;color:var(--text-2);line-height:1.6}
.statusbox{font-size:12.5px;border-radius:9px;padding:9px 11px;background:var(--surface-2);border:1px solid var(--border);color:var(--text-2);overflow-wrap:anywhere;white-space:pre-line}
.statusbox.ok{background:var(--accent-soft);border-color:transparent;color:var(--accent-2)}
.statusbox.err{background:var(--danger-soft);border-color:transparent;color:var(--danger)}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%) translateY(16px);background:var(--text);color:var(--surface);padding:9px 16px;border-radius:999px;font-size:13px;font-weight:600;opacity:0;pointer-events:none;transition:opacity .2s,transform .2s;z-index:50;max-width:calc(100vw - 32px);text-align:center}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.spin{display:inline-block;width:12px;height:12px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:spin .8s linear infinite;vertical-align:-2px}
@keyframes spin{to{transform:rotate(360deg)}}
@media (max-width:1000px){.metrics{grid-template-columns:repeat(2,1fr)}}
@media (max-width:640px){.wrap{padding:14px 12px 40px}.metrics{grid-template-columns:1fr}.cards{grid-template-columns:1fr}}
`

const panelBodyTemplate = `<div class="wrap">
  <header class="topbar">
    <div class="brand">
      <img src="{{LOGO}}" alt="Qoder">
      <div>
        <h1>Qoder 控制面板 <span class="ver" id="hdrVersion">v0.1.0</span></h1>
        <p class="sub" id="hdrStats">正在加载凭证与额度…</p>
      </div>
    </div>
    <div class="top-actions">
      <span class="runpill" id="autoPill"><i></i><span id="autoBadge">自动签到运行中</span></span>
      <button class="pill secondary" id="btnRefreshAll" type="button">刷新额度</button>
      <button class="pill primary" id="btnAdd" type="button">＋ 添加凭证</button>
    </div>
  </header>

  <nav class="tabs" role="tablist">
    <button class="tab active" data-tab="overview" type="button">概览与凭证 <span class="count" id="tabCountAccounts">0</span></button>
    <button class="tab" data-tab="stats" type="button">用量与积分统计</button>
    <button class="tab" data-tab="models" type="button">模型与调度配置</button>
  </nav>

  <div class="alert" id="alertBox" hidden></div>

  <section id="tab-overview">
    <div class="metrics">
      <div class="metric">
        <label>剩余总积分</label>
        <div class="big"><span id="mRemaining">—</span><small>积分</small></div>
        <div class="sub" id="mRemainingSub">等待额度数据</div>
        <div class="bar" id="mRemainingBarWrap"><span id="mRemainingBar"></span></div>
      </div>
      <div class="metric">
        <label>凭证池状态</label>
        <div class="big"><span id="mPool">—</span><small>个凭证</small></div>
        <div class="sub" id="mPoolSub">—</div>
        <div class="dots" id="mDots"></div>
      </div>
      <div class="metric">
        <label>今日签到</label>
        <div class="big"><span id="mChecked">—</span></div>
        <div class="sub" id="mCheckedSub">—</div>
        <div class="bar" id="mCheckedBarWrap"><span id="mCheckedBar"></span></div>
      </div>
      <div class="metric">
        <label>每日自动签到</label>
        <div class="big" id="mNext">—</div>
        <div class="sub" id="mNextSub">—</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="seg" id="regionFilter">
        <button type="button" data-region="" class="active">全部 <b id="cntAll">0</b></button>
        <button type="button" data-region="cn">国内 <b id="cntCN">0</b></button>
        <button type="button" data-region="global">国际 <b id="cntGlobal">0</b></button>
      </div>
      <input id="searchBox" type="search" placeholder="搜索名称、邮箱、UID、文件名…" autocomplete="off">
      <span class="spacer"></span>
      <button class="pill secondary" id="btnCheckinAll" type="button">一键签到</button>
    </div>

    <div class="cards" id="cards"></div>
    <div class="empty" id="emptyBox" hidden>暂无 Qoder 凭证。点击右上角“添加凭证”，粘贴 PAT 或使用浏览器授权登录。</div>
  </section>

  <section id="tab-stats" hidden>
    <div class="panel">
      <h3>积分与用量总览</h3>
      <div class="kv" id="statsKv"></div>
    </div>
    <div class="panel">
      <h3>账号用量与签到明细</h3>
      <div class="table-wrap"><table id="statsTable">
        <thead><tr><th>账号</th><th>区域</th><th>套餐</th><th class="num">总额度</th><th class="num">已用</th><th class="num">剩余</th><th>使用率</th><th>重置时间</th><th>今日签到</th></tr></thead>
        <tbody></tbody>
      </table></div>
    </div>
  </section>

  <section id="tab-models" hidden>
    <div class="panel">
      <h3>自动签到调度</h3>
      <div class="kv" id="scheduleKv"></div>
      <p class="hint" style="margin:12px 0 0">自动签到会在每天设定的本地时间对全部未禁用的 Qoder 凭证各执行一次；若全部失败，15 分钟后自动重试。以下为 CPA <code>config.yaml</code> 中的可调配置：</p>
      <pre class="code" id="configSnippet"></pre>
    </div>
    <div class="panel">
      <h3>已缓存模型目录</h3>
      <p class="hint" style="margin:0 0 10px">模型目录来自各账号凭证缓存的实时目录。调用名默认按账号区域带前缀：国内 <code>qoder/…</code>、国际 <code>qoder-ai/…</code>（可在 config.yaml 通过 <code>cn_model_prefix</code> / <code>intl_model_prefix</code> 关闭）。前缀后直接使用 Qoder 显示名（如 <code>Qwen3.8-Max</code>；显示名中的空格替换为 <code>-</code>，如 <code>Step-5</code>），也兼容原始显示名与上游 Key（如 <code>qmodel_38max</code>），大小写不敏感。倍率越高，单次调用消耗积分越多。</p>
      <div class="table-wrap"><table id="modelsTable">
        <thead><tr><th>模型名（调用名）</th><th>显示名称</th><th>上游 Key</th><th>计费倍率</th><th>区域</th><th class="num">账号数</th></tr></thead>
        <tbody></tbody>
      </table></div>
      <div class="empty" id="modelsEmpty" hidden style="margin-top:10px">暂无缓存的模型目录。</div>
    </div>
  </section>
</div>

<dialog id="keyDialog">
  <div class="dlg-head"><h2>输入管理密钥</h2></div>
  <form class="dlg-body" id="keyForm">
    <p id="keyHint">密钥只保存在此页面内存中，关闭页面即失效。在管理中心勾选“记住密码”后可自动读取。</p>
    <div class="field"><label for="keyInput">管理密钥 (Management Key)</label><input id="keyInput" type="password" autocomplete="off"></div>
    <div class="statusbox err" id="keyError" hidden></div>
    <div class="row"><button class="pill primary grow" type="submit">继续</button></div>
  </form>
</dialog>

<dialog id="addDialog">
  <div class="dlg-head"><h2>添加 Qoder 凭证</h2><button class="pill ghost sm" id="addClose" type="button">关闭</button></div>
  <div class="dlg-body">
    <div class="dlg-tabs" id="addTabs">
      <button type="button" data-mode="pat" class="active">PAT 导入</button>
      <button type="button" data-mode="oauth">浏览器授权</button>
    </div>
    <div id="panePat">
      <div class="field"><label for="patRegion">区域</label>
        <select id="patRegion">
          <option value="">自动识别（默认国内）</option>
          <option value="cn">国内版 qoder.com.cn</option>
          <option value="global">国际版 qoder.com</option>
        </select>
      </div>
      <div class="field" style="margin-top:10px"><label for="patInput">PAT（每行一个，支持 cn:xxx / global:xxx 前缀或 {"pat":"...","region":"cn"} JSON）</label>
        <textarea id="patInput" placeholder="在 Qoder 控制台 → 设置 → API Token 创建后粘贴到这里&#10;支持一次粘贴多个，每行一个"></textarea>
      </div>
      <p class="hint" style="margin-top:8px">提交后会逐个向 Qoder 校验 PAT 并写入 CPA 认证文件，重复导入同一账号会覆盖更新。</p>
      <div class="row" style="margin-top:10px"><button class="pill primary" id="patSubmit" type="button">校验并导入</button><button class="pill secondary" id="patClear" type="button">清空</button></div>
    </div>
    <div id="paneOauth" hidden>
      <div class="field"><label for="oauthRegion">区域</label>
        <select id="oauthRegion">
          <option value="cn">国内版 qoder.com.cn</option>
          <option value="global">国际版 qoder.com</option>
        </select>
      </div>
      <p class="hint" style="margin-top:8px">点击“打开授权页面”后会在新标签打开 Qoder 官方授权页，在浏览器完成登录授权后本页面会自动完成绑定，无需手动复制回调。</p>
      <div class="row" style="margin-top:10px"><button class="pill primary" id="oauthStart" type="button">打开授权页面</button><button class="pill secondary" id="oauthOpenAgain" type="button" hidden>重新打开授权页</button></div>
      <div id="addOauthLink" hidden style="margin-top:10px"><a class="pill secondary sm" id="addOauthLinkEl" href="#" target="_blank" rel="noopener noreferrer">若未弹出新窗口，点此打开 Qoder 授权页面</a></div>
    </div>
    <div class="statusbox" id="addStatus" hidden></div>
  </div>
</dialog>

<div class="toast" id="toast"></div>`

const panelScriptTemplate = `
(function () {
  'use strict';
  var PLUGIN_ID = '{{PLUGIN_ID}}';
  var VERSION = '{{PLUGIN_VERSION}}';
  var STORAGE_AUTH = 'cli-proxy-auth';
  var STORAGE_THEME = 'cli-proxy-theme';
  var STORAGE_LANGUAGE = 'cli-proxy-language';
  var OBFUSCATED = 'enc::v3::';
  var OBFUSCATED_V2 = 'enc::v2::';
  var OBFUSCATED_LEGACY = 'enc::v1::';
  var SALT = 'cli-proxy-api-webui::secure-storage';

  var root = document.documentElement;
  var params = new URLSearchParams(window.location.search);
  var base = window.location.pathname.split('/v0/resource/')[0];
  var api = base + '/v0/management/plugins/qoder/';
  var hostApi = base + '/v0/management/';
  var memoryKey = '';
  var state = { view: null, loading: false, region: '', search: '', tab: 'overview', authInFlight: false };
  var pollTimer = null;

  // CPA's plugin host HTML-escapes every string in management JSON bodies
  // before they reach the browser, so & becomes &amp; (authorization URLs
  // break with it). Decode each response once after JSON.parse.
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
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }
  function fmtNum(v) {
    var n = Number(v || 0);
    if (!isFinite(n)) return '0';
    if (Math.abs(n) >= 1000) return n.toLocaleString('zh-CN', { maximumFractionDigits: 0 });
    return n.toLocaleString('zh-CN', { maximumFractionDigits: 2 });
  }
  function fmtPct(part, total) {
    if (!total || total <= 0) return 0;
    return Math.max(0, Math.min(100, Math.round((part / total) * 100)));
  }
  function fmtTime(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    function p(n) { return n < 10 ? '0' + n : '' + n; }
    return p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function maskEmail(email) {
    if (!email || email.indexOf('@') < 0) return email || '';
    var parts = email.split('@');
    var name = parts[0];
    var shown = name.length <= 2 ? name.slice(0, 1) + '***' : name.slice(0, 2) + '****' + name.slice(-1);
    return shown + '@' + parts[1];
  }
  function toast(text) {
    var el = $('toast');
    el.textContent = text;
    el.className = 'toast show';
    clearTimeout(el._t);
    el._t = setTimeout(function () { el.className = 'toast'; }, 2600);
  }
  function showAlert(text) {
    var el = $('alertBox');
    if (!text) { el.hidden = true; el.textContent = ''; return; }
    el.hidden = false;
    el.textContent = text;
  }

  // --- theme & management key ---
  function panelRoot() {
    try {
      if (window.parent && window.parent !== window && window.parent.document) return window.parent.document.documentElement;
    } catch (e) {}
    return null;
  }
  function pickTheme() {
    var asked = (params.get('theme') || '').toLowerCase();
    if (asked === 'light' || asked === 'white' || asked === 'dark') return asked;
    var panel = panelRoot();
    if (panel) {
      var applied = panel.getAttribute('data-theme');
      if (applied === 'dark' || applied === 'white') return applied;
    }
    try {
      var raw = window.localStorage.getItem(STORAGE_THEME);
      var parsed = JSON.parse(raw || 'null');
      var st = parsed && parsed.state ? parsed.state : parsed;
      if (st && (st.theme === 'dark' || st.theme === 'white')) return st.theme;
    } catch (e) {}
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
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
        var saltText = SALT + '|' + window.location.host + (legacy ? '|' + navigator.userAgent : '');
        var salt = new TextEncoder().encode(saltText);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i) ^ salt[i % salt.length];
        text = new TextDecoder().decode(bytes);
      }
      var parsed = JSON.parse(text);
      var stateObj = parsed && parsed.state ? parsed.state : parsed;
      return stateObj && typeof stateObj.managementKey === 'string' ? stateObj.managementKey.trim() : '';
    } catch (e) { return ''; }
  }
  function currentKey() { return memoryKey || storedKey(); }
  function keyDialog(rejected) {
    var dlg = $('keyDialog');
    $('keyError').hidden = !rejected;
    $('keyError').textContent = rejected ? 'CLIProxyAPI 拒绝了该管理密钥，请重新输入。' : '';
    if (!dlg.open) { try { dlg.showModal(); } catch (e) { dlg.setAttribute('open', ''); } }
    setTimeout(function () { try { $('keyInput').focus(); } catch (e) {} }, 30);
  }
  $('keyForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var val = $('keyInput').value.trim();
    if (!val) return;
    memoryKey = val;
    $('keyError').hidden = true;
    try { $('keyDialog').close(); } catch (e) {}
    loadView('');
  });
  $('keyDialog').addEventListener('close', function () {
    if (!currentKey()) return;
  });

  function withKeyFetch(url, options) {
    var key = currentKey();
    if (!key) return Promise.reject({ needKey: true });
    options = options || {};
    options.headers = options.headers || {};
    options.headers.Authorization = 'Bearer ' + key;
    options.cache = 'no-store';
    options.credentials = 'omit';
    return window.fetch(url, options).then(function (resp) {
      if (resp.status === 401) {
        memoryKey = '';
        throw { needKey: true, rejected: true };
      }
      return resp;
    });
  }
  function readJson(resp) {
    return resp.text().then(function (text) {
      var data = null;
      try { data = JSON.parse(text); } catch (e) {}
      if (!resp.ok) {
        var msg = data && (data.error || data.message) ? (data.error || data.message) : (text || ('HTTP ' + resp.status));
        throw { message: decodeHtmlEntities(String(msg)).slice(0, 400) };
      }
      return decodeDeep(data);
    });
  }
  function apiRequest(path, options) {
    return withKeyFetch(api + path, options).then(readJson).catch(handleAuthError);
  }
  function hostRequest(path, options) {
    return withKeyFetch(hostApi + path, options).then(readJson).catch(handleAuthError);
  }
  function handleAuthError(err) {
    if (err && err.needKey) keyDialog(!!err.rejected);
    throw err;
  }
  function errorText(err) {
    if (!err) return '未知错误';
    return err.message || String(err);
  }

  // --- view loading & rendering ---
  function loadView(refresh) {
    if (state.loading) return Promise.resolve();
    state.loading = true;
    var url = 'view' + (refresh ? ('?refresh=' + encodeURIComponent(refresh)) : '');
    return apiRequest(url, { method: 'GET' }).then(function (view) {
      state.loading = false;
      state.view = view;
      showAlert(view && view.error ? view.error : '');
      renderAll();
    }).catch(function (err) {
      state.loading = false;
      if (!err || !err.needKey) showAlert('加载控制面板数据失败：' + errorText(err));
    });
  }

  function renderAll() {
    var view = state.view;
    if (!view) return;
    $('hdrVersion').textContent = 'v' + (view.config && view.config.plugin_version ? view.config.plugin_version : VERSION);
    renderHeader(view);
    renderMetrics(view);
    renderCards(view);
    renderStats(view);
    renderModels(view);
  }

  function renderHeader(view) {
    var t = view.totals || {};
    var cfg = view.config || {};
    $('tabCountAccounts').textContent = t.accounts || 0;
    $('hdrStats').innerHTML = '共 <b>' + (t.accounts || 0) + '</b> 个凭证 · 在线 <b>' + (t.online || 0) + '</b> · 国内 <b>' + (t.cn || 0) +
      '</b> / 国际 <b>' + (t.global || 0) + '</b> · <b>' + (cfg.auto_checkin ? '自动签到运行中' : '自动签到已关闭') + '</b>';
    var pill = $('autoPill');
    pill.className = 'runpill' + (cfg.auto_checkin ? '' : ' off');
    $('autoBadge').textContent = cfg.auto_checkin ? ('自动签到运行中 · 每日 ' + cfg.checkin_time) : '自动签到已关闭';
  }

  function renderMetrics(view) {
    var t = view.totals || {};
    var s = view.schedule || {};
    var remaining = Number(t.remaining || 0), total = Number(t.total || 0), used = Number(t.used || 0);
    $('mRemaining').textContent = total > 0 ? fmtNum(remaining) : '—';
    $('mRemainingSub').innerHTML = total > 0
      ? ('占总额度 <b>' + fmtPct(remaining, total) + '%</b> · 总额度 <b>' + fmtNum(total) + '</b> · 已用 <b>' + fmtNum(used) + '</b>')
      : '暂无额度数据（点击“刷新额度”获取）';
    var pct = total > 0 ? fmtPct(remaining, total) : 0;
    $('mRemainingBar').style.width = pct + '%';
    $('mRemainingBarWrap').className = 'bar' + (pct <= 15 && total > 0 ? ' red' : (pct <= 40 ? ' amber' : ''));

    $('mPool').textContent = t.accounts || 0;
    var bad = t.quota_errors || 0;
    $('mPoolSub').innerHTML = '在线 <b>' + (t.online || 0) + '</b> · 国内 <b>' + (t.cn || 0) + '</b> · 国际 <b>' + (t.global || 0) +
      '</b>' + (t.disabled ? (' · 已禁用 <b>' + t.disabled + '</b>') : '') + (bad ? (' · 异常 <b>' + bad + '</b>') : '');
    var dots = [];
    var list = view.accounts || [];
    for (var i = 0; i < list.length; i++) {
      var a = list[i];
      var cls = a.status_key === 'active' ? '' : (a.status_key === 'exhausted' || a.status_key === 'cooling' ? 'warn' : (a.status_key === 'disabled' ? 'off' : 'bad'));
      dots.push('<i class="' + cls + '" title="' + esc(a.label + ' · ' + a.status) + '"></i>');
    }
    $('mDots').innerHTML = dots.join('');

    var checked = t.checked_today || 0;
    var activeTotal = Math.max(0, (t.accounts || 0) - (t.disabled || 0));
    $('mChecked').innerHTML = checked + ' <small>/ ' + activeTotal + '</small>';
    var unchecked = Math.max(0, activeTotal - checked);
    var extra = (t.claimable || 0) > 0 ? (' · 可领取 <b>' + t.claimable + '</b> 项') : (unchecked > 0 ? (' · 未签到 <b>' + unchecked + '</b> 个') : '');
    $('mCheckedSub').innerHTML = checked > 0 ? ('今日已签到 <b>' + checked + '</b> 个账号' + extra) : ('今日尚未签到' + extra);
    $('mCheckedBar').style.width = activeTotal > 0 ? fmtPct(checked, activeTotal) + '%' : '0%';
    $('mCheckedBarWrap').className = 'bar';

    if (s.enabled) {
      $('mNext').textContent = s.next_run_text || '—';
      var lastTxt = s.last_run_text ? (' · 上次 ' + s.last_run_text + ' 成功 ' + (s.last_auto_ok || 0) + '/' + (s.last_auto_total || 0)) : '';
      $('mNextSub').innerHTML = '每日 <b>' + esc(s.time || '09:00') + '</b> 自动签到（±调度周期）' + esc(lastTxt) + (s.auto_running ? ' · <b>执行中…</b>' : '');
    } else {
      $('mNext').textContent = '已关闭';
      $('mNextSub').textContent = '可在 config.yaml 的 plugins.configs.' + PLUGIN_ID + '.auto_checkin 开启';
    }
  }

  function statusClass(key) {
    if (key === 'active') return 'ok';
    if (key === 'exhausted' || key === 'cooling') return 'warn';
    if (key === 'disabled') return 'off';
    return 'bad';
  }
  function checkinChip(checkin) {
    if (!checkin) return '<span class="check-chip">签到状态未知</span>';
    switch (checkin.status) {
      case 'checked': return '<span class="check-chip ok">✓ 今日已签' + (checkin.claimed ? ('（' + checkin.claimed + ' 项）') : '') + '</span>';
      case 'claimable': return '<span class="check-chip claim">可领取 ' + (checkin.claimable || 0) + ' 项</span>';
      case 'none': return '<span class="check-chip">暂无可领活动</span>';
      case 'error': return '<span class="check-chip err" title="' + esc(checkin.message || '') + '">签到异常</span>';
      default: return '<span class="check-chip">签到状态未知</span>';
    }
  }
  function quotaRow(label, used, total, remaining) {
    if (total == null || Number(total) <= 0) return '';
    var p = fmtPct(remaining == null ? total - used : remaining, total);
    var cls = p <= 15 ? ' bad' : (p <= 40 ? ' warn' : '');
    return '<div class="qrow"><div class="qhead"><span>' + esc(label) + '</span><b>' + fmtNum(remaining == null ? total - used : remaining) + ' / ' + fmtNum(total) + ' · ' + p + '%</b></div>' +
      '<div class="qbar' + cls + '"><span style="width:' + p + '%"></span></div></div>';
  }
  function renderCards(view) {
    var list = view.accounts || [];
    var t = view.totals || {};
    $('cntAll').textContent = list.length;
    $('cntCN').textContent = t.cn || 0;
    $('cntGlobal').textContent = t.global || 0;
    var filter = state.region, q = state.search.trim().toLowerCase();
    var shown = list.filter(function (a) {
      if (filter && a.region !== filter) return false;
      if (!q) return true;
      var hay = [a.label, a.nickname, a.email, a.uid, a.file_name, a.plan, a.note, a.auth_method, a.region].join(' ').toLowerCase();
      return hay.indexOf(q) >= 0;
    });
    var cards = $('cards');
    if (!list.length) {
      cards.innerHTML = '';
      $('emptyBox').hidden = false;
      return;
    }
    $('emptyBox').hidden = shown.length > 0;
    if (!shown.length) {
      cards.innerHTML = '<div class="empty" style="grid-column:1/-1">没有匹配筛选条件的账号。</div>';
      return;
    }
    var html = [];
    for (var i = 0; i < shown.length; i++) {
      var a = shown[i];
      var quota = a.quota || null;
      var regionTag = a.region === 'global' ? '<span class="tag global">国际</span>' : '<span class="tag cn">国内</span>';
      var methodTag = '<span class="tag ' + (a.auth_method === 'pat' ? 'pat' : 'oauth') + '">' + (a.auth_method === 'pat' ? 'PAT' : 'OAuth') + '</span>';
      var plan = a.user_tag || a.plan || a.user_type || '';
      var planTag = plan ? '<span class="tag">' + esc(plan) + '</span>' : '';
      var display = a.nickname || a.email || a.label;
      var subEmail = '';
      if (a.email && a.email !== display) subEmail = '<span title="' + esc(a.email) + '">' + esc(maskEmail(a.email)) + '</span>';
      else if (a.uid) subEmail = esc(a.uid);
      var status = '<span class="status ' + statusClass(a.status_key) + '" title="' + esc(a.status_message || '') + '">' + esc(a.status) + '</span>';
      var qhtml = '';
      if (quota) {
        if (quota.user_quota) qhtml += quotaRow('标准额度', quota.user_quota.used, quota.user_quota.total, quota.user_quota.remaining);
        if (quota.add_on_quota) qhtml += quotaRow('加购额度', quota.add_on_quota.used, quota.add_on_quota.total, quota.add_on_quota.remaining);
        if (quota.org && quota.org.available) qhtml += quotaRow('组织共享额度', quota.org.used, quota.org.cap, quota.org.remaining);
        if (!qhtml && quota.total > 0) qhtml += quotaRow('套餐额度', quota.used, quota.total, quota.remaining);
      } else if (!a.disabled) {
        qhtml += '<div class="qrow"><div class="qhead"><span>额度</span><b>等待刷新</b></div><div class="qbar"><span style="width:0%"></span></div></div>';
      }
      var meta = [];
      if (quota && quota.expires_at) meta.push('<span>额度重置 <b>' + esc(fmtTime(quota.expires_at.replace(' ', 'T'))) + '</b></span>');
      if (a.token_expires_at) meta.push('<span>Token 到期 <b>' + esc(fmtTime(a.token_expires_at)) + '</b></span>');
      if (a.models && a.models.length) meta.push('<span>模型 <b>' + a.models.length + '</b> 个</span>');
      if (a.note) meta.push('<span>备注 <b>' + esc(a.note) + '</b></span>');
      if (a.updated_at) meta.push('<span>更新 <b>' + esc(fmtTime(a.updated_at)) + '</b></span>');
      var errBox = '';
      if (a.quota_error) errBox = '<div class="card-err">额度读取失败：' + esc(a.quota_error) + '</div>';
      var checkin = checkinChip(a.checkin);
      var canCheckin = (a.checkin && (a.checkin.status === 'claimable' || a.checkin.status === 'none' || a.checkin.status === 'error' || a.checkin.status === 'unknown'));
      var checkinLabel = a.checkin && a.checkin.status === 'claimable' ? '立即签到' : (a.checkin && a.checkin.status === 'checked' ? '已签到' : '签到');
      var checkinBtn = a.disabled ? '' : ('<button class="pill sm ' + (canCheckin ? 'success' : 'ghost') + '" type="button" data-action="checkin" data-index="' + esc(a.auth_index) + '"' + (a.checkin && a.checkin.status === 'checked' ? ' disabled' : '') + '>' + esc(checkinLabel) + '</button>');
      html.push('<article class="card" data-index="' + esc(a.auth_index) + '">' +
        '<div class="card-top"><div class="card-id"><div class="card-name" title="' + esc(display) + '">' + esc(display) + '</div>' +
        '<div class="card-tags">' + regionTag + methodTag + planTag + (subEmail ? '<span class="tag" style="background:transparent;padding:0 2px;color:var(--text-2);font-weight:500">' + subEmail + '</span>' : '') + '</div></div>' + status + '</div>' +
        qhtml + errBox +
        '<div class="card-meta">' + meta.join('') + '</div>' +
        '<div class="card-foot">' + checkin + '<div class="card-actions">' + checkinBtn +
        '<button class="pill sm secondary" type="button" data-action="refresh" data-index="' + esc(a.auth_index) + '">刷新</button>' +
        '</div></div></article>');
    }
    cards.innerHTML = html.join('');
  }

  function renderStats(view) {
    var t = view.totals || {};
    var kv = [
      ['剩余积分', fmtNum(t.remaining || 0), '总额度 ' + fmtNum(t.total || 0) + ' · 已用 ' + fmtNum(t.used || 0)],
      ['已用积分', fmtNum(t.used || 0), '占总积分 ' + fmtPct(t.used || 0, t.total || 0) + '%'],
      ['额度正常账号', (t.quota_ok || 0) + ' / ' + (t.accounts || 0), (t.quota_errors || 0) + ' 个账号额度读取失败'],
      ['今日签到', (t.checked_today || 0) + ' / ' + Math.max(0, (t.accounts || 0) - (t.disabled || 0)), (t.claimable || 0) + ' 个账号有可领取积分']
    ];
    $('statsKv').innerHTML = kv.map(function (row) {
      return '<div><label>' + esc(row[0]) + '</label><b>' + esc(row[1]) + '</b><small>' + esc(row[2]) + '</small></div>';
    }).join('');
    var rows = (view.accounts || []).map(function (a) {
      var q = a.quota || null;
      var pct = q && q.total > 0 ? fmtPct(q.remaining, q.total) : 0;
      var bar = q && q.total > 0 ? '<span class="mini-bar"><span style="width:' + pct + '%"></span></span>' + pct + '%' : '<span class="muted">—</span>';
      var checkin = a.checkin ? ({
        checked: '已签到' + (a.checkin.claimed ? '（' + a.checkin.claimed + '项）' : ''),
        claimable: '可领取 ' + (a.checkin.claimable || 0) + ' 项',
        none: '暂无可领',
        error: '异常',
        unknown: '未知'
      }[a.checkin.status] || a.checkin.status) : '未知';
      return '<tr><td>' + esc(a.label) + '<br><span class="muted" style="font-size:11.5px">' + esc(a.file_name) + '</span></td>' +
        '<td>' + (a.region === 'global' ? '国际' : '国内') + ' · ' + esc((a.auth_method || '').toUpperCase()) + '</td>' +
        '<td>' + esc(a.user_tag || a.plan || a.user_type || '—') + '</td>' +
        '<td class="num">' + (q && q.total > 0 ? fmtNum(q.total) : '—') + '</td>' +
        '<td class="num">' + (q && q.total > 0 ? fmtNum(q.used) : '—') + '</td>' +
        '<td class="num">' + (q && q.total > 0 ? fmtNum(q.remaining) : '—') + '</td>' +
        '<td>' + bar + '</td>' +
        '<td>' + esc(q && q.expires_at ? q.expires_at : '—') + '</td>' +
        '<td>' + esc(checkin) + '</td></tr>';
    }).join('');
    $('statsTable').querySelector('tbody').innerHTML = rows || '<tr><td colspan="9" class="muted">暂无账号数据</td></tr>';
  }

  function renderModels(view) {
    var s = view.schedule || {};
    var cfg = view.config || {};
    var cnPrefixText = cfg.cn_model_prefix === false ? '关闭' : 'qoder/';
    var intlPrefixText = cfg.intl_model_prefix === false ? '关闭' : 'qoder-ai/';
    var kv = [
      ['自动签到', s.enabled ? '已开启' : '已关闭', s.enabled ? ('每日 ' + (s.time || '09:00') + ' 自动执行') : 'plugins.configs 中开启 auto_checkin'],
      ['模型区域前缀', '国内 ' + cnPrefixText + ' · 国际 ' + intlPrefixText, '关闭前缀后可直接用模型名调用（带前缀写法仍兼容）'],
      ['下次执行', s.next_run_text || '—', s.next_run ? s.next_run : '未排程'],
      ['上次执行', s.last_run_text || '—', s.last_run ? ('成功 ' + (s.last_auto_ok || 0) + ' / ' + (s.last_auto_total || 0)) : '本次启动后尚未执行'],
      ['签到状态文件', cfg.state_file ? cfg.state_file.split(/[\\/]/).pop() : '—', cfg.state_file || '']
    ];
    $('scheduleKv').innerHTML = kv.map(function (row) {
      return '<div><label>' + esc(row[0]) + '</label><b>' + esc(row[1]) + '</b><small>' + esc(row[2]) + '</small></div>';
    }).join('');
    $('configSnippet').textContent = (cfg.checkin_config || []).join('\n');
    var models = view.models || [];
    $('modelsEmpty').hidden = models.length > 0;
    var rows = models.map(function (m) {
      var names = (m.call_names && m.call_names.length) ? m.call_names : [m.id || m.key];
      var nameHtml = names.map(function (n) { return '<code>' + esc(n) + '</code>'; }).join('<br>');
      return '<tr><td>' + nameHtml + '</td><td>' + esc(m.name || m.id || m.key) + '</td>' +
        '<td class="muted"><code>' + esc(m.key) + '</code></td><td>' + esc(m.credits || '—') + '</td>' +
        '<td>' + (m.regions || []).map(function (r) { return r === 'global' ? '国际' : '国内'; }).join(' / ') + '</td>' +
        '<td class="num">' + (m.accounts || 0) + '</td></tr>';
    }).join('');
    $('modelsTable').querySelector('tbody').innerHTML = rows;
  }

  // --- actions ---
  function setBusy(btn, busy, text) {
    if (!btn) return;
    if (busy) {
      btn.dataset.oldText = btn.textContent;
      btn.disabled = true;
      btn.innerHTML = '<span class="spin"></span> ' + esc(text || '处理中…');
    } else {
      btn.disabled = false;
      btn.textContent = btn.dataset.oldText || btn.textContent;
    }
  }
  function runCheckin(payload, btn, doneMsg) {
    setBusy(btn, true, '签到中…');
    return apiRequest('checkin', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
      .then(function (data) {
        setBusy(btn, false);
        var results = (data && data.results) || [];
        var ok = 0, already = 0, fail = 0;
        var lines = [];
        for (var i = 0; i < results.length; i++) {
          var r = results[i];
          if (r.error) fail++;
          else if (r.already) already++;
          else if (r.ok) ok++;
          else if (r.info) lines.push((r.label || '账号') + '：' + r.message);
          else fail++;
          if (r.error) lines.push((r.label || '账号') + '：' + (r.error || r.message));
        }
        var summary = doneMsg || ('签到完成：成功 ' + ok + ' · 已签 ' + already + ' · 未领/失败 ' + fail);
        toast(summary);
        if (fail && lines.length) showAlert(summary + ' —— ' + lines.slice(0, 3).join('；'));
        else showAlert('');
        return loadView(payload.all ? 'all' : (payload.auth_index || payload.file_name || '')).catch(function () {});
      })
      .catch(function (err) {
        setBusy(btn, false);
        if (!err || !err.needKey) { toast('签到失败：' + errorText(err)); }
      });
  }

  $('btnRefreshAll').addEventListener('click', function (ev) {
    var btn = ev.currentTarget;
    setBusy(btn, true, '刷新中…');
    loadView('all').then(function () { setBusy(btn, false); toast('额度与签到状态已刷新'); }, function () { setBusy(btn, false); });
  });
  $('btnCheckinAll').addEventListener('click', function (ev) {
    runCheckin({ all: true }, ev.currentTarget);
  });
  $('cards').addEventListener('click', function (ev) {
    var target = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
    if (!target) return;
    var action = target.getAttribute('data-action');
    var index = target.getAttribute('data-index');
    if (action === 'checkin') runCheckin({ auth_index: index }, target);
    if (action === 'refresh') {
      setBusy(target, true, '…');
      loadView(index).then(function () { setBusy(target, false); }, function () { setBusy(target, false); });
    }
  });
  $('regionFilter').addEventListener('click', function (ev) {
    var btn = ev.target.closest('button');
    if (!btn) return;
    state.region = btn.getAttribute('data-region') || '';
    var buttons = $('regionFilter').querySelectorAll('button');
    for (var i = 0; i < buttons.length; i++) buttons[i].className = buttons[i] === btn ? 'active' : '';
    if (state.view) renderCards(state.view);
  });
  $('searchBox').addEventListener('input', function (ev) {
    state.search = ev.target.value || '';
    if (state.view) renderCards(state.view);
  });
  var tabs = document.querySelectorAll('.tabs .tab');
  for (var ti = 0; ti < tabs.length; ti++) {
    tabs[ti].addEventListener('click', function (ev) {
      var btn = ev.currentTarget;
      state.tab = btn.getAttribute('data-tab');
      for (var i = 0; i < tabs.length; i++) tabs[i].className = tabs[i] === btn ? 'tab active' : 'tab';
      $('tab-overview').hidden = state.tab !== 'overview';
      $('tab-stats').hidden = state.tab !== 'stats';
      $('tab-models').hidden = state.tab !== 'models';
    });
  }

  // --- add credential dialog ---
  function openAddDialog() {
    var dlg = $('addDialog');
    $('addStatus').hidden = true;
    $('addStatus').className = 'statusbox';
    $('addStatus').textContent = '';
    if (!dlg.open) { try { dlg.showModal(); } catch (e) { dlg.setAttribute('open', ''); } }
  }
  function closeAddDialog() {
    stopPolling();
    try { $('addDialog').close(); } catch (e) {}
  }
  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    state.authInFlight = false;
  }
  function setAddStatus(text, kind) {
    var box = $('addStatus');
    box.hidden = !text;
    box.className = 'statusbox' + (kind ? ' ' + kind : '');
    box.textContent = text;
  }
  $('btnAdd').addEventListener('click', openAddDialog);
  $('addClose').addEventListener('click', closeAddDialog);
  $('addDialog').addEventListener('close', stopPolling);
  $('addTabs').addEventListener('click', function (ev) {
    var btn = ev.target.closest('button');
    if (!btn) return;
    var mode = btn.getAttribute('data-mode');
    var buttons = $('addTabs').querySelectorAll('button');
    for (var i = 0; i < buttons.length; i++) buttons[i].className = buttons[i] === btn ? 'active' : '';
    $('panePat').hidden = mode !== 'pat';
    $('paneOauth').hidden = mode !== 'oauth';
    setAddStatus('', '');
  });
  $('patClear').addEventListener('click', function () { $('patInput').value = ''; });

  function startAuthSession(region) {
    var route = (region === 'global') ? 'qoder-ai-auth-url' : 'qoder-auth-url';
    return hostRequest(route, { method: 'GET' }).then(function (data) {
      if (!data || data.status !== 'ok' || !data.state) throw { message: '无法发起登录会话' };
      return data;
    });
  }
  function pollHostStatus(stateValue, onWait) {
    return new Promise(function (resolve, reject) {
      var tries = 0;
      var timer = setInterval(function () {
        tries++;
        if (tries > 100) {
          clearInterval(timer);
          reject({ message: '等待授权超时，请重试' });
          return;
        }
        hostRequest('get-auth-status?state=' + encodeURIComponent(stateValue), { method: 'GET' }).then(function (data) {
          if (data && data.status === 'ok') {
            clearInterval(timer);
            resolve(data);
          } else if (data && data.status === 'error') {
            clearInterval(timer);
            reject({ message: data.error || '授权失败' });
          } else if (onWait) {
            onWait(tries);
          }
        }).catch(function (err) {
          clearInterval(timer);
          reject(err);
        });
      }, 1500);
      pollTimer = timer;
    });
  }

  $('patSubmit').addEventListener('click', function (ev) {
    var btn = ev.currentTarget;
    var lines = $('patInput').value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    if (!lines.length) { setAddStatus('请先粘贴至少一个 Qoder PAT。', 'err'); return; }
    var region = $('patRegion').value || '';
    setBusy(btn, true, '导入中…');
    var okCount = 0, failLines = [];
    var chain = Promise.resolve();
    lines.forEach(function (line, idx) {
      chain = chain.then(function () {
        setAddStatus('正在校验第 ' + (idx + 1) + ' / ' + lines.length + ' 个 PAT…', '');
        return startAuthSession(region).then(function (session) {
          return apiRequest('connect', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ state: session.state, method: 'pat', pat: line, region: region })
          }).then(function () {
            return hostRequest('get-auth-status?state=' + encodeURIComponent(session.state), { method: 'GET' });
          }).then(function (status) {
            if (!status || status.status !== 'ok') {
              throw { message: (status && status.error) || 'CPA 未能保存凭证' };
            }
            okCount++;
          });
        }).catch(function (err) {
          failLines.push('第 ' + (idx + 1) + ' 个：' + errorText(err));
        });
      });
    });
    chain.then(function () {
      setBusy(btn, false);
      if (failLines.length) {
        setAddStatus('成功导入 ' + okCount + ' 个，失败 ' + failLines.length + ' 个：\n' + failLines.join('\n'), okCount ? '' : 'err');
      } else {
        setAddStatus('成功导入 ' + okCount + ' 个 Qoder 凭证。', 'ok');
        $('patInput').value = '';
      }
      if (okCount) { toast('已导入 ' + okCount + ' 个 Qoder 凭证'); loadView('all'); }
    });
  });

  var oauthURL = '';
  $('oauthStart').addEventListener('click', function (ev) {
    var btn = ev.currentTarget;
    var region = $('oauthRegion').value || 'cn';
    stopPolling();
    setBusy(btn, true, '发起授权…');
    var currentState = '';
    startAuthSession(region).then(function (session) {
      currentState = session.state;
      return apiRequest('connect', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ state: session.state, method: 'oauth', region: region })
      });
    }).then(function (data) {
      setBusy(btn, false);
      if (!data || !data.url) throw { message: 'Qoder 未返回授权链接' };
      oauthURL = data.url;
      $('oauthOpenAgain').hidden = false;
      $('addOauthLink').hidden = false;
      $('addOauthLinkEl').href = oauthURL;
      try { window.open(oauthURL, '_blank', 'noopener'); } catch (e) {}
      setAddStatus('已打开 Qoder 授权页面。请在浏览器完成登录授权，本页面会自动检测结果…', '');
      return pollHostStatus(currentState, function (tries) {
        if (tries % 4 === 0) setAddStatus('等待浏览器完成 Qoder 授权…（' + tries + ' 次检查）', '');
      });
    }).then(function () {
      setAddStatus('Qoder 授权登录成功，凭证已写入 CPA。', 'ok');
      toast('Qoder 授权登录成功');
      loadView('all');
    }).catch(function (err) {
      setBusy(btn, false);
      if (!err || !err.needKey) setAddStatus('授权失败：' + errorText(err), 'err');
    });
  });
  $('oauthOpenAgain').addEventListener('click', function () {
    if (oauthURL) { try { window.open(oauthURL, '_blank', 'noopener'); } catch (e) {} }
  });

  // --- boot ---
  root.setAttribute('data-panel-theme', pickTheme());
  root.setAttribute('lang', 'zh-CN');
  setInterval(function () {
    if (document.hidden) return;
    if (state.loading) return;
    if ($('addDialog').open) return;
    if (state.tab !== 'overview') return;
    loadView('');
  }, 30000);
  loadView('');
})();
`
