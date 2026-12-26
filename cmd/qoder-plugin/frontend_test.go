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
