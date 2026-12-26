package main

import (
	_ "embed"
	"encoding/base64"
)

//go:embed assets/qoder-logo.png
var logoPNG []byte

// pluginLogoDataURI returns the provider mark as a data URI for management
// clients, which render plugin logos in a plain <img> that cannot carry the
// management key.
func pluginLogoDataURI() string {
	if len(logoPNG) == 0 {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(logoPNG)
}
