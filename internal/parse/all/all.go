// Package all assembles every v1 parser into one registry and names the
// per-vendor parser presets offered when configuring a source.
//
// Every preset name resolves in Default (pinned by TestPresetsResolve).
// Callers still resolve names with Registry.Get and fail closed on a miss.
package all

import (
	"github.com/UnixDaemon12/security-goblin/internal/parse"
	"github.com/UnixDaemon12/security-goblin/internal/parse/filterlog"
	"github.com/UnixDaemon12/security-goblin/internal/parse/linux"
	"github.com/UnixDaemon12/security-goblin/internal/parse/proxmox"
	"github.com/UnixDaemon12/security-goblin/internal/parse/unifi"
)

// Default returns a new registry holding every v1 parser. Each call returns
// an independent registry; parsers themselves are stateless.
func Default() *parse.Registry {
	ps := make([]parse.Parser, 0, 16)
	ps = append(ps, proxmox.Parsers()...)
	ps = append(ps, linux.All()...)
	ps = append(ps, filterlog.NewPFSense(), filterlog.NewOPNsense(), filterlog.NewAuth())
	ps = append(ps, unifi.New())
	return parse.NewRegistry(ps...)
}

// Presets maps a source preset to its ordered parser chain. The map is
// shared; callers must not modify it. Use Preset for a copy.
var Presets = map[string][]string{
	"linux":    {"linux.sshd", "linux.sudo", "linux.account"},
	"pfsense":  {"pfsense.filterlog", "pfsense.auth"},
	"opnsense": {"opnsense.filterlog", "pfsense.auth"},
	"unifi":    {"unifi.cef"},
	"proxmox":  {"proxmox.auth", "proxmox.access", "proxmox.tasks", "linux.sshd"},
}

// Preset returns a copy of the named preset's parser names and whether it
// exists.
func Preset(name string) ([]string, bool) {
	p, ok := Presets[name]
	if !ok {
		return nil, false
	}
	return append([]string(nil), p...), true
}
