package main

import (
	"errors"
	"strings"
	"testing"
)

func TestSanitizeProxyURL(t *testing.T) {
	tests := []struct {
		name, input, want string
	}{
		{"credentials and URL components", "https://alice:secret@192.0.2.15:8080/private?token=secret#secret", "https://192.0.x.x:8080"},
		{"hostname", "http://internal.example:3128", "http://redacted:3128"},
		{"IPv6", "socks5://[2001:db8:abcd::1]:1080", "socks5://[2001:0db8::****]:1080"},
		{"IPv4-mapped IPv6", "http://[::ffff:192.0.2.15]:8080", "http://192.0.x.x:8080"},
		{"invalid URL", "secret", "redacted"},
		{"unknown scheme", "secret://internal.example", "redacted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sanitizeProxyURL(tt.input); got != tt.want {
				t.Errorf("sanitizeProxyURL() = %q; want %q", got, tt.want)
			}
		})
	}
}

func TestSanitizeGeoError(t *testing.T) {
	got := sanitizeGeoError("ipwho.is: dial proxy https://user:secret@192.0.2.1:8080")
	if got != "ipwho.is: details omitted in sanitized report" {
		t.Errorf("sanitizeGeoError() = %q", got)
	}
	if got := sanitizeGeoError("unexpected sensitive error"); got != "details omitted in sanitized report" {
		t.Errorf("sanitizeGeoError() = %q", got)
	}
}

func TestAssessDNSRoutes(t *testing.T) {
	tests := []struct {
		name, output     string
		servers, tunnels []string
		err              error
		leaks            int
		stub, unknown    bool
	}{
		{name: "through tunnel", servers: []string{"192.0.2.1"}, tunnels: []string{"wg0"}, output: "192.0.2.1 dev wg0"},
		{name: "bypass", servers: []string{"192.0.2.1"}, tunnels: []string{"wg0"}, output: "192.0.2.1 dev eth0", leaks: 1},
		{name: "stub", servers: []string{"127.0.0.53"}, tunnels: []string{"wg0"}, output: "local 127.0.0.53 dev lo", stub: true},
		{name: "command failure", servers: []string{"192.0.2.1"}, tunnels: []string{"wg0"}, err: errors.New("ip not found"), unknown: true},
		{name: "missing device", servers: []string{"192.0.2.1"}, tunnels: []string{"wg0"}, output: "unreachable", unknown: true},
		{name: "no tunnel", servers: []string{"192.0.2.1"}, unknown: true},
		{name: "no DNS server", tunnels: []string{"wg0"}, unknown: true},
		{name: "invalid server", servers: []string{"-help"}, tunnels: []string{"wg0"}, unknown: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leaked, stub, unknown := assessDNSRoutes(tt.servers, tt.tunnels, func(string) (string, error) {
				return tt.output, tt.err
			})
			if len(leaked) != tt.leaks || stub != tt.stub || unknown != tt.unknown {
				t.Errorf("got leaks=%v stub=%v unknown=%v; want count=%d stub=%v unknown=%v", leaked, stub, unknown, tt.leaks, tt.stub, tt.unknown)
			}
		})
	}
}

func TestAssessIPv6Routes(t *testing.T) {
	tests := []struct {
		name, output string
		leak, known  bool
	}{
		{"no default", "", false, true},
		{"tunnel", "default dev wg0", false, true},
		{"outside tunnel", "default via fe80::1 dev eth0", true, true},
		{"unparseable", "default unreachable", false, false},
		{"mixed unknown", "default dev wg0\ndefault unreachable", false, false},
		{"mixed leak", "default dev wg0\ndefault dev eth0", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leak, known, _ := assessIPv6Routes(tt.output, []string{"wg0"})
			if leak != tt.leak || known != tt.known {
				t.Errorf("got leak=%v known=%v; want leak=%v known=%v", leak, known, tt.leak, tt.known)
			}
		})
	}
}

func TestAuditIssues(t *testing.T) {
	geo := &GeoResult{CountryCode: "GB", Timezone: "UTC"}
	clean := AuditReport{
		TunnelIfaces: []string{"wg0"},
		DNSServers:   []string{"192.0.2.1"},
		Geos:         []*GeoResult{geo, geo},
		SystemTZ:     "UTC",
		IPv6Known:    true,
	}
	if issues := auditIssues(clean); len(issues) != 0 {
		t.Fatalf("unexpected issues: %v", issues)
	}
	tests := []struct {
		name   string
		change func(*AuditReport)
		want   string
	}{
		{"geo failure", func(r *AuditReport) { r.Geos = r.Geos[:1]; r.GeoErrors = []string{"error"} }, "incomplete geo verification"},
		{"DNS unknown", func(r *AuditReport) { r.DNSUnverified = true }, "DNS routing not fully verified"},
		{"local stub", func(r *AuditReport) { r.LocalStubDNS = true }, "DNS routing not fully verified"},
		{"IPv6 unknown", func(r *AuditReport) { r.IPv6Known = false }, "IPv6 routing not fully verified"},
		{"no tunnel", func(r *AuditReport) { r.TunnelIfaces = nil }, "no tunnel interfaces detected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := clean
			tt.change(&report)
			if got := strings.Join(auditIssues(report), ", "); !strings.Contains(got, tt.want) {
				t.Errorf("auditIssues() = %q; missing %q", got, tt.want)
			}
		})
	}
}
