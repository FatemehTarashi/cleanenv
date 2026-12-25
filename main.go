package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type GeoResult struct {
	Source      string
	IP          string
	CountryCode string
	Country     string
	Timezone    string
}

type Snapshot struct {
	SavedAt    string `json:"saved_at"`
	Timezone   string `json:"timezone"`
	LCTime     string `json:"lc_time,omitempty"`
	PlasmaFile string `json:"plasma_file,omitempty"`
}

type AuditReport struct {
	TunnelIfaces  []string
	ProxyEnv      map[string]string
	Geos          []*GeoResult
	GeoErrors     []string
	DNSServers    []string
	LeakedDNS     []string
	LocalStubDNS  bool
	DNSUnverified bool
	IPv6Known     bool
	IPv6Leak      bool
	IPv6Details   string
	SystemTZ      string
	LCTime        string
	SplitTunnel   bool
	IsBlockedIR   bool
}

type localeInfo struct {
	Locale string
	Lang   string
}

var defaultLocale = localeInfo{Locale: "en_US.UTF-8", Lang: "en-US"}

// Only countries that differ from defaultLocale need explicit entries.
var countryToLocale = map[string]localeInfo{
	"GB": {"en_GB.UTF-8", "en-GB"},
	"AU": {"en_US.UTF-8", "en-AU"},
	"NZ": {"en_US.UTF-8", "en-NZ"},
	"IE": {"en_GB.UTF-8", "en-IE"},
}

var httpClient = &http.Client{Timeout: 8 * time.Second}

func snapshotPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "cleanenv", "snapshot.json"), nil
}

func plasmaLocalePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "plasma-localerc")
}

func localeForCountry(cc string) localeInfo {
	if m, ok := countryToLocale[strings.ToUpper(cc)]; ok {
		return m
	}
	return defaultLocale
}

func isValidCountryCode(cc string) bool {
	if len(cc) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if cc[i] < 'A' || cc[i] > 'Z' {
			return false
		}
	}
	return true
}

func isValidTimezone(tz string) bool {
	if tz == "" || len(tz) > 64 || strings.HasPrefix(tz, "/") || strings.HasSuffix(tz, "/") {
		return false
	}
	parts := strings.Split(tz, "/")
	if len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || p[0] == '-' || p[0] == '.' {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-' || c == '.') {
				return false
			}
		}
	}
	const zoneDir = "/usr/share/zoneinfo"
	if info, err := os.Stat(zoneDir); err == nil && info.IsDir() {
		fi, err := os.Stat(filepath.Join(zoneDir, filepath.FromSlash(tz)))
		if err != nil || fi.IsDir() {
			return false
		}
	}
	return true
}

func validateLaunchURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("invalid URL (starts with '-'): %s", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("only http:// and https:// URLs are allowed: %s", raw)
	}
	return u.String(), nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cleanenv-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		runCheck()
		return
	}

	switch os.Args[1] {
	case "check", "status":
		runCheck()
	case "sync":
		fs := flag.NewFlagSet("sync", flag.ExitOnError)
		rawURL := fs.String("url", "", "Optional URL to launch in clean browser profile after sync")
		noLaunch := fs.Bool("no-launch", false, "Do not launch browser even if --url is set")
		force := fs.Bool("force", false, "Continue even if exit country is IR or geo sources disagree")
		_ = fs.Parse(os.Args[2:])
		runSync(*rawURL, *noLaunch, *force)
	case "launch":
		fs := flag.NewFlagSet("launch", flag.ExitOnError)
		_ = fs.Parse(os.Args[2:])
		rawURL := ""
		if fs.NArg() > 0 {
			rawURL = fs.Arg(0)
		}
		runLaunch(rawURL, nil)
	case "rollback":
		runRollback()
	case "report":
		runReport()
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`cleanenv - Dynamic VPN environment cleaner for Debian/Linux

Usage:
  cleanenv check                                  Inspect VPN, exit geo, DNS/IPv6 leaks, TZ & locale
  cleanenv sync [--url URL] [--no-launch] [--force]
                                                  Snapshot current TZ/locale & match them to exit country
  cleanenv launch [URL]                           Open browser with an isolated, leak-hardened profile
  cleanenv rollback                               Restore saved TZ & LC_TIME from snapshot
  cleanenv report                                 Print sanitized diagnostic report
  cleanenv help                                   Show this help
`)
}

func buildAudit() AuditReport {
	r := AuditReport{
		TunnelIfaces: detectTunnels(),
		ProxyEnv:     detectProxyEnv(),
		DNSServers:   readResolvConf(),
		SystemTZ:     readSystemTZ(),
		LCTime:       readLCTime(),
	}

	r.LeakedDNS, r.LocalStubDNS, r.DNSUnverified = detectLeakedDNS(r.DNSServers, r.TunnelIfaces)
	r.IPv6Leak, r.IPv6Known, r.IPv6Details = detectIPv6Leak(r.TunnelIfaces)

	providers := []struct {
		name string
		fn   func() (*GeoResult, error)
	}{
		{"ipwho.is", fetchIPWhoIs},
		{"ipinfo.io", fetchIPInfo},
	}

	results := make([]*GeoResult, len(providers))
	errs := make([]error, len(providers))

	var wg sync.WaitGroup
	for i, p := range providers {
		wg.Add(1)
		go func(idx int, fetch func() (*GeoResult, error)) {
			defer wg.Done()
			results[idx], errs[idx] = fetch()
		}(i, p.fn)
	}
	wg.Wait()

	for i, p := range providers {
		if errs[i] != nil {
			r.GeoErrors = append(r.GeoErrors, p.name+": "+errs[i].Error())
			continue
		}
		if results[i] != nil {
			r.Geos = append(r.Geos, results[i])
		}
	}

	firstCC := ""
	for _, g := range r.Geos {
		cc := strings.ToUpper(g.CountryCode)
		if cc == "IR" {
			r.IsBlockedIR = true
		}
		if cc == "" {
			continue
		}
		if firstCC == "" {
			firstCC = cc
		} else if firstCC != cc {
			r.SplitTunnel = true
		}
	}

	return r
}

func primaryGeo(r AuditReport) *GeoResult {
	for _, g := range r.Geos {
		if g.Timezone != "" {
			return g
		}
	}
	if len(r.Geos) > 0 {
		return r.Geos[0]
	}
	return nil
}

func runCheck() {
	r := buildAudit()
	printAudit(r, false)
	printAuditSummary(r)
}

func runReport() {
	r := buildAudit()
	printAudit(r, true)
	printAuditSummary(r)
}

func auditIssues(r AuditReport) []string {
	var issues []string
	if len(r.Geos) == 0 {
		issues = append(issues, "no geo response")
	} else if len(r.Geos) < 2 || len(r.GeoErrors) > 0 {
		issues = append(issues, "incomplete geo verification")
	}
	if len(r.TunnelIfaces) == 0 {
		issues = append(issues, "no tunnel interfaces detected")
	}
	if r.SplitTunnel {
		issues = append(issues, "split-tunnel")
	}
	if r.IsBlockedIR {
		issues = append(issues, "IR exit")
	}
	if len(r.LeakedDNS) > 0 {
		issues = append(issues, "DNS bypass")
	}
	if r.DNSUnverified || r.LocalStubDNS {
		issues = append(issues, "DNS routing not fully verified")
	}
	if r.IPv6Leak {
		issues = append(issues, "IPv6 leak")
	}
	if !r.IPv6Known {
		issues = append(issues, "IPv6 routing not fully verified")
	}
	g := primaryGeo(r)
	if g != nil {
		if g.Timezone == "" || !isValidTimezone(g.Timezone) {
			issues = append(issues, "exit timezone not verified")
		} else if r.SystemTZ != g.Timezone {
			issues = append(issues, "timezone mismatch")
		}
	}
	if strings.Contains(strings.ToLower(r.LCTime), "fa_ir") {
		issues = append(issues, "fa_IR LC_TIME")
	}

	return issues
}

func printAuditSummary(r AuditReport) {
	issues := auditIssues(r)
	g := primaryGeo(r)
	if len(issues) == 0 {
		if g != nil && g.CountryCode != "" && g.Timezone != "" {
			fmt.Printf("\n[OK] No issues detected by audit checks (%s | %s)\n", strings.ToUpper(g.CountryCode), g.Timezone)
		} else {
			fmt.Println("\n[OK] No issues detected by audit checks")
		}
		return
	}
	fmt.Printf("\n[WARN] Audit finished with issues: %s\n", strings.Join(issues, ", "))
}

func printAudit(r AuditReport, sanitized bool) {
	fmt.Println("=== cleanenv audit ===")
	if len(r.TunnelIfaces) > 0 {
		fmt.Printf("[OK]   Tunnel interfaces: %s\n", strings.Join(r.TunnelIfaces, ", "))
	} else {
		fmt.Println("[WARN] Tunnel interfaces: none detected")
	}

	if len(r.ProxyEnv) > 0 {
		keys := make([]string, 0, len(r.ProxyEnv))
		for k, v := range r.ProxyEnv {
			if sanitized {
				v = sanitizeProxyURL(v)
			}
			keys = append(keys, k+"="+v)
		}
		fmt.Printf("[INFO] Proxy env: %s\n", strings.Join(keys, ", "))
	}

	for _, g := range r.Geos {
		ip := g.IP
		if sanitized {
			ip = maskIP(ip)
		}
		fmt.Printf("[OK]   Geo (%s): %s | %s (%s) | TZ: %s\n",
			g.Source, ip, g.Country, g.CountryCode, g.Timezone)
	}
	for _, e := range r.GeoErrors {
		if sanitized {
			e = sanitizeGeoError(e)
		}
		fmt.Printf("[WARN] Geo error: %s\n", e)
	}

	if r.SplitTunnel {
		fmt.Println("[FAIL] Split-tunnel detected: geo sources disagree on country!")
	}
	if r.IsBlockedIR {
		fmt.Println("[FAIL] Exit country is IR (Iran) - connect VPN/proxy to another country first.")
	}

	if len(r.DNSServers) == 0 {
		fmt.Println("[WARN] DNS (/etc/resolv.conf): none found")
	} else {
		dnsList := r.DNSServers
		if sanitized {
			dnsList = make([]string, len(r.DNSServers))
			for i, ns := range r.DNSServers {
				dnsList[i] = maskIP(ns)
			}
		}
		fmt.Printf("[INFO] DNS (/etc/resolv.conf): %s\n", strings.Join(dnsList, ", "))
	}
	if len(r.LeakedDNS) > 0 {
		leaked := r.LeakedDNS
		if sanitized {
			leaked = make([]string, len(r.LeakedDNS))
			for i, entry := range r.LeakedDNS {
				parts := strings.SplitN(entry, " ", 2)
				if len(parts) == 2 {
					leaked[i] = maskIP(parts[0]) + " " + parts[1]
				} else {
					leaked[i] = "redacted"
				}
			}
		}
		fmt.Printf("[WARN] Potential DNS bypass (routed outside tunnel): %s\n", strings.Join(leaked, ", "))
	}
	if r.LocalStubDNS {
		fmt.Println("[WARN] DNS routing: local stub resolver detected (lo) - upstream routing not verified via /etc/resolv.conf")
	}
	if r.DNSUnverified {
		fmt.Println("[WARN] DNS routing: could not verify all configured nameservers against a tunnel")
	}
	if len(r.LeakedDNS) == 0 && !r.LocalStubDNS && !r.DNSUnverified && len(r.TunnelIfaces) > 0 && len(r.DNSServers) > 0 {
		fmt.Println("[OK]   DNS routing: all nameservers go through tunnel")
	}

	if r.IPv6Leak {
		fmt.Printf("[FAIL] IPv6 leak risk: %s\n", r.IPv6Details)
	} else if !r.IPv6Known {
		fmt.Printf("[WARN] IPv6 routing not fully verified: %s\n", r.IPv6Details)
	} else {
		fmt.Printf("[OK]   IPv6: no outside-tunnel default route detected (%s)\n", r.IPv6Details)
	}

	g := primaryGeo(r)
	if g != nil && g.Timezone != "" {
		if r.SystemTZ == g.Timezone {
			fmt.Printf("[OK]   System Timezone: %s (matches exit)\n", r.SystemTZ)
		} else {
			fmt.Printf("[WARN] System Timezone: %s (exit is %s)\n", r.SystemTZ, g.Timezone)
		}
	} else {
		fmt.Printf("[INFO] System Timezone: %s\n", r.SystemTZ)
	}

	if strings.Contains(strings.ToLower(r.LCTime), "fa_ir") {
		fmt.Printf("[WARN] LC_TIME: %s (Persian locale signal)\n", r.LCTime)
	} else {
		fmt.Printf("[OK]   LC_TIME: %s\n", r.LCTime)
	}
}

func runSync(rawURL string, noLaunch bool, force bool) {
	if rawURL != "" && !noLaunch {
		if _, err := validateLaunchURL(rawURL); err != nil {
			fmt.Fprintf(os.Stderr, "[ABORT] %v\n", err)
			os.Exit(1)
		}
	}

	r := buildAudit()
	printAudit(r, false)
	fmt.Println()

	g := primaryGeo(r)
	if g == nil || g.Timezone == "" {
		fmt.Fprintln(os.Stderr, "[ABORT] Could not determine exit timezone from geo endpoints.")
		os.Exit(1)
	}
	if !isValidTimezone(g.Timezone) {
		fmt.Fprintf(os.Stderr, "[ABORT] Invalid timezone received from geo endpoint: %q\n", g.Timezone)
		os.Exit(1)
	}
	if (r.IsBlockedIR || r.SplitTunnel) && !force {
		fmt.Fprintln(os.Stderr, "[ABORT] Safety guard triggered (IR exit or split-tunnel). Re-run with --force to override.")
		os.Exit(1)
	}

	if err := saveSnapshotIfMissing(); err != nil {
		fmt.Fprintf(os.Stderr, "[ABORT] Could not save snapshot (refusing to modify system settings without rollback): %v\n", err)
		os.Exit(1)
	}

	if r.SystemTZ != g.Timezone {
		fmt.Printf("-> Setting system timezone to %s ...\n", g.Timezone)
		if err := setSystemTZ(g.Timezone); err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] Failed to set timezone: %v\n", err)
			fmt.Fprintf(os.Stderr, "       Run manually: sudo timedatectl set-timezone %s\n", g.Timezone)
			os.Exit(1)
		}
		fmt.Printf("[OK]   Timezone updated to %s\n", g.Timezone)
	} else {
		fmt.Printf("[OK]   Timezone already matches %s\n", g.Timezone)
	}

	lcTimeFailed := false
	targetLocale := localeForCountry(g.CountryCode).Locale
	updated, err := setPlasmaLCTime(targetLocale)
	if err != nil {
		lcTimeFailed = true
		fmt.Fprintf(os.Stderr, "[WARN] Could not update plasma-localerc: %v\n", err)
	} else if updated {
		fmt.Printf("[OK]   LC_TIME set to %s (effective immediately for launched browser; re-login for full desktop)\n", targetLocale)
	} else {
		fmt.Printf("[INFO] plasma-localerc not found; skipped global LC_TIME update (launched browser still uses %s)\n", targetLocale)
	}

	if len(r.LeakedDNS) > 0 {
		fmt.Printf("[NOTE] DNS %s still bypasses tunnel in /etc/resolv.conf. Check your VPN app's DNS manager setting.\n", strings.Join(r.LeakedDNS, ", "))
	}

	if rawURL != "" && !noLaunch {
		fmt.Println()
		runLaunch(rawURL, g)
	}

	var warnings []string
	if lcTimeFailed {
		warnings = append(warnings, "LC_TIME update failed")
	}
	if r.SplitTunnel {
		warnings = append(warnings, "split-tunnel")
	}
	if r.IsBlockedIR {
		warnings = append(warnings, "IR exit")
	}
	if len(r.LeakedDNS) > 0 {
		warnings = append(warnings, "DNS bypass")
	}
	if r.DNSUnverified || r.LocalStubDNS {
		warnings = append(warnings, "DNS routing not fully verified")
	}
	if r.IPv6Leak {
		warnings = append(warnings, "IPv6 leak")
	}
	if !r.IPv6Known {
		warnings = append(warnings, "IPv6 routing not fully verified")
	}
	if len(r.Geos) < 2 || len(r.GeoErrors) > 0 {
		warnings = append(warnings, "incomplete geo verification")
	}
	if len(warnings) == 0 {
		fmt.Printf("\n[OK] Environment synced successfully (%s | %s)\n", strings.ToUpper(g.CountryCode), g.Timezone)
	} else {
		fmt.Printf("\n[WARN] Sync completed with warnings: %s\n", strings.Join(warnings, ", "))
	}
}

func runRollback() {
	sp, err := snapshotPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %v\n", err)
		os.Exit(1)
	}
	data, err := os.ReadFile(sp)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("[INFO] No snapshot found. Nothing to roll back.")
			return
		}
		fmt.Fprintf(os.Stderr, "[FAIL] Reading snapshot: %v\n", err)
		os.Exit(1)
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Invalid snapshot JSON: %v\n", err)
		os.Exit(1)
	}

	if snap.Timezone != "" {
		if !isValidTimezone(snap.Timezone) {
			fmt.Fprintf(os.Stderr, "[FAIL] Invalid timezone in snapshot: %q\n", snap.Timezone)
			os.Exit(1)
		}
		fmt.Printf("-> Restoring timezone to %s ...\n", snap.Timezone)
		if err := setSystemTZ(snap.Timezone); err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] %v\n", err)
			fmt.Fprintf(os.Stderr, "       Run manually: sudo timedatectl set-timezone %s\n", snap.Timezone)
			os.Exit(1)
		}
		fmt.Printf("[OK]   Timezone restored to %s\n", snap.Timezone)
	}

	rollbackIncomplete := false
	if snap.LCTime != "" && snap.PlasmaFile != "" {
		expected := plasmaLocalePath()
		if expected != "" && filepath.Clean(snap.PlasmaFile) == filepath.Clean(expected) {
			if err := writePlasmaKey(expected, "LC_TIME", snap.LCTime); err != nil {
				rollbackIncomplete = true
				fmt.Fprintf(os.Stderr, "[WARN] Could not restore LC_TIME: %v\n", err)
			} else {
				fmt.Printf("[OK]   LC_TIME restored to %s\n", snap.LCTime)
			}
		} else {
			rollbackIncomplete = true
			fmt.Fprintf(os.Stderr, "[WARN] Ignoring unexpected plasma_file path in snapshot: %s\n", snap.PlasmaFile)
		}
	}

	if rollbackIncomplete {
		fmt.Fprintln(os.Stderr, "[WARN] Snapshot preserved because rollback was incomplete. Fix the issue and re-run rollback.")
		os.Exit(1)
	}
	if err := os.Remove(sp); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] Could not remove snapshot file: %v\n", err)
	}
	fmt.Println("[OK]   Rollback complete.")
}

func runLaunch(rawURL string, geo *GeoResult) {
	validURL, err := validateLaunchURL(rawURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %v\n", err)
		os.Exit(1)
	}

	if geo == nil {
		r := buildAudit()
		geo = primaryGeo(r)
	}

	tz := readSystemTZ()
	cc := "XX"
	loc := defaultLocale
	if geo != nil {
		if isValidTimezone(geo.Timezone) {
			tz = geo.Timezone
		}
		upperCC := strings.ToUpper(geo.CountryCode)
		if isValidCountryCode(upperCC) {
			cc = upperCC
			loc = localeForCountry(cc)
		}
	}

	browser, kind := findBrowser()
	if browser == "" {
		fmt.Fprintln(os.Stderr, "[FAIL] No supported browser found (firefox, chromium, google-chrome, brave-browser).")
		os.Exit(1)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Resolving home directory: %v\n", err)
		os.Exit(1)
	}
	profileDir := filepath.Join(home, ".cache", "cleanenv", "profile-"+strings.ToLower(cc))
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Creating profile dir: %v\n", err)
		os.Exit(1)
	}

	env := setEnvVars(os.Environ(), map[string]string{
		"TZ":      tz,
		"LC_TIME": loc.Locale,
		"LANG":    loc.Locale,
	})

	var args []string
	switch kind {
	case "firefox":
		userJS := fmt.Sprintf(`// Managed by cleanenv
user_pref("intl.accept_languages", "%s,en-US,en");
user_pref("media.peerconnection.enabled", false);
user_pref("geo.enabled", false);
user_pref("privacy.resistFingerprinting", false);
`, loc.Lang)
		if err := writeFileAtomic(filepath.Join(profileDir, "user.js"), []byte(userJS), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] Could not write Firefox user.js: %v\n", err)
		}
		args = []string{"--no-remote", "--profile", profileDir}
	case "chromium":
		args = []string{
			"--user-data-dir=" + profileDir,
			"--no-first-run",
			"--no-default-browser-check",
			"--lang=" + loc.Lang,
			"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		}
	}
	if validURL != "" {
		args = append(args, "--", validURL)
	}

	fmt.Printf("-> Launching %s (%s) with isolated profile %s [TZ=%s, LANG=%s]\n",
		filepath.Base(browser), kind, profileDir, tz, loc.Lang)

	cmd := exec.Command(browser, args...)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] Launching browser: %v\n", err)
		os.Exit(1)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	fmt.Printf("[OK]   Browser started (PID %d).\n", pid)
}

func setEnvVars(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, skip := overrides[k]; skip {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func findBrowser() (string, string) {
	candidates := []struct {
		bin  string
		kind string
	}{
		{"firefox", "firefox"},
		{"google-chrome", "chromium"},
		{"chromium", "chromium"},
		{"chromium-browser", "chromium"},
		{"brave-browser", "chromium"},
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c.bin); err == nil {
			return p, c.kind
		}
	}
	return "", ""
}

func saveSnapshotIfMissing() error {
	sp, err := snapshotPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(sp); err == nil {
		return nil // preserve original snapshot
	}
	if err := os.MkdirAll(filepath.Dir(sp), 0o700); err != nil {
		return err
	}
	snap := Snapshot{
		SavedAt:    time.Now().Format(time.RFC3339),
		Timezone:   readSystemTZ(),
		LCTime:     readLCTime(),
		PlasmaFile: plasmaLocalePath(),
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(sp, b, 0o600)
}

func setSystemTZ(tz string) error {
	if !isValidTimezone(tz) {
		return fmt.Errorf("invalid timezone %q", tz)
	}
	cmd := exec.Command("timedatectl", "set-timezone", tz)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	// Retry with sudo if direct polkit call failed
	sudoCmd := exec.Command("sudo", "timedatectl", "set-timezone", tz)
	sudoCmd.Stdin = os.Stdin
	sudoCmd.Stdout = os.Stdout
	sudoCmd.Stderr = os.Stderr
	if err2 := sudoCmd.Run(); err2 == nil {
		return nil
	} else {
		return fmt.Errorf("%s (%v; sudo retry: %v)", strings.TrimSpace(string(out)), err, err2)
	}
}

func readSystemTZ() string {
	out, err := exec.Command("timedatectl", "show", "-p", "Timezone", "--value").Output()
	if err == nil {
		tz := strings.TrimSpace(string(out))
		if tz != "" {
			return tz
		}
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		const marker = "/zoneinfo/"
		if idx := strings.Index(target, marker); idx >= 0 {
			return target[idx+len(marker):]
		}
	}
	return "unknown"
}

func readLCTime() string {
	p := plasmaLocalePath()
	if f, err := os.Open(p); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "LC_TIME=") {
				return strings.TrimPrefix(line, "LC_TIME=")
			}
		}
	}
	if v := os.Getenv("LC_TIME"); v != "" {
		return v
	}
	if v := os.Getenv("LANG"); v != "" {
		return v
	}
	return "unknown"
}

func setPlasmaLCTime(locale string) (bool, error) {
	p := plasmaLocalePath()
	if p == "" {
		return false, nil
	}
	if _, err := os.Stat(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil // non-KDE or file missing
		}
		return false, err
	}
	if err := writePlasmaKey(p, "LC_TIME", locale); err != nil {
		return false, err
	}
	return true, nil
}

func writePlasmaKey(path, key, value string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	prefix := key + "="
	found := false
	formatsIdx := -1
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == "[Formats]" {
			formatsIdx = i
		}
		if strings.HasPrefix(trimmed, prefix) {
			lines[i] = prefix + value
			found = true
			break
		}
	}
	if !found {
		entry := prefix + value
		if formatsIdx >= 0 {
			next := make([]string, 0, len(lines)+1)
			next = append(next, lines[:formatsIdx+1]...)
			next = append(next, entry)
			next = append(next, lines[formatsIdx+1:]...)
			lines = next
		} else {
			if len(lines) == 1 && lines[0] == "" {
				lines = []string{"[Formats]", entry}
			} else {
				lines = append(lines, "", "[Formats]", entry)
			}
		}
	}
	content := strings.Join(lines, "\n") + "\n"
	return writeFileAtomic(path, []byte(content), 0o600)
}

func detectTunnels() []string {
	out, err := exec.Command("ip", "-o", "link", "show", "up").Output()
	if err != nil {
		return nil
	}
	var res []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSuffix(fields[1], ":")
		if idx := strings.IndexByte(name, '@'); idx >= 0 {
			name = name[:idx]
		}
		if strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "tap") ||
			strings.HasPrefix(name, "ppp") {
			res = append(res, name)
		}
	}
	return res
}

func detectProxyEnv() map[string]string {
	keys := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
	m := map[string]string{}
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			m[k] = v
		}
	}
	return m
}

// Keep only a recognized proxy scheme, masked address/hostname and port.
func sanitizeProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "redacted"
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "redacted"
	}
	host := "redacted"
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		addr = addr.Unmap()
		host = maskIP(addr.String())
		if addr.Is6() {
			host = "[" + host + "]"
		}
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host
}

// Transport and decoding errors can include URLs, addresses, or response data.
func sanitizeGeoError(detail string) string {
	source, _, _ := strings.Cut(detail, ":")
	switch source {
	case "ipwho.is", "ipinfo.io":
		return source + ": details omitted in sanitized report"
	default:
		return "details omitted in sanitized report"
	}
}

func readResolvConf() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var servers []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}
	return servers
}

func detectLeakedDNS(servers []string, tunnels []string) ([]string, bool, bool) {
	return assessDNSRoutes(servers, tunnels, func(ns string) (string, error) {
		out, err := exec.Command("ip", "route", "get", ns).Output()
		return string(out), err
	})
}

func assessDNSRoutes(servers, tunnels []string, route func(string) (string, error)) ([]string, bool, bool) {
	if len(tunnels) == 0 || len(servers) == 0 {
		return nil, false, true
	}
	tunSet := make(map[string]bool, len(tunnels))
	for _, t := range tunnels {
		tunSet[t] = true
	}
	var leaked []string
	localStub := false
	unverified := false
	for _, ns := range servers {
		if _, err := netip.ParseAddr(ns); err != nil {
			unverified = true
			continue
		}
		out, err := route(ns)
		if err != nil {
			unverified = true
			continue
		}
		dev := parseRouteDev(out)
		if dev == "" {
			unverified = true
			continue
		}
		if dev == "lo" {
			localStub = true
			continue
		}
		if !tunSet[dev] {
			leaked = append(leaked, fmt.Sprintf("%s (via %s)", ns, dev))
		}
	}
	return leaked, localStub, unverified
}

func parseRouteDev(s string) string {
	fields := strings.Fields(s)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func detectIPv6Leak(tunnels []string) (bool, bool, string) {
	out, err := exec.Command("ip", "-6", "route", "show", "default").Output()
	if err != nil {
		return false, false, "could not query ip -6 route"
	}
	return assessIPv6Routes(string(out), tunnels)
}

func assessIPv6Routes(out string, tunnels []string) (bool, bool, string) {
	s := strings.TrimSpace(out)
	if s == "" {
		return false, true, "no IPv6 default route"
	}
	tunSet := make(map[string]bool, len(tunnels))
	for _, t := range tunnels {
		tunSet[t] = true
	}
	var tunnelDevs []string
	var leakDevs []string
	seenTunnel := map[string]bool{}
	seenLeak := map[string]bool{}
	unverified := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		dev := parseRouteDev(line)
		if dev == "" {
			unverified = true
			continue
		}
		if tunSet[dev] {
			if !seenTunnel[dev] {
				seenTunnel[dev] = true
				tunnelDevs = append(tunnelDevs, dev)
			}
			continue
		}
		if !seenLeak[dev] {
			seenLeak[dev] = true
			leakDevs = append(leakDevs, dev)
		}
	}
	if len(leakDevs) > 0 {
		return true, !unverified, "IPv6 default route via " + strings.Join(leakDevs, ", ") + " (outside tunnel)"
	}
	if unverified {
		return false, false, "could not parse all IPv6 default routes"
	}
	if len(tunnelDevs) > 0 {
		return false, true, "IPv6 default route via " + strings.Join(tunnelDevs, ", ")
	}
	return false, false, "could not determine IPv6 default route"
}

func httpGetJSON(target string) ([]byte, error) {
	resp, err := httpClient.Get(target)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024))
}

func fetchIPWhoIs() (*GeoResult, error) {
	b, err := httpGetJSON("https://ipwho.is/")
	if err != nil {
		return nil, err
	}
	var payload struct {
		Success     bool   `json:"success"`
		IP          string `json:"ip"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Timezone    struct {
			ID string `json:"id"`
		} `json:"timezone"`
	}
	if err := json.Unmarshal(b, &payload); err != nil {
		return nil, err
	}
	if !payload.Success || payload.CountryCode == "" {
		return nil, errors.New("unsuccessful geo response")
	}
	return &GeoResult{
		Source:      "ipwho.is",
		IP:          payload.IP,
		Country:     payload.Country,
		CountryCode: payload.CountryCode,
		Timezone:    payload.Timezone.ID,
	}, nil
}

func fetchIPInfo() (*GeoResult, error) {
	b, err := httpGetJSON("https://ipinfo.io/json")
	if err != nil {
		return nil, err
	}
	var payload struct {
		IP       string `json:"ip"`
		Country  string `json:"country"`
		Timezone string `json:"timezone"`
	}
	if err := json.Unmarshal(b, &payload); err != nil {
		return nil, err
	}
	if payload.Country == "" {
		return nil, errors.New("empty country")
	}
	return &GeoResult{
		Source:      "ipinfo.io",
		IP:          payload.IP,
		Country:     payload.Country,
		CountryCode: payload.Country,
		Timezone:    payload.Timezone,
	}, nil
}

func maskIP(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "redacted"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		a := addr.As4()
		return fmt.Sprintf("%d.%d.x.x", a[0], a[1])
	}
	if addr.Is6() {
		a := addr.As16()
		return fmt.Sprintf("%02x%02x:%02x%02x::****", a[0], a[1], a[2], a[3])
	}
	return "redacted"
}
