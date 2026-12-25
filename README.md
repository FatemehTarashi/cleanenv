# cleanenv

**English** | [فارسی](README.fa.md)

A lightweight CLI tool that keeps your Debian/Linux environment aligned with your active VPN exit country.

## Overview
`cleanenv` inspects your active VPN/proxy exit country and keeps your Debian/Linux environment consistent with it - for **any country** and **any website** (not tied to a specific service).

## Features
- **Parallel dual-source exit geo check** (`ipwho.is` + `ipinfo.io`) with split-tunnel detection.
- **IR exit guard**: refuses to sync if exit country is Iran or geo sources disagree (override with `--force`).
- **DNS & IPv6 leak checks**: inspects `/etc/resolv.conf` routing against active tunnel interfaces (including local stub resolver detection) and checks IPv6 default routes.
- **Automatic Timezone & `LC_TIME` sync**: validates and matches system timezone (`timedatectl`) and KDE `LC_TIME` (`~/.config/plasma-localerc` under `[Formats]`) to the real exit country.
- **Atomic Snapshot & Rollback**: writes `~/.config/cleanenv/snapshot.json` atomically once (aborts `sync` if snapshot creation fails) and restores settings safely with `rollback`.
- **Isolated Browser Launch**: opens `firefox`, `google-chrome`, `chromium`, or `brave-browser` with a dedicated per-country profile, clean `TZ`/`LANG`/`LC_TIME`, validated `http(s)` URLs, and WebRTC/Geolocation leak hardening.
- **Sanitized Report & Summary**: masks exit and DNS server IPs; removes proxy credentials, hostnames, URL paths, queries, fragments, and raw geo error details in `report`, and prints a final `[OK]` / `[WARN]` status line in `check`, `report`, and `sync`.

> **Limitations:** DNS and IPv6 checks inspect local routing; they are not end-to-end leak tests or a guarantee of VPN anonymity. Failed lookups, an unverified local DNS stub, and incomplete geo results are reported as warnings.

## Usage
```bash
# Inspect VPN, exit geo, DNS/IPv6 leaks, timezone & LC_TIME
./cleanenv check

# Snapshot original settings and sync timezone + LC_TIME to current VPN exit country
./cleanenv sync

# Sync and immediately open any URL in an isolated browser profile
./cleanenv sync --url https://example.com

# Open an isolated browser profile without modifying system settings
./cleanenv launch https://example.com

# Restore original timezone and LC_TIME from snapshot
./cleanenv rollback

# Print a sanitized diagnostic report (masked IP, proxy credentials & DNS)
./cleanenv report
```

## Build from Source
Requirements: Go 1.19+ (standard library only).

```bash
go test ./...
go vet ./...
go build -trimpath -ldflags="-s -w" -o cleanenv .
```

> **Note (Debian):** If `GOROOT` points to `/usr/local/go` while `apt install golang-go` installed Go in `/usr/lib/go`, prefix the command with `GOROOT=/usr/lib/go`.

## License
Licensed under [`MITNC-1.0`](LICENSE) (`LicenseRef-MITNC-1.0`) - permissive MIT-style terms for everyone except Anthropic, PBC.
