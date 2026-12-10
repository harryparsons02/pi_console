# Pi Console

A lightweight, self-hosted web management console built for headless **Raspberry Pi 5** (and Linux) home servers — featuring live hardware telemetry, Docker container & version management, a drag-and-drop virtual file browser, an interactive PTY web terminal, and system settings.

No Node.js build step, no heavy database, and zero external CDN dependencies.

---

## Features

- **Live Telemetry (SSE every 2s):**
  - Total & per-core CPU %, ARM clock MHz, CPU governor, load averages
  - RAM & ZRAM swap usage with rolling sparklines
  - Raspberry Pi 5 hardware sensors: CPU & RP1 temperatures, Active Cooler PWM fan RPM & duty %, 5V input voltage, PMIC SoC power draw (W), and throttle flags
  - Network link type (**Ethernet vs Wi-Fi**), link speed, live network utilization %, RX/TX rates, and session totals
  - Auto-discovered storage cards (SD Card root/boot, external USB/NVMe SSDs, FUSE/network mounts)
  - Live plugged-in **USB & Bluetooth devices** (with USB speed, drive model, and `/dev/ttyUSB*` mapping)
- **Docker Container Manager:**
  - Auto-discovers all containers with health badges (and hover explanations), uptime, live CPU %, and real RAM usage (with automatic process-RSS fallback when cgroup memory accounting is disabled)
  - **Current vs. Latest** image version checks across Docker Hub, GHCR, and LSCR
  - Quick **Restart**, **Start / Stop**, **Pull & Update** (Docker Compose), **Open Web UI**, and filterable **Logs Viewer**
- **Virtual File Browser:**
  - Auto-discovered drive bookmarks, breadcrumbs, hidden-file toggle, and filter
  - **Drag-and-drop** files or entire folders from your computer (with live upload progress) and drag rows onto folders/bookmarks to move items
  - Built-in text/config editor (`Ctrl+S`), image preview, download, create, rename, and delete (with critical system path protection)
  - **`>_ Terminal Here`** shortcut to open a shell in any folder
- **Interactive Web Terminal:**
  - Full Linux PTY (`bash -l`) over WebSockets using locally bundled **xterm.js**
- **Pi System Settings & Power Controls:**
  - Hostname, timezone, CPU frequency governor, Wi-Fi/Bluetooth radios (`rfkill`), systemd service toggles, `apt` package list & live non-interactive upgrade modal, Docker image pruning
  - Two-step confirmed **Reboot** & **Shutdown** with a live multi-stage loading screen that detects kernel `boot_id` changes and notifies when the Pi is back online

## Security Model

- **Password Protection:** First-run setup hashes your password with **PBKDF2-HMAC-SHA256 (310,000 iterations)** + 128-bit random salt, verified in constant time (no username timing oracle). Credentials are stored with `0600` permissions in `data/auth.json` (git-ignored).
- **Authenticator 2FA (TOTP + Recovery Codes):** Optional RFC 6238 TOTP 2FA (compatible with Apple Passwords, Google Authenticator, 1Password, Authy, Bitwarden) with offline locally generated SVG QR codes, code-replay prevention, single-use hashed recovery codes, and IP-bound 5-minute challenge tokens.
- **Server-Side Revocable Sessions:** Signed `HttpOnly` (`Secure` over HTTPS, `SameSite=Lax`) session cookies backed by `data/sessions.json` (`0600`), with single-session logout and **Sign Out All Devices**.
- **Brute-Force Protection:** Progressive per-IP lockouts (5 failures → 5 min, 10 failures → 30 min) plus a global multi-IP cap.
- **CSRF & CSWSH Defense:** Strict same-origin `Origin`/`Referer` checks on all mutating HTTP requests and WebSocket handshakes, plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and strict `CSP` headers.
- **Least-Privilege Root Helper:** The app runs as an unprivileged user bound strictly to `127.0.0.1:8090` behind nginx, delegating only allowlisted system actions to a root-owned helper script (`/usr/local/bin/pi-console-sys`).

---

## Quick Installation (Raspberry Pi OS / Debian)

```bash
git clone <your-repo-url> /opt/pi-console
cd /opt/pi-console
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 1. Install Privileged Helper & Sudoers
```bash
sudo install -o root -g root -m 0755 scripts/pi-console-sys /usr/local/bin/pi-console-sys
printf 'pi ALL=(root) NOPASSWD: /usr/local/bin/pi-console-sys\n' | sudo tee /etc/sudoers.d/pi-console >/dev/null
sudo chmod 0440 /etc/sudoers.d/pi-console
sudo visudo -cf /etc/sudoers.d/pi-console
```

### 2. Enable Systemd Service (Auto-Start on Boot)
Edit `User`, `WorkingDirectory`, and `ExecStart` in `scripts/pi-console.service.example` if needed, then:
```bash
sudo install -o root -g root -m 0644 scripts/pi-console.service.example /etc/systemd/system/pi-console.service
sudo systemctl daemon-reload
sudo systemctl enable --now pi-console.service
```

### 3. Configure nginx Reverse Proxy
```bash
sudo apt-get update && sudo apt-get install -y nginx-light
sudo install -o root -g root -m 0644 scripts/nginx-pi-console.conf.example /etc/nginx/sites-available/pi-console
sudo ln -sf /etc/nginx/sites-available/pi-console /etc/nginx/sites-enabled/pi-console
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl enable --now nginx
```

Visit `http://<your-pi-ip>/console` (or expose over Tailscale HTTPS with `sudo tailscale serve --bg --https=443 --set-path=/console http://127.0.0.1:80/console`) and complete the first-time password setup.
