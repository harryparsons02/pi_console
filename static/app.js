/* Pi Console — Frontend SPA */
(() => {
  "use strict";

  const state = {
    auth: { setup_complete: false, authenticated: false, username: "pi", challengeToken: null },
    totp: { mode: "enable", secret: "", recoveryCodes: [] },
    activeTab: "overview",
    sse: null,
    lastTelemetryAt: 0,
    telemetryFallbackTimer: null,
    telemetry: null,
    containers: [],
    dockerSummary: null,
    dockerRefreshTimer: null,
    files: {
      path: "/home/pi",
      parent: "/",
      entries: [],
      showHidden: false,
      filter: "",
      draggingPath: null,
      dragDepth: 0,
    },
    terminal: {
      term: null,
      fitAddon: null,
      ws: null,
      cwd: "/home/pi",
      fontSize: 13,
      resizeObserver: null,
    },
    editor: { path: null, writable: false },
    logs: { name: null, raw: "" },
    aptPollTimer: null,
    dockerUpdatePollTimer: null,
    settings: null,
    confirmCallback: null,
  };

  // ---------- Helpers ----------
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined) return "--";
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let val = bytes / 1024;
    let i = 0;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i++;
    }
    return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[i]}`;
  }

  function fmtRate(bps) {
    if (!bps || bps < 1) return "0 B/s";
    return `${fmtBytes(bps)}/s`;
  }

  function fmtUptime(sec) {
    if (!sec || sec < 0) return "--";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const parts = [];
    if (d > 0) parts.push(`${d}d`);
    if (h > 0 || d > 0) parts.push(`${h}h`);
    parts.push(`${m}m`);
    return parts.join(" ");
  }

  function fmtRelativeTime(epoch) {
    if (!epoch) return "Never";
    const diff = Math.max(0, Math.floor(Date.now() / 1000 - epoch));
    if (diff < 60) return "just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function toast(msg, type = "ok") {
    const stack = $("toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3800);
  }

  async function api(path, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: {},
      ...options,
    };
    if (opts.body && !(opts.body instanceof FormData) && typeof opts.body === "object") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, opts);
    if (resp.status === 401 && !path.includes("api/auth/")) {
      stopStreams();
      showAuthView(true);
      throw new Error("Session expired. Please sign in again.");
    }
    let data = null;
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      data = await resp.json();
    } else {
      data = await resp.text();
    }
    if (!resp.ok) {
      const detail = (data && data.detail) || (typeof data === "string" ? data : `HTTP ${resp.status}`);
      throw new Error(detail);
    }
    return data;
  }

  function openModal(id) {
    $(id).classList.remove("hidden");
  }
  function closeModal(id) {
    $(id).classList.add("hidden");
  }

  function confirmDialog({ title, message, okText = "Confirm", okClass = "btn-danger", onConfirm }) {
    $("confirm-title").textContent = title;
    $("confirm-message").textContent = message;
    const btn = $("confirm-ok-btn");
    btn.textContent = okText;
    btn.className = `btn ${okClass}`;
    state.confirmCallback = onConfirm;
    openModal("confirm-modal");
  }

  // ---------- Theme ----------
  function initTheme() {
    const saved = localStorage.getItem("pi_console_theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
  }
  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("pi_console_theme", next);
  }

  // ---------- Auth ----------
  function showAuthView(isLogin) {
    state.auth.challengeToken = null;
    $("app-shell").classList.add("hidden");
    $("auth-view").classList.remove("hidden");
    $("auth-error").classList.add("hidden");
    $("auth-step-creds").classList.remove("hidden");
    $("auth-step-2fa").classList.add("hidden");
    $("auth-username").required = true;
    $("auth-password").required = true;
    $("auth-2fa-code").required = false;
    $("auth-password").value = "";
    $("auth-password-confirm").value = "";
    $("auth-2fa-code").value = "";
    $("auth-username").value = isLogin ? "" : "pi";

    if (isLogin) {
      $("auth-subtitle").textContent = "Sign in to manage your Raspberry Pi";
      $("auth-submit").textContent = "Sign In";
      $("auth-confirm-group").classList.add("hidden");
      $("auth-remember-row").classList.remove("hidden");
      $("auth-hint").classList.add("hidden");
      $("auth-password").setAttribute("autocomplete", "current-password");
    } else {
      $("auth-subtitle").textContent = "First-Time Security Setup";
      $("auth-submit").textContent = "Create Console Password";
      $("auth-confirm-group").classList.remove("hidden");
      $("auth-remember-row").classList.add("hidden");
      $("auth-hint").classList.remove("hidden");
      $("auth-password").setAttribute("autocomplete", "new-password");
    }
    setTimeout(() => (isLogin ? $("auth-username") : $("auth-password")).focus(), 50);
  }

  function show2FALoginStep(challengeToken) {
    state.auth.challengeToken = challengeToken;
    $("auth-error").classList.add("hidden");
    $("auth-step-creds").classList.add("hidden");
    $("auth-step-2fa").classList.remove("hidden");
    $("auth-username").required = false;
    $("auth-password").required = false;
    $("auth-2fa-code").required = true;
    $("auth-2fa-code").value = "";
    $("auth-subtitle").textContent = "Two-Factor Verification Required";
    $("auth-submit").textContent = "Verify & Sign In";
    setTimeout(() => $("auth-2fa-code").focus(), 50);
  }

  async function checkAuthAndBoot() {
    try {
      const status = await api("api/auth/status");
      state.auth = { ...status, challengeToken: null };
      if (!status.setup_complete) {
        showAuthView(false);
        return;
      }
      if (!status.authenticated) {
        showAuthView(true);
        return;
      }
      enterApp();
    } catch (err) {
      toast(`Failed to reach backend: ${err.message}`, "err");
    }
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    const errBox = $("auth-error");
    errBox.classList.add("hidden");
    const btn = $("auth-submit");
    btn.disabled = true;

    try {
      if (state.auth.challengeToken) {
        const code = $("auth-2fa-code").value.trim();
        if (!code) throw new Error("Please enter your 6-digit authenticator code or recovery code.");
        const res = await api("api/auth/login/2fa", {
          method: "POST",
          body: { challenge_token: state.auth.challengeToken, code },
        });
        state.auth.challengeToken = null;
        state.auth.authenticated = true;
        if (res.method === "recovery") {
          toast("Signed in with a single-use recovery code.", "warn");
        }
        enterApp();
        return;
      }

      const username = $("auth-username").value.trim() || "pi";
      const password = $("auth-password").value;

      if (!state.auth.setup_complete) {
        const confirm = $("auth-password-confirm").value;
        if (password.length < 8) throw new Error("Password must be at least 8 characters.");
        if (password !== confirm) throw new Error("Passwords do not match.");
        await api("api/auth/setup", { method: "POST", body: { username, password } });
        state.auth.setup_complete = true;
        state.auth.authenticated = true;
        toast("Password created! Welcome to Pi Console.");
        enterApp();
      } else {
        const remember = $("auth-remember").checked;
        const res = await api("api/auth/login", { method: "POST", body: { username, password, remember } });
        if (res.requires_2fa && res.challenge_token) {
          show2FALoginStep(res.challenge_token);
          return;
        }
        state.auth.authenticated = true;
        enterApp();
      }
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleLogout() {
    stopStreams();
    try {
      await api("api/auth/logout", { method: "POST" });
    } catch (_) {}
    state.auth.authenticated = false;
    showAuthView(true);
  }

  // ---------- App Boot & Streams ----------
  function enterApp() {
    $("auth-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    fetchTelemetryOnce();
    startTelemetryStream();
    loadContainers();
    if (state.dockerRefreshTimer) clearInterval(state.dockerRefreshTimer);
    state.dockerRefreshTimer = setInterval(loadContainers, 12000);
    if (state.telemetryFallbackTimer) clearInterval(state.telemetryFallbackTimer);
    state.telemetryFallbackTimer = setInterval(() => {
      if (Date.now() - state.lastTelemetryAt > 5000) {
        fetchTelemetryOnce();
      }
    }, 3000);
  }

  async function fetchTelemetryOnce() {
    try {
      const snap = await api("api/telemetry");
      state.telemetry = snap;
      state.lastTelemetryAt = Date.now();
      renderTelemetry(snap);
    } catch (err) {
      console.error("Telemetry fetch error:", err);
    }
  }

  function stopStreams() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (state.dockerRefreshTimer) {
      clearInterval(state.dockerRefreshTimer);
      state.dockerRefreshTimer = null;
    }
    if (state.telemetryFallbackTimer) {
      clearInterval(state.telemetryFallbackTimer);
      state.telemetryFallbackTimer = null;
    }
    disconnectTerminal();
  }

  function startTelemetryStream() {
    if (state.sse) state.sse.close();
    const sse = new EventSource("api/telemetry/stream");
    state.sse = sse;

    sse.onopen = () => {
      $("sse-dot").classList.remove("offline");
      $("sse-label").textContent = "Live Telemetry";
    };
    sse.onmessage = (ev) => {
      try {
        const snap = JSON.parse(ev.data);
        state.telemetry = snap;
        state.lastTelemetryAt = Date.now();
        renderTelemetry(snap);
      } catch (err) {
        console.error("Telemetry render error:", err);
      }
    };
    sse.onerror = () => {
      $("sse-dot").classList.add("offline");
      $("sse-label").textContent = "Reconnecting...";
    };
  }

  // ---------- Navigation ----------
  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tab}`);
    });
    const titles = {
      overview: "Overview",
      docker: "Docker Containers",
      files: "Virtual File Browser",
      terminal: "Interactive Terminal",
      settings: "Raspberry Pi Settings",
    };
    $("page-title").textContent = titles[tab] || "Pi Console";
    $("sidebar").classList.remove("open");

    if (tab === "docker") loadContainers();
    if (tab === "files") loadDirectory(state.files.path);
    if (tab === "terminal") ensureTerminalReady();
    if (tab === "settings") loadSettings();
  }

  // ---------- Telemetry Rendering ----------
  function setRadialGauge(elId, percent) {
    const circle = $(elId);
    if (!circle) return;
    const clamped = Math.max(0, Math.min(100, percent || 0));
    const circumference = 201.06;
    circle.style.strokeDashoffset = (circumference * (1 - clamped / 100)).toFixed(2);
  }

  function renderSparkline(svgId, values, color, maxVal = 100) {
    const svg = $(svgId);
    if (!svg || !values || values.length < 2) return;
    const w = 240;
    const h = 48;
    const peak = Math.max(maxVal, ...values, 1);
    const step = w / (values.length - 1);
    const pts = values.map((v, idx) => {
      const x = (idx * step).toFixed(1);
      const y = (h - 4 - (Math.max(0, v) / peak) * (h - 10)).toFixed(1);
      return `${x},${y}`;
    });
    const poly = pts.join(" ");
    const area = `0,${h} ${poly} ${w},${h}`;
    svg.innerHTML = `
      <defs>
        <linearGradient id="g-${svgId}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${color}" stop-opacity="0.35" />
          <stop offset="100%" stop-color="${color}" stop-opacity="0.0" />
        </linearGradient>
      </defs>
      <polygon points="${area}" fill="url(#g-${svgId})" />
      <polyline points="${poly}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
    `;
  }

  function renderTelemetry(snap) {
    const sys = snap.system || {};
    const cpu = snap.cpu || {};
    const mem = snap.memory || {};
    const hw = snap.hardware || {};
    const net = snap.network || {};
    const hist = snap.history || [];

    $("sidebar-hostname").textContent = sys.hostname || "pi";
    $("sidebar-model").textContent = (sys.model || "Raspberry Pi 5").replace(" Model B", "");
    $("topbar-uptime").textContent = `Uptime: ${fmtUptime(sys.uptime_sec)}  •  ${sys.process_count || 0} processes`;

    // Header temperature & fan pills
    const temp = hw.cpu_temp_c;
    $("hdr-temp").textContent = temp !== null && temp !== undefined ? `${temp.toFixed(1)}°C` : "--°C";
    const tDot = $("hdr-temp-dot");
    tDot.className = "dot-temp" + (temp >= 75 ? " hot" : temp >= 65 ? " warm" : "");
    $("hdr-fan").textContent = hw.fan_rpm !== null && hw.fan_rpm !== undefined ? `${hw.fan_rpm} RPM` : "Passive";

    $("telemetry-clock-info").textContent =
      `${cpu.arm_mhz ? cpu.arm_mhz + " MHz" : "--"}  •  Governor: ${cpu.governor || "--"}`;

    // CPU
    $("val-cpu").textContent = `${(cpu.percent ?? 0).toFixed(1)}%`;
    $("sub-cpu").textContent = `Load: ${(cpu.load_avg || [0, 0, 0]).join(" / ")}`;
    setRadialGauge("gauge-cpu", cpu.percent);
    $("cpu-cores").innerHTML = (cpu.per_core || [])
      .map(
        (v, i) => `
        <div class="core-bar-item">
          <div style="display:flex;justify-content:space-between">
            <span class="muted">C${i}</span><span>${Math.round(v)}%</span>
          </div>
          <div class="core-track"><div class="core-fill" style="width:${Math.min(100, v)}%"></div></div>
        </div>`
      )
      .join("");
    renderSparkline("spark-cpu", hist.map((x) => x.cpu || 0), "#38bdf8", 100);

    // RAM
    $("val-ram").textContent = `${(mem.percent ?? 0).toFixed(1)}%`;
    $("sub-ram").textContent = `${mem.used_gb} / ${mem.total_gb} GB used`;
    setRadialGauge("gauge-ram", mem.percent);
    $("val-ram-avail").textContent = `${mem.available_gb} GB`;
    $("val-ram-cached").textContent = `${mem.cached_gb} GB`;
    $("val-swap").textContent = `${mem.swap_used_gb}/${mem.swap_total_gb} GB`;
    renderSparkline("spark-ram", hist.map((x) => x.ram || 0), "#a78bfa", 100);

    // Thermal & Power
    $("val-temp").textContent = temp !== null && temp !== undefined ? `${temp.toFixed(1)}°C` : "--°C";
    $("sub-temp").textContent =
      (hw.fan_rpm !== null && hw.fan_rpm !== undefined ? `Fan: ${hw.fan_rpm} RPM` : "Passive cooling") +
      (hw.fan_pwm_pct != null ? ` (${hw.fan_pwm_pct}%)` : "") +
      (hw.rp1_temp_c != null ? ` • RP1 ${hw.rp1_temp_c}°C` : "");
    const tempGauge = $("gauge-temp");
    tempGauge.setAttribute("class", "gauge-fill temp" + (temp >= 75 ? " hot" : temp >= 65 ? " warm" : ""));
    setRadialGauge("gauge-temp", temp ? Math.min(100, (temp / 85) * 100) : 0);
    $("val-watts").textContent = hw.soc_watts != null ? `${hw.soc_watts.toFixed(1)} W` : "-- W";
    $("val-ext5v").textContent = hw.ext5v != null ? `${hw.ext5v.toFixed(2)} V` : "-- V";
    $("val-throttle").innerHTML = hw.healthy_power
      ? `<span style="color:var(--accent)">Healthy</span>`
      : `<span style="color:var(--amber)" title="${esc((hw.throttle_flags || []).join(", "))}">Alert</span>`;
    renderSparkline("spark-temp", hist.map((x) => x.temp || 0), temp >= 70 ? "#f59e0b" : "#10b981", 85);

    // Network & Connectivity (Ethernet vs Wi-Fi + Utilization)
    const connType = net.connection_type || "Unknown";
    const netTypeEl = $("val-net-type");
    netTypeEl.textContent = connType;
    netTypeEl.className =
      "badge " +
      (connType.includes("Ethernet")
        ? "badge-ok"
        : connType.includes("Wi-Fi")
        ? "badge-blue"
        : "badge-danger");

    const speedMbps = net.link_speed_mbps || 0;
    const speedStr = speedMbps >= 1000 ? `${(speedMbps / 1000).toFixed(speedMbps % 1000 === 0 ? 0 : 1)} Gbps` : speedMbps > 0 ? `${speedMbps} Mbps` : "No link";
    const wifiSsid = net.wifi?.connected && net.wifi?.ssid ? ` • ${net.wifi.ssid}` : "";
    $("val-net-speed").textContent = `${speedStr}${wifiSsid}`;

    const utilPct = net.utilization_percent ?? 0;
    const totalRate = (net.rx_bps || 0) + (net.tx_bps || 0);
    $("sub-net-util").textContent = `Utilization: ${utilPct.toFixed(utilPct >= 1 ? 1 : 2)}% (${fmtRate(totalRate)} / ${speedStr})`;
    $("bar-net-util").style.width = `${Math.min(100, Math.max(utilPct > 0 ? 1.5 : 0, utilPct))}%`;

    const ethBadge = net.ethernet?.connected ? "Eth: On" : "Eth: Off";
    const wifiBadge = net.wifi?.connected ? `Wi-Fi: ${net.wifi.ssid || "On"}` : "Wi-Fi: Off";
    const tsBadge = net.tailscale?.connected ? " • Tailscale" : "";
    $("val-net-link-flags").textContent = `${ethBadge} • ${wifiBadge}${tsBadge}`;
    $("val-net-totals").textContent = `Total: ↓ ${net.rx_total_gb ?? 0} GB / ↑ ${net.tx_total_gb ?? 0} GB`;

    $("val-net-rx").textContent = fmtRate(net.rx_bps);
    $("val-net-tx").textContent = fmtRate(net.tx_bps);
    $("net-ifaces").innerHTML = (net.interfaces || [])
      .filter((ifc) => ifc.ipv4 && ifc.ipv4.length > 0)
      .slice(0, 3)
      .map(
        (ifc) => `
        <div class="iface-row">
          <span>${esc(ifc.name)}${ifc.speed_mbps ? ` (${ifc.speed_mbps}M)` : ""}</span>
          <strong>${esc(ifc.ipv4.join(", "))}</strong>
        </div>`
      )
      .join("");
    renderSparkline(
      "spark-net",
      hist.map((x) => (x.rx_kbps || 0) + (x.tx_kbps || 0)),
      "#10b981",
      50
    );

    // Disk I/O & Storage Cards (SSD & SD Card)
    try {
      const dio = snap.disk_io || {};
      $("disk-io-info").textContent = `Disk I/O: Read ${fmtRate(dio.read_bps)}  •  Write ${fmtRate(dio.write_bps)}`;
      renderStorage(snap.storage || []);
    } catch (err) {
      console.error("Storage render error:", err);
    }

    // Connected Plugged-in Devices
    try {
      renderDevices(snap.devices || []);
    } catch (err) {
      console.error("Devices render error:", err);
    }

    // System Profile
    $("system-profile-list").innerHTML = [
      ["Hardware", sys.model || "--"],
      ["OS", sys.os || "--"],
      ["Kernel", `${sys.kernel || "--"} (${sys.arch || "--"})`],
      ["Hostname", sys.hostname || "--"],
      ["Connection", `${connType} (${speedStr})`],
      ["CPU Clock / Gov", `${cpu.arm_mhz || "--"} MHz / ${cpu.governor || "--"}`],
      ["Throttle Status", hw.healthy_power ? "OK (0x0)" : `${hw.throttled_hex} (${(hw.throttle_flags || []).join(", ")})`],
    ]
      .map(([k, v]) => `<div class="profile-kv"><span class="muted">${esc(k)}</span><strong>${esc(v)}</strong></div>`)
      .join("");
  }

  function renderDevices(devices) {
    const grid = $("devices-grid");
    const countLabel = $("devices-count-label");
    countLabel.textContent = `${devices.length} external device${devices.length === 1 ? "" : "s"} detected`;

    if (!devices.length) {
      grid.innerHTML = `<div class="card muted small">No external USB or Bluetooth devices currently connected.</div>`;
      return;
    }

    const iconFor = (kind) => {
      if (kind === "storage") return "💾";
      if (kind === "radio") return "📡";
      if (kind === "bluetooth") return "📶";
      return "🔌";
    };

    grid.innerHTML = devices
      .map(
        (d) => `
        <div class="card device-card">
          <div class="device-icon ${esc(d.kind)}">${iconFor(d.kind)}</div>
          <div class="device-body">
            <div class="device-name">${esc(d.name)}</div>
            <div class="device-meta">${esc(d.details)}</div>
            <div class="device-tags">
              <span class="badge badge-blue">${esc(d.bus)}</span>
              ${d.speed ? `<span class="badge badge-ok">${esc(d.speed)}</span>` : ""}
              ${d.manufacturer ? `<span class="badge badge-muted">${esc(d.manufacturer)}</span>` : ""}
              <span class="badge badge-muted">${esc(d.usb_id)}</span>
            </div>
          </div>
        </div>`
      )
      .join("");
  }

  function renderStorage(storage) {
    const grid = $("storage-grid");
    grid.innerHTML = storage
      .map((s) => {
        if (s.is_virtual) {
          return `
            <div class="card storage-card">
              <div class="storage-head">
                <div>
                  <div class="storage-title">${esc(s.label)}</div>
                  <div class="storage-dev">${esc(s.mountpoint)}  •  ${esc(s.fstype)}</div>
                </div>
                <span class="badge ${s.mounted ? "badge-ok" : "badge-danger"}">${s.mounted ? "Mounted" : "Offline"}</span>
              </div>
              <div class="muted small">Virtual remote media filesystem (${esc(s.device)})</div>
              <div style="margin-top:auto;display:flex;justify-content:flex-end">
                <button class="btn btn-ghost btn-xs browse-mount-btn" data-path="${esc(s.mountpoint)}">Browse Files →</button>
              </div>
            </div>`;
        }
        const pct = s.percent || 0;
        const fillCls = pct >= 90 ? "danger" : pct >= 75 ? "warn" : "";
        return `
          <div class="card storage-card">
            <div class="storage-head">
              <div>
                <div class="storage-title">${esc(s.label)}</div>
                <div class="storage-dev">${esc(s.device)} → ${esc(s.mountpoint)}</div>
              </div>
              <span class="badge ${pct >= 90 ? "badge-danger" : pct >= 75 ? "badge-warn" : "badge-ok"}">${pct.toFixed(1)}%</span>
            </div>
            <div class="progress-track"><div class="progress-fill ${fillCls}" style="width:${Math.min(100, pct)}%"></div></div>
            <div class="storage-stats">
              <span><strong>${s.free_gb} GB</strong> free</span>
              <span class="muted">${s.used_gb} / ${s.total_gb} GB</span>
            </div>
            <div style="display:flex;justify-content:flex-end">
              <button class="btn btn-ghost btn-xs browse-mount-btn" data-path="${esc(s.mountpoint)}">Browse Files →</button>
            </div>
          </div>`;
      })
      .join("");

    grid.querySelectorAll(".browse-mount-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.files.path = btn.dataset.path;
        switchTab("files");
      });
    });
  }

  // ---------- Docker Containers ----------
  function buildServiceUrl(webUi) {
    const proto = window.location.protocol;
    const host = window.location.hostname;
    if (webUi.port) {
      return `${proto}//${host}:${webUi.port}${webUi.path || "/"}`;
    }
    return `${proto}//${host}${webUi.path || "/"}`;
  }

  async function loadContainers() {
    try {
      const data = await api("api/docker/containers");
      state.containers = data.containers || [];
      state.dockerSummary = data.summary || {};
      renderDockerViews();
    } catch (err) {
      if (state.activeTab === "docker") toast(`Docker error: ${err.message}`, "err");
    }
  }

  const HEALTH_TOOLTIPS = {
    healthy:
      "Healthy: Container is running AND its built-in Docker healthcheck probe is passing.",
    running:
      "Running: Container process is up and running normally. This image does not define a built-in Docker healthcheck probe (normal for Home Assistant, Plex, Matter Server, etc.).",
    starting:
      "Starting: Container just booted and its Docker healthcheck probe is still warming up.",
    unhealthy:
      "Unhealthy: Container is running, but its built-in Docker healthcheck probe is failing. Check logs or restart it.",
    stopped:
      "Stopped: Container is not currently running.",
  };

  function healthTooltip(health) {
    return HEALTH_TOOLTIPS[health] || `Container status: ${health}`;
  }

  function healthBadge(health) {
    const tip = esc(healthTooltip(health));
    if (health === "healthy") return `<span class="badge badge-ok has-tip" tabindex="0" data-tip="${tip}">● healthy</span>`;
    if (health === "running") return `<span class="badge badge-blue has-tip" tabindex="0" data-tip="${tip}">● running</span>`;
    if (health === "starting") return `<span class="badge badge-warn has-tip" tabindex="0" data-tip="${tip}">● starting</span>`;
    if (health === "unhealthy") return `<span class="badge badge-danger has-tip" tabindex="0" data-tip="${tip}">● unhealthy</span>`;
    return `<span class="badge badge-muted has-tip" tabindex="0" data-tip="${tip}">● ${esc(health)}</span>`;
  }

  function versionBadge(ver) {
    if (!ver) return `<span class="badge badge-muted">unknown</span>`;
    if (ver.status === "up_to_date") return `<span class="badge badge-ok">Up to date</span>`;
    if (ver.status === "update_available") return `<span class="badge badge-warn">Update available</span>`;
    if (ver.status === "error") return `<span class="badge badge-muted" title="${esc(ver.error || "")}">Check error</span>`;
    return `<span class="badge badge-muted">Checking...</span>`;
  }

  function renderDockerViews() {
    const containers = state.containers;
    const sum = state.dockerSummary || {};

    $("nav-docker-badge").textContent = `${sum.running ?? 0}/${sum.total ?? 0}`;

    // Services Quick Launch Dock on Overview
    const dock = $("services-dock");
    const withUi = containers.filter((c) => c.web_ui);
    dock.innerHTML = withUi
      .map((c) => {
        const url = buildServiceUrl(c.web_ui);
        const dotCls = !c.running ? "bad" : c.health === "unhealthy" ? "warn" : "ok";
        const portLabel = c.web_ui.port ? `:${c.web_ui.port}${c.web_ui.path === "/" ? "" : c.web_ui.path}` : c.web_ui.path;
        return `
          <a class="service-tile" href="${esc(url)}" target="_blank" rel="noopener">
            <div class="service-icon">${esc(c.web_ui.label.slice(0, 2).toUpperCase())}</div>
            <div class="service-meta">
              <div class="service-title">${esc(c.web_ui.label)}</div>
              <div class="service-port">${esc(portLabel)}</div>
            </div>
            <span class="status-dot ${dotCls}" title="${esc(c.health)}"></span>
          </a>`;
      })
      .join("");

    // Mini Docker List on Overview
    $("overview-docker-list").innerHTML = containers
      .map((c) => {
        const v = c.version || {};
        const verEl = c.updating
          ? `<button class="badge badge-warn badge-action quick-update-progress-btn" data-name="${esc(c.name)}">Updating... (View)</button>`
          : v.status === "update_available"
          ? `<button class="badge badge-warn badge-action quick-update-btn has-tip" data-name="${esc(c.name)}" data-can-update="${c.can_update}" data-tip="${esc(
              c.can_update
                ? `Update ${c.name}: ${v.current || c.tag} → ${v.latest || "latest"}`
                : `View ${c.name} in Containers tab`
            )}">Update available ↗</button>`
          : versionBadge(v);
        return `
        <div class="mini-container-row">
          <div class="mini-container-left">
            <span class="status-dot has-tip ${!c.running ? "bad" : c.health === "unhealthy" ? "warn" : "ok"}" data-tip="${esc(healthTooltip(c.health))}"></span>
            <div>
              <div class="mini-container-name">${esc(c.name)}</div>
              <div class="muted small">${esc(c.uptime)}  •  ${c.cpu_percent.toFixed(1)}% CPU  •  ${c.mem_mb.toFixed(0)} MB</div>
            </div>
          </div>
          <div class="mini-container-right">
            ${verEl}
            <button class="btn btn-secondary btn-xs quick-restart-btn" data-name="${esc(c.name)}">Restart</button>
          </div>
        </div>`;
      })
      .join("");

    $("overview-docker-list").querySelectorAll(".quick-restart-btn").forEach((b) => {
      b.addEventListener("click", () => doContainerAction(b.dataset.name, "restart", b));
    });

    $("overview-docker-list").querySelectorAll(".quick-update-progress-btn").forEach((b) => {
      b.addEventListener("click", () => openDockerUpdateModal(b.dataset.name));
    });

    $("overview-docker-list").querySelectorAll(".quick-update-btn").forEach((b) => {
      b.addEventListener("click", () => {
        const name = b.dataset.name;
        if (b.dataset.canUpdate === "true") {
          confirmDialog({
            title: `Update ${name}?`,
            message: `This will pull the latest image for "${name}" and recreate the container using Docker Compose.`,
            okText: "Pull & Update",
            okClass: "btn-amber",
            onConfirm: () => doContainerAction(name, "update", b),
          });
        } else {
          $("docker-search").value = name;
          switchTab("docker");
        }
      });
    });

    // Summary Chips on Docker Tab
    $("docker-summary-chips").innerHTML = `
      <span class="chip">Total: <strong>${sum.total ?? 0}</strong></span>
      <span class="chip" style="color:var(--accent)">Running: <strong>${sum.running ?? 0}</strong></span>
      <span class="chip">Stopped: <strong>${sum.stopped ?? 0}</strong></span>
      <span class="chip" style="color:${sum.updates_available > 0 ? "var(--amber)" : "var(--text-muted)"}">Updates: <strong>${sum.updates_available ?? 0}</strong></span>
    `;

    $("docker-last-check").textContent = sum.checking_updates
      ? "Checking container registries for latest versions..."
      : `Last registry version check: ${fmtRelativeTime(sum.last_version_check)}`;

    // Filter + Render Full Docker Table
    const q = ($("docker-search").value || "").trim().toLowerCase();
    const filtered = containers.filter(
      (c) => !q || c.name.toLowerCase().includes(q) || c.image.toLowerCase().includes(q) || (c.compose_project || "").toLowerCase().includes(q)
    );

    const tbody = $("docker-tbody");
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No containers match your filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((c) => {
        const v = c.version || {};
        const openBtn = c.web_ui
          ? `<a class="btn btn-ghost btn-xs" href="${esc(buildServiceUrl(c.web_ui))}" target="_blank" rel="noopener">Open ↗</a>`
          : "";
        const updateBtn = c.updating
          ? `<button class="btn btn-amber btn-xs c-update-progress" data-name="${esc(c.name)}">Updating...</button>`
          : c.can_update && v.status === "update_available"
          ? `<button class="btn btn-amber btn-xs c-action" data-name="${esc(c.name)}" data-act="update">Update</button>`
          : "";
        const startStopBtn = c.running
          ? `<button class="btn btn-ghost btn-xs c-action" data-name="${esc(c.name)}" data-act="stop">Stop</button>`
          : `<button class="btn btn-primary btn-xs c-action" data-name="${esc(c.name)}" data-act="start">Start</button>`;

        return `
          <tr>
            <td>
              <div class="c-name">
                <span>${esc(c.name)}</span>
                ${c.compose_project ? `<span class="badge badge-muted">${esc(c.compose_project)}</span>` : ""}
              </div>
              <div class="c-img">${esc(c.image)}</div>
            </td>
            <td>
              <div>${healthBadge(c.health)}</div>
              <div class="muted small" style="margin-top:3px">Up ${esc(c.uptime)}${c.restart_count ? ` • ${c.restart_count} restarts` : ""}</div>
            </td>
            <td class="mono-cell">
              <div><strong>${c.cpu_percent.toFixed(1)}%</strong> CPU</div>
              <div class="muted">${c.mem_mb.toFixed(0)} MB RAM</div>
            </td>
            <td>
              <div class="ver-box">
                <div>${versionBadge(v)}</div>
                <div class="ver-line">Cur: <strong>${esc(v.current || c.tag)}</strong>${v.local_digest ? ` (${esc(v.local_digest.slice(0, 7))})` : ""}</div>
                <div class="ver-line">Lat: <strong>${esc(v.latest || "—")}</strong>${v.remote_digest ? ` (${esc(v.remote_digest.slice(0, 7))})` : ""}</div>
              </div>
            </td>
            <td class="text-right">
              <div class="action-group">
                ${openBtn}
                ${updateBtn}
                <button class="btn btn-secondary btn-xs c-action" data-name="${esc(c.name)}" data-act="restart">Restart</button>
                ${startStopBtn}
                <button class="btn btn-ghost btn-xs c-logs" data-name="${esc(c.name)}">Logs</button>
              </div>
            </td>
          </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".c-action").forEach((btn) => {
      btn.addEventListener("click", () => {
        const name = btn.dataset.name;
        const act = btn.dataset.act;
        if (act === "stop" || act === "update") {
          confirmDialog({
            title: act === "update" ? `Update ${name}?` : `Stop ${name}?`,
            message:
              act === "update"
                ? `This will pull the latest image for "${name}" and recreate the container using Docker Compose.`
                : `Are you sure you want to stop container "${name}"?`,
            okText: act === "update" ? "Pull & Update" : "Stop Container",
            okClass: act === "update" ? "btn-amber" : "btn-danger",
            onConfirm: () => doContainerAction(name, act, btn),
          });
        } else {
          doContainerAction(name, act, btn);
        }
      });
    });

    tbody.querySelectorAll(".c-update-progress").forEach((btn) => {
      btn.addEventListener("click", () => openDockerUpdateModal(btn.dataset.name));
    });

    tbody.querySelectorAll(".c-logs").forEach((btn) => {
      btn.addEventListener("click", () => openContainerLogs(btn.dataset.name));
    });
  }

  async function doContainerAction(name, action, btnEl) {
    if (action === "update") {
      try {
        await api(`api/docker/containers/${encodeURIComponent(name)}/update`, { method: "POST" });
        toast(`Updating "${name}" in background...`);
        openDockerUpdateModal(name);
        loadContainers();
      } catch (err) {
        toast(`Failed to start update for ${name}: ${err.message}`, "err");
      }
      return;
    }

    const origText = btnEl ? btnEl.textContent : "";
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "...";
    }
    try {
      await api(`api/docker/containers/${encodeURIComponent(name)}/${action}`, { method: "POST" });
      toast(`Container "${name}" ${action} completed.`);
      await loadContainers();
    } catch (err) {
      toast(`Failed to ${action} ${name}: ${err.message}`, "err");
    } finally {
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.textContent = origText;
      }
    }
  }

  function openDockerUpdateModal(name) {
    $("du-modal-title").textContent = `Updating ${name}`;
    $("du-modal-sub").textContent = "Pulling latest image & recreating in background (safe to close modal)";
    $("du-status-badge").className = "badge badge-warn";
    $("du-status-badge").textContent = "Updating...";
    $("du-log-output").textContent = "Starting update...";
    openModal("docker-update-modal");

    if (state.dockerUpdatePollTimer) clearInterval(state.dockerUpdatePollTimer);

    const pollOnce = async () => {
      try {
        const st = await api(`api/docker/containers/${encodeURIComponent(name)}/update-status`);
        const pre = $("du-log-output");
        pre.textContent = st.log || "Waiting for output...";
        pre.scrollTop = pre.scrollHeight;

        const badge = $("du-status-badge");
        if (st.running) {
          badge.className = "badge badge-warn";
          badge.textContent = "Updating...";
        } else {
          if (state.dockerUpdatePollTimer) {
            clearInterval(state.dockerUpdatePollTimer);
            state.dockerUpdatePollTimer = null;
          }
          if (st.exit_code === 0) {
            badge.className = "badge badge-ok";
            badge.textContent = "Updated!";
            toast(`Container "${name}" updated successfully!`);
            try {
              await api("api/docker/check-updates", { method: "POST" });
            } catch (_) {}
          } else {
            badge.className = "badge badge-danger";
            badge.textContent = `Failed (exit ${st.exit_code})`;
            toast(`Update failed for "${name}" — check log output.`, "err");
          }
          loadContainers();
        }
      } catch (_) {}
    };

    pollOnce();
    state.dockerUpdatePollTimer = setInterval(pollOnce, 1200);
  }

  async function checkDockerUpdates() {
    const btn = $("btn-check-updates");
    btn.disabled = true;
    toast("Checking Docker Hub, GHCR, and LSCR for newer images...");
    try {
      await api("api/docker/check-updates", { method: "POST" });
      await loadContainers();
      toast("Container version check complete!");
    } catch (err) {
      toast(`Version check failed: ${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  }

  async function openContainerLogs(name) {
    state.logs.name = name;
    $("logs-modal-title").textContent = `Logs — ${name}`;
    $("logs-filter-input").value = "";
    $("logs-output").textContent = "Loading logs...";
    openModal("logs-modal");
    await fetchContainerLogs();
  }

  async function fetchContainerLogs() {
    if (!state.logs.name) return;
    const tail = $("logs-tail-select").value || "200";
    $("logs-modal-sub").textContent = `Last ${tail} lines`;
    try {
      const data = await api(`api/docker/containers/${encodeURIComponent(state.logs.name)}/logs?tail=${tail}`);
      state.logs.raw = data.logs || "(no log output)";
      renderFilteredLogs();
    } catch (err) {
      $("logs-output").textContent = `Error: ${err.message}`;
    }
  }

  function renderFilteredLogs() {
    const q = ($("logs-filter-input").value || "").trim().toLowerCase();
    const lines = state.logs.raw.split("\n");
    const out = q ? lines.filter((l) => l.toLowerCase().includes(q)).join("\n") : state.logs.raw;
    const pre = $("logs-output");
    pre.textContent = out || "(no matching lines)";
    pre.scrollTop = pre.scrollHeight;
  }

  // ---------- Virtual File Browser ----------
  async function loadDirectory(dirPath) {
    try {
      const hidden = state.files.showHidden ? "true" : "false";
      const data = await api(`api/files/list?path=${encodeURIComponent(dirPath)}&hidden=${hidden}`);
      state.files.path = data.path;
      state.files.parent = data.parent;
      state.files.entries = data.entries || [];
      renderFiles(data);
    } catch (err) {
      toast(`File browser: ${err.message}`, "err");
    }
  }

  function fileIcon(entry) {
    if (entry.is_dir) return "📁";
    if (entry.kind === "image") return "🖼️";
    if (entry.kind === "text") return "📄";
    if (entry.kind === "restricted") return "🔒";
    return "📦";
  }

  function renderFiles(data) {
    $("files-path-input").value = data.path;
    $("files-up-btn").disabled = !data.parent;

    // Bookmarks (also drop targets for moving internal files or dropping external files!)
    $("files-bookmarks").innerHTML = (data.bookmarks || [])
      .map(
        (b) => `
        <button class="bookmark-btn ${data.path === b.path ? "active" : ""}" data-path="${esc(b.path)}">
          <span>${esc(b.label)}</span>
        </button>`
      )
      .join("");
    $("files-bookmarks").querySelectorAll(".bookmark-btn").forEach((b) => {
      b.addEventListener("click", () => loadDirectory(b.dataset.path));
      attachFolderDropTarget(b, b.dataset.path);
    });

    // Breadcrumbs (also drop targets!)
    $("files-breadcrumbs").innerHTML = (data.breadcrumbs || [])
      .map(
        (bc, i) =>
          `${i > 0 ? '<span class="muted">/</span>' : ""}<button class="crumb-btn" data-path="${esc(bc.path)}">${esc(bc.name)}</button>`
      )
      .join("");
    $("files-breadcrumbs").querySelectorAll(".crumb-btn").forEach((b) => {
      b.addEventListener("click", () => loadDirectory(b.dataset.path));
      attachFolderDropTarget(b, b.dataset.path);
    });

    renderFilesTable();
  }

  function attachFolderDropTarget(el, destDir) {
    el.addEventListener("dragover", (e) => {
      e.preventDefault();
      e.stopPropagation();
      el.classList.add("drop-target-hover");
    });
    el.addEventListener("dragleave", () => {
      el.classList.remove("drop-target-hover");
    });
    el.addEventListener("drop", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      el.classList.remove("drop-target-hover");
      hideDropOverlay();
      if (state.files.draggingPath) {
        const src = state.files.draggingPath;
        state.files.draggingPath = null;
        await moveItem(src, destDir);
      } else if (e.dataTransfer) {
        await handleExternalDrop(e.dataTransfer, destDir);
      }
    });
  }

  async function moveItem(srcPath, destDir) {
    if (!srcPath || !destDir || srcPath === destDir) return;
    try {
      await api("api/files/move", { method: "POST", body: { source: srcPath, dest_dir: destDir } });
      toast(`Moved to ${destDir}`);
      loadDirectory(state.files.path);
    } catch (err) {
      toast(`Move failed: ${err.message}`, "err");
    }
  }

  function renderFilesTable() {
    const q = (state.files.filter || "").trim().toLowerCase();
    const list = state.files.entries.filter((e) => !q || e.name.toLowerCase().includes(q));
    $("files-status-count").textContent = `${list.length} item${list.length === 1 ? "" : "s"} in ${state.files.path}`;

    const tbody = $("files-tbody");
    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">Directory is empty. Drag files or folders here to upload.</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map(
        (e) => `
        <tr draggable="${e.writable ? "true" : "false"}" data-row-path="${esc(e.path)}" data-is-dir="${e.is_dir}">
          <td>
            <div class="file-name-cell f-open" data-path="${esc(e.path)}" data-dir="${e.is_dir}" data-kind="${esc(e.kind)}">
              <span class="file-icon">${fileIcon(e)}</span>
              <div>
                <div class="file-label">${esc(e.name)}</div>
                ${e.is_symlink ? `<div class="file-link-target">→ ${esc(e.link_target)}</div>` : ""}
              </div>
            </div>
          </td>
          <td class="mono-cell">${e.is_dir ? "—" : fmtBytes(e.size)}</td>
          <td class="mono-cell hide-sm">${esc(e.mtime_iso)}</td>
          <td class="mono-cell hide-md" title="${esc(e.owner)}:${esc(e.group)}">${esc(e.mode)} <span class="muted">${esc(e.owner)}</span></td>
          <td class="text-right">
            <div class="action-group">
              ${!e.is_dir && e.readable ? `<a class="btn btn-ghost btn-xs" href="api/files/download?path=${encodeURIComponent(e.path)}" download>DL</a>` : ""}
              ${e.writable ? `<button class="btn btn-ghost btn-xs f-rename" data-path="${esc(e.path)}" data-name="${esc(e.name)}">Rename</button>` : ""}
              ${e.writable ? `<button class="btn btn-danger btn-xs f-del" data-path="${esc(e.path)}" data-name="${esc(e.name)}">Del</button>` : ""}
            </div>
          </td>
        </tr>`
      )
      .join("");

    // Wire internal drag-to-move & folder drop targets on each row
    tbody.querySelectorAll("tr[data-row-path]").forEach((row) => {
      const rowPath = row.dataset.rowPath;
      const isDir = row.dataset.isDir === "true";

      row.addEventListener("dragstart", (e) => {
        state.files.draggingPath = rowPath;
        row.classList.add("dragging-row");
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData("text/plain", rowPath);
      });
      row.addEventListener("dragend", () => {
        state.files.draggingPath = null;
        row.classList.remove("dragging-row");
        document.querySelectorAll(".drop-target-hover").forEach((el) => el.classList.remove("drop-target-hover"));
      });

      if (isDir) {
        attachFolderDropTarget(row, rowPath);
      }
    });

    tbody.querySelectorAll(".f-open").forEach((el) => {
      el.addEventListener("click", () => {
        const p = el.dataset.path;
        if (el.dataset.dir === "true") {
          loadDirectory(p);
        } else if (el.dataset.kind === "image") {
          openImagePreview(p);
        } else {
          openFileEditor(p);
        }
      });
    });

    tbody.querySelectorAll(".f-rename").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const next = prompt(`Rename "${btn.dataset.name}" to:`, btn.dataset.name);
        if (!next || next.trim() === btn.dataset.name) return;
        try {
          await api("api/files/rename", { method: "POST", body: { path: btn.dataset.path, new_name: next.trim() } });
          toast("Renamed successfully.");
          loadDirectory(state.files.path);
        } catch (err) {
          toast(`Rename failed: ${err.message}`, "err");
        }
      });
    });

    tbody.querySelectorAll(".f-del").forEach((btn) => {
      btn.addEventListener("click", () => {
        confirmDialog({
          title: `Delete "${btn.dataset.name}"?`,
          message: `Permanently delete ${btn.dataset.path}? This cannot be undone.`,
          okText: "Delete",
          okClass: "btn-danger",
          onConfirm: async () => {
            try {
              await api(`api/files/delete?path=${encodeURIComponent(btn.dataset.path)}`, { method: "DELETE" });
              toast(`Deleted ${btn.dataset.name}.`);
              loadDirectory(state.files.path);
            } catch (err) {
              toast(`Delete failed: ${err.message}`, "err");
            }
          },
        });
      });
    });
  }

  async function openFileEditor(filePath) {
    try {
      const data = await api(`api/files/read?path=${encodeURIComponent(filePath)}`);
      state.editor = { path: data.path, writable: data.writable };
      $("editor-modal-title").textContent = data.name;
      $("editor-modal-path").textContent = data.path;
      $("editor-download-link").href = `api/files/download?path=${encodeURIComponent(data.path)}`;
      $("editor-textarea").value = data.content;
      $("editor-textarea").readOnly = !data.writable;
      $("editor-textarea").classList.remove("hidden");
      $("editor-image-wrap").classList.add("hidden");
      $("editor-ro-badge").classList.toggle("hidden", data.writable);
      $("editor-save-btn").classList.toggle("hidden", !data.writable);
      openModal("editor-modal");
    } catch (err) {
      toast(err.message, "warn");
    }
  }

  function openImagePreview(filePath) {
    state.editor = { path: filePath, writable: false };
    $("editor-modal-title").textContent = filePath.split("/").pop();
    $("editor-modal-path").textContent = filePath;
    $("editor-download-link").href = `api/files/download?path=${encodeURIComponent(filePath)}`;
    $("editor-image").src = `api/files/download?path=${encodeURIComponent(filePath)}&inline=true`;
    $("editor-textarea").classList.add("hidden");
    $("editor-image-wrap").classList.remove("hidden");
    $("editor-ro-badge").classList.add("hidden");
    $("editor-save-btn").classList.add("hidden");
    openModal("editor-modal");
  }

  async function saveEditorFile() {
    if (!state.editor.path || !state.editor.writable) return;
    const btn = $("editor-save-btn");
    btn.disabled = true;
    try {
      await api("api/files/write", {
        method: "POST",
        body: { path: state.editor.path, content: $("editor-textarea").value },
      });
      toast("File saved.");
      loadDirectory(state.files.path);
    } catch (err) {
      toast(`Save failed: ${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  }

  function showDropOverlay(targetPath) {
    $("files-drop-target-label").textContent = targetPath || state.files.path;
    $("files-drop-overlay").classList.remove("hidden");
    $("files-dropzone").classList.add("drag-over");
  }

  function hideDropOverlay() {
    state.files.dragDepth = 0;
    $("files-drop-overlay").classList.add("hidden");
    $("files-dropzone").classList.remove("drag-over");
  }

  async function collectDroppedEntries(dataTransfer) {
    const collected = [];

    async function walkEntry(entry, prefix = "") {
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        collected.push({ file, relativePath: prefix ? `${prefix}/${file.name}` : file.name });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const readAll = async () => {
          const all = [];
          while (true) {
            const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
            if (!batch || batch.length === 0) break;
            all.push(...batch);
          }
          return all;
        };
        const children = await readAll();
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        for (const child of children) {
          await walkEntry(child, nextPrefix);
        }
      }
    }

    if (dataTransfer.items && dataTransfer.items.length > 0 && typeof dataTransfer.items[0].webkitGetAsEntry === "function") {
      const entries = [];
      for (const item of dataTransfer.items) {
        if (item.kind === "file") {
          const entry = item.webkitGetAsEntry();
          if (entry) entries.push(entry);
        }
      }
      for (const entry of entries) {
        await walkEntry(entry, "");
      }
      return collected;
    }

    if (dataTransfer.files && dataTransfer.files.length > 0) {
      for (const file of dataTransfer.files) {
        collected.push({ file, relativePath: file.name });
      }
    }
    return collected;
  }

  async function handleExternalDrop(dataTransfer, destDir) {
    const items = await collectDroppedEntries(dataTransfer);
    if (items.length === 0) return;
    await uploadItems(items, destDir || state.files.path);
  }

  async function uploadFiles(fileList) {
    if (!fileList || fileList.length === 0) return;
    const items = Array.from(fileList).map((f) => ({ file: f, relativePath: f.name }));
    await uploadItems(items, state.files.path);
  }

  async function uploadItems(items, destDir) {
    if (!items || items.length === 0) return;
    const progWrap = $("files-upload-progress");
    const progBar = $("files-upload-bar");
    const progLabel = $("files-upload-label");
    const progPct = $("files-upload-pct");
    progWrap.classList.remove("hidden");

    let uploaded = 0;
    for (let i = 0; i < items.length; i++) {
      const { file, relativePath } = items[i];
      const pct = Math.round(((i) / items.length) * 100);
      progLabel.textContent = `Uploading (${i + 1}/${items.length}): ${relativePath}`;
      progPct.textContent = `${pct}%`;
      progBar.style.width = `${pct}%`;

      const fd = new FormData();
      fd.append("directory", destDir);
      fd.append("relative_path", relativePath);
      fd.append("file", file);
      try {
        await api("api/files/upload", { method: "POST", body: fd });
        uploaded++;
      } catch (err) {
        toast(`Upload failed (${relativePath}): ${err.message}`, "err");
      }
    }

    progBar.style.width = "100%";
    progPct.textContent = "100%";
    setTimeout(() => progWrap.classList.add("hidden"), 700);

    if (uploaded > 0) {
      toast(`Uploaded ${uploaded} file${uploaded === 1 ? "" : "s"} to ${destDir}.`);
      loadDirectory(state.files.path);
    }
  }

  // ---------- Interactive PTY Terminal ----------
  function setTermStatus(connected, text) {
    const dot = $("term-status-dot");
    dot.className = `status-dot ${connected ? "ok" : "bad"}`;
    $("term-status-text").textContent = text;
  }

  function buildTerminalWsUrl(cwd) {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const basePath = window.location.pathname.endsWith("/")
      ? window.location.pathname
      : window.location.pathname + "/";
    return `${proto}//${window.location.host}${basePath}ws/terminal?cwd=${encodeURIComponent(cwd)}`;
  }

  function ensureTerminalReady(forceCwd = null) {
    if (forceCwd) {
      state.terminal.cwd = forceCwd;
    }
    const container = $("terminal-viewport");
    if (!state.terminal.term) {
      const term = new window.Terminal({
        cursorBlink: true,
        fontSize: state.terminal.fontSize,
        fontFamily: 'ui-monospace, "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace',
        scrollback: 5000,
        theme: {
          background: "#060910",
          foreground: "#e2e8f0",
          cursor: "#10b981",
          selectionBackground: "rgba(16, 185, 129, 0.3)",
          black: "#1e293b",
          red: "#ef4444",
          green: "#10b981",
          yellow: "#f59e0b",
          blue: "#38bdf8",
          magenta: "#a78bfa",
          cyan: "#22d3ee",
          white: "#f1f5f9",
        },
      });
      const fitAddon = new window.FitAddon.FitAddon();
      term.loadAddon(fitAddon);
      term.open(container);

      term.onData((data) => {
        if (state.terminal.ws && state.terminal.ws.readyState === WebSocket.OPEN) {
          state.terminal.ws.send(JSON.stringify({ type: "input", data }));
        }
      });

      const ro = new ResizeObserver(() => fitAndSendResize());
      ro.observe(container);

      state.terminal.term = term;
      state.terminal.fitAddon = fitAddon;
      state.terminal.resizeObserver = ro;
    }

    setTimeout(() => {
      fitAndSendResize();
      if (forceCwd || !state.terminal.ws || state.terminal.ws.readyState !== WebSocket.OPEN) {
        connectTerminal(state.terminal.cwd);
      } else {
        state.terminal.term.focus();
      }
    }, 60);
  }

  function fitAndSendResize() {
    if (!state.terminal.fitAddon || !state.terminal.term) return;
    try {
      state.terminal.fitAddon.fit();
      if (state.terminal.ws && state.terminal.ws.readyState === WebSocket.OPEN) {
        state.terminal.ws.send(
          JSON.stringify({
            type: "resize",
            cols: state.terminal.term.cols,
            rows: state.terminal.term.rows,
          })
        );
      }
    } catch (_) {}
  }

  function disconnectTerminal() {
    if (state.terminal.ws) {
      try {
        state.terminal.ws.close();
      } catch (_) {}
      state.terminal.ws = null;
    }
    if ($("term-status-dot")) {
      setTermStatus(false, "Disconnected");
    }
  }

  function connectTerminal(cwd = "/home/pi") {
    disconnectTerminal();
    state.terminal.cwd = cwd;
    $("term-cwd-label").textContent = cwd;
    setTermStatus(false, "Connecting...");

    const ws = new WebSocket(buildTerminalWsUrl(cwd));
    state.terminal.ws = ws;

    ws.onopen = () => {
      setTermStatus(true, "Connected (bash)");
      fitAndSendResize();
      state.terminal.term.focus();
    };
    ws.onmessage = (ev) => {
      if (state.terminal.term) {
        state.terminal.term.write(ev.data);
      }
    };
    ws.onclose = (ev) => {
      if (state.terminal.ws === ws) {
        state.terminal.ws = null;
      }
      setTermStatus(false, ev.code === 4401 ? "Session expired" : "Disconnected");
      if (state.terminal.term) {
        state.terminal.term.write("\r\n\x1b[90m[Shell disconnected — click 'New Shell / Reconnect' to start a new session]\x1b[0m\r\n");
      }
    };
    ws.onerror = () => {
      setTermStatus(false, "Connection error");
    };
  }

  function adjustTerminalFont(delta) {
    if (!state.terminal.term) return;
    const next = Math.max(10, Math.min(22, state.terminal.fontSize + delta));
    state.terminal.fontSize = next;
    state.terminal.term.options.fontSize = next;
    fitAndSendResize();
  }

  // ---------- Pi Settings ----------
  async function loadSettings() {
    try {
      const [data, tfa, sess] = await Promise.all([
        api("api/system/settings"),
        api("api/auth/2fa/status"),
        api("api/auth/sessions"),
      ]);
      state.settings = data;
      renderSettings(data);
      render2FAStatus(tfa);
      renderActiveSessions(sess?.sessions || []);
    } catch (err) {
      toast(`Settings error: ${err.message}`, "err");
    }
  }

  function renderActiveSessions(sessions) {
    $("sessions-count").textContent = String(sessions.length);
    const list = $("active-sessions-list");
    if (!sessions.length) {
      list.textContent = "No active sessions.";
      return;
    }
    list.innerHTML = sessions
      .map((s) => {
        const ua = (s.ua || "Unknown browser").includes("iPhone")
          ? "iPhone Safari"
          : (s.ua || "").includes("Chrome")
          ? "Chrome"
          : (s.ua || "").includes("Safari")
          ? "Safari"
          : (s.ua || "").includes("Firefox")
          ? "Firefox"
          : "Browser";
        return `<div style="display:flex;justify-content:space-between;gap:8px;padding:3px 0;border-bottom:1px solid var(--border)">
          <span><strong>${esc(s.ip || "unknown")}</strong> • ${esc(ua)}</span>
          <span class="mono-cell">${esc(fmtRelativeTime(s.created_at))}</span>
        </div>`;
      })
      .join("");
  }

  function render2FAStatus(tfa) {
    const badge = $("totp-status-badge");
    const desc = $("totp-status-desc");
    if (tfa && tfa.enabled) {
      badge.className = "badge badge-ok";
      badge.textContent = "Enabled";
      desc.textContent = `Authenticator app required on sign-in • ${tfa.recovery_codes_remaining} recovery code${tfa.recovery_codes_remaining === 1 ? "" : "s"} remaining.`;
      $("btn-totp-enable").classList.add("hidden");
      $("btn-totp-regen").classList.remove("hidden");
      $("btn-totp-disable").classList.remove("hidden");
    } else {
      badge.className = "badge badge-warn";
      badge.textContent = "Off";
      desc.textContent = "Recommended when exposed via Tailscale Funnel — works with Apple Passwords, Google Authenticator, 1Password, or Authy.";
      $("btn-totp-enable").classList.remove("hidden");
      $("btn-totp-regen").classList.add("hidden");
      $("btn-totp-disable").classList.add("hidden");
    }
  }

  function openTotpModal(mode) {
    state.totp.mode = mode;
    $("totp-pane-password").classList.remove("hidden");
    $("totp-pane-qr").classList.add("hidden");
    $("totp-pane-recovery").classList.add("hidden");
    $("totp-pwd-error").classList.add("hidden");
    $("totp-verify-error").classList.add("hidden");
    $("totp-cur-password").value = "";
    $("totp-extra-code").value = "";
    $("totp-verify-code").value = "";

    const nextBtn = $("totp-pwd-next-btn");
    if (mode === "enable") {
      $("totp-modal-title").textContent = "Set Up Authenticator 2FA";
      $("totp-pwd-desc").textContent = "Enter your current console password to generate your private authenticator QR code.";
      $("totp-extra-code-wrap").classList.add("hidden");
      nextBtn.textContent = "Continue";
      nextBtn.className = "btn btn-primary";
    } else if (mode === "regen") {
      $("totp-modal-title").textContent = "Regenerate Recovery Codes";
      $("totp-pwd-desc").textContent = "This replaces all unused recovery codes with 8 new ones. Confirm your password and current authenticator code.";
      $("totp-extra-code-wrap").classList.remove("hidden");
      nextBtn.textContent = "Generate New Codes";
      nextBtn.className = "btn btn-amber";
    } else {
      $("totp-modal-title").textContent = "Disable Two-Factor Authentication";
      $("totp-pwd-desc").textContent = "Confirm your password and a valid authenticator (or recovery) code to turn off 2FA.";
      $("totp-extra-code-wrap").classList.remove("hidden");
      nextBtn.textContent = "Disable 2FA";
      nextBtn.className = "btn btn-danger";
    }
    openModal("totp-modal");
    setTimeout(() => $("totp-cur-password").focus(), 60);
  }

  function showRecoveryCodesPane(codes) {
    state.totp.recoveryCodes = codes || [];
    $("totp-modal-title").textContent = "Save Your Recovery Codes";
    $("totp-pane-password").classList.add("hidden");
    $("totp-pane-qr").classList.add("hidden");
    $("totp-pane-recovery").classList.remove("hidden");
    $("totp-recovery-grid").innerHTML = state.totp.recoveryCodes
      .map((c) => `<div class="recovery-code">${esc(c)}</div>`)
      .join("");
  }

  async function handleTotpPasswordStep() {
    const errBox = $("totp-pwd-error");
    errBox.classList.add("hidden");
    const current_password = $("totp-cur-password").value;
    if (!current_password) {
      errBox.textContent = "Please enter your current password.";
      errBox.classList.remove("hidden");
      return;
    }

    const btn = $("totp-pwd-next-btn");
    btn.disabled = true;
    try {
      if (state.totp.mode === "enable") {
        const res = await api("api/auth/2fa/setup", {
          method: "POST",
          body: { current_password },
        });
        state.totp.secret = res.secret;
        $("totp-qr-img").src = res.qr_svg;
        $("totp-secret-text").textContent = res.secret;
        $("totp-pane-password").classList.add("hidden");
        $("totp-pane-qr").classList.remove("hidden");
        setTimeout(() => $("totp-verify-code").focus(), 60);
      } else {
        const code = $("totp-extra-code").value.trim();
        if (!code) throw new Error("Please enter your authenticator or recovery code.");
        if (state.totp.mode === "regen") {
          const res = await api("api/auth/2fa/recovery-codes", {
            method: "POST",
            body: { current_password, code },
          });
          showRecoveryCodesPane(res.recovery_codes);
          loadSettings();
          toast("Generated 8 new recovery codes.");
        } else {
          await api("api/auth/2fa/disable", {
            method: "POST",
            body: { current_password, code },
          });
          closeModal("totp-modal");
          loadSettings();
          toast("Two-factor authentication disabled.", "warn");
        }
      }
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleTotpConfirmSetup() {
    const errBox = $("totp-verify-error");
    errBox.classList.add("hidden");
    const code = $("totp-verify-code").value.trim();
    if (!code) {
      errBox.textContent = "Enter the 6-digit code shown in your authenticator app.";
      errBox.classList.remove("hidden");
      return;
    }
    const btn = $("totp-verify-btn");
    btn.disabled = true;
    try {
      const res = await api("api/auth/2fa/confirm", {
        method: "POST",
        body: { code },
      });
      showRecoveryCodesPane(res.recovery_codes);
      loadSettings();
      toast("Two-factor authentication enabled!");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
    }
  }

  function renderSettings(s) {
    $("set-hostname").value = s.hostname || "";

    // Timezone select (common group + all group)
    const tzSel = $("set-timezone");
    const common = s.common_timezones || [];
    const all = s.all_timezones || common;
    tzSel.innerHTML = `
      <optgroup label="Common Timezones">
        ${common.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("")}
      </optgroup>
      <optgroup label="All Timezones">
        ${all.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("")}
      </optgroup>
    `;
    tzSel.value = s.timezone || "UTC";

    // CPU Governor select
    const govSel = $("set-governor");
    govSel.innerHTML = (s.available_governors || [])
      .map((g) => `<option value="${esc(g)}">${esc(g)}</option>`)
      .join("");
    govSel.value = s.governor || "";

    // Radios
    const rList = $("radios-list");
    if (!s.radios || s.radios.length === 0) {
      rList.innerHTML = `<div class="muted small">No rfkill wireless devices detected.</div>`;
    } else {
      rList.innerHTML = s.radios
        .map((r) => {
          const isWifi = r.type.toLowerCase().includes("wlan") || r.name.toLowerCase().includes("wifi");
          const kind = isWifi ? "wifi" : "bluetooth";
          const blocked = r.soft_blocked || r.hard_blocked;
          return `
            <div class="radio-item">
              <div>
                <strong>${esc(r.type)}</strong>
                <div class="muted small">${esc(r.name)} • ${blocked ? "Blocked (Off)" : "Active (On)"}</div>
              </div>
              <button class="btn ${blocked ? "btn-primary" : "btn-secondary"} btn-xs radio-toggle-btn" data-radio="${kind}" data-block="${!blocked}">
                ${blocked ? "Enable" : "Disable"}
              </button>
            </div>`;
        })
        .join("");
      rList.querySelectorAll(".radio-toggle-btn").forEach((b) => {
        b.addEventListener("click", async () => {
          try {
            await api("api/system/radio", {
              method: "POST",
              body: { radio: b.dataset.radio, blocked: b.dataset.block === "true" },
            });
            toast(`Updated ${b.dataset.radio} radio.`);
            loadSettings();
          } catch (err) {
            toast(err.message, "err");
          }
        });
      });
    }

    // Managed Services
    const svcList = $("services-settings-list");
    svcList.innerHTML = (s.services || [])
      .map(
        (svc) => `
        <div class="svc-row">
          <div>
            <div class="svc-title">
              <span class="status-dot ${svc.active ? "ok" : "bad"}"></span>
              <span>${esc(svc.label)}</span>
              <span class="badge ${svc.enabled ? "badge-blue" : "badge-muted"}">${svc.enabled ? "auto-start" : "manual"}</span>
            </div>
            <div class="svc-desc">${esc(svc.description)}</div>
          </div>
          <div class="svc-controls">
            <button class="btn btn-secondary btn-xs svc-act" data-unit="${esc(svc.unit)}" data-act="restart">Restart</button>
            ${
              svc.active
                ? `<button class="btn btn-ghost btn-xs svc-act" data-unit="${esc(svc.unit)}" data-act="stop" data-crit="${svc.critical}">Stop</button>`
                : `<button class="btn btn-primary btn-xs svc-act" data-unit="${esc(svc.unit)}" data-act="start">Start</button>`
            }
            <button class="btn btn-ghost btn-xs svc-act" data-unit="${esc(svc.unit)}" data-act="${svc.enabled ? "disable" : "enable"}" data-crit="${svc.critical}">
              ${svc.enabled ? "Disable Boot" : "Enable Boot"}
            </button>
          </div>
        </div>`
      )
      .join("");

    svcList.querySelectorAll(".svc-act").forEach((b) => {
      b.addEventListener("click", () => {
        const unit = b.dataset.unit;
        const act = b.dataset.act;
        const crit = b.dataset.crit === "true";
        const exec = async () => {
          try {
            await api("api/system/service", { method: "POST", body: { unit, action: act } });
            toast(`${unit}: ${act} succeeded.`);
            loadSettings();
          } catch (err) {
            toast(err.message, "err");
          }
        };
        if (crit && (act === "stop" || act === "disable")) {
          confirmDialog({
            title: `${act.toUpperCase()} critical service?`,
            message: `${unit} is a core Raspberry Pi service. Are you sure you want to ${act} it?`,
            okText: `Yes, ${act}`,
            okClass: "btn-danger",
            onConfirm: exec,
          });
        } else {
          exec();
        }
      });
    });

    // Maintenance info
    const apt = s.apt || {};
    $("apt-status-text").textContent = apt.upgrade_running
      ? "Package upgrade is currently running in the background..."
      : apt.upgradable_count > 0
      ? `${apt.upgradable_count} package${apt.upgradable_count === 1 ? "" : "s"} upgradable (${(apt.sample || []).slice(0, 4).join(", ")}...)`
      : "System packages are up to date.";

    const upgBtn = $("btn-apt-upgrade");
    if (apt.upgrade_running) {
      upgBtn.textContent = "View Progress";
      upgBtn.disabled = false;
    } else {
      upgBtn.textContent = "Upgrade All";
      upgBtn.disabled = apt.upgradable_count === 0;
    }

    const ddf = s.docker_disk || {};
    $("docker-disk-text").textContent =
      ddf.images_count != null
        ? `${ddf.images_count} images (${ddf.images_gb} GB) • ${ddf.volumes_count} volumes (${ddf.volumes_gb} GB)`
        : "Docker storage info unavailable";
  }

  async function openAptPackagesModal() {
    $("apt-modal-title").textContent = "Debian / Raspberry Pi OS Updates";
    $("apt-modal-sub").textContent = "Loading upgradable packages...";
    $("apt-pkg-list-wrap").classList.remove("hidden");
    $("apt-upgrade-log").classList.add("hidden");
    $("apt-run-badge").classList.add("hidden");
    $("apt-modal-upgrade-btn").classList.remove("hidden");
    $("apt-pkg-list-wrap").innerHTML = `<div class="muted" style="padding:20px;text-align:center">Loading package list...</div>`;
    openModal("apt-modal");

    try {
      const status = await api("api/system/apt-upgrade/status");
      if (status.running) {
        showAptLiveLog();
        return;
      }
      const data = await api("api/system/apt-packages");
      $("apt-modal-sub").textContent =
        data.count > 0
          ? `${data.count} package${data.count === 1 ? "" : "s"} ready to upgrade`
          : "All system packages are up to date";
      $("apt-modal-upgrade-btn").disabled = data.count === 0;

      if (data.count === 0) {
        $("apt-pkg-list-wrap").innerHTML = `<div class="muted" style="padding:32px;text-align:center">No pending apt package updates.</div>`;
        return;
      }
      $("apt-pkg-list-wrap").innerHTML = data.packages
        .map(
          (p) => `
          <div class="apt-pkg-row">
            <span class="apt-pkg-name">${esc(p.name)}</span>
            <span class="apt-pkg-ver">${esc(p.current_version)} → <strong style="color:var(--accent)">${esc(p.new_version)}</strong></span>
          </div>`
        )
        .join("");
    } catch (err) {
      $("apt-pkg-list-wrap").innerHTML = `<div class="form-error">${esc(err.message)}</div>`;
    }
  }

  function confirmAndStartAptUpgrade() {
    const count = state.settings?.apt?.upgradable_count || 0;
    confirmDialog({
      title: "Upgrade OS Packages?",
      message: `This will run "apt-get update && apt-get upgrade -y" (${count} upgradable package${count === 1 ? "" : "s"}). Existing config files are safely preserved, and you can watch live progress in the console.`,
      okText: "Start Upgrade",
      okClass: "btn-primary",
      onConfirm: async () => {
        try {
          await api("api/system/apt-upgrade", { method: "POST" });
          toast("APT package upgrade started!");
          openModal("apt-modal");
          showAptLiveLog();
        } catch (err) {
          toast(`Upgrade failed to start: ${err.message}`, "err");
        }
      },
    });
  }

  function showAptLiveLog() {
    $("apt-pkg-list-wrap").classList.add("hidden");
    $("apt-upgrade-log").classList.remove("hidden");
    $("apt-modal-upgrade-btn").classList.add("hidden");
    $("apt-run-badge").classList.remove("hidden");
    $("apt-modal-title").textContent = "Live APT System Upgrade";
    $("apt-modal-sub").textContent = "Running non-interactively in background (safe to close modal)";

    if (state.aptPollTimer) clearInterval(state.aptPollTimer);

    const pollOnce = async () => {
      try {
        const st = await api("api/system/apt-upgrade/status");
        const logEl = $("apt-upgrade-log");
        logEl.textContent = st.log || "Starting...";
        logEl.scrollTop = logEl.scrollHeight;

        const badge = $("apt-run-badge");
        if (st.running) {
          badge.className = "badge badge-warn";
          badge.textContent = "Running...";
        } else {
          if (state.aptPollTimer) {
            clearInterval(state.aptPollTimer);
            state.aptPollTimer = null;
          }
          if (st.exit_code === 0) {
            badge.className = "badge badge-ok";
            badge.textContent = "Completed";
            toast("System package upgrade completed!");
          } else {
            badge.className = "badge badge-danger";
            badge.textContent = `Exit ${st.exit_code}`;
          }
          loadSettings();
        }
      } catch (_) {}
    };

    pollOnce();
    state.aptPollTimer = setInterval(pollOnce, 1800);
  }

  // ---------- Host Power Controls ----------
  function setPowerStep(stepNum, allDone = false) {
    for (let i = 1; i <= 3; i++) {
      const el = $(`pstep-${i}`);
      if (!el) continue;
      if (allDone || i < stepNum) {
        el.className = "power-step done";
      } else if (i === stepNum) {
        el.className = "power-step active";
      } else {
        el.className = "power-step";
      }
    }
  }

  function triggerHostPower(action) {
    const isReboot = action === "reboot";
    confirmDialog({
      title: isReboot ? "Reboot Raspberry Pi?" : "Shutdown Raspberry Pi?",
      message: isReboot
        ? "All Docker containers (Home Assistant, Plex, Pi-hole, etc.) will briefly restart while the Raspberry Pi reboots."
        : "This will cleanly power off your Raspberry Pi. You will need to unplug/replug power or press the Pi 5 power button to turn it back on.",
      okText: isReboot ? "Reboot Now" : "Shutdown Now",
      okClass: isReboot ? "btn-amber" : "btn-danger",
      onConfirm: async () => {
        try {
          // Capture current kernel boot_id before initiating reboot so we detect the NEW boot reliably
          let prevBootId = "";
          try {
            const h = await fetch("api/health", { cache: "no-store" });
            if (h.ok) {
              const hj = await h.json();
              prevBootId = hj.boot_id || "";
            }
          } catch (_) {}

          await api(`api/system/power/${action}`, { method: "POST" });
          stopStreams();

          $("power-spinner").classList.remove("hidden");
          $("power-check").classList.add("hidden");
          $("power-return-btn").classList.add("hidden");
          $("power-steps").classList.toggle("hidden", !isReboot);
          $("power-overlay-title").textContent = isReboot ? "Rebooting Raspberry Pi..." : "Shutting Down Raspberry Pi...";
          $("power-overlay-msg").textContent = isReboot
            ? "Sending reboot signal and waiting for the Pi to restart."
            : "Power off command sent. Waiting for the Pi to halt...";
          setPowerStep(1);
          $("power-overlay").classList.remove("hidden");

          const startedAt = Date.now();
          const elapsedTimer = setInterval(() => {
            const sec = Math.floor((Date.now() - startedAt) / 1000);
            $("power-elapsed").textContent = `Elapsed: ${sec}s`;
          }, 1000);

          let sawOffline = false;
          const poll = setInterval(async () => {
            const sec = Math.floor((Date.now() - startedAt) / 1000);
            try {
              const ctrl = new AbortController();
              const t = setTimeout(() => ctrl.abort(), 2200);
              const r = await fetch(`api/health?t=${Date.now()}`, { cache: "no-store", signal: ctrl.signal });
              clearTimeout(t);

              if (r.ok) {
                const hj = await r.json();
                const newBoot = prevBootId && hj.boot_id && hj.boot_id !== prevBootId;
                if (isReboot && (sawOffline || newBoot)) {
                  clearInterval(poll);
                  clearInterval(elapsedTimer);
                  setPowerStep(3, true);
                  $("power-spinner").classList.add("hidden");
                  $("power-check").classList.remove("hidden");
                  $("power-overlay-title").textContent = "Raspberry Pi is Back Online!";
                  $("power-overlay-msg").textContent = `Reboot completed cleanly in ${sec}s. Reconnecting console...`;
                  $("power-elapsed").textContent = `Back online in ${sec}s`;
                  $("power-return-btn").classList.remove("hidden");
                  $("power-return-btn").onclick = () => {
                    $("power-overlay").classList.add("hidden");
                    enterApp();
                    toast(`Raspberry Pi is back online (reboot took ${sec}s)!`);
                  };
                  setTimeout(() => {
                    if (!$("power-overlay").classList.contains("hidden")) {
                      $("power-overlay").classList.add("hidden");
                      enterApp();
                      toast(`Raspberry Pi is back online (reboot took ${sec}s)!`);
                    }
                  }, 2500);
                }
              }
            } catch (_) {
              if (!sawOffline) {
                sawOffline = true;
                if (isReboot) {
                  setPowerStep(2);
                  $("power-overlay-msg").textContent = "Pi is offline and restarting. Waiting for services to come back up...";
                  setTimeout(() => {
                    if ($("power-check").classList.contains("hidden")) setPowerStep(3);
                  }, 4000);
                } else {
                  clearInterval(poll);
                  clearInterval(elapsedTimer);
                  $("power-spinner").classList.add("hidden");
                  $("power-check").classList.remove("hidden");
                  $("power-overlay-title").textContent = "Raspberry Pi Powered Off";
                  $("power-overlay-msg").textContent = "The Pi has cleanly shut down. It is safe to disconnect power once the green LED stops flashing.";
                  $("power-elapsed").textContent = `Shut down in ${sec}s`;
                }
              }
            }
          }, 2500);
        } catch (err) {
          toast(`Power command failed: ${err.message}`, "err");
        }
      },
    });
  }

  // ---------- Event Wiring ----------
  function wireEvents() {
    $("auth-form").addEventListener("submit", handleAuthSubmit);
    $("auth-2fa-back").addEventListener("click", () => showAuthView(true));
    $("logout-btn").addEventListener("click", handleLogout);
    $("theme-toggle").addEventListener("click", toggleTheme);

    $("mobile-menu-btn").addEventListener("click", () => $("sidebar").classList.toggle("open"));

    document.querySelectorAll(".nav-item").forEach((b) => {
      b.addEventListener("click", () => switchTab(b.dataset.tab));
    });
    $("goto-docker-btn").addEventListener("click", () => switchTab("docker"));
    $("goto-settings-btn").addEventListener("click", () => switchTab("settings"));

    // Power buttons
    $("btn-reboot-pi").addEventListener("click", () => triggerHostPower("reboot"));
    $("btn-shutdown-pi").addEventListener("click", () => triggerHostPower("shutdown"));

    // Docker tab
    $("docker-search").addEventListener("input", renderDockerViews);
    $("btn-check-updates").addEventListener("click", checkDockerUpdates);
    $("logs-refresh-btn").addEventListener("click", fetchContainerLogs);
    $("logs-tail-select").addEventListener("change", fetchContainerLogs);
    $("logs-filter-input").addEventListener("input", renderFilteredLogs);

    // File browser
    $("files-up-btn").addEventListener("click", () => {
      if (state.files.parent) loadDirectory(state.files.parent);
    });
    $("files-refresh-btn").addEventListener("click", () => loadDirectory(state.files.path));
    $("files-jump-form").addEventListener("submit", (e) => {
      e.preventDefault();
      loadDirectory($("files-path-input").value.trim() || "/");
    });
    $("files-filter").addEventListener("input", (e) => {
      state.files.filter = e.target.value;
      renderFilesTable();
    });
    $("files-hidden-toggle").addEventListener("change", (e) => {
      state.files.showHidden = e.target.checked;
      loadDirectory(state.files.path);
    });
    $("files-new-folder-btn").addEventListener("click", async () => {
      const name = prompt("New folder name:");
      if (!name || !name.trim()) return;
      try {
        await api("api/files/mkdir", { method: "POST", body: { parent: state.files.path, name: name.trim() } });
        toast("Folder created.");
        loadDirectory(state.files.path);
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("files-new-file-btn").addEventListener("click", async () => {
      const name = prompt("New file name:");
      if (!name || !name.trim()) return;
      try {
        const res = await api("api/files/touch", { method: "POST", body: { parent: state.files.path, name: name.trim() } });
        toast("File created.");
        await loadDirectory(state.files.path);
        openFileEditor(res.path);
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("files-open-term-btn").addEventListener("click", () => {
      const targetCwd = state.files.path || "/home/pi";
      switchTab("terminal");
      ensureTerminalReady(targetCwd);
    });
    $("files-upload-input").addEventListener("change", (e) => {
      uploadFiles(e.target.files);
      e.target.value = "";
    });

    // External drag-and-drop uploads (files & entire folders) onto File Browser
    const dz = $("files-dropzone");
    dz.addEventListener("dragenter", (e) => {
      if (state.files.draggingPath) return;
      e.preventDefault();
      state.files.dragDepth++;
      showDropOverlay(state.files.path);
    });
    dz.addEventListener("dragover", (e) => {
      if (state.files.draggingPath) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    });
    dz.addEventListener("dragleave", (e) => {
      if (state.files.draggingPath) return;
      e.preventDefault();
      state.files.dragDepth = Math.max(0, state.files.dragDepth - 1);
      if (state.files.dragDepth === 0) hideDropOverlay();
    });
    dz.addEventListener("drop", async (e) => {
      if (state.files.draggingPath) return;
      e.preventDefault();
      hideDropOverlay();
      if (e.dataTransfer) {
        await handleExternalDrop(e.dataTransfer, state.files.path);
      }
    });

    // Terminal controls
    $("term-font-dec").addEventListener("click", () => adjustTerminalFont(-1));
    $("term-font-inc").addEventListener("click", () => adjustTerminalFont(1));
    $("term-home-btn").addEventListener("click", () => {
      if (state.terminal.term) state.terminal.term.reset();
      connectTerminal("/home/pi");
    });
    $("term-clear-btn").addEventListener("click", () => {
      if (state.terminal.term) state.terminal.term.clear();
    });
    $("term-reconnect-btn").addEventListener("click", () => {
      if (state.terminal.term) state.terminal.term.reset();
      connectTerminal("/home/pi");
    });

    // Editor modal save + Ctrl+S
    $("editor-save-btn").addEventListener("click", saveEditorFile);
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && !$("editor-modal").classList.contains("hidden")) {
        e.preventDefault();
        saveEditorFile();
      }
      if (e.key === "Escape") {
        closeModal("logs-modal");
        closeModal("editor-modal");
        closeModal("confirm-modal");
        closeModal("apt-modal");
        closeModal("docker-update-modal");
        closeModal("totp-modal");
      }
    });

    // Settings actions
    $("btn-refresh-settings").addEventListener("click", loadSettings);
    $("btn-save-hostname").addEventListener("click", async () => {
      try {
        await api("api/system/hostname", { method: "POST", body: { hostname: $("set-hostname").value.trim() } });
        toast("Hostname updated!");
        loadSettings();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-save-timezone").addEventListener("click", async () => {
      try {
        await api("api/system/timezone", { method: "POST", body: { timezone: $("set-timezone").value } });
        toast("Timezone updated!");
        loadSettings();
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-save-governor").addEventListener("click", async () => {
      try {
        await api("api/system/governor", { method: "POST", body: { governor: $("set-governor").value } });
        toast(`CPU governor set to ${$("set-governor").value}.`);
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-apt-view").addEventListener("click", openAptPackagesModal);
    $("btn-apt-upgrade").addEventListener("click", () => {
      if (state.settings?.apt?.upgrade_running) {
        openModal("apt-modal");
        showAptLiveLog();
      } else {
        confirmAndStartAptUpgrade();
      }
    });
    $("apt-modal-upgrade-btn").addEventListener("click", confirmAndStartAptUpgrade);
    $("btn-apt-refresh").addEventListener("click", async () => {
      const btn = $("btn-apt-refresh");
      btn.disabled = true;
      btn.textContent = "Refreshing...";
      try {
        await api("api/system/apt-update", { method: "POST" });
        toast("Package index refreshed.");
        loadSettings();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Refresh apt";
      }
    });
    $("btn-docker-prune").addEventListener("click", () => {
      confirmDialog({
        title: "Prune unused Docker images?",
        message: "This removes unused Docker images that are not associated with any container, reclaiming disk space.",
        okText: "Prune Images",
        okClass: "btn-amber",
        onConfirm: async () => {
          try {
            const res = await api("api/docker/prune-images", { method: "POST" });
            toast(`Pruned ${res.deleted_count} images (reclaimed ${res.reclaimed_mb} MB).`);
            loadSettings();
          } catch (err) {
            toast(err.message, "err");
          }
        },
      });
    });
    // 2FA Controls
    $("btn-totp-enable").addEventListener("click", () => openTotpModal("enable"));
    $("btn-totp-regen").addEventListener("click", () => openTotpModal("regen"));
    $("btn-totp-disable").addEventListener("click", () => openTotpModal("disable"));
    $("totp-pwd-next-btn").addEventListener("click", handleTotpPasswordStep);
    $("totp-verify-btn").addEventListener("click", handleTotpConfirmSetup);
    $("totp-copy-secret").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.totp.secret);
        toast("Setup key copied to clipboard.");
      } catch (_) {
        toast("Select and copy the key manually.", "warn");
      }
    });
    $("totp-copy-codes").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.totp.recoveryCodes.join("\n"));
        toast("All 8 recovery codes copied to clipboard.");
      } catch (_) {
        toast("Select and copy the codes manually.", "warn");
      }
    });
    $("totp-cur-password").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && state.totp.mode === "enable") {
        e.preventDefault();
        handleTotpPasswordStep();
      }
    });
    $("totp-verify-code").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handleTotpConfirmSetup();
      }
    });

    $("btn-logout-all").addEventListener("click", () => {
      confirmDialog({
        title: "Sign out all devices?",
        message: "This immediately revokes every active session cookie across all browsers and phones.",
        okText: "Sign Out Everywhere",
        okClass: "btn-danger",
        onConfirm: async () => {
          try {
            await api("api/auth/logout-all", { method: "POST" });
            stopStreams();
            state.auth.authenticated = false;
            showAuthView(true);
            toast("All sessions revoked.");
          } catch (err) {
            toast(err.message, "err");
          }
        },
      });
    });
    $("change-password-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("api/auth/change-password", {
          method: "POST",
          body: {
            current_password: $("pwd-current").value,
            new_password: $("pwd-new").value,
          },
        });
        $("pwd-current").value = "";
        $("pwd-new").value = "";
        toast("Console password updated!");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Modal closing
    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.close));
    });
    document.querySelectorAll(".modal-backdrop").forEach((bd) => {
      bd.addEventListener("click", () => bd.parentElement.classList.add("hidden"));
    });
    $("confirm-ok-btn").addEventListener("click", async () => {
      closeModal("confirm-modal");
      if (state.confirmCallback) {
        const cb = state.confirmCallback;
        state.confirmCallback = null;
        await cb();
      }
    });
  }

  // ---------- Init ----------
  initTheme();
  wireEvents();
  checkAuthAndBoot();
})();
