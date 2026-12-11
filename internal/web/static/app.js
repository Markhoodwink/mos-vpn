(() => {
  const state = {
    connected: false,
    servers: [],
    selectedServerId: "",
    pings: {},
    sysProxyEnabled: false,
    logsOpen: false,
  };

  const els = {
    versionTag: document.getElementById("versionTag"),
    httpBadge: document.getElementById("httpBadge"),
    socksBadge: document.getElementById("socksBadge"),
    statusPill: document.getElementById("statusPill"),
    alertBox: document.getElementById("alertBox"),
    subInput: document.getElementById("subInput"),
    loadSubBtn: document.getElementById("loadSubBtn"),
    serverCount: document.getElementById("serverCount"),
    serverList: document.getElementById("serverList"),
    pingBtn: document.getElementById("pingBtn"),
    activeNodeLabel: document.getElementById("activeNodeLabel"),
    connectBtn: document.getElementById("connectBtn"),
    launchBrowserBtn: document.getElementById("launchBrowserBtn"),
    checkIpBtn: document.getElementById("checkIpBtn"),
    sysProxyToggle: document.getElementById("sysProxyToggle"),
    sysProxyLabel: document.getElementById("sysProxyLabel"),
    ipBox: document.getElementById("ipBox"),
    toggleLogsBtn: document.getElementById("toggleLogsBtn"),
    logsPanel: document.getElementById("logsPanel"),
    logsPre: document.getElementById("logsPre"),
    refreshLogsBtn: document.getElementById("refreshLogsBtn"),
    wipeExitBtn: document.getElementById("wipeExitBtn"),
    wipeModal: document.getElementById("wipeModal"),
    cancelWipeBtn: document.getElementById("cancelWipeBtn"),
    confirmWipeBtn: document.getElementById("confirmWipeBtn"),
  };

  function showAlert(msg, kind = "info") {
    if (!msg) {
      els.alertBox.classList.add("hidden");
      els.alertBox.textContent = "";
      return;
    }
    els.alertBox.textContent = msg;
    els.alertBox.className = `alert ${kind === "error" ? "alert-error" : "alert-info"}`;
  }

  async function api(path, options = {}) {
    const resp = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await resp.json().catch(() => ({ ok: false, error: "Некорректный ответ сервера" }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Ошибка HTTP ${resp.status}`);
    }
    return data;
  }

  function renderStatus() {
    if (state.connected) {
      els.statusPill.textContent = "Подключён";
      els.statusPill.className = "status-pill status-on";
      els.connectBtn.textContent = "Отключить";
      els.connectBtn.classList.add("connected");
    } else {
      els.statusPill.textContent = "Отключён";
      els.statusPill.className = "status-pill status-off";
      els.connectBtn.textContent = "Подключить";
      els.connectBtn.classList.remove("connected");
    }
    els.sysProxyToggle.checked = state.sysProxyEnabled;

    const sel = state.servers.find((s) => s.id === state.selectedServerId);
    els.activeNodeLabel.textContent = sel
      ? `Выбран: ${sel.name} (${sel.protocol.toUpperCase()})`
      : "Сервер не выбран";
  }

  function renderServers() {
    els.serverCount.textContent = String(state.servers.length);
    els.serverList.innerHTML = "";

    if (!state.servers.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "Список серверов пуст. Вставьте подписку или ключ выше.";
      els.serverList.appendChild(empty);
      renderStatus();
      return;
    }

    for (const srv of state.servers) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `server-item${srv.id === state.selectedServerId ? " selected" : ""}`;
      btn.addEventListener("click", () => {
        state.selectedServerId = srv.id;
        renderServers();
      });

      const main = document.createElement("div");
      main.className = "server-main";

      const name = document.createElement("div");
      name.className = "server-name";
      name.textContent = srv.name || `${srv.host}:${srv.port}`;

      const meta = document.createElement("div");
      meta.className = "server-meta";
      const netLabel = srv.network ? srv.network.toUpperCase() : "TCP";
      const secLabel = srv.security ? srv.security.toUpperCase() : "NONE";
      meta.textContent = `${srv.protocol.toUpperCase()} • ${srv.host}:${srv.port} • ${netLabel}/${secLabel}`;

      main.appendChild(name);
      main.appendChild(meta);

      const ping = document.createElement("span");
      const pingInfo = state.pings[srv.id];
      if (!pingInfo) {
        ping.className = "ping-badge";
        ping.textContent = "—";
      } else if (!pingInfo.reachable) {
        ping.className = "ping-badge ping-bad";
        ping.textContent = "Недоступен";
      } else if (pingInfo.latencyMs < 150) {
        ping.className = "ping-badge ping-fast";
        ping.textContent = `${pingInfo.latencyMs} мс`;
      } else {
        ping.className = "ping-badge ping-medium";
        ping.textContent = `${pingInfo.latencyMs} мс`;
      }

      btn.appendChild(main);
      btn.appendChild(ping);
      els.serverList.appendChild(btn);
    }

    renderStatus();
  }

  async function refreshStatus() {
    const data = await api("/api/status");
    state.connected = Boolean(data.connected);
    state.servers = Array.isArray(data.servers) ? data.servers : [];
    state.selectedServerId = data.selectedServerId || (state.servers[0]?.id || "");
    state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
    if (data.version) els.versionTag.textContent = `v${data.version}`;
    if (data.httpProxy) els.httpBadge.textContent = `HTTP ${data.httpProxy}`;
    if (data.socksProxy) els.socksBadge.textContent = `SOCKS5 ${data.socksProxy}`;
    if (data.sysProxyLabel) els.sysProxyLabel.textContent = data.sysProxyLabel;
    if (data.subscriptionUrl && !els.subInput.value) {
      els.subInput.value = data.subscriptionUrl;
    }
    renderServers();
  }

  async function refreshLogs() {
    const data = await api("/api/logs");
    const lines = (data.logs || []).map((l) => `[${l.time}] [${l.level.toUpperCase()}] ${l.message}`);
    els.logsPre.textContent = lines.join("\n") || "Журнал пуст.";
    els.logsPre.scrollTop = els.logsPre.scrollHeight;
  }

  els.loadSubBtn.addEventListener("click", async () => {
    const input = els.subInput.value.trim();
    els.loadSubBtn.disabled = true;
    showAlert("Загрузка и разбор серверов...", "info");
    try {
      const data = await api("/api/subscription", {
        method: "POST",
        body: JSON.stringify({ input }),
      });
      state.servers = data.servers || [];
      state.selectedServerId = data.selectedServerId || (state.servers[0]?.id || "");
      state.pings = {};
      renderServers();
      showAlert(`Загружено серверов: ${data.count}`, "info");
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.loadSubBtn.disabled = false;
    }
  });

  els.pingBtn.addEventListener("click", async () => {
    els.pingBtn.disabled = true;
    els.pingBtn.textContent = "Проверка...";
    try {
      const data = await api("/api/ping", { method: "POST", body: "{}" });
      const map = {};
      for (const r of data.results || []) {
        map[r.serverId] = r;
      }
      state.pings = map;
      renderServers();
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.pingBtn.disabled = false;
      els.pingBtn.textContent = "Проверить пинг";
    }
  });

  els.connectBtn.addEventListener("click", async () => {
    els.connectBtn.disabled = true;
    try {
      if (state.connected) {
        const data = await api("/api/disconnect", { method: "POST", body: "{}" });
        state.connected = false;
        state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
        els.ipBox.classList.add("hidden");
        showAlert("VPN отключён.", "info");
      } else {
        if (!state.selectedServerId) {
          throw new Error("Выберите сервер из списка.");
        }
        const data = await api("/api/connect", {
          method: "POST",
          body: JSON.stringify({ serverId: state.selectedServerId }),
        });
        state.connected = Boolean(data.status?.connected);
        state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
        if (data.warning) {
          showAlert(`Подключено, но системный прокси не включён: ${data.warning}`, "error");
        } else {
          showAlert("VPN успешно подключён.", "info");
        }
      }
      renderStatus();
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.connectBtn.disabled = false;
    }
  });

  els.sysProxyToggle.addEventListener("change", async () => {
    const wanted = els.sysProxyToggle.checked;
    try {
      const data = await api("/api/sysproxy", {
        method: "POST",
        body: JSON.stringify({ enabled: wanted }),
      });
      state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
      showAlert(wanted ? "Системный прокси включён." : "Системный прокси отключён.", "info");
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      els.sysProxyToggle.checked = !wanted;
      state.sysProxyEnabled = !wanted;
      showAlert(err.message, "error");
    }
  });

  els.launchBrowserBtn.addEventListener("click", async () => {
    els.launchBrowserBtn.disabled = true;
    try {
      const data = await api("/api/launch-browser", { method: "POST", body: "{}" });
      showAlert(data.message || "Браузер запущен через VPN.", "info");
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.launchBrowserBtn.disabled = false;
    }
  });

  els.checkIpBtn.addEventListener("click", async () => {
    els.checkIpBtn.disabled = true;
    els.checkIpBtn.textContent = "Проверяем IP...";
    try {
      const data = await api("/api/ip");
      const info = data.info;
      const loc = [info.country, info.city].filter(Boolean).join(", ");
      els.ipBox.textContent = `Внешний IP через VPN: ${info.ip}${loc ? ` • ${loc}` : ""}${info.isp ? ` • ${info.isp}` : ""}`;
      els.ipBox.classList.remove("hidden");
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.checkIpBtn.disabled = false;
      els.checkIpBtn.textContent = "Проверить IP";
    }
  });

  els.toggleLogsBtn.addEventListener("click", async () => {
    state.logsOpen = !state.logsOpen;
    els.logsPanel.classList.toggle("hidden", !state.logsOpen);
    els.toggleLogsBtn.setAttribute("aria-expanded", String(state.logsOpen));
    els.toggleLogsBtn.textContent = state.logsOpen ? "Логи (скрыть)" : "Логи (показать)";
    if (state.logsOpen) {
      await refreshLogs().catch(() => {});
    }
  });

  els.refreshLogsBtn.addEventListener("click", () => {
    refreshLogs().catch((err) => showAlert(err.message, "error"));
  });

  els.wipeExitBtn.addEventListener("click", () => {
    els.wipeModal.classList.remove("hidden");
  });

  els.cancelWipeBtn.addEventListener("click", () => {
    els.wipeModal.classList.add("hidden");
  });

  els.confirmWipeBtn.addEventListener("click", async () => {
    els.confirmWipeBtn.disabled = true;
    try {
      const data = await api("/api/wipe-exit", { method: "POST", body: "{}" });
      els.wipeModal.classList.add("hidden");
      showAlert(data.message || "Данные стёрты. Клиент остановлен.", "info");
      state.connected = false;
      state.servers = [];
      state.selectedServerId = "";
      state.sysProxyEnabled = false;
      els.subInput.value = "";
      renderServers();
    } catch (err) {
      showAlert(err.message, "error");
      els.confirmWipeBtn.disabled = false;
    }
  });

  refreshStatus().catch((err) => showAlert(err.message, "error"));
})();
