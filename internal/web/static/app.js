(() => {
  const state = {
    connected: false,
    servers: [],
    favorites: new Set(),
    selectedServerId: "",
    pings: {},
    sysProxyEnabled: false,
    directRu: true,
    debugLogs: false,
    searchQuery: "",
    filterMode: "all",
    logsOpen: false,
    hasSubscription: false,
    subEditMode: false,
    rawLogsText: "",
    upstreamProxy: "",
    detectedUpstreamProxy: "",
    diagSummary: "",
    vaultMode: "export",
    alertTimer: null,
  };

  const els = {
    versionTag: document.getElementById("versionTag"),
    httpBadge: document.getElementById("httpBadge"),
    socksBadge: document.getElementById("socksBadge"),
    statusPill: document.getElementById("statusPill"),
    statusText: document.getElementById("statusText"),
    alertBox: document.getElementById("alertBox"),
    alertText: document.getElementById("alertText"),
    alertCloseBtn: document.getElementById("alertCloseBtn"),
    subInputWrap: document.getElementById("subInputWrap"),
    subInput: document.getElementById("subInput"),
    refreshSubBtn: document.getElementById("refreshSubBtn"),
    refreshSubBtnText: document.getElementById("refreshSubBtnText"),
    replaceSubBtn: document.getElementById("replaceSubBtn"),
    cancelReplaceSubBtn: document.getElementById("cancelReplaceSubBtn"),
    loadSubBtn: document.getElementById("loadSubBtn"),
    exportVaultBtn: document.getElementById("exportVaultBtn"),
    importVaultBtn: document.getElementById("importVaultBtn"),
    serverCount: document.getElementById("serverCount"),
    serverSearch: document.getElementById("serverSearch"),
    filterChips: document.getElementById("filterChips"),
    favFilterChip: document.getElementById("favFilterChip"),
    serverList: document.getElementById("serverList"),
    smartConnectBtn: document.getElementById("smartConnectBtn"),
    smartConnectBtnText: document.getElementById("smartConnectBtnText"),
    pingBtn: document.getElementById("pingBtn"),
    pingBtnText: document.getElementById("pingBtnText"),
    activeNodeLabel: document.getElementById("activeNodeLabel"),
    activeNodeProto: document.getElementById("activeNodeProto"),
    connectBtn: document.getElementById("connectBtn"),
    launchBrowserBtn: document.getElementById("launchBrowserBtn"),
    checkIpBtn: document.getElementById("checkIpBtn"),
    checkIpBtnText: document.getElementById("checkIpBtnText"),
    sysProxyToggle: document.getElementById("sysProxyToggle"),
    sysProxyLabel: document.getElementById("sysProxyLabel"),
    directRuToggle: document.getElementById("directRuToggle"),
    ipBox: document.getElementById("ipBox"),
    ipBoxText: document.getElementById("ipBoxText"),
    toggleLogsBtn: document.getElementById("toggleLogsBtn"),
    toggleLogsBtnText: document.getElementById("toggleLogsBtnText"),
    logsPanel: document.getElementById("logsPanel"),
    logsPre: document.getElementById("logsPre"),
    debugLogsToggle: document.getElementById("debugLogsToggle"),
    copyLogsBtn: document.getElementById("copyLogsBtn"),
    refreshLogsBtn: document.getElementById("refreshLogsBtn"),
    upstreamProxyInput: document.getElementById("upstreamProxyInput"),
    detectedProxyBadge: document.getElementById("detectedProxyBadge"),
    saveUpstreamProxyBtn: document.getElementById("saveUpstreamProxyBtn"),
    runDiagBtn: document.getElementById("runDiagBtn"),
    copyDiagBtn: document.getElementById("copyDiagBtn"),
    diagResultPre: document.getElementById("diagResultPre"),
    vaultModal: document.getElementById("vaultModal"),
    vaultModalTitle: document.getElementById("vaultModalTitle"),
    vaultModalDesc: document.getElementById("vaultModalDesc"),
    vaultFileRow: document.getElementById("vaultFileRow"),
    vaultFileInput: document.getElementById("vaultFileInput"),
    vaultPinInput: document.getElementById("vaultPinInput"),
    cancelVaultBtn: document.getElementById("cancelVaultBtn"),
    confirmVaultBtn: document.getElementById("confirmVaultBtn"),
    wipeExitBtn: document.getElementById("wipeExitBtn"),
    wipeModal: document.getElementById("wipeModal"),
    cancelWipeBtn: document.getElementById("cancelWipeBtn"),
    confirmWipeBtn: document.getElementById("confirmWipeBtn"),
  };

  function showAlert(msg, kind = "info") {
    if (state.alertTimer) {
      clearTimeout(state.alertTimer);
      state.alertTimer = null;
    }
    if (!msg) {
      els.alertBox.classList.add("hidden");
      els.alertText.textContent = "";
      return;
    }
    els.alertText.textContent = msg;
    els.alertBox.className = `alert ${kind === "error" ? "alert-error" : "alert-info"}`;
    if (kind !== "error") {
      state.alertTimer = setTimeout(() => {
        els.alertBox.classList.add("hidden");
      }, 5000);
    }
  }

  function setIPStamp(mode, text) {
    els.ipBox.className = `ip-stamp ${mode}`;
    els.ipBoxText.textContent = text;
  }

  function applyServerPayload(data) {
    state.servers = Array.isArray(data.servers) ? data.servers : [];
    syncFavorites(data.favorites);
    state.selectedServerId = data.selectedServerId || (state.servers[0]?.id || "");
    state.pings = {};
    state.hasSubscription = Boolean(data.has_subscription);
    state.subEditMode = false;
    els.subInput.value = "";
    syncSubUI();
    renderServers();
  }

  function syncSubUI() {
    const locked = state.hasSubscription && !state.subEditMode;
    els.subInput.readOnly = locked;
    els.subInput.placeholder = locked
      ? "🔒 Ссылка скрыта и защищена (серверы загружены)"
      : "Вставьте ссылку подписки (https://...) или ключ (vless://...)";
    if (locked) els.subInput.value = "";
    els.subInput.classList.toggle("is-blurred", !locked && els.subInput.value.length > 0);
    if (els.subInputWrap) els.subInputWrap.classList.toggle("is-locked", locked);
    els.refreshSubBtn.classList.toggle("hidden", !locked);
    els.replaceSubBtn.classList.toggle("hidden", !locked);
    els.cancelReplaceSubBtn.classList.toggle("hidden", locked || !state.hasSubscription);
    els.loadSubBtn.classList.toggle("hidden", locked);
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
      els.statusText.textContent = "В СЕТИ";
      els.statusPill.className = "status-stamp status-on";
      els.connectBtn.textContent = "ОТКЛЮЧИТЬ";
      els.connectBtn.classList.add("connected");
    } else {
      els.statusText.textContent = "ОТКЛЮЧЁН";
      els.statusPill.className = "status-stamp status-off";
      els.connectBtn.textContent = "ПОДКЛЮЧИТЬ";
      els.connectBtn.classList.remove("connected");
      if (els.ipBox.classList.contains("ip-ok") || els.ipBox.classList.contains("ip-loading")) {
        setIPStamp("ip-idle", "Отключён — нажмите «Подключить»");
      }
    }
    els.sysProxyToggle.checked = state.sysProxyEnabled;
    els.directRuToggle.checked = state.directRu;
    els.debugLogsToggle.checked = state.debugLogs;

    const sel = state.servers.find((s) => s.id === state.selectedServerId);
    if (sel) {
      els.activeNodeLabel.textContent = sel.name || `${sel.host}:${sel.port}`;
      const net = (sel.network || "TCP").toUpperCase();
      const sec = (sel.security || "NONE").toUpperCase();
      els.activeNodeProto.textContent = `${sel.protocol.toUpperCase()} • ${net}/${sec}`;
    } else {
      els.activeNodeLabel.textContent = "Сервер не выбран";
      els.activeNodeProto.textContent = "—";
    }
  }

  function syncFavorites(favList) {
    state.favorites = new Set(Array.isArray(favList) ? favList : []);
    if (!els.favFilterChip) return;
    const n = state.favorites.size;
    els.favFilterChip.textContent = n > 0 ? `★ ${n}` : "★";
    els.favFilterChip.classList.toggle("has-favs", n > 0);
    els.favFilterChip.title = n > 0 ? `Только избранные (${n})` : "Только избранные";
  }

  async function toggleFavorite(serverId) {
    const want = !state.favorites.has(serverId);
    try {
      const data = await api("/api/favorites", {
        method: "POST",
        body: JSON.stringify({ server_id: serverId, favorite: want }),
      });
      syncFavorites(data.favorites);
      renderServers();
      if (state.logsOpen) await refreshLogs();
      cloudCtrl.scheduleAutoSync();
    } catch (err) {
      showAlert(err.message, "error");
    }
  }

  function getFilteredAndSortedServers() {
    const query = state.searchQuery.trim().toLowerCase();
    const hasPings = Object.keys(state.pings).length > 0;

    const filtered = state.servers.filter((srv) => {
      const sec = (srv.security || "").toLowerCase();
      if (state.filterMode === "favorites") {
        if (!state.favorites.has(srv.id)) return false;
      } else if (state.filterMode === "reachable") {
        if (!state.pings[srv.id]?.reachable) return false;
      } else if (state.filterMode === "reality") {
        if (sec !== "reality") return false;
      } else if (state.filterMode === "tls") {
        if (sec !== "tls") return false;
      }

      if (!query) return true;
      const hay = `${srv.name || ""} ${srv.host || ""} ${srv.protocol || ""} ${srv.network || ""} ${srv.security || ""}`.toLowerCase();
      return hay.includes(query);
    });

    return filtered
      .map((srv, idx) => ({ srv, idx }))
      .sort((a, b) => {
        const fa = state.favorites.has(a.srv.id) ? 0 : 1;
        const fb = state.favorites.has(b.srv.id) ? 0 : 1;
        if (fa !== fb) return fa - fb;
        if (hasPings) {
          const pa = state.pings[a.srv.id];
          const pb = state.pings[b.srv.id];
          const ra = pa ? (pa.reachable ? 0 : 2) : 1;
          const rb = pb ? (pb.reachable ? 0 : 2) : 1;
          if (ra !== rb) return ra - rb;
          if (ra === 0 && pa.latencyMs !== pb.latencyMs) {
            return pa.latencyMs - pb.latencyMs;
          }
        }
        return a.idx - b.idx;
      })
      .map((item) => item.srv);
  }

  function renderServers() {
    const prevScrollTop = els.serverList.scrollTop;
    const visible = getFilteredAndSortedServers();
    els.serverCount.textContent =
      visible.length === state.servers.length
        ? String(state.servers.length)
        : `${visible.length} / ${state.servers.length}`;
    els.serverList.innerHTML = "";

    if (!state.servers.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "Список серверов пуст. Вставьте подписку или ключ выше.";
      els.serverList.appendChild(empty);
      renderStatus();
      return;
    }

    if (!visible.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent =
        state.filterMode === "favorites" && state.favorites.size === 0
          ? "Избранных серверов пока нет. Нажмите ☆ рядом с рабочим узлом."
          : "По вашему запросу серверы не найдены. Измените поиск или фильтр.";
      els.serverList.appendChild(empty);
      renderStatus();
      return;
    }

    const frag = document.createDocumentFragment();
    for (const srv of visible) {
      const row = document.createElement("div");
      row.setAttribute("role", "button");
      row.tabIndex = 0;
      const isSelected = srv.id === state.selectedServerId;
      const isFav = state.favorites.has(srv.id);
      row.className = `server-item${isSelected ? " selected" : ""}${isFav ? " is-favorite" : ""}`;
      row.setAttribute("aria-pressed", String(isSelected));
      const selectRow = () => {
        state.selectedServerId = srv.id;
        renderServers();
      };
      row.addEventListener("click", selectRow);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectRow();
        }
      });

      const favBtn = document.createElement("button");
      favBtn.type = "button";
      favBtn.className = `fav-btn${isFav ? " is-fav" : ""}`;
      favBtn.textContent = isFav ? "★" : "☆";
      favBtn.title = isFav ? "Убрать из избранного" : "Закрепить в избранном ★";
      favBtn.setAttribute("aria-label", favBtn.title);
      favBtn.setAttribute("aria-pressed", String(isFav));
      favBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        toggleFavorite(srv.id);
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
      meta.textContent = `${srv.protocol.toUpperCase()} • ${netLabel}/${secLabel} • ${srv.host}:${srv.port}`;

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
      } else if (pingInfo.latencyMs < 80) {
        ping.className = "ping-badge ping-fast";
        ping.textContent = `${pingInfo.latencyMs} мс`;
      } else {
        ping.className = "ping-badge ping-medium";
        ping.textContent = `${pingInfo.latencyMs} мс`;
      }

      row.appendChild(favBtn);
      row.appendChild(main);
      row.appendChild(ping);
      frag.appendChild(row);
    }

    els.serverList.appendChild(frag);
    els.serverList.scrollTop = prevScrollTop;

    renderStatus();
  }

  function renderLogs(logs) {
    els.logsPre.innerHTML = "";
    if (!logs || !logs.length) {
      state.rawLogsText = "Журнал пуст.";
      els.logsPre.textContent = state.rawLogsText;
      return;
    }

    const rawLines = [];
    const frag = document.createDocumentFragment();
    for (const l of logs) {
      const lvl = (l.level || "info").toLowerCase();
      const lvlUpper = lvl.toUpperCase();
      rawLines.push(`[${l.time}] [${lvlUpper}] ${l.message}`);

      const row = document.createElement("span");
      row.className = "log-line";

      const timeSpan = document.createElement("span");
      timeSpan.className = "log-time";
      timeSpan.textContent = `[${l.time}] `;

      const lvlSpan = document.createElement("span");
      const lvlClass =
        lvl === "error"
          ? "log-lvl-error"
          : lvl === "warn" || lvl === "warning"
            ? "log-lvl-warn"
            : lvl === "debug"
              ? "log-lvl-debug"
              : "log-lvl-info";
      lvlSpan.className = lvlClass;
      lvlSpan.textContent = `[${lvlUpper}] `;

      const msgSpan = document.createElement("span");
      msgSpan.textContent = l.message;

      row.appendChild(timeSpan);
      row.appendChild(lvlSpan);
      row.appendChild(msgSpan);
      frag.appendChild(row);
    }

    state.rawLogsText = rawLines.join("\n");
    els.logsPre.appendChild(frag);
    els.logsPre.scrollTop = els.logsPre.scrollHeight;
  }

  async function refreshStatus() {
    const data = await api("/api/status");
    state.connected = Boolean(data.connected);
    state.servers = Array.isArray(data.servers) ? data.servers : [];
    syncFavorites(data.favorites);
    state.selectedServerId = data.selectedServerId || (state.servers[0]?.id || "");
    state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
    state.directRu = data.directRu !== undefined ? Boolean(data.directRu) : true;
    state.debugLogs = Boolean(data.debugLogs);
    state.upstreamProxy = data.upstream_proxy || "";
    state.detectedUpstreamProxy = data.detected_upstream_proxy || "";
    if (els.upstreamProxyInput && document.activeElement !== els.upstreamProxyInput) {
      els.upstreamProxyInput.value = state.upstreamProxy;
    }
    syncDetectedProxyBadge();
    if (data.version) els.versionTag.textContent = `v${data.version}`;
    if (data.httpProxy) {
      els.httpBadge.textContent = `HTTP ${data.httpProxy}`;
      els.httpBadge.dataset.addr = data.httpProxy;
    }
    if (data.socksProxy) {
      els.socksBadge.textContent = `SOCKS5 ${data.socksProxy}`;
      els.socksBadge.dataset.addr = data.socksProxy;
    }
    if (data.sysProxyLabel) els.sysProxyLabel.textContent = data.sysProxyLabel;
    state.hasSubscription = Boolean(data.has_subscription);
    if (state.hasSubscription && !state.subEditMode) {
      els.subInput.value = "";
    }
    cloudCtrl.syncState(data.cloud);
    syncSubUI();
    renderServers();
  }

  function syncDetectedProxyBadge() {
    if (!els.detectedProxyBadge) return;
    const det = (state.detectedUpstreamProxy || "").trim();
    if (det && det !== (state.upstreamProxy || "").trim()) {
      els.detectedProxyBadge.textContent = `Найден прокси ОС: ${det} (подставить)`;
      els.detectedProxyBadge.classList.remove("hidden");
    } else {
      els.detectedProxyBadge.classList.add("hidden");
    }
  }

  function openVaultModal(mode) {
    state.vaultMode = mode;
    els.vaultPinInput.value = "";
    if (mode === "export") {
      if (!state.servers.length) {
        showAlert("Сначала загрузите серверы, чтобы сохранить их в файл .mosvpn.", "error");
        return;
      }
      els.vaultModalTitle.textContent = "Экспорт серверов под PIN";
      els.vaultModalDesc.innerHTML = "Задайте PIN-код (минимум 4 символа) для шифрования серверов, избранных ★ и ссылки подписки в файл <code>.mosvpn</code>.";
      els.vaultFileRow.classList.add("hidden");
      els.confirmVaultBtn.textContent = "Скачать .mosvpn";
    } else {
      els.vaultModalTitle.textContent = "Импорт из файла .mosvpn";
      els.vaultModalDesc.innerHTML = "Выберите заранее сохранённый файл <code>.mosvpn</code> и введите PIN-код, чтобы загрузить серверы без интернета.";
      els.vaultFileRow.classList.remove("hidden");
      els.vaultFileInput.value = "";
      els.confirmVaultBtn.textContent = "Расшифровать и загрузить";
    }
    els.vaultModal.classList.remove("hidden");
    setTimeout(() => els.vaultPinInput.focus(), 20);
  }

  function closeVaultModal() {
    els.vaultModal.classList.add("hidden");
  }

  async function refreshLogs() {
    const data = await api("/api/logs");
    renderLogs(data.logs || []);
  }

  async function copyProxyAddress(badgeEl, label) {
    const addr = badgeEl.dataset.addr || badgeEl.textContent.replace(/^(HTTP|SOCKS5)\s+/, "");
    try {
      await navigator.clipboard.writeText(addr);
      showAlert(`Скопирован адрес ${label}: ${addr}`, "info");
    } catch {
      showAlert(`Адрес ${label}: ${addr}`, "info");
    }
  }

  els.httpBadge.addEventListener("click", () => copyProxyAddress(els.httpBadge, "HTTP-прокси"));
  els.socksBadge.addEventListener("click", () => copyProxyAddress(els.socksBadge, "SOCKS5-прокси"));
  els.alertCloseBtn.addEventListener("click", () => showAlert(""));

  els.subInput.addEventListener("input", syncSubUI);
  els.subInput.addEventListener("paste", () => {
    if (!els.subInput.readOnly) {
      els.subInput.classList.add("is-blurred");
    }
    queueMicrotask(syncSubUI);
  });

  els.replaceSubBtn.addEventListener("click", () => {
    state.subEditMode = true;
    els.subInput.value = "";
    syncSubUI();
    els.subInput.focus();
  });

  els.cancelReplaceSubBtn.addEventListener("click", () => {
    state.subEditMode = false;
    els.subInput.value = "";
    syncSubUI();
  });

  els.refreshSubBtn.addEventListener("click", async () => {
    els.refreshSubBtn.disabled = true;
    els.refreshSubBtnText.textContent = "Обновляем...";
    showAlert("Обновление серверов по сохранённой подписке...", "info");
    try {
      const data = await api("/api/subscription/refresh", { method: "POST", body: "{}" });
      applyServerPayload(data);
      showAlert(`Подписка обновлена. Серверов: ${data.count}`, "info");
      if (state.logsOpen) await refreshLogs();
      cloudCtrl.scheduleAutoSync();
    } catch (err) {
      showAlert(err.message, "error");
      if (state.logsOpen) await refreshLogs();
    } finally {
      els.refreshSubBtn.disabled = false;
      els.refreshSubBtnText.textContent = "Обновить";
    }
  });

  els.loadSubBtn.addEventListener("click", async () => {
    const input = els.subInput.value.trim();
    els.loadSubBtn.disabled = true;
    showAlert("Загрузка и разбор серверов...", "info");
    try {
      const data = await api("/api/subscription", { method: "POST", body: JSON.stringify({ input }) });
      applyServerPayload(data);
      showAlert(`Загружено серверов: ${data.count}`, "info");
      if (state.logsOpen) await refreshLogs();
      cloudCtrl.scheduleAutoSync();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.loadSubBtn.disabled = false;
    }
  });

  els.pingBtn.addEventListener("click", async () => {
    els.pingBtn.disabled = true;
    els.pingBtnText.textContent = "Проверка...";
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
      els.pingBtnText.textContent = "Проверить пинг";
    }
  });

  async function runSmartConnect() {
    if (!state.servers.length) {
      showAlert("Сначала загрузите серверы из подписки или файла .mosvpn.", "error");
      return;
    }
    els.smartConnectBtn.disabled = true;
    els.connectBtn.disabled = true;
    els.smartConnectBtnText.textContent = "Подбор...";
    showAlert("Автоподбор: ищем зарубежный узел с доступом к Google и YouTube...", "info");
    try {
      const data = await api("/api/smart-connect", { method: "POST", body: "{}" });
      state.connected = Boolean(data.status?.connected);
      state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
      if (data.server?.id) {
        state.selectedServerId = data.server.id;
      }
      if (Array.isArray(data.pings) && data.pings.length) {
        const map = {};
        for (const p of data.pings) {
          map[p.serverId] = p;
        }
        state.pings = map;
      }
      renderServers();
      const srvName = data.server?.name || "узел";
      const rttTxt = data.rttMs ? ` (${data.rttMs} мс)` : "";
      if (data.warning) {
        showAlert(`Автоподбор подключил «${srvName}»${rttTxt}, но системный прокси не включён: ${data.warning}`, "error");
      } else {
        showAlert(`Автоподбор подключил «${srvName}»${rttTxt}. Проверяем внешний IP...`, "info");
      }
      if (state.logsOpen) await refreshLogs();
      verifyTunnelIP(true);
    } catch (err) {
      showAlert(err.message, "error");
      if (state.logsOpen) await refreshLogs();
    } finally {
      els.smartConnectBtn.disabled = false;
      els.connectBtn.disabled = false;
      els.smartConnectBtnText.textContent = "Автоподбор";
    }
  }

  els.smartConnectBtn.addEventListener("click", runSmartConnect);

  els.exportVaultBtn.addEventListener("click", () => openVaultModal("export"));
  els.importVaultBtn.addEventListener("click", () => openVaultModal("import"));
  els.cancelVaultBtn.addEventListener("click", closeVaultModal);
  els.vaultModal.addEventListener("click", (e) => {
    if (e.target === els.vaultModal) closeVaultModal();
  });

  els.confirmVaultBtn.addEventListener("click", async () => {
    const pin = els.vaultPinInput.value.trim();
    if (pin.length < 4) {
      showAlert("PIN-код должен содержать минимум 4 символа.", "error");
      return;
    }
    els.confirmVaultBtn.disabled = true;
    try {
      if (state.vaultMode === "export") {
        const resp = await fetch("/api/vault/export", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin }),
        });
        if (!resp.ok) {
          const errData = await resp.json().catch(() => ({ error: "Ошибка экспорта сейфа" }));
          throw new Error(errData.error || `Ошибка HTTP ${resp.status}`);
        }
        const vaultText = await resp.text();
        const blob = new Blob([vaultText], { type: "application/json;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "mos-vpn-vault.mosvpn";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        closeVaultModal();
        showAlert("Офлайн-сейф mos-vpn-vault.mosvpn сохранён.", "info");
      } else {
        const file = els.vaultFileInput.files?.[0];
        if (!file) {
          throw new Error("Выберите файл .mosvpn для импорта.");
        }
        const rawText = await file.text();
        const data = await api("/api/vault/import", { method: "POST", body: JSON.stringify({ pin, data: rawText }) });
        applyServerPayload(data);
        closeVaultModal();
        showAlert(`Загружено серверов из сейфа: ${data.count}`, "info");
      }
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.confirmVaultBtn.disabled = false;
    }
  });

  els.detectedProxyBadge.addEventListener("click", () => {
    if (state.detectedUpstreamProxy) {
      els.upstreamProxyInput.value = state.detectedUpstreamProxy;
      els.upstreamProxyInput.focus();
    }
  });

  els.saveUpstreamProxyBtn.addEventListener("click", async () => {
    const val = els.upstreamProxyInput.value.trim();
    els.saveUpstreamProxyBtn.disabled = true;
    try {
      const data = await api("/api/settings", {
        method: "POST",
        body: JSON.stringify({ upstream_proxy: val }),
      });
      state.upstreamProxy = data.upstream_proxy || "";
      els.upstreamProxyInput.value = state.upstreamProxy;
      syncDetectedProxyBadge();
      if (state.upstreamProxy) {
        showAlert(
          data.restarted
            ? `Школьный HTTP-прокси сохранён (${state.upstreamProxy}), туннель перезапущен.`
            : `Школьный HTTP-прокси сохранён: ${state.upstreamProxy}.`,
          "info"
        );
      } else {
        showAlert("Школьный HTTP-прокси отключён.", "info");
      }
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.saveUpstreamProxyBtn.disabled = false;
    }
  });

  els.runDiagBtn.addEventListener("click", async () => {
    els.runDiagBtn.disabled = true;
    els.runDiagBtn.textContent = "Проверяем...";
    try {
      const data = await api("/api/diagnostics");
      const summary = data.report?.summary || "Отчёт диагностики пуст.";
      state.diagSummary = summary;
      els.diagResultPre.textContent = summary;
      els.diagResultPre.classList.remove("hidden");
      els.copyDiagBtn.classList.remove("hidden");
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      showAlert(err.message, "error");
    } finally {
      els.runDiagBtn.disabled = false;
      els.runDiagBtn.textContent = "Диагностика сети";
    }
  });

  els.copyDiagBtn.addEventListener("click", async () => {
    const text = state.diagSummary || els.diagResultPre.textContent || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      const prev = els.copyDiagBtn.textContent;
      els.copyDiagBtn.textContent = "Скопировано!";
      setTimeout(() => {
        els.copyDiagBtn.textContent = prev;
      }, 1500);
    } catch {
      showAlert("Не удалось скопировать отчёт диагностики.", "error");
    }
  });

  els.serverSearch.addEventListener("input", () => {
    state.searchQuery = els.serverSearch.value;
    renderServers();
  });

  els.filterChips.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    state.filterMode = chip.dataset.filter || "all";
    for (const c of els.filterChips.querySelectorAll(".chip")) {
      c.classList.toggle("active", c === chip);
    }
    renderServers();
  });

  async function verifyTunnelIP(silent = false) {
    if (!state.connected) return;
    els.checkIpBtn.disabled = true;
    els.checkIpBtnText.textContent = "Проверяем...";
    setIPStamp("ip-loading", "Проверяем прохождение трафика через VPN...");
    try {
      const data = await api("/api/ip");
      const info = data.info;
      const loc = [info.country, info.city].filter(Boolean).join(", ");
      setIPStamp(
        "ip-ok",
        `${info.ip}${loc ? ` • ${loc}` : ""}${info.isp ? ` • ${info.isp}` : ""}`
      );
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      setIPStamp("ip-error", `Проверка не пройдена: ${err.message}`);
      if (!silent) showAlert(err.message, "error");
      if (state.logsOpen) await refreshLogs();
    } finally {
      els.checkIpBtn.disabled = false;
      els.checkIpBtnText.textContent = "Проверить IP";
    }
  }

  els.connectBtn.addEventListener("click", async () => {
    els.connectBtn.disabled = true;
    try {
      if (state.connected) {
        const data = await api("/api/disconnect", { method: "POST", body: "{}" });
        state.connected = false;
        state.sysProxyEnabled = Boolean(data.sysProxyEnabled);
        setIPStamp("ip-idle", "Отключён — нажмите «Подключить»");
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
          showAlert("VPN подключён. Проверяем прохождение трафика...", "info");
        }
        renderStatus();
        if (state.logsOpen) await refreshLogs();
        verifyTunnelIP(true);
        return;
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

  els.directRuToggle.addEventListener("change", async () => {
    const wanted = els.directRuToggle.checked;
    try {
      const data = await api("/api/settings", {
        method: "POST",
        body: JSON.stringify({ directRu: wanted }),
      });
      state.directRu = Boolean(data.directRu);
      showAlert(
        wanted
          ? "Российские сайты (.ru / .рф — МЭШ, Госуслуги) теперь открываются напрямую."
          : "Все сайты (включая .ru / .рф) направляются через VPN.",
        "info"
      );
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      els.directRuToggle.checked = !wanted;
      state.directRu = !wanted;
      showAlert(err.message, "error");
    }
  });

  els.debugLogsToggle.addEventListener("change", async () => {
    const wanted = els.debugLogsToggle.checked;
    try {
      const data = await api("/api/settings", {
        method: "POST",
        body: JSON.stringify({ debugLogs: wanted }),
      });
      state.debugLogs = Boolean(data.debugLogs);
      if (state.logsOpen) await refreshLogs();
    } catch (err) {
      els.debugLogsToggle.checked = !wanted;
      state.debugLogs = !wanted;
      showAlert(err.message, "error");
    }
  });

  els.copyLogsBtn.addEventListener("click", async () => {
    const text = state.rawLogsText || els.logsPre.textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      const prev = els.copyLogsBtn.textContent;
      els.copyLogsBtn.textContent = "Скопировано!";
      setTimeout(() => {
        els.copyLogsBtn.textContent = prev;
      }, 1500);
    } catch {
      showAlert("Не удалось скопировать логи в буфер обмена.", "error");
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

  els.checkIpBtn.addEventListener("click", () => {
    if (!state.connected) {
      showAlert("VPN отключён. Подключитесь к серверу, чтобы проверить внешний IP.", "error");
      return;
    }
    verifyTunnelIP(false);
  });

  els.toggleLogsBtn.addEventListener("click", async () => {
    state.logsOpen = !state.logsOpen;
    els.logsPanel.classList.toggle("hidden", !state.logsOpen);
    els.toggleLogsBtn.setAttribute("aria-expanded", String(state.logsOpen));
    els.toggleLogsBtnText.textContent = state.logsOpen ? "Логи (скрыть)" : "Логи (показать)";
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

  els.wipeModal.addEventListener("click", (e) => {
    if (e.target === els.wipeModal) {
      els.wipeModal.classList.add("hidden");
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!els.wipeModal.classList.contains("hidden")) {
        els.wipeModal.classList.add("hidden");
      }
      if (!els.vaultModal.classList.contains("hidden")) {
        closeVaultModal();
      }
      if (cloudCtrl.isOpen()) {
        cloudCtrl.close();
      }
    }
  });

  els.confirmWipeBtn.addEventListener("click", async () => {
    els.confirmWipeBtn.disabled = true;
    try {
      const data = await api("/api/wipe-exit", { method: "POST", body: "{}" });
      els.wipeModal.classList.add("hidden");
      showAlert(data.message || "Данные стёрты. Клиент остановлен.", "info");
      state.connected = false;
      state.servers = [];
      syncFavorites([]);
      state.selectedServerId = "";
      state.sysProxyEnabled = false;
      els.subInput.value = "";
      state.hasSubscription = false;
      state.subEditMode = false;
      syncSubUI();
      setIPStamp("ip-idle", "Данные стёрты. Клиент остановлен.");
      cloudCtrl.resetLocalSession();
      renderServers();
    } catch (err) {
      showAlert(err.message, "error");
      els.confirmWipeBtn.disabled = false;
    }
  });

  const cloudCtrl = window.initMosVpnCloud
    ? window.initMosVpnCloud({
        api,
        showAlert,
        refreshLogs: () => (state.logsOpen ? refreshLogs().catch(() => {}) : Promise.resolve()),
        applyLoadedVault: (data) => applyServerPayload(data),
        runSmartConnect,
        hasLocalServers: () => state.servers.length > 0,
      })
    : { syncState() {}, scheduleAutoSync() {}, resetLocalSession() {}, isOpen: () => false, close() {} };

  syncSubUI();
  refreshStatus().catch((err) => showAlert(err.message, "error"));
})();
