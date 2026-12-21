(() => {
  const DEFAULT_CLOUD_URL = "https://vpn.mark-kun.ru";

  function formatTimestamp(iso) {
    if (!iso) return "—";
    try {
      const dt = new Date(iso);
      if (Number.isNaN(dt.getTime())) return iso;
      return dt.toLocaleString("ru-RU", {
        day: "2-digit",
        month: "2-digit",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  window.initMosVpnCloud = (deps) => {
    const {
      api,
      showAlert,
      refreshLogs,
      applyLoadedVault,
      runSmartConnect,
      hasLocalServers,
    } = deps;

    const cloudState = {
      loggedIn: false,
      username: "",
      cloudUrl: DEFAULT_CLOUD_URL,
      updatedAt: "",
      mode: "login",
      autoSyncTimer: null,
      autoSyncInFlight: false,
    };

    const els = {
      cloudBtn: document.getElementById("cloudBtn"),
      cloudStatusDot: document.getElementById("cloudStatusDot"),
      cloudBtnText: document.getElementById("cloudBtnText"),
      cloudModal: document.getElementById("cloudModal"),
      cloudModalTitle: document.getElementById("cloudModalTitle"),
      cloudLoggedOutView: document.getElementById("cloudLoggedOutView"),
      cloudLoggedInView: document.getElementById("cloudLoggedInView"),
      cloudTabLogin: document.getElementById("cloudTabLogin"),
      cloudTabRegister: document.getElementById("cloudTabRegister"),
      cloudUsernameInput: document.getElementById("cloudUsernameInput"),
      cloudPasswordInput: document.getElementById("cloudPasswordInput"),
      cloudTogglePassBtn: document.getElementById("cloudTogglePassBtn"),
      cloudAutoConnectRow: document.getElementById("cloudAutoConnectRow"),
      cloudAutoConnectCheck: document.getElementById("cloudAutoConnectCheck"),
      cloudRegisterExtras: document.getElementById("cloudRegisterExtras"),
      cloudSaveCurrentCheck: document.getElementById("cloudSaveCurrentCheck"),
      cloudUrlInput: document.getElementById("cloudUrlInput"),
      cloudInviteField: document.getElementById("cloudInviteField"),
      cloudInviteInput: document.getElementById("cloudInviteInput"),
      cloudModalError: document.getElementById("cloudModalError"),
      cancelCloudBtn: document.getElementById("cancelCloudBtn"),
      cloudSubmitBtn: document.getElementById("cloudSubmitBtn"),
      cloudAccountName: document.getElementById("cloudAccountName"),
      cloudAccountUrl: document.getElementById("cloudAccountUrl"),
      cloudAccountUpdated: document.getElementById("cloudAccountUpdated"),
      cloudLoggedInError: document.getElementById("cloudLoggedInError"),
      cloudSyncNowBtn: document.getElementById("cloudSyncNowBtn"),
      cloudLogoutBtn: document.getElementById("cloudLogoutBtn"),
      closeCloudLoggedInBtn: document.getElementById("closeCloudLoggedInBtn"),
    };

    if (!els.cloudBtn || !els.cloudModal) {
      return {
        syncState() {},
        scheduleAutoSync() {},
        resetLocalSession() {},
        isOpen: () => false,
        close() {},
      };
    }

    function setError(el, msg) {
      if (!el) return;
      if (!msg) {
        el.textContent = "";
        el.classList.add("hidden");
      } else {
        el.textContent = msg;
        el.classList.remove("hidden");
      }
    }

    function renderButtonAndView() {
      if (cloudState.loggedIn && cloudState.username) {
        els.cloudBtn.classList.add("is-logged-in");
        els.cloudBtn.classList.remove("btn-lime");
        els.cloudStatusDot.classList.remove("hidden");
        els.cloudBtnText.textContent = `@${cloudState.username}`;
        els.cloudBtn.title = `Облачный аккаунт @${cloudState.username} подключён`;

        els.cloudModalTitle.textContent = "Облачный аккаунт";
        els.cloudLoggedOutView.classList.add("hidden");
        els.cloudLoggedInView.classList.remove("hidden");
        els.cloudAccountName.textContent = `@${cloudState.username}`;
        els.cloudAccountUrl.textContent = cloudState.cloudUrl || DEFAULT_CLOUD_URL;
        els.cloudAccountUpdated.textContent = `Последнее сохранение: ${formatTimestamp(cloudState.updatedAt)}`;
      } else {
        els.cloudBtn.classList.remove("is-logged-in");
        els.cloudBtn.classList.add("btn-lime");
        els.cloudStatusDot.classList.add("hidden");
        els.cloudBtnText.textContent = "Войти в облако";
        els.cloudBtn.title = "Облачный вход с E2E-шифрованием";

        els.cloudLoggedInView.classList.add("hidden");
        els.cloudLoggedOutView.classList.remove("hidden");
        setMode(cloudState.mode);
      }
      if (els.cloudUrlInput && document.activeElement !== els.cloudUrlInput) {
        els.cloudUrlInput.value = cloudState.cloudUrl || DEFAULT_CLOUD_URL;
      }
    }

    function setMode(mode) {
      cloudState.mode = mode === "register" ? "register" : "login";
      const isReg = cloudState.mode === "register";
      els.cloudTabLogin.classList.toggle("active", !isReg);
      els.cloudTabLogin.setAttribute("aria-selected", String(!isReg));
      els.cloudTabRegister.classList.toggle("active", isReg);
      els.cloudTabRegister.setAttribute("aria-selected", String(isReg));
      els.cloudAutoConnectRow.classList.toggle("hidden", isReg);
      els.cloudRegisterExtras.classList.toggle("hidden", !isReg);
      els.cloudInviteField.classList.toggle("hidden", !isReg);
      els.cloudPasswordInput.setAttribute("autocomplete", isReg ? "new-password" : "current-password");
      els.cloudModalTitle.textContent = isReg ? "Создать аккаунт" : "Вход в облако";
      els.cloudSubmitBtn.textContent = isReg ? "Создать аккаунт" : "Войти";
      setError(els.cloudModalError, "");
    }

    function syncState(cloudInfo) {
      if (!cloudInfo || typeof cloudInfo !== "object") return;
      cloudState.loggedIn = Boolean(cloudInfo.logged_in);
      cloudState.username = cloudInfo.username || "";
      cloudState.cloudUrl = cloudInfo.cloud_url || DEFAULT_CLOUD_URL;
      cloudState.updatedAt = cloudInfo.updated_at || "";
      renderButtonAndView();
    }

    function openModal() {
      setError(els.cloudModalError, "");
      setError(els.cloudLoggedInError, "");
      els.cloudPasswordInput.type = "password";
      els.cloudTogglePassBtn.textContent = "Показать";
      els.cloudTogglePassBtn.setAttribute("aria-pressed", "false");
      renderButtonAndView();
      els.cloudModal.classList.remove("hidden");
      if (!cloudState.loggedIn) {
        setTimeout(() => {
          if (els.cloudUsernameInput.value.trim()) {
            els.cloudPasswordInput.focus();
          } else {
            els.cloudUsernameInput.focus();
          }
        }, 20);
      }
    }

    function closeModal() {
      els.cloudModal.classList.add("hidden");
      els.cloudPasswordInput.value = "";
    }

    async function handleAuthSubmit() {
      const username = els.cloudUsernameInput.value.trim();
      const password = els.cloudPasswordInput.value;
      const cloudUrl = els.cloudUrlInput.value.trim() || DEFAULT_CLOUD_URL;
      const isReg = cloudState.mode === "register";

      setError(els.cloudModalError, "");
      if (!username) {
        setError(els.cloudModalError, "Введите логин (3–32 символа: a-z, 0-9, _ или -).");
        return;
      }
      if (isReg && password.length < 6) {
        setError(els.cloudModalError, "Пароль должен содержать минимум 6 символов.");
        return;
      }
      if (!isReg && !password) {
        setError(els.cloudModalError, "Введите пароль облачного аккаунта.");
        return;
      }

      els.cloudSubmitBtn.disabled = true;
      els.cloudSubmitBtn.textContent = isReg ? "Создаём..." : "Входим...";
      try {
        if (isReg) {
          const data = await api("/api/cloud/register", {
            method: "POST",
            body: JSON.stringify({
              username,
              password,
              cloud_url: cloudUrl,
              invite_code: els.cloudInviteInput.value.trim(),
              save_current: els.cloudSaveCurrentCheck.checked,
            }),
          });
          syncState(data.cloud);
          els.cloudPasswordInput.value = "";
          closeModal();
          const savedTxt = data.saved_servers > 0
            ? ` Сохранено серверов: ${data.saved_servers}.`
            : "";
          showAlert(`Аккаунт @${cloudState.username} создан.${savedTxt}`, "info");
          await refreshLogs();
        } else {
          const wantAutoConnect = els.cloudAutoConnectCheck.checked;
          const data = await api("/api/cloud/login", {
            method: "POST",
            body: JSON.stringify({
              username,
              password,
              cloud_url: cloudUrl,
            }),
          });
          syncState(data.cloud);
          els.cloudPasswordInput.value = "";
          if (typeof applyLoadedVault === "function") {
            applyLoadedVault(data);
          }
          closeModal();
          if (data.servers_count > 0) {
            showAlert(`Вход выполнен (@${cloudState.username}). Загружено серверов: ${data.servers_count}.`, "info");
            await refreshLogs();
            if (wantAutoConnect && typeof runSmartConnect === "function") {
              runSmartConnect();
            }
          } else {
            showAlert(`Вход выполнен (@${cloudState.username}). Облачный сейф пока пуст.`, "info");
            await refreshLogs();
          }
        }
      } catch (err) {
        setError(els.cloudModalError, err.message);
      } finally {
        els.cloudSubmitBtn.disabled = false;
        els.cloudSubmitBtn.textContent = isReg ? "Создать аккаунт" : "Войти";
      }
    }

    async function handleSyncNow(quiet = false) {
      if (!cloudState.loggedIn || cloudState.autoSyncInFlight) return;
      if (quiet && typeof hasLocalServers === "function" && !hasLocalServers()) return;

      cloudState.autoSyncInFlight = true;
      if (!quiet) {
        setError(els.cloudLoggedInError, "");
        els.cloudSyncNowBtn.disabled = true;
        els.cloudSyncNowBtn.textContent = "Сохраняем...";
      }
      try {
        const data = await api("/api/cloud/sync", { method: "POST", body: "{}" });
        syncState(data.cloud);
        if (!quiet) {
          showAlert(`Облачный сейф обновлён (серверов: ${data.servers_count}).`, "info");
        }
        await refreshLogs();
      } catch (err) {
        if (!quiet) {
          setError(els.cloudLoggedInError, err.message);
        }
      } finally {
        cloudState.autoSyncInFlight = false;
        if (!quiet) {
          els.cloudSyncNowBtn.disabled = false;
          els.cloudSyncNowBtn.textContent = "Сохранить текущее в облако";
        }
      }
    }

    async function handleLogout() {
      setError(els.cloudLoggedInError, "");
      els.cloudLogoutBtn.disabled = true;
      try {
        const data = await api("/api/cloud/logout", { method: "POST", body: "{}" });
        syncState(data.cloud);
        closeModal();
        showAlert("Вы вышли из облачного аккаунта. Данные в облаке сохранены.", "info");
        await refreshLogs();
      } catch (err) {
        setError(els.cloudLoggedInError, err.message);
      } finally {
        els.cloudLogoutBtn.disabled = false;
      }
    }

    function scheduleAutoSync() {
      if (!cloudState.loggedIn) return;
      if (cloudState.autoSyncTimer) {
        clearTimeout(cloudState.autoSyncTimer);
      }
      cloudState.autoSyncTimer = setTimeout(() => {
        cloudState.autoSyncTimer = null;
        handleSyncNow(true);
      }, 900);
    }

    function resetLocalSession() {
      if (cloudState.autoSyncTimer) {
        clearTimeout(cloudState.autoSyncTimer);
        cloudState.autoSyncTimer = null;
      }
      cloudState.loggedIn = false;
      cloudState.username = "";
      cloudState.updatedAt = "";
      renderButtonAndView();
    }

    els.cloudBtn.addEventListener("click", openModal);
    els.cancelCloudBtn.addEventListener("click", closeModal);
    els.closeCloudLoggedInBtn.addEventListener("click", closeModal);
    els.cloudModal.addEventListener("click", (e) => {
      if (e.target === els.cloudModal) closeModal();
    });
    els.cloudTabLogin.addEventListener("click", () => setMode("login"));
    els.cloudTabRegister.addEventListener("click", () => setMode("register"));
    els.cloudTogglePassBtn.addEventListener("click", () => {
      const show = els.cloudPasswordInput.type === "password";
      els.cloudPasswordInput.type = show ? "text" : "password";
      els.cloudTogglePassBtn.textContent = show ? "Скрыть" : "Показать";
      els.cloudTogglePassBtn.setAttribute("aria-pressed", String(show));
    });
    els.cloudSubmitBtn.addEventListener("click", handleAuthSubmit);
    els.cloudSyncNowBtn.addEventListener("click", () => handleSyncNow(false));
    els.cloudLogoutBtn.addEventListener("click", handleLogout);

    [els.cloudUsernameInput, els.cloudPasswordInput, els.cloudInviteInput].forEach((input) => {
      if (!input) return;
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          handleAuthSubmit();
        }
      });
    });

    renderButtonAndView();

    return {
      syncState,
      scheduleAutoSync,
      resetLocalSession,
      isOpen: () => !els.cloudModal.classList.contains("hidden"),
      close: closeModal,
    };
  };
})();
