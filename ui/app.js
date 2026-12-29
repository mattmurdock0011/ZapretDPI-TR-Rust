(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri.core.invoke;
  const listen = tauri.event.listen;
  const getCurrentWindow = tauri.window.getCurrentWindow;
  const openUrl = (url) => tauri.opener.openUrl(url);

  const REPO_URL = "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust";

  let lang = "tr";
  let sysInfo = null;
  let activeStrategy = "";
  let isAnalysisRunning = false;
  let analysisCancelled = false;
  let consoleTimer = null;
  let lastLogSize = -1;
  let latestUpdateInfo = null;
  let isUpdating = false;
  let presetsCache = [];
  let isSyncing = false;
  let engineBusy = false;
  let lanBusy = false;
  let dnsSwitchBusy = false;
  let strategySwitchBusy = false;
  let updateCheckBusy = false;

  const $ = (id) => document.getElementById(id);

  const dnsBtnIds = [
    "btn-quick-dnscrypt",
    "btn-apply-dnscrypt-server",
    "btn-dns-google",
    "btn-dns-cloudflare",
    "btn-dns-adguard",
    "btn-dns-quad9",
    "btn-dns-dhcp"
  ];
  function setDnsBtnsDisabled(disabled) {
    dnsBtnIds.forEach((btnId) => {
      const el = $(btnId);
      if (el) el.disabled = disabled;
    });
  }

  function setStrategyControlsDisabled(disabled) {
    for (const id of [
      "cmb-overview-strategy",
      "cmb-strategy-preset",
      "cmb-filter-mode",
      "btn-activate-preset",
      "btn-save-strategy",
      "btn-delete-strategy",
      "btn-restore-defaults",
      "btn-save-hostlist",
      "btn-save-excludelist",
    ]) {
      const el = $(id);
      if (el) el.disabled = disabled;
    }
    if (!disabled) {
      const delBtn = $("btn-delete-strategy");
      if (delBtn) delBtn.disabled = $("cmb-strategy-preset").value === activeStrategy;
    }
  }

  function t(key, ...args) {
    const dict = window.I18N[lang] || window.I18N.tr;
    let str = dict[key] ?? window.I18N.tr[key] ?? key;
    args.forEach((arg, idx) => {
      str = str.replaceAll(`{${idx}}`, String(arg));
    });
    return str;
  }

  function applyI18n() {
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
      el.setAttribute("aria-label", t(el.getAttribute("data-i18n-aria")));
    });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => {
      el.setAttribute("title", t(el.getAttribute("data-i18n-title")));
    });
    const langNames = { tr: "Türkçe", en: "English", ru: "Русский" };
    $("about-language").textContent = langNames[lang] || "Türkçe";
    $("btn-start-analysis").textContent = isAnalysisRunning
      ? t("Btn_StopAnalysis")
      : t("Btn_StartAnalysis");
    $("txt-live-console").placeholder = t("Console_Empty");
    applyPlatformLabels();
  }

  function applyPlatformLabels() {
    if (!sysInfo) return;
    $("txt-engine").textContent = sysInfo.core;
    $("about-arch").textContent = sysInfo.arch.toUpperCase();
    $("about-runtime").textContent = sysInfo.runtime;
    $("about-core").textContent = sysInfo.core;
    $("about-version-badge").textContent = sysInfo.version;

    if (sysInfo.platform === "linux") {
      $("about-platform").textContent = "Linux";
      $("about-driver").textContent = "Netfilter NFQUEUE (iptables)";
      $("about-lan").textContent = t("Status_WindowsOnly");
      $("lbl-driver-pill").textContent = t("Pill_EngineBinary_Linux");
      $("lbl-service-title").textContent = t("Action_ServiceTitle_Linux");
      $("lbl-service-desc").textContent = t("Action_ServiceDesc_Linux");
      $("lan-router-desc").textContent = t("Lan_Unsupported_Desc");
      $("recovery-desc").textContent = t("Recovery_Desc_Linux");
      $("recovery-item-1").textContent = t("Recovery_Item1_Linux");
      $("recovery-item-2").textContent = t("Recovery_Item2_Linux");
      $("recovery-item-3").textContent = t("Recovery_Item3_Linux");
      $("recovery-item-4").textContent = t("Recovery_Item4_Linux");
    } else if (sysInfo.platform === "macos") {
      $("about-platform").textContent = "macOS";
      $("about-driver").textContent = "System SOCKS5 Proxy (127.0.0.1:1080)";
      $("about-lan").textContent = t("Status_WindowsOnly");
      $("lbl-driver-pill").textContent = t("Pill_EngineBinary_Macos");
      $("lbl-service-title").textContent = t("Action_ServiceTitle_Macos");
      $("lbl-service-desc").textContent = t("Action_ServiceDesc_Macos");
      $("lan-router-desc").textContent = t("Lan_Unsupported_Desc");
      $("rules-desc").textContent = t("Rules_Desc_Macos");
      const optAuto = $("opt-filter-auto");
      if (optAuto) {
        optAuto.disabled = true;
        optAuto.textContent = t("Filter_Auto_Unsupported");
      }
      $("analysis-title").textContent = t("Analysis_Title_Macos");
      $("analysis-card-desc").textContent = t("Analysis_CardDesc_Macos");
      $("recovery-desc").textContent = t("Recovery_Desc_Macos");
      $("recovery-item-1").textContent = t("Recovery_Item1_Macos");
      $("recovery-item-2").textContent = t("Recovery_Item2_Macos");
      $("recovery-item-3").textContent = t("Recovery_Item3_Macos");
      $("recovery-item-4").textContent = t("Recovery_Item4_Macos");
    } else {
      $("about-platform").textContent = "Microsoft Windows";
      $("about-driver").textContent = "WinDivert";
      $("about-lan").textContent = "go-pcap2socks";
    }
    if (sysInfo.platform !== "windows") {
      $("txt-lan").textContent = t("Status_WindowsOnly");
      setDot("dot-lan", "gray");
      const btnLan = $("btn-toggle-lan");
      if (btnLan) {
        btnLan.disabled = true;
        btnLan.textContent = t("Status_WindowsOnly");
        btnLan.className = "btn btn-secondary";
      }
    }
  }

  function formatBytes(b) {
    if (b > 1048576) return `${(b / 1048576).toFixed(1)} MB`;
    if (b > 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  }

  function setDot(id, colorClass) {
    const el = $(id);
    if (!el) return;
    el.className = `dot ${colorClass}`;
  }

  /* -------- Native <dialog> Modals (Promise-queued so concurrent alerts never clobber or strand callers) -------- */
  let msgQueue = Promise.resolve();
  function showMessage(message, title = "ZapretDPI-TR", buttons = "ok", kind = "info", destructive = false) {
    const task = () =>
      new Promise((resolve) => {
        const dialog = $("modal-msg");
        $("msg-title").textContent = title;
        $("msg-body").textContent = message;
        const badge = $("msg-icon-badge");
        badge.className = `icon-badge ${kind}`;
        badge.textContent = kind === "error" ? "×" : kind === "warning" ? "!" : kind === "success" ? "✓" : "i";

        const footer = $("msg-buttons");
        footer.innerHTML = "";

        let settled = false;
        const finish = (val) => {
          if (settled) return;
          settled = true;
          if (dialog.open) dialog.close();
          resolve(val);
        };

        const addBtn = (label, cls, value, focusDefault = false) => {
          const b = document.createElement("button");
          b.type = "button";
          b.className = `btn ${cls}`;
          b.textContent = label;
          if (focusDefault) b.autofocus = true;
          b.addEventListener("click", () => finish(value));
          footer.appendChild(b);
        };

        if (buttons === "yesno") {
          const isSafeFocusNo = destructive || kind === "warning" || kind === "error";
          addBtn(t("Btn_No"), "btn-secondary", "no", isSafeFocusNo);
          addBtn(t("Btn_Yes"), destructive ? "btn-danger" : "btn-primary", "yes", !isSafeFocusNo);
        } else if (buttons === "okcancel") {
          addBtn(t("Btn_Cancel"), "btn-secondary", "cancel");
          addBtn(t("Btn_Ok"), "btn-primary", "ok", true);
        } else {
          addBtn(t("Btn_Ok"), "btn-primary", "ok", true);
        }

        $("msg-close-x").onclick = () => finish("cancel");
        dialog.oncancel = (e) => {
          e.preventDefault();
          finish("cancel");
        };
        if (!dialog.open) dialog.showModal();
      });

    const result = msgQueue.then(task, task);
    msgQueue = result.then(
      () => undefined,
      () => undefined
    );
    return result;
  }

  function showInput(title, message, defaultText = "") {
    return new Promise((resolve) => {
      const dialog = $("modal-input");
      $("input-title").textContent = title;
      $("input-message").textContent = message;
      const field = $("input-field");
      const errEl = $("input-error");
      field.value = defaultText;
      errEl.textContent = "";
      errEl.classList.add("hidden");
      $("input-ok").textContent = t("Btn_Ok");
      $("input-cancel").textContent = t("Btn_Cancel");

      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true;
        if (dialog.open) dialog.close();
        resolve(val);
      };

      $("input-close-x").onclick = () => finish(null);
      $("input-cancel").onclick = () => finish(null);
      dialog.oncancel = (e) => {
        e.preventDefault();
        finish(null);
      };
      field.oninput = () => {
        errEl.textContent = "";
        errEl.classList.add("hidden");
      };
      $("input-ok").onclick = async () => {
        const v = field.value.trim();
        if (!v) {
          errEl.textContent = t("Msg_ProfileNameEmpty");
          errEl.classList.remove("hidden");
          field.focus();
          return;
        }
        finish(v);
      };
      field.onkeydown = (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          $("input-ok").click();
        }
      };

      if (!dialog.open) dialog.showModal();
      setTimeout(() => {
        field.focus();
        field.select();
      }, 10);
    });
  }

  function showProfileSaveModal(strategies) {
    return new Promise((resolve) => {
      const dialog = $("modal-profile-save");
      const listEl = $("ps-list");
      listEl.innerHTML = "";

      let selected = strategies[0] || "";
      strategies.forEach((strat, idx) => {
        const li = document.createElement("li");
        li.className = `strategy-row${idx === 0 ? " selected" : ""}`;

        const label = document.createElement("label");
        label.className = "strategy-label";

        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = "ps-strat";
        radio.checked = idx === 0;
        radio.addEventListener("change", () => {
          selected = strat;
          listEl.querySelectorAll(".strategy-row").forEach((el) => el.classList.remove("selected"));
          li.classList.add("selected");
        });

        const code = document.createElement("span");
        code.className = "strategy-code";
        code.textContent = strat;

        label.appendChild(radio);
        label.appendChild(code);

        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn btn-secondary btn-sm";
        copyBtn.textContent = t("Btn_Copy");
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(strat);
            copyBtn.textContent = t("Btn_Copied");
            setTimeout(() => {
              copyBtn.textContent = t("Btn_Copy");
            }, 1800);
          } catch {}
        });

        li.appendChild(label);
        li.appendChild(copyBtn);
        listEl.appendChild(li);
      });

      const now = new Date();
      const stamp = `${String(now.getDate()).padStart(2, "0")}.${String(now.getMonth() + 1).padStart(2, "0")}.${now.getFullYear()} ${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
      const target = $("txt-target-domain").value.trim() || "Profile";
      $("ps-name").value = `${target} (${stamp})`;
      $("ps-apply-now").checked = true;

      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true;
        if (dialog.open) dialog.close();
        resolve(val);
      };

      $("ps-close-x").onclick = () => finish(null);
      $("ps-cancel").onclick = () => finish(null);
      dialog.oncancel = (e) => {
        e.preventDefault();
        finish(null);
      };
      const psErr = $("ps-error");
      psErr.textContent = "";
      psErr.classList.add("hidden");
      $("ps-name").oninput = () => {
        psErr.textContent = "";
        psErr.classList.add("hidden");
      };
      $("ps-save").onclick = () => {
        const name = $("ps-name").value.trim();
        if (!name) {
          psErr.textContent = t("Msg_ProfileNameEmpty");
          psErr.classList.remove("hidden");
          $("ps-name").focus();
          return;
        }
        finish({ name, strategy: selected, applyNow: $("ps-apply-now").checked });
      };

      if (!dialog.open) dialog.showModal();
    });
  }

  function showUpdateModal(info) {
    const dialog = $("modal-update");
    latestUpdateInfo = info;
    isUpdating = false;
    $("upd-cur").textContent = info.currentVersion;
    $("upd-new").textContent = info.latestVersion;
    $("upd-notes").innerHTML = window.renderSafeMarkdown(info.releaseNotes || "-");
    $("upd-progress-wrap").classList.add("hidden");
    $("upd-progress").classList.remove("indeterminate");
    $("upd-progress").setAttribute("aria-valuenow", "0");
    $("upd-progress-fill").style.transform = "scaleX(0)";
    $("upd-status").textContent = "";
    $("upd-error").textContent = "";
    $("upd-error").classList.add("hidden");
    $("upd-close-x").disabled = false;
    $("upd-later").disabled = false;
    $("upd-open-github").disabled = false;
    $("upd-download").disabled = false;
    $("upd-download").textContent = info.downloadUrl
      ? t("Dialog_BtnInstallUpdate")
      : t("Dialog_BtnDownloadGithub");

    dialog.oncancel = (e) => {
      if (isUpdating) e.preventDefault();
    };
    if (!dialog.open) dialog.showModal();
  }

  /* -------- Dashboard & Presets -------- */
  async function loadPresets() {
    isSyncing = true;
    try {
      presetsCache = await invoke("get_presets");
      for (const id of ["cmb-overview-strategy", "cmb-strategy-preset"]) {
        const sel = $(id);
        sel.innerHTML = "";
        presetsCache.forEach((p) => {
          const opt = document.createElement("option");
          opt.value = p.id;
          opt.textContent = p.id;
          sel.appendChild(opt);
        });
        if (presetsCache.some((p) => p.id === activeStrategy)) {
          sel.value = activeStrategy;
        } else if (presetsCache.length > 0) {
          sel.value = presetsCache[0].id;
        }
      }
      const chosen = $("cmb-strategy-preset").value;
      if (chosen) {
        $("txt-strategy-params").value = await invoke("get_preset_strategy", { presetName: chosen });
        $("btn-delete-strategy").disabled = chosen === activeStrategy;
      }
    } finally {
      isSyncing = false;
    }
  }

  async function refreshDashboard() {
    const banner = $("overview-error-banner");
    try {
      const s = await invoke("get_dashboard_state");
      banner.classList.add("hidden");
      activeStrategy = s.activeStrategy;
      $("footer-version").textContent = s.currentVersion;
      $("about-version-badge").textContent = s.currentVersion;
      $("cmb-filter-mode").value = String(s.filterMode);
      if (document.activeElement !== $("inp-dnscrypt-server")) {
        $("inp-dnscrypt-server").value = s.dnscryptServer || "Google";
      }

      // Routing status & buttons (never trap Start button when service is installed; preserve busy state mid-IPC)
      const btnStart = $("btn-quick-start");
      const btnSvc = $("btn-quick-service");
      if (s.isServiceRunning) {
        $("txt-routing").textContent = t("Status_ServiceActive");
        setDot("dot-routing", "green");
        if (!engineBusy) {
          btnStart.disabled = false;
          btnStart.textContent = t("Btn_StopService");
          btnStart.className = "btn btn-danger-outline action-btn";
          btnSvc.disabled = false;
          btnSvc.textContent = t("Btn_RemoveService");
          btnSvc.className = "btn btn-danger-outline action-btn";
        }
      } else if (s.isProcessRunning) {
        $("txt-routing").textContent = t("Status_ManualActive");
        setDot("dot-routing", "amber");
        if (!engineBusy) {
          btnStart.disabled = false;
          btnStart.textContent = t("Btn_StopZapret");
          btnStart.className = "btn btn-danger-outline action-btn";
          btnSvc.disabled = false;
          btnSvc.textContent = s.isServiceInstalled ? t("Btn_RemoveService") : t("Btn_InstallService");
          btnSvc.className = s.isServiceInstalled ? "btn btn-danger-outline action-btn" : "btn btn-secondary action-btn";
        }
      } else if (s.isServiceInstalled) {
        $("txt-routing").textContent = t("Status_ServiceStopped");
        setDot("dot-routing", "amber");
        if (!engineBusy) {
          btnStart.disabled = false;
          btnStart.textContent = t("Btn_StartService");
          btnStart.className = "btn btn-primary action-btn";
          btnSvc.disabled = false;
          btnSvc.textContent = t("Btn_RemoveService");
          btnSvc.className = "btn btn-danger-outline action-btn";
        }
      } else {
        $("txt-routing").textContent = t("Status_NotInstalled");
        setDot("dot-routing", "gray");
        if (!engineBusy) {
          btnStart.disabled = false;
          btnStart.textContent = t("Btn_StartZapret");
          btnStart.className = "btn btn-primary action-btn";
          btnSvc.disabled = false;
          btnSvc.textContent = t("Btn_InstallService");
          btnSvc.className = "btn btn-secondary action-btn";
        }
      }

      // Running service pill
      const count = (s.isServiceRunning ? 1 : 0) + (s.isDnscryptRunning ? 1 : 0);
      if (count > 1) {
        $("txt-service").textContent = t("Status_MultipleServices", count);
        setDot("dot-service", "green");
      } else if (s.isServiceRunning) {
        $("txt-service").textContent = t("Status_OneServiceZapret");
        setDot("dot-service", "green");
      } else if (s.isDnscryptRunning) {
        $("txt-service").textContent = t("Status_OneServiceDnscrypt");
        setDot("dot-service", "green");
      } else {
        $("txt-service").textContent = s.isProcessRunning ? t("Status_OneProcess") : t("Status_ZeroService");
        setDot("dot-service", s.isProcessRunning ? "amber" : "gray");
      }

      // DNS pill & DNSCrypt button
      const dnsText =
        s.dnsSummary === "DHCP"
          ? t("Dns_AutoDhcp")
          : s.dnsSummary === "DHCP_ROUTER"
          ? t("Dns_AutoDhcpRouter")
          : s.dnsSummary === "DNSCrypt_Custom"
          ? t("Dns_DnscryptCustom")
          : s.dnsSummary;
      $("txt-dns").textContent = dnsText;
      setDot("dot-dns", s.dnsIsWarning ? "red" : "green");
      const btnDc = $("btn-quick-dnscrypt");
      if (!dnsSwitchBusy) {
        btnDc.disabled = false;
        if (s.isDnscryptRunning) {
          btnDc.textContent = t("Btn_RemoveDnscrypt");
          btnDc.className = "btn btn-danger-outline action-btn";
        } else {
          btnDc.textContent = t("Btn_InstallDnscrypt");
          btnDc.className = "btn btn-secondary action-btn";
        }
      }

      // WinDivert
      $("txt-windivert").textContent = s.windivertPresent ? t("Status_Installed") : t("Status_Missing");
      setDot("dot-windivert", s.windivertPresent ? "green" : "amber");

      // LAN
      const btnLan = $("btn-toggle-lan");
      if (sysInfo && sysInfo.platform !== "windows") {
        $("txt-lan").textContent = t("Status_WindowsOnly");
        setDot("dot-lan", "gray");
        btnLan.disabled = true;
        btnLan.textContent = t("Status_WindowsOnly");
        btnLan.className = "btn btn-secondary";
      } else {
        if (s.isLanActive) {
          $("txt-lan").textContent = t("Status_Active");
          setDot("dot-lan", "green");
        } else {
          $("txt-lan").textContent = t("Status_Off");
          setDot("dot-lan", "gray");
        }
        if (!lanBusy) {
          btnLan.disabled = false;
          if (s.isLanActive) {
            btnLan.textContent = t("Btn_StopLan");
            btnLan.className = "btn btn-danger";
          } else {
            btnLan.textContent = t("Btn_StartLan");
            btnLan.className = "btn btn-primary";
          }
        }
      }

      // Subtitle
      if (!engineBusy) {
        if (s.isServiceRunning) $("dashboard-subtitle").textContent = t("Overview_ServiceSubtitle");
        else if (s.isProcessRunning) $("dashboard-subtitle").textContent = t("Overview_ProcessSubtitle");
        else if (s.isServiceInstalled) $("dashboard-subtitle").textContent = t("Overview_ServiceStoppedSubtitle");
        else $("dashboard-subtitle").textContent = t("Overview_ReadySubtitle");
      }
    } catch (err) {
      $("overview-error-text").textContent = t("Err_LoadFailed", String(err));
      banner.classList.remove("hidden");
    }
  }

  async function loadHostlists() {
    try {
      const [hostlist, excludelist] = await invoke("get_hostlists");
      $("txt-hostlist").value = hostlist;
      $("txt-excludelist").value = excludelist;
    } catch {}
  }

  async function loadAboutInfo() {
    try {
      sysInfo = await invoke("get_system_info");
      applyPlatformLabels();
    } catch {}
  }

  async function runUpdateCheck(silent) {
    if (updateCheckBusy) return;
    updateCheckBusy = true;
    const btnCheck = $("btn-check-updates");
    if (!silent && btnCheck) btnCheck.disabled = true;
    try {
      const res = await invoke("check_updates");
      if (res.hasUpdate) {
        if (silent && document.querySelector("dialog[open]")) return;
        showUpdateModal(res);
      } else if (!silent) {
        await showMessage(t("Dialog_UpToDateText", res.currentVersion), t("Dialog_UpToDateTitle"), "ok", "info");
      }
    } catch {
      if (!silent) {
        await showMessage(t("Dialog_UpdateCheckFailed"), t("Dialog_Error"), "ok", "info");
      }
    } finally {
      updateCheckBusy = false;
      if (btnCheck) btnCheck.disabled = false;
    }
  }

  /* -------- Console Polling -------- */
  async function pollConsole() {
    try {
      const snap = await invoke("read_console_logs");
      if (snap.fileSize !== lastLogSize) {
        lastLogSize = snap.fileSize;
        const el = $("txt-live-console");
        el.value = snap.content;
        el.scrollTop = el.scrollHeight;
      }
    } catch {}
  }

  function startConsoleTimer() {
    if (consoleTimer) return;
    lastLogSize = -1;
    pollConsole();
    consoleTimer = setInterval(pollConsole, 1000);
  }

  function stopConsoleTimer() {
    if (!consoleTimer) return;
    clearInterval(consoleTimer);
    consoleTimer = null;
  }

  /* -------- Navigation -------- */
  function switchPage(pageName) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      const active = b.dataset.page === pageName;
      b.classList.toggle("active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".page").forEach((p) => {
      p.classList.toggle("active", p.id === `page-${pageName}`);
    });
    const content = document.querySelector(".content");
    if (content) content.scrollTop = 0;
    if (pageName === "console") startConsoleTimer();
    else stopConsoleTimer();
    if (pageName === "about") loadAboutInfo();
  }

  /* -------- Wire Events -------- */
  async function wireEvents() {
    // Graceful icon fallback without inline CSP-violating onerror attributes
    document.querySelectorAll("img.brand-icon, img.brand-icon-lg").forEach((img) => {
      img.addEventListener("error", () => {
        img.style.display = "none";
      });
    });

    // Retry overview dashboard load
    $("btn-retry-dashboard").addEventListener("click", async () => {
      await refreshDashboard();
      try {
        await loadPresets();
      } catch {}
    });

    // Window controls
    $("btn-minimize").addEventListener("click", () => getCurrentWindow().minimize());
    $("btn-close").addEventListener("click", () => getCurrentWindow().close());

    // Navigation
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchPage(btn.dataset.page));
    });

    // Language switch (refreshDashboard BEFORE loadPresets so activeStrategy matches new locale)
    $("cmb-language").addEventListener("change", async (e) => {
      lang = e.target.value;
      try {
        await invoke("set_language", { lang });
      } catch (err) {
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      }
      applyI18n();
      await refreshDashboard();
      try {
        await loadPresets();
      } catch {}
    });

    function formatBackendLaunchError(err, isService) {
      const msg = String(err || "");
      const isUnix = sysInfo && sysInfo.platform !== "windows";
      if (msg.startsWith("BLOCKCHECK_RUNNING:")) {
        return t("Msg_BlockcheckRunning");
      }
      if (msg.startsWith("MISSING_RUNTIME_FILES:")) {
        return t(
          isUnix ? "Msg_MissingRuntimeFiles_Unix" : "Msg_MissingRuntimeFiles",
          msg.slice("MISSING_RUNTIME_FILES:".length).trim()
        );
      }
      if (msg.startsWith("SERVICE_START_FAILED:")) {
        const detail = msg.slice("SERVICE_START_FAILED:".length).trim();
        return detail
          ? t(isUnix ? "Msg_ServiceStartFailDetail_Unix" : "Msg_ServiceStartFailDetail", detail)
          : t("Msg_ServiceStartFail");
      }
      if (msg.startsWith("START_FAILED:") || msg.startsWith("SPAWN_ERROR:")) {
        const detail = msg.replace(/^(START_FAILED|SPAWN_ERROR):/, "").replace("|", " — ").trim();
        return isService
          ? t(isUnix ? "Msg_ServiceStartFailDetail_Unix" : "Msg_ServiceStartFailDetail", detail)
          : t(isUnix ? "Msg_ZapretStartFailDetail_Unix" : "Msg_ZapretStartFailDetail", detail);
      }
      return msg;
    }

    // Quick Start (disable immediately BEFORE awaiting IPC to prevent double-click race)
    $("btn-quick-start").addEventListener("click", async () => {
      const btn = $("btn-quick-start");
      if (engineBusy || strategySwitchBusy || btn.disabled) return;
      engineBusy = true;
      btn.disabled = true;
      $("btn-quick-service").disabled = true;
      setStrategyControlsDisabled(true);
      let isServiceCtx = false;
      try {
        const state = await invoke("get_dashboard_state");
        isServiceCtx = state.isServiceInstalled;
        if (state.isServiceRunning) {
          btn.textContent = t("Status_Stopping");
          $("dashboard-subtitle").textContent = t("Overview_StoppingSubtitle");
          await invoke("stop_service");
        } else if (state.isProcessRunning) {
          btn.textContent = t("Status_Stopping");
          $("dashboard-subtitle").textContent = t("Overview_StoppingSubtitle");
          await invoke("stop_zapret");
        } else if (state.isServiceInstalled) {
          btn.textContent = t("Status_Starting");
          $("dashboard-subtitle").textContent = t("Overview_StartingSubtitle");
          const ok = await invoke("start_service");
          if (!ok) {
            await showMessage(t("Msg_ServiceStartFail"), t("Dialog_Warning"), "ok", "warning");
          }
        } else {
          btn.textContent = t("Status_Starting");
          $("dashboard-subtitle").textContent = t("Overview_StartingSubtitle");
          const ok = await invoke("start_zapret");
          if (!ok) {
            await showMessage(t("Msg_ZapretStartFail"), t("Dialog_Error"), "ok", "error");
          }
        }
      } catch (err) {
        const msg = String(err);
        if (msg.includes("CONFLICT_WINWS2")) {
          const r = await showMessage(t("Msg_ConflictDetected"), t("Dialog_Error"), "yesno", "error", true);
          if (r === "yes") await invoke("restart_computer");
        } else {
          await showMessage(formatBackendLaunchError(err, isServiceCtx), t("Dialog_Error"), "ok", "error");
        }
      } finally {
        engineBusy = false;
        setStrategyControlsDisabled(false);
        await refreshDashboard();
      }
    });

    // System Service (disable immediately BEFORE awaiting IPC)
    $("btn-quick-service").addEventListener("click", async () => {
      const btn = $("btn-quick-service");
      if (engineBusy || strategySwitchBusy || btn.disabled) return;
      engineBusy = true;
      btn.disabled = true;
      $("btn-quick-start").disabled = true;
      setStrategyControlsDisabled(true);
      try {
        const state = await invoke("get_dashboard_state");
        let modalArgs = null;
        if (state.isServiceInstalled || state.isServiceRunning) {
          btn.textContent = t("Status_Removing");
          await invoke("remove_service");
          modalArgs = [t("Msg_ServiceRemoved"), t("Dialog_Info"), "ok", "info"];
        } else {
          btn.textContent = t("Status_Installing");
          const ok = await invoke("install_service");
          modalArgs = [
            ok ? t("Msg_ServiceInstalled") : t("Msg_ServiceStartFail"),
            ok ? t("Dialog_Success") : t("Dialog_Warning"),
            "ok",
            ok ? "success" : "warning"
          ];
        }
        engineBusy = false;
        setStrategyControlsDisabled(false);
        await refreshDashboard();
        if (modalArgs) await showMessage(...modalArgs);
      } catch (err) {
        engineBusy = false;
        setStrategyControlsDisabled(false);
        await refreshDashboard();
        const msg = String(err);
        if (msg.includes("CONFLICT_WINWS2")) {
          const r = await showMessage(t("Msg_ConflictDetected"), t("Dialog_Error"), "yesno", "error", true);
          if (r === "yes") await invoke("restart_computer");
        } else {
          await showMessage(formatBackendLaunchError(err, true), t("Dialog_Error"), "ok", "error");
        }
      } finally {
        if (engineBusy) {
          engineBusy = false;
          setStrategyControlsDisabled(false);
          await refreshDashboard();
        }
      }
    });

    // DNSCrypt toggle (shares dnsSwitchBusy with DNS page buttons so dashboard-dirty cannot re-enable mid-IPC)
    $("btn-quick-dnscrypt").addEventListener("click", async () => {
      const btn = $("btn-quick-dnscrypt");
      if (dnsSwitchBusy || btn.disabled) return;
      dnsSwitchBusy = true;
      setDnsBtnsDisabled(true);
      try {
        const state = await invoke("get_dashboard_state");
        let modalArgs = null;
        if (state.isDnscryptRunning) {
          btn.textContent = t("Status_Removing");
          await invoke("remove_dnscrypt");
          modalArgs = [t("Msg_DnscryptRemoved"), t("Dialog_Info"), "ok", "info"];
        } else {
          btn.textContent = t("Status_Installing");
          const ok = await invoke("install_dnscrypt");
          modalArgs = [
            ok ? t("Msg_DnscryptInstalled") : t("Msg_DnscryptFail"),
            ok ? t("Dialog_Success") : t("Dialog_Error"),
            "ok",
            ok ? "success" : "error"
          ];
        }
        dnsSwitchBusy = false;
        setDnsBtnsDisabled(false);
        await refreshDashboard();
        if (modalArgs) await showMessage(...modalArgs);
      } catch (err) {
        dnsSwitchBusy = false;
        setDnsBtnsDisabled(false);
        await refreshDashboard();
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        if (dnsSwitchBusy) {
          dnsSwitchBusy = false;
          setDnsBtnsDisabled(false);
          await refreshDashboard();
        }
      }
    });

    // Strategy selects & live-apply controls (serialized against overlapping IPC / pkexec prompts)
    $("cmb-overview-strategy").addEventListener("change", async (e) => {
      if (isSyncing || strategySwitchBusy || engineBusy) return;
      const sel = e.target.value;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("set_active_strategy", { presetName: sel });
        activeStrategy = sel;
        await refreshDashboard();
        await loadPresets();
      } catch (err) {
        await refreshDashboard();
        await loadPresets();
        await showMessage(formatBackendLaunchError(err, false), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    $("cmb-strategy-preset").addEventListener("change", async (e) => {
      if (isSyncing) return;
      const sel = e.target.value;
      try {
        $("txt-strategy-params").value = await invoke("get_preset_strategy", { presetName: sel });
        $("btn-delete-strategy").disabled = strategySwitchBusy || sel === activeStrategy;
      } catch (err) {
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      }
    });

    $("cmb-filter-mode").addEventListener("change", async (e) => {
      if (isSyncing || strategySwitchBusy || engineBusy) return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("set_filter_mode", { mode: Number(e.target.value) });
        await refreshDashboard();
      } catch (err) {
        await refreshDashboard();
        await showMessage(formatBackendLaunchError(err, false), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    // Activate selected preset directly from Packet Rules page
    $("btn-activate-preset").addEventListener("click", async () => {
      if (strategySwitchBusy || engineBusy) return;
      const sel = $("cmb-strategy-preset").value;
      if (!sel) return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("set_active_strategy", { presetName: sel });
        activeStrategy = sel;
        await refreshDashboard();
        await loadPresets();
        await showMessage(t("Msg_PresetActivated"), t("Dialog_Success"), "ok", "success");
      } catch (err) {
        await refreshDashboard();
        await loadPresets();
        await showMessage(formatBackendLaunchError(err, false), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    // Save / Delete / Restore presets
    $("btn-save-strategy").addEventListener("click", async () => {
      if (strategySwitchBusy || engineBusy) return;
      const params = $("txt-strategy-params").value.trim();
      if (!params) {
        await showMessage(t("Msg_EmptyParams"), t("Dialog_Error"), "ok", "error");
        return;
      }
      const sel = $("cmb-strategy-preset").value || "";
      const cleaned = sel.replace(/^\[[^\]]+\]\s*/, "");
      const name = await showInput(t("Msg_SaveStrategyTitle"), t("Msg_SaveStrategyPrompt"), cleaned);
      if (!name) return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        const key = await invoke("save_custom_profile", {
          name,
          parameters: params,
          applyNow: false
        });
        activeStrategy = key;
        await refreshDashboard();
        await loadPresets();
        await showMessage(t("Msg_ProfileSaved"), t("Dialog_Success"), "ok", "success");
      } catch (err) {
        await refreshDashboard();
        await loadPresets();
        await showMessage(formatBackendLaunchError(err, false), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    $("btn-delete-strategy").addEventListener("click", async () => {
      if (strategySwitchBusy || engineBusy) return;
      const sel = $("cmb-strategy-preset").value;
      if (!sel || sel === activeStrategy) return;
      const r = await showMessage(
        t("Msg_ProfileDeleteConfirm", sel),
        t("Msg_ProfileDeleteTitle"),
        "yesno",
        "warning",
        true
      );
      if (r !== "yes") return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("delete_strategy_preset", { presetName: sel });
        await refreshDashboard();
        await loadPresets();
        await showMessage(t("Msg_ProfileDeleted"), t("Dialog_Success"), "ok", "success");
      } catch (err) {
        await refreshDashboard();
        await loadPresets();
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    $("btn-restore-defaults").addEventListener("click", async () => {
      if (strategySwitchBusy || engineBusy) return;
      const r = await showMessage(
        t("Msg_DefaultsRestoredConfirm"),
        t("Msg_DefaultsRestoredTitle"),
        "yesno",
        "info"
      );
      if (r !== "yes") return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("restore_default_presets");
        await refreshDashboard();
        await loadPresets();
        await showMessage(t("Msg_DefaultsRestoredSuccess"), t("Dialog_Success"), "ok", "success");
      } catch (err) {
        await refreshDashboard();
        await loadPresets();
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    // Hostlists
    $("btn-save-hostlist").addEventListener("click", async () => {
      if (strategySwitchBusy) return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("save_hostlist", { content: $("txt-hostlist").value });
        await showMessage(t("Msg_HostlistSaved"), t("Dialog_Info"), "ok", "success");
      } catch (err) {
        await refreshDashboard();
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });
    $("btn-save-excludelist").addEventListener("click", async () => {
      if (strategySwitchBusy) return;
      strategySwitchBusy = true;
      setStrategyControlsDisabled(true);
      try {
        await invoke("save_excludelist", { content: $("txt-excludelist").value });
        await showMessage(t("Msg_ExcludelistSaved"), t("Dialog_Info"), "ok", "success");
      } catch (err) {
        await refreshDashboard();
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        strategySwitchBusy = false;
        setStrategyControlsDisabled(false);
      }
    });

    // DNS actions
    $("btn-test-dns").addEventListener("click", async () => {
      const btn = $("btn-test-dns");
      btn.disabled = true;
      btn.textContent = t("Status_Testing");
      try {
        const res = await invoke("test_dns_poisoning");
        const lines = res.checks.map((c) => {
          if (c.error) return `⚠ ${c.domain} → ${t("Dns_UnresolvedTag")} (${c.elapsedMs}ms): ${c.error}`;
          const tag = c.poisoned ? t("Dns_PoisonedTag") : t("Dns_CleanTag");
          const sym = c.poisoned ? "✕" : "✓";
          return `${sym} ${c.domain} → ${c.ips.join(", ")} (${c.elapsedMs}ms) [${tag}]`;
        });
        const offline = !res.isPoisoned && res.successfulTests === 0;
        const summary = res.isPoisoned
          ? t("Dns_PoisonedSummary")
          : offline
          ? t("Dns_OfflineSummary")
          : t("Dns_CleanSummary", res.successfulTests, res.totalTests);
        const body = `${summary}\n\n${t("Dns_TotalResponseTime", res.elapsedMs)}\n\n${lines.join("\n")}`;
        await showMessage(
          body,
          res.isPoisoned ? t("Title_DnsThreat") : t("Title_DnsReport"),
          "ok",
          res.isPoisoned || offline ? "warning" : "success"
        );
      } catch (err) {
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        btn.disabled = false;
        btn.textContent = t("Btn_TestDns");
      }
    });

    $("btn-apply-dnscrypt-server").addEventListener("click", async () => {
      if (dnsSwitchBusy) return;
      const server = $("inp-dnscrypt-server").value.trim() || "Google";
      dnsSwitchBusy = true;
      setDnsBtnsDisabled(true);
      let ok = false;
      let errMsg = null;
      try {
        await invoke("change_dnscrypt_server", { server });
        ok = true;
      } catch (err) {
        errMsg = String(err);
      } finally {
        dnsSwitchBusy = false;
        setDnsBtnsDisabled(false);
        await refreshDashboard();
      }
      if (ok) {
        await showMessage(t("Msg_DnscryptServerChanged"), t("Dialog_Success"), "ok", "success");
      } else if (errMsg !== null) {
        await showMessage(errMsg, t("Dialog_Error"), "ok", "error");
      }
    });

    const bindDns = (id, provider) => {
      $(id).addEventListener("click", async () => {
        if (dnsSwitchBusy) return;
        dnsSwitchBusy = true;
        setDnsBtnsDisabled(true);
        let outcome = null;
        let errMsg = null;
        try {
          if (provider === "dhcp") {
            const state = await invoke("get_dashboard_state");
            if (state.isDnscryptRunning) {
              const r = await showMessage(t("Msg_DnscryptConflict"), t("Dialog_Warning"), "yesno", "warning", true);
              if (r !== "yes") return;
              // remove_dnscrypt already resets system DNS to DHCP inside the same privileged session (no double prompt)
              await invoke("remove_dnscrypt");
              outcome = "dnscrypt_removed";
              return;
            }
          }
          outcome = await invoke("set_dns_provider", { provider });
        } catch (err) {
          errMsg = String(err);
        } finally {
          dnsSwitchBusy = false;
          setDnsBtnsDisabled(false);
          await refreshDashboard();
        }
        if (errMsg !== null) {
          await showMessage(errMsg, t("Dialog_Error"), "ok", "error");
        } else if (outcome === "dnscrypt_removed") {
          await showMessage(t("Msg_DnscryptRemoved"), t("Dialog_Info"), "ok", "info");
        } else if (outcome === "dnscrypt_switched") {
          await showMessage(t("Msg_DnscryptServerChanged"), t("Dialog_Success"), "ok", "success");
        } else if (outcome !== null) {
          if (provider === "dhcp") {
            await showMessage(t("Msg_DnsDhcpSet"), t("Dialog_Info"), "ok", "info");
          } else {
            await showMessage(t("Msg_DnsSetOk"), t("Dialog_Success"), "ok", "success");
          }
        }
      });
    };
    bindDns("btn-dns-google", "google");
    bindDns("btn-dns-cloudflare", "cloudflare");
    bindDns("btn-dns-adguard", "adguard");
    bindDns("btn-dns-quad9", "quad9");
    bindDns("btn-dns-dhcp", "dhcp");

    // LAN Sharing (guarded with lanBusy so dashboard-dirty cannot re-enable mid-IPC)
    $("btn-toggle-lan").addEventListener("click", async () => {
      const btn = $("btn-toggle-lan");
      if (lanBusy || btn.disabled) return;
      lanBusy = true;
      btn.disabled = true;
      try {
        const state = await invoke("get_dashboard_state");
        if (state.isLanActive) {
          btn.textContent = t("Status_Stopping");
          await invoke("stop_lan_share");
        } else {
          const npcap = await invoke("is_npcap_installed");
          if (!npcap) {
            const r = await showMessage(t("Msg_NpcapNotFound"), "Npcap", "yesno", "warning");
            if (r === "yes") await openUrl("https://npcap.com/#download");
            return;
          }
          const hasRule = await invoke("has_lan_firewall_rule");
          if (!hasRule) {
            await showMessage(t("Msg_FirewallPrompt"), "Firewall", "ok", "info");
          }
          btn.textContent = t("Status_Starting");
          const started = await invoke("start_lan_share");
          if (!started) {
            await showMessage(t("Msg_LanStartFail"), t("Dialog_Error"), "ok", "error");
          }
        }
      } catch (err) {
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      } finally {
        lanBusy = false;
        await refreshDashboard();
      }
    });

    // Blockcheck Analysis
    $("btn-start-analysis").addEventListener("click", async () => {
      const btn = $("btn-start-analysis");
      if (isAnalysisRunning) {
        analysisCancelled = true;
        btn.disabled = true;
        $("txt-analysis-status").textContent = t("Analysis_StatusStopping");
        invoke("stop_blockcheck");
        return;
      }
      if (engineBusy || strategySwitchBusy) return;

      analysisCancelled = false;
      isAnalysisRunning = true;
      btn.textContent = t("Btn_StopAnalysis");
      btn.className = "btn btn-danger mb-12";
      $("analysis-progress").classList.remove("hidden");
      $("txt-analysis-status").textContent = t("Analysis_StatusPreparing");
      $("txt-analysis-log").value = "Blockcheck2...\n";

      const mode = document.querySelector('input[name="scan-mode"]:checked')?.value || "fast";
      const targetDomain = $("txt-target-domain").value.trim();

      try {
        $("txt-analysis-status").textContent = t("Analysis_StatusRunning");
        const strategies = await invoke("start_blockcheck", { mode, targetDomain });

        if (analysisCancelled) {
          $("txt-analysis-status").textContent = t("Analysis_StatusStopped");
          return;
        }

        $("txt-analysis-status").textContent = t("Analysis_StatusCompleted");
        // Reset analysis button & hide progress bar BEFORE opening ProfileSaveModal / NoStrategies modal
        isAnalysisRunning = false;
        btn.disabled = false;
        btn.textContent = t("Btn_StartAnalysis");
        btn.className = "btn btn-primary mb-12";
        $("analysis-progress").classList.add("hidden");

        if (strategies && strategies.length > 0) {
          const logEl = $("txt-analysis-log");
          logEl.value += `\n=========================\n${t("Log_FoundStrategies")}\n${strategies.join("\n")}\n`;
          logEl.scrollTop = logEl.scrollHeight;

          const picked = await showProfileSaveModal(strategies);
          if (picked) {
            strategySwitchBusy = true;
            setStrategyControlsDisabled(true);
            try {
              const key = await invoke("save_custom_profile", {
                name: picked.name,
                parameters: picked.strategy,
                applyNow: picked.applyNow
              });
              activeStrategy = key;
              await refreshDashboard();
              await loadPresets();
              await showMessage(t("Msg_ProfileSaved"), t("Dialog_Success"), "ok", "success");
            } catch (saveErr) {
              await refreshDashboard();
              await loadPresets();
              throw saveErr;
            } finally {
              strategySwitchBusy = false;
              setStrategyControlsDisabled(false);
            }
          }
        } else {
          await showMessage(t("Msg_NoStrategiesFound"), t("Dialog_Info"), "ok", "info");
        }
      } catch (err) {
        const msg = String(err);
        if (msg.startsWith("CYGWIN_MISSING:")) {
          const key = sysInfo && sysInfo.platform === "linux" ? "Msg_BashMissing_Linux" : "Msg_CygwinMissing";
          await showMessage(t(key, msg.replace("CYGWIN_MISSING:", "")), t("Dialog_Error"), "ok", "error");
        } else if (msg.includes("BLOCKCHECK_AUTH_CANCELLED")) {
          $("txt-analysis-status").textContent = t("Analysis_StatusStopped");
          await showMessage(t("Msg_BlockcheckAuthCancelled"), t("Dialog_Warning"), "ok", "warning");
        } else if (msg.startsWith("BLOCKCHECK_FAILED:")) {
          const detail = msg.slice("BLOCKCHECK_FAILED:".length).replace("|", " — ").trim();
          $("txt-analysis-status").textContent = t("Analysis_StatusStopped");
          await showMessage(t("Msg_BlockcheckFailed", detail), t("Dialog_Error"), "ok", "error");
        } else {
          await showMessage(
            formatBackendLaunchError(err, msg.startsWith("SERVICE_START_FAILED:")),
            t("Dialog_Error"),
            "ok",
            "error"
          );
        }
      } finally {
        isAnalysisRunning = false;
        btn.disabled = false;
        btn.textContent = t("Btn_StartAnalysis");
        btn.className = "btn btn-primary mb-12";
        $("analysis-progress").classList.add("hidden");
        await refreshDashboard();
      }
    });

    // Console
    $("btn-open-log-dir").addEventListener("click", async () => {
      try {
        await invoke("open_log_dir");
      } catch (err) {
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      }
    });
    $("btn-clear-logs").addEventListener("click", async () => {
      try {
        await invoke("clear_console_logs");
        $("txt-live-console").value = "";
        lastLogSize = 0;
      } catch (err) {
        await showMessage(String(err), t("Dialog_Error"), "ok", "error");
      }
    });

    // Recovery (confirmed before destructive cleanup, platform-specific body)
    $("btn-full-cleanup").addEventListener("click", async () => {
      if (engineBusy || dnsSwitchBusy || lanBusy || strategySwitchBusy) return;
      const bodyKey =
        sysInfo && sysInfo.platform === "linux"
          ? "Msg_CleanupConfirmBody_Linux"
          : sysInfo && sysInfo.platform === "macos"
          ? "Msg_CleanupConfirmBody_Macos"
          : "Msg_CleanupConfirmBody";
      const confirmRes = await showMessage(
        t(bodyKey),
        t("Msg_CleanupConfirmTitle"),
        "yesno",
        "warning",
        true
      );
      if (confirmRes !== "yes") return;
      if (engineBusy || dnsSwitchBusy || lanBusy || strategySwitchBusy) return;

      const btn = $("btn-full-cleanup");
      engineBusy = true;
      dnsSwitchBusy = true;
      lanBusy = true;
      strategySwitchBusy = true;
      btn.disabled = true;
      btn.textContent = t("Status_Cleaning");
      $("btn-quick-start").disabled = true;
      $("btn-quick-service").disabled = true;
      $("btn-toggle-lan").disabled = true;
      setDnsBtnsDisabled(true);
      setStrategyControlsDisabled(true);

      let cleanupErr = null;
      try {
        await invoke("run_deep_cleanup");
      } catch (err) {
        cleanupErr = err;
      } finally {
        engineBusy = false;
        dnsSwitchBusy = false;
        lanBusy = false;
        strategySwitchBusy = false;
        btn.disabled = false;
        btn.textContent = t("Btn_FullCleanup");
        setDnsBtnsDisabled(false);
        setStrategyControlsDisabled(false);
        await refreshDashboard();
      }
      if (cleanupErr) {
        await showMessage(String(cleanupErr), t("Dialog_Error"), "ok", "error");
      } else {
        await showMessage(t("Msg_CleanupDone"), t("Title_CleanupDone"), "ok", "success");
      }
    });

    // About & Updates
    $("btn-open-repo").addEventListener("click", () => openUrl(REPO_URL));
    $("btn-check-updates").addEventListener("click", () => runUpdateCheck(false));

    $("upd-close-x").addEventListener("click", () => {
      if (!isUpdating) $("modal-update").close();
    });
    $("upd-later").addEventListener("click", () => {
      if (!isUpdating) $("modal-update").close();
    });
    $("upd-open-github").addEventListener("click", async () => {
      const url = (latestUpdateInfo && latestUpdateInfo.releaseUrl) || `${REPO_URL}/releases/latest`;
      await openUrl(url);
    });
    // Delegated link click inside rendered Markdown release notes
    $("upd-notes").addEventListener("click", async (e) => {
      const a = e.target.closest("a.md-link");
      if (!a) return;
      e.preventDefault();
      const href = a.dataset.href;
      if (href && href.startsWith("https://")) {
        await openUrl(href);
      }
    });

    $("upd-download").addEventListener("click", async () => {
      if (isUpdating) return;
      if (!latestUpdateInfo || !latestUpdateInfo.downloadUrl || !latestUpdateInfo.assetName) {
        const url = (latestUpdateInfo && latestUpdateInfo.releaseUrl) || `${REPO_URL}/releases/latest`;
        await openUrl(url);
        $("modal-update").close();
        return;
      }

      isUpdating = true;
      $("upd-close-x").disabled = true;
      $("upd-later").disabled = true;
      $("upd-open-github").disabled = true;
      $("upd-download").disabled = true;
      $("upd-error").textContent = "";
      $("upd-error").classList.add("hidden");
      $("upd-progress-wrap").classList.remove("hidden");
      $("upd-progress").classList.remove("indeterminate");
      $("upd-progress-fill").style.transform = "scaleX(0)";
      $("upd-status").textContent = t("Update_DownloadingUnknown", "0 B");

      try {
        const autoExit = await invoke("download_and_install_update", {
          downloadUrl: latestUpdateInfo.downloadUrl,
          assetName: latestUpdateInfo.assetName,
          expectedSha256: latestUpdateInfo.expectedSha256 || null
        });
        if (autoExit) {
          $("upd-status").textContent = t("Update_Installing");
        } else {
          isUpdating = false;
          $("upd-close-x").disabled = false;
          $("upd-later").disabled = false;
          $("upd-open-github").disabled = false;
          $("upd-download").disabled = false;
          $("upd-progress").classList.remove("indeterminate");
          $("upd-status").textContent =
            sysInfo && sysInfo.platform === "macos"
              ? t("Update_OpenedMacos")
              : t("Update_OpenedLinux", latestUpdateInfo.assetName);
        }
      } catch (err) {
        isUpdating = false;
        $("upd-close-x").disabled = false;
        $("upd-later").disabled = false;
        $("upd-open-github").disabled = false;
        $("upd-download").disabled = false;
        $("upd-progress").classList.remove("indeterminate");
        $("upd-error").textContent = t("Update_Failed", String(err));
        $("upd-error").classList.remove("hidden");
      }
    });

    // Backend events (registered concurrently to eliminate sequential startup IPC waterfall)
    await Promise.all([
      listen("update-progress", (ev) => {
        const p = ev.payload;
        if (!p) return;
        $("upd-progress-wrap").classList.remove("hidden");
        if (p.stage === "downloading") {
          if (p.totalBytes > 0) {
            $("upd-progress").classList.remove("indeterminate");
            $("upd-progress").setAttribute("aria-valuenow", String(p.percent));
            $("upd-progress-fill").style.transform = `scaleX(${p.percent / 100})`;
            $("upd-status").textContent = t(
              "Update_Downloading",
              formatBytes(p.downloadedBytes),
              formatBytes(p.totalBytes),
              p.percent
            );
          } else {
            $("upd-progress-fill").style.transform = "";
            $("upd-progress").classList.add("indeterminate");
            $("upd-status").textContent = t("Update_DownloadingUnknown", formatBytes(p.downloadedBytes));
          }
        } else if (p.stage === "verifying") {
          $("upd-progress-fill").style.transform = "";
          $("upd-progress").classList.add("indeterminate");
          $("upd-status").textContent = t("Update_Verifying");
        } else if (p.stage === "installing") {
          $("upd-progress").classList.remove("indeterminate");
          $("upd-progress").setAttribute("aria-valuenow", "100");
          $("upd-progress-fill").style.transform = "scaleX(1)";
          $("upd-status").textContent = t("Update_Installing");
        }
      }),
      listen("traffic-update", (ev) => {
        const d = ev.payload;
        $("traffic-text").textContent = `↓ ${formatBytes(d.downBytesPerSec)}/s  ↑ ${formatBytes(d.upBytesPerSec)}/s`;
        setDot("traffic-dot", d.isActive ? "green" : "gray");
      }),
      listen("blockcheck-event", (ev) => {
        const p = ev.payload;
        if ((p.kind === "line" || p.kind === "error") && p.line != null) {
          const logEl = $("txt-analysis-log");
          logEl.value += `${p.line}\n`;
          logEl.scrollTop = logEl.scrollHeight;
        } else if (p.kind === "cancelled") {
          analysisCancelled = true;
          $("txt-analysis-status").textContent = t("Analysis_StatusStopped");
        }
      }),
      listen("dashboard-dirty", () => refreshDashboard()),
      listen("app-closing", (ev) => {
        const overlay = $("closing-overlay");
        if (overlay) overlay.classList.toggle("hidden", !ev.payload);
      }),
      listen("close-aborted", async (ev) => {
        const overlay = $("closing-overlay");
        if (overlay) overlay.classList.add("hidden");
        await refreshDashboard();
        await showMessage(t("Msg_CloseAborted", String(ev.payload || "")), t("Dialog_Warning"), "ok", "warning");
      }),
      listen("zapret-crashed", async () => {
        await refreshDashboard();
        await showMessage(t("Msg_ZapretCrash"), t("Title_CrashWarning"), "ok", "warning");
      }),
      listen("dns-fallback", async () => {
        await refreshDashboard();
        await showMessage(t("Msg_DnsFallback"), t("Dialog_Warning"), "ok", "warning");
      })
    ]);
  }

  /* -------- Boot -------- */
  async function init() {
    let cfg = null;
    try {
      cfg = await invoke("load_config");
      lang = cfg.Language && window.I18N[cfg.Language] ? cfg.Language : "tr";
      if (cfg.ActiveStrategy) activeStrategy = cfg.ActiveStrategy;
    } catch {
      lang = "tr";
    }
    $("cmb-language").value = lang;
    applyI18n();

    // Register event listeners and load platform metadata/presets concurrently BEFORE
    // reading dashboard state, preventing non-Windows LAN UI flicker and missed `dashboard-dirty` events.
    await Promise.allSettled([
      wireEvents(),
      loadAboutInfo(),
      loadHostlists(),
      loadPresets()
    ]);
    await refreshDashboard();

    // Silent DNS poisoning check on startup (only alerts on confirmed poisoned IP, never when offline)
    setTimeout(async () => {
      try {
        if (document.querySelector("dialog[open]") || dnsSwitchBusy) return;
        const diag = await invoke("test_dns_poisoning");
        if (diag.isPoisoned && !document.querySelector("dialog[open]") && !dnsSwitchBusy) {
          const r = await showMessage(t("Msg_DnsPoisonFound"), t("Title_DnsThreat"), "yesno", "warning");
          if (r === "yes" && !dnsSwitchBusy) {
            dnsSwitchBusy = true;
            setDnsBtnsDisabled(true);
            let dnsErr = null;
            try {
              await invoke("set_dns_provider", { provider: "google" });
            } catch (err) {
              dnsErr = err;
            } finally {
              dnsSwitchBusy = false;
              setDnsBtnsDisabled(false);
              await refreshDashboard();
            }
            if (dnsErr) {
              await showMessage(String(dnsErr), t("Dialog_Error"), "ok", "error");
            }
          }
        }
      } catch {}
    }, 800);

    // Silent update check
    setTimeout(() => runUpdateCheck(true), 1500);
  }

  window.addEventListener("DOMContentLoaded", init);
})();
