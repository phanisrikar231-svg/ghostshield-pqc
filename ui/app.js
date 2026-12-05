(() => {
  "use strict";

  const state = {
    shield: null,
    rules: null,
    doh: null,
    pqc: null,
    tools: null,
    wgConfig: "",
    cloudInitYaml: "",
    oracleLoaded: false,
    bypassFilter: "",
    systemActionPending: false,
    dnsProbePending: false,
  };

  function hasTauri() {
    return Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);
  }

  async function invoke(cmd, args = {}) {
    if (!hasTauri()) {
      throw new Error(`Desktop backend unavailable for '${cmd}'`);
    }
    return window.__TAURI__.core.invoke(cmd, args);
  }

  function errorMessage(err) {
    if (err instanceof Error && err.message) return err.message;
    return String(err || "Something went wrong. Please try again.");
  }

  const toastEl = document.getElementById("toast");
  let toastTimer = null;
  function showToast(message) {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastEl.hidden = true;
    }, 3800);
  }

  async function copyText(text, label) {
    if (!text) {
      showToast(`Nothing to copy for ${label}`);
      return false;
    }
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Copied ${label}`);
      return true;
    } catch {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) {
          showToast(`Copied ${label}`);
          return true;
        }
      } catch {
        // Fall through to error toast below
      }
      showToast(`Could not copy ${label} — select the text manually`);
      return false;
    }
  }

  function setControlsDisabled(ids, disabled) {
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el) el.disabled = disabled;
    }
  }

  const SYSTEM_ACTION_CONTROLS = [
    "powerButton",
    "switchTunnel",
    "btnApplySystemTunnel",
    "btnDisconnectSystemTunnel",
    "btnEnableNftShield",
    "btnRemoveNftShield",
  ];

  async function runSystemAction(fn) {
    if (state.systemActionPending) return;
    state.systemActionPending = true;
    setControlsDisabled(SYSTEM_ACTION_CONTROLS, true);
    try {
      await fn();
    } finally {
      state.systemActionPending = false;
      setControlsDisabled(SYSTEM_ACTION_CONTROLS, false);
    }
  }

  function getProtectionSnapshot() {
    const s = state.shield;
    const pqc = state.pqc;
    const tools = state.tools;
    const shieldOn = Boolean(s && s.shield_enabled);
    const tunnelOn = Boolean(s && s.tunnel_enabled);
    const exitOnline = Boolean(!s || s.exit_node_online);
    const isPaired = Boolean(pqc && pqc.peer && pqc.peer.external_paired);
    const wgActive = Boolean(tools && tools.tunnel_interface_up);
    const tunnelReady = tunnelOn && isPaired && exitOnline;
    const effectivelyProtected = shieldOn || wgActive || tunnelReady;
    return {
      shieldOn,
      tunnelOn,
      exitOnline,
      isPaired,
      wgActive,
      tunnelReady,
      effectivelyProtected,
    };
  }

  // ---------------------------------------------------------------------------
  // Main Consumer View Rendering (Zero Technical Jargon)
  // ---------------------------------------------------------------------------
  function renderHeroAndCards() {
    const s = state.shield;
    const pqc = state.pqc;
    const tools = state.tools;
    if (!s) return;

    const {
      shieldOn,
      exitOnline,
      isPaired,
      wgActive,
      tunnelReady,
      effectivelyProtected,
    } = getProtectionSnapshot();

    // Big Power Button
    const powerBtn = document.getElementById("powerButton");
    const powerLabel = document.getElementById("powerBtnLabel");
    powerBtn.setAttribute("aria-pressed", String(effectivelyProtected));
    powerBtn.classList.toggle("is-protected", effectivelyProtected);
    powerBtn.classList.toggle("is-tunnel", wgActive || tunnelReady);
    powerBtn.classList.toggle("is-paused", !effectivelyProtected);
    powerLabel.textContent = effectivelyProtected ? "Protected" : "Unprotected";

    const actionLabel = (tools && tools.tunnel_action_label) || "Turn On System Tunnel";

    // Plain-English Headline & Subtitle
    const headline = document.getElementById("heroHeadline");
    const subtitle = document.getElementById("heroSubtitle");
    if (!exitOnline) {
      headline.textContent = shieldOn ? "Your connection is shielded" : "Exit server offline";
      subtitle.textContent = shieldOn
        ? "Your exit server went offline, so Tracker & Ad Shield stayed active to protect you automatically."
        : "Your exit server is offline and Tracker & Ad Shield is off. Tap the power button to turn local Shield protection back on.";
    } else if (wgActive) {
      headline.textContent = "Quantum Tunnel active";
      subtitle.textContent = shieldOn
        ? `Protected with quantum-safe encryption via your ${pqc ? pqc.peer.region : "private"} exit server and Tracker Shield.`
        : `Connected via your ${pqc ? pqc.peer.region : "private"} exit server. Turn on Tracker & Ad Shield below to also block trackers.`;
    } else if (shieldOn && tunnelReady) {
      headline.textContent = "Your connection is shielded";
      subtitle.textContent = `Server paired (${pqc.peer.region}). Click "${actionLabel}" below to route all traffic through WireGuard.`;
    } else if (tunnelReady) {
      headline.textContent = "Server paired and ready";
      subtitle.textContent = `Paired with ${pqc.peer.region}. Click "${actionLabel}" below or enable Tracker & Ad Shield.`;
    } else if (shieldOn) {
      headline.textContent = "Your connection is shielded";
      subtitle.textContent = "Trackers and ads are blocked on this device. Paste a server pairing code below to add a Quantum-Safe Tunnel.";
    } else {
      headline.textContent = "Protection is paused";
      subtitle.textContent = "Tap the power button above to turn Tracker & Ad Shield back on.";
    }

    document.getElementById("fallbackBanner").hidden = exitOnline;

    // Plain-English Hero Metrics
    document.getElementById("metricBlocked").textContent = String(s.stats.shield_blocked);
    document.getElementById("metricBypass").textContent = String(
      s.rule_counts.bypass_domains + s.rule_counts.bypass_apps
    );

    // Card 1: Tracker & Ad Shield
    const swShield = document.getElementById("switchShield");
    swShield.classList.toggle("is-on", shieldOn);
    swShield.setAttribute("aria-checked", String(shieldOn));
    const shieldChip = document.getElementById("shieldCountChip");
    shieldChip.textContent = shieldOn
      ? `${s.rule_counts.default_trackers + s.rule_counts.custom_blocked} filters on · ${s.stats.shield_blocked} blocked today`
      : "Tracker & Ad Shield is off";
    shieldChip.className = `status-chip ${shieldOn ? "is-good" : ""}`;

    // Card 2: Quantum-Safe Tunnel (visual state & aria-checked strictly synced)
    const swTunnel = document.getElementById("switchTunnel");
    const tunnelSwitchOn = wgActive || tunnelReady;
    swTunnel.classList.toggle("is-on", tunnelSwitchOn);
    swTunnel.setAttribute("aria-checked", String(tunnelSwitchOn));

    const tunnelChip = document.getElementById("tunnelStateChip");
    const btnApply = document.getElementById("btnApplySystemTunnel");
    const btnDisconnect = document.getElementById("btnDisconnectSystemTunnel");
    btnApply.textContent = actionLabel;

    if (wgActive) {
      tunnelChip.textContent = `Connected via WireGuard (${pqc ? pqc.peer.region : "private server"})`;
      tunnelChip.className = "status-chip is-good";
      btnApply.hidden = true;
      btnDisconnect.hidden = false;
    } else if (!exitOnline) {
      tunnelChip.textContent = "Exit server offline — Shield fallback active";
      tunnelChip.className = "status-chip is-warn";
      btnApply.hidden = false;
      btnDisconnect.hidden = true;
    } else if (isPaired) {
      tunnelChip.textContent = `Paired with ${pqc.peer.host} (${pqc.peer.region}) — ready to connect`;
      tunnelChip.className = "status-chip is-good";
      btnApply.hidden = false;
      btnDisconnect.hidden = true;
    } else if (tools && !tools.wireguard_ready) {
      const installHint =
        tools.platform === "windows"
          ? "Install WireGuard for Windows to enable the system tunnel"
          : tools.platform === "macos"
            ? "Install the WireGuard app for macOS to enable the system tunnel"
            : "Install wireguard-tools to enable the system tunnel";
      tunnelChip.textContent = installHint;
      tunnelChip.className = "status-chip is-warn";
      btnApply.hidden = false;
      btnDisconnect.hidden = true;
    } else {
      tunnelChip.textContent = "No exit server paired yet — paste a pairing code above";
      tunnelChip.className = "status-chip";
      btnApply.hidden = false;
      btnDisconnect.hidden = true;
    }

    // Footer plain tool status
    if (tools) {
      document.getElementById("systemToolsFoot").textContent = tools.plain_summary;
    }
  }

  function renderPillList(containerId, listName, items, filterText = "") {
    const el = document.getElementById(containerId);
    if (!el) return;
    const query = filterText.trim().toLowerCase();
    const filtered = query ? items.filter((x) => x.toLowerCase().includes(query)) : items;

    if (filtered.length === 0) {
      const empty = document.createElement("span");
      empty.className = "status-chip";
      empty.textContent = query ? "No matching entries — click Add to include it" : "None added";
      el.replaceChildren(empty);
      return;
    }

    el.replaceChildren(
      ...filtered.map((item) => {
        const pill = document.createElement("span");
        pill.className = "item-pill";
        const label = document.createElement("span");
        label.textContent = item;
        const rm = document.createElement("button");
        rm.type = "button";
        rm.textContent = "×";
        rm.setAttribute("aria-label", `Remove ${item}`);
        rm.addEventListener("click", async () => {
          try {
            state.rules = await invoke("remove_shield_rule", { listName, value: item });
            state.shield = await invoke("get_shield_status");
            renderAllRules();
            renderHeroAndCards();
            showToast(`Removed ${item}`);
          } catch (err) {
            showToast(errorMessage(err));
          }
        });
        pill.append(label, rm);
        return pill;
      })
    );
  }

  function renderAllRules() {
    if (!state.rules) return;
    renderPillList("bypassWebsiteList", "bypass_domains", state.rules.bypass_domains, state.bypassFilter);
    renderPillList("bypassAppList", "bypass_apps", state.rules.bypass_apps, state.bypassFilter);
    renderPillList("customBlockedList", "custom_block_domains", state.rules.custom_block_domains);
    renderPillList("customAllowedList", "allow_domains", state.rules.allow_domains);
  }

  // ---------------------------------------------------------------------------
  // Advanced Drawer Rendering
  // ---------------------------------------------------------------------------
  function renderDoh(doh, probe) {
    if (!doh) return;
    state.doh = doh;
    const sel = document.getElementById("dohProviderSelect");
    sel.replaceChildren(
      ...doh.providers.map((p) => {
        const opt = document.createElement("option");
        opt.value = p.id;
        opt.textContent = p.name;
        if (p.id === doh.active.id) opt.selected = true;
        return opt;
      })
    );

    const metricDns = document.getElementById("metricDns");
    const box = document.getElementById("dohResultBox");
    if (probe) {
      metricDns.textContent = probe.ok ? `${probe.latency_ms} ms` : "Offline";
      box.textContent = probe.ok
        ? `Encrypted DNS is working (${probe.latency_ms} ms) via ${probe.provider}.`
        : `Encrypted DNS check could not reach ${probe.provider}: ${probe.error || "check internet connection"}.`;
    } else {
      metricDns.textContent = state.shield && state.shield.shield_enabled ? "Active" : "Paused";
      box.textContent = `Active resolver: ${doh.active.name} (${doh.active.url})`;
    }
  }

  function renderAdvancedToolsAndCrypto() {
    const tools = state.tools;
    if (tools) {
      const fwNote = document.getElementById("firewallSummaryNote");
      if (fwNote) {
        fwNote.textContent = tools.firewall_summary || tools.plain_summary;
      }

      const isLinux = tools.platform === "linux";
      const btnEnableNft = document.getElementById("btnEnableNftShield");
      const btnRemoveNft = document.getElementById("btnRemoveNftShield");
      if (btnEnableNft) btnEnableNft.hidden = !isLinux;
      if (btnRemoveNft) btnRemoveNft.hidden = !isLinux;

      const toolsGrid = document.getElementById("toolsGrid");
      const entries = isLinux
        ? [
            ["Platform", tools.platform_label || "Linux"],
            ["WireGuard (wg)", tools.wg.installed ? tools.wg.version || "Installed" : "Not installed"],
            ["wg-quick", tools.wg_quick.installed ? tools.wg_quick.path || "Installed" : "Not installed"],
            ["Firewall (nftables)", tools.nft.installed ? tools.nft.version || "Installed" : "Not installed"],
            ["System DNS", tools.dns.summary],
            ["Permission Helper (pkexec)", tools.pkexec.installed ? "Ready" : "Not found"],
            ["Tunnel Interface (wg0)", tools.tunnel_interface_up ? "Active" : "Stopped"],
          ]
        : [
            ["Platform", tools.platform_label || tools.platform],
            [
              tools.wireguard_app ? tools.wireguard_app.name : "WireGuard App",
              tools.wireguard_app && tools.wireguard_app.installed
                ? tools.wireguard_app.version || "Installed"
                : "Not installed",
            ],
            ["WireGuard CLI (wg)", tools.wg.installed ? tools.wg.version || "Installed" : "Optional (not found)"],
            ["System DNS", tools.dns.summary],
            ["Tunnel Status (wg0)", tools.tunnel_interface_up ? "Active" : "Ready to import"],
            ["On-Device Shield", "Active in GhostShield PQC"],
          ];

      toolsGrid.replaceChildren(
        ...entries.map(([k, v]) => {
          const c = document.createElement("div");
          c.className = "kv-cell";
          const s = document.createElement("span");
          s.textContent = k;
          const st = document.createElement("strong");
          st.textContent = v;
          c.append(s, st);
          return c;
        })
      );
    }

    const pqc = state.pqc;
    if (pqc) {
      const grid = document.getElementById("cryptoMetaGrid");
      const hs = pqc.last_handshake;
      const sz = pqc.parameter_sizes;
      const isBootstrap = pqc.peer.pairing_mode === "oracle-bootstrap";
      const peerAuthLabel = isBootstrap
        ? "Oracle Bootstrap (WireGuard + 256-bit PSK)"
        : `ML-DSA-65 (${sz.mldsa_65_pk}B pk / ${sz.mldsa_65_sig}B sig)`;
      const peerEndpoint = pqc.peer.host.includes(":") && !pqc.peer.host.startsWith("[")
        ? `[${pqc.peer.host}]:${pqc.peer.port}`
        : `${pqc.peer.host}:${pqc.peer.port}`;
      const entries = [
        ["Key Exchange", `X25519 + ML-KEM-768 (${sz.mlkem_768_ek}B / ${sz.mlkem_768_ct}B)`],
        ["Peer Auth", peerAuthLabel],
        [
          "Peer Server",
          pqc.peer.external_paired
            ? `${peerEndpoint} (${pqc.peer.region})`
            : "Not paired yet",
        ],
        ["Peer Fingerprint", pqc.peer.mldsa_fingerprint],
        ["Hybrid PSK Rotation", `#${hs.rotation_count} (${hs.handshake_ms} ms)`],
        ["Crypto Engine", "RustCrypto Pure Rust (FIPS 203 & 204)"],
      ];
      grid.replaceChildren(
        ...entries.map(([k, v]) => {
          const c = document.createElement("div");
          c.className = "kv-cell";
          const s = document.createElement("span");
          s.textContent = k;
          const st = document.createElement("strong");
          st.textContent = v;
          c.append(s, st);
          return c;
        })
      );
    }
  }

  function renderOracleSteps(steps) {
    const ol = document.getElementById("oracleSteps");
    if (!ol || !Array.isArray(steps)) return;
    ol.replaceChildren(
      ...steps.map((step) => {
        const li = document.createElement("li");
        const s = document.createElement("strong");
        s.textContent = `${step.title}: `;
        li.append(s, document.createTextNode(step.detail));
        return li;
      })
    );
  }

  function renderOracleCallouts(guardrails) {
    if (!guardrails) return;

    const tipBox = document.getElementById("oracleCapacityTip");
    if (tipBox) {
      tipBox.replaceChildren();
      const label = document.createElement("strong");
      label.textContent = 'Tip — If you see "Out of host capacity": ';
      tipBox.append(label, document.createTextNode(guardrails.capacity_tip));
    }

    const gBox = document.getElementById("oracleGuardrailNote");
    if (gBox) {
      gBox.replaceChildren();

      const p1 = document.createElement("p");
      const h1 = document.createElement("strong");
      h1.textContent = `Idle Reclamation (${guardrails.cost} · ${guardrails.outbound_allowance}): `;
      p1.append(h1, document.createTextNode(guardrails.warning));

      const p2 = document.createElement("p");
      const h2 = document.createElement("strong");
      h2.textContent = "Automatic Shield Fallback: ";
      p2.append(h2, document.createTextNode(guardrails.shield_mode_fallback));

      const p3 = document.createElement("p");
      const h3 = document.createElement("strong");
      h3.textContent = "Optional Paid Alternative: ";
      p3.append(h3, document.createTextNode(guardrails.paid_vps_alternative));

      gBox.append(p1, p2, p3);
    }
  }

  async function refreshAll() {
    const [shield, rules, doh, pqc, tools, wg] = await Promise.all([
      invoke("get_shield_status"),
      invoke("get_shield_rules"),
      invoke("get_doh_config"),
      invoke("get_pqc_status"),
      invoke("get_system_tools_status"),
      invoke("get_wg_config"),
    ]);
    state.shield = shield;
    state.rules = rules;
    state.pqc = pqc;
    state.tools = tools;
    state.wgConfig = wg;

    document.getElementById("wgConfCode").textContent = wg;
    renderHeroAndCards();
    renderAllRules();
    renderDoh(doh, doh.last_probe);
    renderAdvancedToolsAndCrypto();
  }

  // ---------------------------------------------------------------------------
  // Advanced Drawer Open / Close & Tabs
  // ---------------------------------------------------------------------------
  function openDrawer(tabKey = "server") {
    const drawer = document.getElementById("advancedDrawer");
    const backdrop = document.getElementById("drawerBackdrop");
    drawer.hidden = false;
    backdrop.hidden = false;
    drawer.setAttribute("aria-hidden", "false");
    document.getElementById("btnOpenAdvanced").setAttribute("aria-expanded", "true");
    selectDrawerTab(tabKey);
    if (!state.oracleLoaded) {
      loadOracleTab();
    }
  }

  function closeDrawer() {
    const drawer = document.getElementById("advancedDrawer");
    const backdrop = document.getElementById("drawerBackdrop");
    drawer.hidden = true;
    backdrop.hidden = true;
    drawer.setAttribute("aria-hidden", "true");
    document.getElementById("btnOpenAdvanced").setAttribute("aria-expanded", "false");
  }

  function selectDrawerTab(tabKey) {
    document.querySelectorAll(".drawer-tab").forEach((btn) => {
      const active = btn.dataset.tab === tabKey;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".drawer-panel").forEach((panel) => {
      panel.hidden = panel.id !== `tab-${tabKey}`;
    });
  }

  async function loadOracleTab() {
    try {
      const meta = await invoke("get_oracle_metadata");
      const regSel = document.getElementById("oracleRegion");
      regSel.replaceChildren(
        ...meta.regions.map((r) => {
          const opt = document.createElement("option");
          opt.value = r.id;
          opt.textContent = `${r.label} (${r.id})`;
          return opt;
        })
      );
      const shapeSel = document.getElementById("oracleShape");
      shapeSel.replaceChildren(
        ...meta.shapes.map((s) => {
          const opt = document.createElement("option");
          opt.value = s.id;
          opt.textContent = `${s.shape} — ${s.arch}`;
          return opt;
        })
      );

      renderOracleSteps(meta.steps);
      renderOracleCallouts(meta.guardrails);

      state.oracleLoaded = true;
      await generateOracleScript();
    } catch (err) {
      showToast(errorMessage(err));
    }
  }

  async function generateOracleScript() {
    const region = document.getElementById("oracleRegion").value || "ap-singapore-1";
    const shapeId = document.getElementById("oracleShape").value || "arm-a1";
    const rawPort = document.getElementById("oraclePort").value.trim();
    const udpPort = rawPort === "" ? 51820 : Number(rawPort);
    if (!Number.isInteger(udpPort) || udpPort < 1 || udpPort > 65535) {
      throw new Error("Please enter a valid UDP port between 1 and 65535 (default is 51820).");
    }

    const res = await invoke("generate_oracle_cloud_init_cmd", { region, shapeId, udpPort });
    state.cloudInitYaml = res.cloud_init_yaml;
    document.getElementById("cloudInitCode").textContent = res.cloud_init_yaml;
    renderOracleSteps(res.steps);
    renderOracleCallouts(res.guardrails);
    return res;
  }

  async function runDnsProbe(updateHeroLabel) {
    if (state.dnsProbePending) return;
    state.dnsProbePending = true;
    setControlsDisabled(["btnCheckDns", "btnProbeDohAdv"], true);

    const metricDns = document.getElementById("metricDns");
    const box = document.getElementById("dohResultBox");
    if (updateHeroLabel) {
      metricDns.textContent = "Checking...";
    }
    box.textContent = "Testing encrypted DNS...";

    try {
      const probe = await invoke("probe_doh", { testDomain: "example.com" });
      const doh = await invoke("get_doh_config");
      renderDoh(doh, probe);
      showToast(
        probe.ok
          ? `Encrypted DNS is healthy (${probe.latency_ms} ms)`
          : "Encrypted DNS check failed — check internet connection"
      );
    } catch (err) {
      renderDoh(state.doh, state.doh ? state.doh.last_probe : null);
      if (!state.doh) {
        metricDns.textContent = "Ready";
        box.textContent = "Encrypted DNS check failed.";
      }
      showToast(errorMessage(err));
    } finally {
      state.dnsProbePending = false;
      setControlsDisabled(["btnCheckDns", "btnProbeDohAdv"], false);
    }
  }

  // ---------------------------------------------------------------------------
  // Event Wiring — Consumer Main View
  // ---------------------------------------------------------------------------
  document.getElementById("btnOpenAdvanced").addEventListener("click", () => openDrawer("server"));
  document.getElementById("btnHostOwnNode").addEventListener("click", () => openDrawer("server"));
  document.getElementById("btnCloseAdvanced").addEventListener("click", closeDrawer);
  document.getElementById("drawerBackdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDrawer();
  });
  document.querySelectorAll(".drawer-tab").forEach((btn) => {
    btn.addEventListener("click", () => selectDrawerTab(btn.dataset.tab));
  });

  // Big Power Button
  document.getElementById("powerButton").addEventListener("click", async () => {
    if (!state.shield) return;
    await runSystemAction(async () => {
      const { effectivelyProtected, wgActive } = getProtectionSnapshot();
      try {
        if (effectivelyProtected) {
          if (wgActive) {
            await invoke("disconnect_system_tunnel_cmd");
          }
          state.shield = await invoke("set_protection_modes", {
            shieldEnabled: false,
            tunnelEnabled: false,
          });
          showToast("Protection paused");
        } else {
          state.shield = await invoke("set_protection_modes", {
            shieldEnabled: true,
            tunnelEnabled: true,
          });
          showToast("Your connection is shielded");
        }
        state.tools = await invoke("get_system_tools_status");
        renderHeroAndCards();
        renderDoh(state.doh, state.doh ? state.doh.last_probe : null);
        renderAdvancedToolsAndCrypto();
      } catch (err) {
        showToast(errorMessage(err));
      }
    });
  });

  // 1. Tracker & Ad Shield switch
  document.getElementById("switchShield").addEventListener("click", async () => {
    if (!state.shield) return;
    const next = !state.shield.shield_enabled;
    try {
      state.shield = await invoke("set_protection_modes", { shieldEnabled: next });
      renderHeroAndCards();
      renderDoh(state.doh, state.doh ? state.doh.last_probe : null);
      showToast(next ? "Tracker & Ad Shield turned on" : "Tracker & Ad Shield turned off");
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("btnCheckDns").addEventListener("click", () => runDnsProbe(true));

  // 2. Quantum-Safe Tunnel switch & pairing
  document.getElementById("switchTunnel").addEventListener("click", async () => {
    if (!state.shield) return;
    const { isPaired, wgActive, exitOnline, tunnelOn } = getProtectionSnapshot();

    if (wgActive) {
      await runSystemAction(async () => {
        try {
          const res = await invoke("disconnect_system_tunnel_cmd");
          await refreshAll();
          showToast(res.message);
        } catch (err) {
          showToast(errorMessage(err));
        }
      });
      return;
    }

    if (!isPaired) {
      showToast("Paste a server pairing code first, or open 'Host your own free server'");
      document.getElementById("quickPairInput").focus();
      return;
    }

    if (!exitOnline) {
      showToast("Your exit server is currently offline. Click 'Re-Link Server' once it is back up.");
      return;
    }

    try {
      const next = !tunnelOn;
      state.shield = await invoke("set_protection_modes", { tunnelEnabled: next });
      renderHeroAndCards();
      const actionLabel = (state.tools && state.tools.tunnel_action_label) || "Turn On System Tunnel";
      showToast(
        next
          ? `Quantum-Safe Tunnel ready — click ${actionLabel}`
          : "Quantum-Safe Tunnel turned off"
      );
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("quickPairForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("quickPairInput");
    const submitBtn = e.currentTarget.querySelector('button[type="submit"]');
    const uri = input.value.trim().replace(/^["']|["']$/g, "");
    if (!uri) {
      showToast("Paste a pqvpn:// pairing code from your server");
      return;
    }
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await invoke("pair_from_uri_cmd", { uri });
      input.value = "";
      await refreshAll();
      const modeMsg =
        res.pairing.pairing_mode === "oracle-bootstrap"
          ? "Oracle server paired (WireGuard + 256-bit PSK ready)"
          : "quantum signature verified";
      showToast(`Paired with ${res.pairing.region} server (${res.pairing.host}) — ${modeMsg}!`);
    } catch (err) {
      showToast(`Pairing failed: ${errorMessage(err)}`);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  document.getElementById("btnApplySystemTunnel").addEventListener("click", async () => {
    await runSystemAction(async () => {
      try {
        const res = await invoke("apply_system_tunnel_cmd", { allowUnpaired: false });
        await refreshAll();
        showToast(res.message);
      } catch (err) {
        showToast(errorMessage(err));
      }
    });
  });

  document.getElementById("btnDisconnectSystemTunnel").addEventListener("click", async () => {
    await runSystemAction(async () => {
      try {
        const res = await invoke("disconnect_system_tunnel_cmd");
        await refreshAll();
        showToast(res.message);
      } catch (err) {
        showToast(errorMessage(err));
      }
    });
  });

  document.getElementById("btnQuickRelink").addEventListener("click", async () => {
    try {
      await invoke("set_protection_modes", { exitNodeOnline: true, tunnelEnabled: true });
      await refreshAll();
      showToast("Exit server re-linked");
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  // 3. Bypass Apps & Websites (Search + Add)
  const bypassInput = document.getElementById("bypassInput");
  bypassInput.addEventListener("input", () => {
    state.bypassFilter = bypassInput.value;
    renderAllRules();
  });

  document.getElementById("bypassForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const listName = document.getElementById("bypassTypeSelect").value;
    const value = bypassInput.value.trim();
    if (!value) {
      showToast("Enter a website or app name to bypass");
      return;
    }
    try {
      state.rules = await invoke("add_shield_rule", { listName, value });
      state.shield = await invoke("get_shield_status");
      bypassInput.value = "";
      state.bypassFilter = "";
      renderAllRules();
      renderHeroAndCards();
      showToast(`Added ${value} to your bypass list`);
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  // ---------------------------------------------------------------------------
  // Event Wiring — Advanced Drawer
  // ---------------------------------------------------------------------------
  document.getElementById("oracleForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btnGenOracle");
    if (btn) btn.disabled = true;
    try {
      const res = await generateOracleScript();
      showToast(`Generated setup script for ${res.region_label} (UDP ${res.udp_port})`);
    } catch (err) {
      showToast(errorMessage(err));
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("btnCopyCloudInit").addEventListener("click", () => {
    copyText(state.cloudInitYaml, "Oracle setup script");
  });

  document.getElementById("btnDownloadCloudInit").addEventListener("click", () => {
    if (!state.cloudInitYaml) {
      showToast("Generate the setup script first");
      return;
    }
    const blob = new Blob([state.cloudInitYaml], { type: "text/yaml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ghostshield-pqc-oracle-setup.yaml";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast("Downloaded ghostshield-pqc-oracle-setup.yaml");
  });

  document.getElementById("btnSimulateOffline").addEventListener("click", async () => {
    if (!state.shield) return;
    try {
      const nextOnline = !state.shield.exit_node_online;
      await invoke("set_protection_modes", { exitNodeOnline: nextOnline });
      await refreshAll();
      showToast(
        nextOnline
          ? "Exit server restored online"
          : "Simulated exit offline — Tracker & Ad Shield stayed on"
      );
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("btnApplyDoh").addEventListener("click", async () => {
    const providerId = document.getElementById("dohProviderSelect").value;
    try {
      const doh = await invoke("set_doh_provider", { providerId });
      state.wgConfig = await invoke("get_wg_config");
      document.getElementById("wgConfCode").textContent = state.wgConfig;
      renderDoh(doh, null);
      showToast(`Encrypted DNS set to ${doh.active.name}`);
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("btnProbeDohAdv").addEventListener("click", () => runDnsProbe(false));

  document.getElementById("routeCheckForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = document.getElementById("routeCheckDomain").value.trim();
    const app = document.getElementById("routeCheckApp").value.trim() || null;
    if (!domain) {
      showToast("Enter a website domain to check");
      return;
    }
    try {
      const dec = await invoke("evaluate_route", { domain, app });
      const friendly =
        dec.action === "SHIELD_BLOCK"
          ? "Blocked by Tracker & Ad Shield"
          : dec.action === "DIRECT_HTTPS"
            ? "Bypassed (connects directly without tunnel)"
            : "Protected inside Quantum-Safe Tunnel";
      document.getElementById("routeCheckResult").textContent = `${dec.domain}: ${friendly} — ${dec.reason}`;
      state.shield = await invoke("get_shield_status");
      renderHeroAndCards();
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("customShieldForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const listName = document.getElementById("customShieldList").value;
    const input = document.getElementById("customShieldInput");
    const val = input.value.trim();
    if (!val) {
      showToast("Enter a website domain first");
      return;
    }
    try {
      state.rules = await invoke("add_shield_rule", { listName, value: val });
      state.shield = await invoke("get_shield_status");
      input.value = "";
      renderAllRules();
      renderHeroAndCards();
      showToast("Updated Shield list");
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("btnEnableNftShield").addEventListener("click", async () => {
    await runSystemAction(async () => {
      try {
        const res = await invoke("set_system_shield_firewall_cmd", { enable: true });
        await refreshAll();
        showToast(res.message);
      } catch (err) {
        showToast(errorMessage(err));
      }
    });
  });

  document.getElementById("btnRemoveNftShield").addEventListener("click", async () => {
    await runSystemAction(async () => {
      try {
        const res = await invoke("set_system_shield_firewall_cmd", { enable: false });
        await refreshAll();
        showToast(res.message);
      } catch (err) {
        showToast(errorMessage(err));
      }
    });
  });

  document.getElementById("btnRefreshTools").addEventListener("click", async () => {
    try {
      state.tools = await invoke("get_system_tools_status");
      renderHeroAndCards();
      renderAdvancedToolsAndCrypto();
      showToast("Refreshed system tool status");
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("btnRotateKey").addEventListener("click", async () => {
    const btn = document.getElementById("btnRotateKey");
    if (btn) btn.disabled = true;
    try {
      const hs = await invoke("rotate_hybrid_psk");
      await refreshAll();
      showToast(`Rotated quantum-safe tunnel key (#${hs.rotation_count})`);
    } catch (err) {
      showToast(errorMessage(err));
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("btnGenTestPair").addEventListener("click", async () => {
    try {
      const bundle = await invoke("generate_pairing_uri_cmd", {});
      document.getElementById("quickPairInput").value = bundle.uri;
      await copyText(bundle.uri, "test pairing code");
      showToast("Generated signed test pairing code and filled it in the main screen");
    } catch (err) {
      showToast(errorMessage(err));
    }
  });

  document.getElementById("btnCopyWgConf").addEventListener("click", () => {
    copyText(state.wgConfig, "wg0.conf");
  });

  document.getElementById("btnDownloadWgConf").addEventListener("click", () => {
    if (!state.wgConfig) {
      showToast("No WireGuard config available yet");
      return;
    }
    const blob = new Blob([state.wgConfig], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ghostshield-wg0.conf";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast("Downloaded ghostshield-wg0.conf");
  });

  // Boot
  async function init() {
    if (!hasTauri()) {
      document.getElementById("systemToolsFoot").textContent =
        "Preview mode — launch the GhostShield PQC desktop app to control system networking.";
      return;
    }
    try {
      const info = await invoke("get_app_info");
      document.getElementById("appVersionFoot").textContent = `v${info.version}`;
      await refreshAll();
    } catch (err) {
      showToast(errorMessage(err));
    }
  }

  init();
})();
