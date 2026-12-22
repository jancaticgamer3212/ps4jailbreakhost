// =====================================================================
// OrbisHost -- a firmware-first PS4 exploit host.
//
// New frontend, WebKitty's engine underneath: the chains in src/, the
// payload bins in includes/payloads/, and the helper functions from
// utilities.js / deliverPayload.js / storage.js / firmware.js are
// WebKitty's (ArabPixel/WebKitty, AGPL-3.0). The 14.04 path runs our
// hardware-verified slopkit-1404 chain (v17: PRO_DMEM_MANUAL Pro fix,
// model-gated, port1404 GoldHEN default). Older firmwares delegate to
// the same upstream chain handlers WebKitty uses.
//
// Part of OrbisHost -- https://github.com/jancaticgamer3212/ps4jailbreakhost
// =====================================================================
(function () {
  "use strict";

  // ---- minimal globals the engine/chains expect -----------------------
  var user = {
    exploitChain: null,
    clearLog: true,
    currentJbFlavor: "GoldHEN",
    ps4Model: ""
  };
  window.user = user;
  window.mainPage = window.mainPage || "./";
  window.getReloadAfterJbValue = window.getReloadAfterJbValue ||
    function () { return false; };

  // Minimal UI bridge for the engine's log() and the chains (WebKitty's
  // initial.js normally defines this).  Without it the first log() call
  // threw "ui is not defined" and RUN died silently before launching.
  window.ui = window.ui || {};
  window.ui.consoleElement = document.getElementById("console");
  window.ui.debugConsoleElement = window.ui.consoleElement;
  window.ui.exploitState = null;

  // Uncaught errors become visible (console panel + /t feed) instead of
  // dying silently.
  window.addEventListener("error", function (ev) {
    try {
      var msg = "JS ERROR: " + ((ev && ev.message) ? ev.message : "?") +
                ((ev && ev.lineno) ? "  @" + ev.lineno : "");
      var el = document.getElementById("console");
      if (el) {
        var s = document.createElement("span");
        s.style.color = "#f87171";
        s.textContent = "\n" + msg + "\n";
        el.appendChild(s);
      }
      var x = new XMLHttpRequest();
      x.open("POST", "t", true);
      x.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
      x.send("tag=OH-ERR&detail=" + encodeURIComponent(msg));
    } catch (e) { }
  });

  var HEN_BASE = "./includes/payloads/HEN/";
  var SEL_KEY = "orbisSel";

  // ---- firmware list: ONLY versions confirmed to exist ----
  // Sources: Wikipedia "PlayStation 4 system software" update history,
  // ps4debug-NG support tables, WebKitty FIRMWARE_RANGES/payloadsList
  // data, and the canonical jailbreak firmwares. The detected console
  // version is always added even if missing here. No invented versions.
  var FW_LIST = [
    "4.00", "4.05", "4.50", "4.55", "4.72", "4.73", "4.74",
    "5.03", "5.05", "5.07", "5.50", "5.55",
    "6.50", "6.70", "6.71", "6.72",
    "7.00", "7.01", "7.02", "7.50", "7.51", "7.55",
    "8.00", "8.01", "8.03", "8.50", "8.52",
    "9.00", "9.03", "9.04", "9.50", "9.60",
    "10.00", "10.01", "10.50",
    "11.00", "11.50", "11.52",
    "12.00", "12.02", "12.50", "12.52",
    "13.00", "13.02", "13.04", "13.50", "13.52",
    "14.00", "14.02", "14.04", "14.05"
  ];

  // ---- state ------------------------------------------------------------
  var selFw = null;        // selected firmware string
  var selCard = null;      // selected HEN card object
  var selModel = "";       // "" | "fat" | "slim" | "pro"  (14.04 only)
  var detectedFw = null;

  // ---- DOM handles -------------------------------------------------------
  var elFw = document.getElementById("fwselect");
  var elChainInfo = document.getElementById("chaininfo");
  var elCards = document.getElementById("hencards");
  var elModelPanel = document.getElementById("modelpanel");
  var elModelBtns = document.getElementById("modelbtns");
  var elRun = document.getElementById("runbtn");
  var elRunStatus = document.getElementById("runstatus");
  var elFwStatus = document.getElementById("fwstatus");

  // ---- HEN availability matrix ------------------------------------------
  // Rules mirror WebKitty's HENs.js, with our verified 14.04 routing on top:
  //   GoldHEN : 5.05+ (hidden in the 6.00-6.71 window); 14.04 uses our
  //             port1404 build; 14.0x use upstream builds (unverified here).
  //   HEN     : 4.55/4.74 era bins; 14.04 loads the PROVEN hen_1404_v2
  //             (the payload_path token only selects the chain profile).
  //   nexHEN  : 4.74+; v1.10 bin, hardware-verified on 14.04.
  function hensFor(fw) {
    var n = parseFloat(fw);
    var cards = [];

    var ghBin = null, ghNote = "", ghDis = null;
    if (fw === "14.04") {
      ghBin = "goldhen_port1404.bin";
      ghNote = "port1404 build -- stable default (fallbacks: propor, b33)";
    } else if (n < 5.05) {
      ghDis = "GoldHEN needs 5.05 or newer";
    } else if (n >= 6.00 && n < 6.72) {
      ghDis = "no GoldHEN build for this firmware window";
    } else if (n >= 14.02) {
      ghBin = "goldhen_v2.4b18.14.bin";
      ghNote = "upstream default for 14.0x (unverified here)";
    } else if (n > 13.00) {
      ghBin = "goldhen_v2.4b18.13.bin";
      ghNote = "upstream pick for 13.xx (unverified here)";
    } else {
      ghBin = "goldhen_v2.4b18.14.bin";
      ghNote = "official GoldHEN line (5.05 / 5.07 / 6.72 / 7.x / 9.x / 10.x / 11.00)";
    }
    cards.push({ key: "goldhen", label: "GoldHEN", bin: ghBin, disabled: ghDis, note: ghNote });

    var henBin = null, henNote = "", henDis = null;
    if (fw === "14.04") {
      henBin = "PS4HEN.bin";   // token routes the 14.04 chain to hen_1404_v2 (proven)
      henNote = "loads the PROVEN 14.04 HEN (hen_1404_v2.bin, strict gates)";
    } else if (fw === "4.55") {
      henBin = "PS4HEN-455.bin"; henNote = "4.55-era PS4HEN";
    } else if (fw === "4.74") {
      henBin = "PS4HEN-474.bin"; henNote = "4.74-era PS4HEN";
    } else if (n < 4.55) {
      henDis = "needs 4.55 or newer";
    } else if (n >= 14.00 && n < 14.04) {
      henBin = "PS4HEN.bin"; henNote = "generic PS4HEN on 14.00-14.02 (upstream claim, unverified)";
    } else {
      henBin = "PS4HEN.bin"; henNote = "generic PS4HEN (classic firmwares)";
    }
    cards.push({ key: "hen", label: "HEN", bin: henBin, disabled: henDis, note: henNote });

    var nxDis = (n < 4.74) ? "nexHEN needs 4.74 or newer" : null;
    cards.push({
      key: "nexhen", label: "nexHEN",
      bin: nxDis ? null : "nexHEN-ps4.bin",
      disabled: nxDis,
      note: nxDis ? "" : "ItsJokerZz v1.10 -- hardware-verified on 14.04"
    });

    return cards;
  }

  // ---- rendering ----------------------------------------------------------
  function buildFwSelect() {
    var byEra = {}, eras = [];
    for (var i = 0; i < FW_LIST.length; i++) {
      var maj = FW_LIST[i].split(".")[0];
      if (!byEra[maj]) { byEra[maj] = []; eras.push(maj); }
      byEra[maj].push(FW_LIST[i]);
    }
    var html = "";
    for (var j = 0; j < eras.length; j++) {
      html += '<optgroup label="FW ' + eras[j] + '.xx">';
      for (var k = 0; k < byEra[eras[j]].length; k++) {
        html += '<option value="' + byEra[eras[j]][k] + '">' + byEra[eras[j]][k] + '</option>';
      }
      html += "</optgroup>";
    }
    elFw.innerHTML = html;
    elFw.onchange = function () { selFw = elFw.value; saveSel(); renderAll(); };
  }

  function detectFw() {
    var fw = null;
    try { fw = getPs4FwVersion(); } catch (e) { }
    if (fw) {
      detectedFw = fw;
      var known = false;
      for (var i = 0; i < FW_LIST.length; i++) if (FW_LIST[i] === fw) known = true;
      if (!known) {
        FW_LIST.push(fw);
        FW_LIST.sort(function (a, b) { return parseFloat(a) - parseFloat(b); });
        buildFwSelect();
      }
      elFw.value = fw;
      selFw = fw;
      elFwStatus.innerHTML = "Console detected: <b>" + fw + "</b>" +
        (getAvailableChains(fw).length ? " &middot; chain: <b>" +
          getChainLabel(getDefaultChain(fw)) + "</b>" : " &middot; <b>no chain</b> for this firmware");
    } else {
      elFwStatus.textContent = "Not on a PS4 (or UA hidden) -- pick the firmware manually. " +
        "The RUN button only fires on a real PS4 browser.";
    }
  }

  function renderChainInfo() {
    if (!selFw) { elChainInfo.innerHTML = ""; return; }
    var chains = getAvailableChains(selFw);
    if (!chains.length) {
      elChainInfo.innerHTML = "<b>No exploit chain</b> for " + selFw +
        " in this engine (WebKitty covers 4.50-14.04 with gaps).";
      return;
    }
    var def = getDefaultChain(selFw);
    var parts = [];
    for (var i = 0; i < chains.length; i++) {
      var r = null;
      for (var j = 0; j < FIRMWARE_RANGES.length; j++)
        if (FIRMWARE_RANGES[j].id === chains[i]) r = FIRMWARE_RANGES[j];
      var s = getChainLabel(chains[i]);
      if (r) s += " (" + r.min.toFixed(2) + "\u2013" + r.max.toFixed(2) + ")";
      if (chains[i] === def) s += "  \u2190 default";
      parts.push(s);
    }
    elChainInfo.innerHTML = "Chain: " + parts.join(" &middot; ").replace(/( \u2190 default)/g,
      " <b style='color:var(--ok)'>$1</b>");
    if (selFw === "14.04") {
      elChainInfo.innerHTML += "<br><span style='color:var(--ok)'>14.04 runs our verified " +
        "chain (v17) with the PS4 Pro DMEM fix + model gating.</span>";
    } else {
      elChainInfo.innerHTML += "<br><span style='color:var(--warn)'>Upstream WebKitty engine " +
        "chain -- not hardware-verified inside OrbisHost.</span>";
    }
  }

  function renderCards() {
    var cards = selFw ? hensFor(selFw) : [];
    var html = "";
    for (var i = 0; i < cards.length; i++) {
      var c = cards[i];
      var dis = !!c.disabled;
      var sel = selCard && selCard.key === c.key && !dis;
      html += '<div class="card' + (dis ? " dis" : "") + (sel ? " sel" : "") + '"' +
        (dis ? "" : ' data-key="' + c.key + '"') + ">" +
        '<div class="nm">' + c.label + (sel ? "  \u2713" : "") + "</div>" +
        '<div class="fn">' + (c.bin ? HEN_BASE + c.bin : "--") + "</div>" +
        '<div class="nt">' + (dis ? c.disabled : c.note) + "</div></div>";
    }
    elCards.innerHTML = html;
    var nodes = elCards.querySelectorAll(".card:not(.dis)");
    for (var k = 0; k < nodes.length; k++) {
      nodes[k].onclick = function () {
        var key = this.getAttribute("data-key");
        for (var i2 = 0; i2 < cards.length; i2++)
          if (cards[i2].key === key) selCard = cards[i2];
        saveSel(); renderCards(); refreshRun();
      };
    }
    // auto-select the first enabled card if the current pick is gone
    var ok = false;
    for (var i3 = 0; i3 < cards.length; i3++)
      if (selCard && cards[i3].key === selCard.key && !cards[i3].disabled) ok = true;
    if (!ok) {
      for (var i4 = 0; i4 < cards.length; i4++)
        if (!cards[i4].disabled) { selCard = cards[i4]; break; }
      if (!selCard) selCard = null;
    }
  }

  function renderModel() {
    if (selFw === "14.04") {
      elModelPanel.style.display = "";
      var btns = elModelBtns.querySelectorAll("button");
      for (var i = 0; i < btns.length; i++) {
        var on = btns[i].getAttribute("data-model") === selModel;
        btns[i].className = on ? "sel" : "";
        btns[i].onclick = function () {
          selModel = this.getAttribute("data-model");
          saveSel(); renderModel();
        };
      }
    } else {
      elModelPanel.style.display = "none";
      selModel = "";
    }
  }

  function refreshRun() {
    var ready = !!selFw && !!selCard && !selCard.disabled &&
      getAvailableChains(selFw).length > 0;
    elRun.disabled = !ready;
  }

  function renderAll() { renderChainInfo(); renderCards(); renderModel(); refreshRun(); }

  function setRunStatus(msg, cls) {
    elRunStatus.textContent = msg || "";
    elRunStatus.className = cls || "";
  }

  // ---- persistence (survives the badhoist reload dance) --------------------
  function saveSel() {
    try {
      sessionStorage.setItem(SEL_KEY, JSON.stringify({
        fw: selFw, hen: selCard ? selCard.key : null, model: selModel
      }));
    } catch (e) { }
  }
  function restoreSel() {
    try {
      var raw = sessionStorage.getItem(SEL_KEY);
      if (!raw) return;
      var s = JSON.parse(raw);
      if (s && s.fw) {
        selFw = s.fw;
        if (elFw.value !== selFw) {
          var found = false;
          for (var i = 0; i < FW_LIST.length; i++) if (FW_LIST[i] === selFw) found = true;
          if (!found) { FW_LIST.push(selFw); buildFwSelect(); }
          elFw.value = selFw;
        }
        selModel = s.model || "";
        restoreHen = s.hen || null;
      }
    } catch (e) { }
  }
  var restoreHen = null;

  // ---- launch ---------------------------------------------------------------
  function launchChain(chain, fw, card) {
    try {
      switch (chain) {
        case EXPLOIT_CHAINS.SLOPKIT_1404:
          // Our hardware-verified chain (v17). Cache-busted like WebKitty.
          getScript("src/slopkit-1404/chain_afunix.js?v=" + Date.now(), true, devMode);
          break;
        case EXPLOIT_CHAINS.SLOPKIT_AFTERGLOW:
          getScript("src/slopkit-afterglow/jb.js", true, devMode);
          break;
        case EXPLOIT_CHAINS.RELAPSE:
          getScript("src/relapse/jb.js?v=10", true, devMode);
          break;
        case EXPLOIT_CHAINS.SLOPKIT_LAPSE:
          getScript("src/slopkit/chain_lapse.js", true, devMode);
          break;
        case EXPLOIT_CHAINS.SLOPKIT_NETCTRL:
          getScript("src/slopkit/chain_poops.js", true, devMode);
          break;
        case EXPLOIT_CHAINS.CSSFONTFACE_NETCTRL:
        case EXPLOIT_CHAINS.CSSFONTFACE_LAPSE:
          getScript("src/cssfontface/main.js", false, devMode)
            .then(function () { doCssFontFaceJailbreak(); });
          break;
        case EXPLOIT_CHAINS.CSSFONTFACE_AFTERGLOW_6XX:
          getScript("src/cssfontface-afterglow-6xx/main.js", false, devMode);
          break;
        case EXPLOIT_CHAINS.WOBKOT_LAPSE:
        case EXPLOIT_CHAINS.WOBKOT_AFTERGLOW:
          getScript("src/wobkot/main.js", false, devMode);
          break;
        case EXPLOIT_CHAINS.BPF_DOUBLE_FREE:
          getScript("src/bpf-double-free/main.js", false, devMode)
            .then(function () { loadBpfDoubleFree(); });
          break;
        case EXPLOIT_CHAINS.PSFREE_MODULAR:
          getScript("./src/psfree-lapse/alert.mjs", true, devMode);
          break;
        case EXPLOIT_CHAINS.PSFREE_BUNDLE:
          loadScript("./src/psfree-lapse/bundle.js", false, devMode)
            .then(function () {
              if (typeof doJailBreak === "function") doJailBreak();
            });
          break;
        case EXPLOIT_CHAINS.BADHOIST:
          badHoistLaunch();
          break;
        default:
          setRunStatus("Chain " + chain + " has no OrbisHost launcher yet", "bad");
      }
    } catch (e) {
      log("OrbisHost launch error: " + (e && e.message ? e.message : e), "red");
      setRunStatus("Launch error: " + e, "bad");
    }
  }

  // Faithful port of WebKitty's badHoistJailbreak (jailbreak.js:87-163):
  // first press arms the flag and reloads; after the reload the kernel
  // stage runs, then the payload is injected (elfldr for ELFs).
  function badHoistLaunch() {
    var jailbreakNow = false;
    try { jailbreakNow = storage.session.getBoolean("jailbreakNow", false); } catch (e) { }
    if (!jailbreakNow) {
      try { storage.session.set("jailbreakNow", true); } catch (e) { }
      log("BadHoist: arming and reloading (WebKitty dance)...", "grey");
      location.reload();
      return;
    }
    if (!(window.entrypoint672_result >= 1)) {
      log("An error occurred during Bad Hoist Entrypoint. Reload and try again.", "red");
      try { storage.session.remove("jailbreakNow"); } catch (e) { }
      setRunStatus("BadHoist entrypoint did not run -- press RUN again after reload", "bad");
      return;
    }
    if (!(window.exploitsetup672_result >= 1)) {
      log("An error occurred during Exploit Setup. Reload and try again.", "red");
      setRunStatus("BadHoist setup failed -- reload and retry", "bad");
      return;
    }
    log("Starting Kernel Exploit...", "grey");
    sleep(200).then(function () {
      return loadScript("./src/badhoist/672kexploit.js", false, devMode);
    }).then(function () {
      var result = KernelExploit672();
      var payloadPath = "";
      try { payloadPath = storage.session.getString("payload_path", ""); } catch (e) { }
      var isElf = false;
      try { isElf = isPayloadElf(payloadPath); } catch (e) { }
      if (result === 0 || result === 91 || result === 179) {
        if (result === 179) log("\nAlready jailbroken, skipping..", "green");
        else log("\nKernel exploit succeeded", "green");
        var injectionPath = payloadPath;
        if (isElf) {
          injectionPath = "./includes/payloads/Bins/elfldr.bin";
        }
        log("Injecting payload: " + injectionPath);
        try { getPayload672(injectionPath); } catch (e) {
          log("getPayload672 error: " + e, "red");
        }
        return sleep(1000);
      } else {
        log("\nAn error occurred during Kernel Exploit. Please cold boot and try again...", "red");
        try { storage.session.remove("jailbreakNow"); } catch (e) { }
        setRunStatus("Kernel exploit failed -- power-cycle the console", "bad");
        return null;
      }
    }).then(function () {
      var payloadPath = "";
      try { payloadPath = storage.session.getString("payload_path", ""); } catch (e) { }
      var isElf = false;
      try { isElf = isPayloadElf(payloadPath); } catch (e) { }
      if (isElf) {
        probeElfLoader().then(function (avail) {
          if (avail) {
            log("Sending the ELF payload: " + payloadPath, "green");
            Loadpayloadlocal(payloadPath, getPayloadName(payloadPath), "jailbreak");
            if (typeof jailbreakSuccess === "function") jailbreakSuccess();
          } else {
            log("Error: Failed to connect to elfldr on port 9021.", "red");
          }
        });
      } else if (typeof jailbreakSuccess === "function") {
        jailbreakSuccess();
      }
    });
  }

  // ---- run -------------------------------------------------------------------
  function run() {
    var fw = selFw;
    if (!fw) { setRunStatus("Pick a firmware", "bad"); return; }
    var chains = getAvailableChains(fw);
    if (!chains.length) {
      setRunStatus("No exploit chain for " + fw + " -- pick a supported firmware", "bad");
      return;
    }
    if (!selCard || selCard.disabled) { setRunStatus("Pick a HEN", "bad"); return; }
    if (!isPS4Console() && !devMode) {
      setRunStatus("Open this page in the PS4 browser to run", "bad");
      return;
    }
    var chain = getDefaultChain(fw);
    user.exploitChain = chain;
    user.currentJbFlavor = selCard.label;
    var model = (fw === "14.04") ? (selModel || "") : "";
    try {
      storage.session.set("payload_path", HEN_BASE + selCard.bin);
      storage.set("jailbreakFlavor", selCard.label);
      storage.set("ps4Model", model);
    } catch (e) { }
    var extra = (fw === "14.04") ? (" - model " + (model || "unset(Pro)")) : "";
    log("<br>");
    log("OrbisHost: FW " + fw + " | chain " + getChainLabel(chain) +
        " | " + selCard.label + " (" + selCard.bin + ")" + extra, "grey");
    setRunStatus("Launching " + getChainLabel(chain) + "...", "");
    launchChain(chain, fw, selCard);
  }

  // ---- init -------------------------------------------------------------------
  function init() {
    buildFwSelect();
    restoreSel();
    if (selFw) elFw.value = selFw;
    detectFw();
    if (restoreHen) {
      var cards0 = hensFor(selFw);
      for (var i = 0; i < cards0.length; i++)
        if (cards0[i].key === restoreHen && !cards0[i].disabled) selCard = cards0[i];
    }
    renderAll();
    elRun.onclick = function () { run(); };

    // BadHoist resume: after its reload dance the flag is set -- auto-continue
    // if the restored selection points at a 6.7x chain.
    var jbNow = false;
    try { jbNow = storage.session.getBoolean("jailbreakNow", false); } catch (e) { }
    if (jbNow && selFw) {
      var ch = getDefaultChain(selFw);
      if (ch === EXPLOIT_CHAINS.BADHOIST) {
        log("Resuming BadHoist after reload...", "grey");
        setTimeout(run, 600);
      }
    }
  }

  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", init);
  else init();
})();