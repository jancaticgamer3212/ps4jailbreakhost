// =====================================================================
// OrbisHost -- Payload Loader box (v2: metadata, popups, robust ELF).
//
// Lists everything in includes/payloads/Bins (live via host.py's
// /bins.json) with per-payload metadata (name, author, description,
// firmware support -- from WebKitty's payloadsList data + authored
// entries for the unlisted bins).  Selecting a payload pops up an
// explanation; running one uses the console's loaders:
//   .bin -> GoldHEN binloader: raw bytes POSTed to
//           http://127.0.0.1:9090/  (success = HTTP 2xx)
//   .elf -> ELF Loader on http://127.0.0.1:9021; if it is not up, it
//           is booted through the binloader first, then the loader is
//           POLLED (2 s x 6) before sending -- and if the probe stays
//           unreadable (CORS can hide replies) the send is attempted
//           anyway and reported as unconfirmed instead of fake-failed.
// Reuses deliverPayload.js primitives; no new protocol code.
// Part of OrbisHost -- https://github.com/jancaticgamer3212/ps4jailbreakhost
// =====================================================================
(function () {
  "use strict";

  // window.lang shim: deliverPayload's helpers dereference a couple of keys.
  window.lang = window.lang || {};
  if (!window.lang.httpStatus) window.lang.httpStatus = "HTTP status: {status}";
  if (!window.lang.responseBody) window.lang.responseBody = "Response body: {body}";

  var BIN_BASE = "./includes/payloads/Bins/";
  var LOADER_URL = "http://127.0.0.1:9090/";   // GoldHEN binloader (console)
  var ELFLDR_URL = "http://127.0.0.1:9021";    // ELF Loader (console)
  var CEILING = "14.05";                       // what "latest" means here

  var elSel = document.getElementById("binselect");
  if (!elSel) return;   // box not present -> do nothing
  var elBtn = document.getElementById("binrunbtn");
  var elStatus = document.getElementById("binstatus");
  var elProbe = document.getElementById("binprobe");
  var elBox = document.getElementById("payloadloader");

  // ---- payload metadata (WebKitty payloadsList.js + authored entries) ----
  var META = {
    "ps4-ftp.bin": { name: "FTP", author: "Scene Collective", fw: "4.73 - latest",
      desc: "Enables FTP server access for file transfers." },
    "elfldr.elf": { name: "Elf Loader", author: "John Tornblom & ItsJokerZz",
      fw: "4.71 - latest",
      desc: "Launches the Elf Loader server on port 9021 to receive ELF payloads. Selecting this just boots elfldr." },
    "elfldr.bin": { name: "Elf Loader (bin)", author: "John Tornblom & ItsJokerZz",
      fw: "4.71 - latest",
      desc: "The Elf Loader service in bin form -- same port-9021 server, loaded through the binloader." },
    "ps4-disable-updates.bin": { name: "Disable Updates", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Disables automatic system software updates." },
    "ps4-enable-updates.bin": { name: "Enable Updates", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Enables automatic system software updates. (needs internet)" },
    "db-rebuilder-v0.2.bin": { name: "Database Rebuilder", author: "4GAMER",
      fw: "4.73 - latest",
      desc: "Rebuilds the PS4's FPKG database, bringing homebrew icons back to the home screen." },
    "ps4-southbridge-detector.bin": { name: "Detect Southbridge", author: "ArabPixel",
      fw: "4.73 - latest",
      desc: "Detects your PS4's Southbridge. Useful for setting up PS4 Linux." },
    "WebRTE.bin": { name: "WebRTE", author: "golden, updated by EchoStretch",
      fw: "5.05, 6.72, 7.00 - 11.00", desc: "Web Realtime Trainer Engine." },
    "ps4-history-blocker.bin": { name: "History Blocker", author: "Stooged",
      fw: "4.73 - latest",
      desc: "Blocks the browser from remembering and returning to the last opened page on start. Run again to enable/disable." },
    "ps4-app2usb.bin": { name: "App2USB", author: "Stooged", fw: "4.73 - latest",
      desc: "Unofficially moves installed applications to an external USB drive." },
    "ps4debug-ng_v1.3.4.bin": { name: "PS4Debug-NG", author: "golden, Pharaoh2k",
      fw: "5.05 - 14.02", desc: "Next-Gen version of ps4debug for PlayStation 4." },
    "ps4-pup-decrypt.bin": { name: "PUP Decrypt", author: "andy-man",
      fw: "4.73 - latest",
      desc: "Decrypts the contents of a firmware update file (PUP) to a USB. Needs internet." },
    "ps4-module-dumper.bin": { name: "Module Dumper", author: "SocraticBliss",
      fw: "4.73 - latest",
      desc: "Dumps the decrypted modules from /system, /system_ex, /update and the filesystem root to a USB device." },
    "ps4-kernel-dumper.bin": { name: "Kernel Dumper", author: "Eversion",
      fw: "4.73 - latest", desc: "Dumps the PS4 kernel." },
    "ps4-disable-aslr.bin": { name: "Disable ASLR", author: "Scene Collective",
      fw: "4.73 - latest",
      desc: "Disables ASLR (address space layout randomization) to make memory work easier/repeatable." },
    "ps4-permanent-uart.bin": { name: "Permanent UART", author: "JTAG7371",
      fw: "4.73 - latest",
      desc: "Enables hardware UART without a kernel patch; persists through updates." },
    "ps4-rif-renamer.bin": { name: "RIF Renamer", author: "Al Azif",
      fw: "4.73 - latest",
      desc: "Renames 'fake' RIFs to 'free' RIFs for better HEN compatibility. Use if your PKGs only work with Mira+HEN." },
    "ps4-backup.bin": { name: "Backup DB", author: "Stooged", fw: "4.73 - latest",
      desc: "Backs up the PS4's databases, licenses and user data. May not help after re-initialization (keys can change)." },
    "ps4-restore.bin": { name: "Restore DB", author: "Stooged", fw: "4.73 - latest",
      desc: "Restores the data saved by the Backup payload." },
    "ps4-exit-idu.bin": { name: "Exit IDU", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Exits IDU mode and restarts the console." },
    "ps4-websrv.bin": { name: "PS4 Websrv", author: "ArabPixel", fw: "4.73 - latest",
      desc: "Launches a web server on port 80 on the PS4 to load payloads from external devices on the fly." },
    "np-fake-signin-ps4.elf": { name: "NP Fake Signin", author: "earthonion",
      fw: "4.71 - 14.00",
      desc: "Sets the PSN state to 'signed in'; use after fake activation. Useful for Vue-After-Free." },
    "ps4-app-dumper.bin": { name: "App Dumper", author: "(community tool)",
      fw: null,
      desc: "Dumps an installed application's data. Not listed in WebKitty's payload DB -- firmware range unverified." },
    "fan-thresholds/ps4-fan-threshold60.bin": { name: "Fan Threshold 60", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Sets the cooling fan profile/threshold." },
    "fan-thresholds/ps4-fan-threshold70.bin": { name: "Fan Threshold 70", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Sets the cooling fan profile/threshold." },
    "fan-thresholds/ps4-fan-threshold80.bin": { name: "Fan Threshold 80", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Sets the cooling fan profile/threshold." },
    "fan-thresholds/ps4-fan-threshold85.bin": { name: "Fan Threshold 85", author: "Scene Collective",
      fw: "4.73 - latest", desc: "Sets the cooling fan profile/threshold." }
  };
  function metaFor(path) { return META[path] || null; }
  function shortFw(spec) {
    if (!spec) return "fw?";
    return String(spec).replace(/\s*-\s*latest/i, "+");
  }

  // ---- firmware range checking --------------------------------------------
  function fwNum(v) { return parseFloat(v); }
  function fwInRange(fw, spec) {
    if (!fw || !spec) return null;               // unknown either way
    var toks = String(spec).split(",");
    for (var i = 0; i < toks.length; i++) {
      var t = toks[i].replace(/^\s+|\s+$/g, "");
      var m = t.match(/^([0-9.]+)\s*-\s*(latest|[0-9.]+)$/i);
      if (m) {
        var hi = (/latest/i.test(m[2])) ? CEILING : m[2];
        if (fwNum(fw) >= fwNum(m[1]) && fwNum(fw) <= fwNum(hi)) return true;
      } else if (t && fwNum(fw) === fwNum(t)) return true;
    }
    return false;
  }

  // ---- selection popup ------------------------------------------------------
  function popupFor(path) {
    var m = metaFor(path);
    if (!m) return;
    var lines = [path, "", m.name + (m.author ? "  -- by " + m.author : ""), "",
                 m.desc, "", "Firmware support: " + (m.fw || "not listed"),
                 "Runs via: " + (/\.elf$/i.test(path)
                   ? "ELF Loader 127.0.0.1:9021 (booted through the binloader if needed)"
                   : "GoldHEN binloader 127.0.0.1:9090")];
    var fw = null;
    try { fw = (typeof getPs4FwVersion === "function") ? getPs4FwVersion() : null; } catch (e) { }
    if (fw) {
      lines.push("Your console: " + fw);
      var inRange = fwInRange(fw, m.fw);
      if (inRange === false)
        lines.push("!! " + fw + " is OUTSIDE this bin's listed range (" + m.fw +
                   ") -- use at your own risk");
      else if (inRange === true)
        lines.push("Listed range covers " + fw + " -- OK");
    }
    lines.push("", "Press Run Selected Payload to send it.");
    try { alert(lines.join("\n")); } catch (e) { }
  }

  // ---- UI helpers -------------------------------------------------------------
  function setStatus(msg, cls) {
    if (elStatus) { elStatus.textContent = msg || ""; elStatus.className = cls || ""; }
  }
  function setProbe(msg, color) {
    if (elProbe) { elProbe.textContent = msg; elProbe.style.color = color || ""; }
  }

  // ---- dropdown: live folder listing via host.py ------------------------------
  function loadBins() {
    setStatus("listing includes/payloads/Bins ...");
    var x = new XMLHttpRequest();
    // Cache-busted: always a fresh listing on Pages (static file) AND on
    // host.py (which serves the live folder regardless of the query).
    x.open("GET", "./bins.json?t=" + Date.now(), true);
    x.onload = function () {
      if (x.status !== 200) {
        setStatus("/bins.json returned " + x.status +
                  " -- serve this folder with: python host.py", "bad");
        return;
      }
      var list;
      try { list = JSON.parse(x.responseText); }
      catch (e) { setStatus("bins.json parse error", "bad"); return; }
      var html = "";
      for (var i = 0; i < list.length; i++) {
        var p = list[i].path;
        var m = metaFor(p);
        var label = p;
        if (m) label += "  --  " + m.name + "  [" + shortFw(m.fw) + "]";
        html += '<option value="' + p + '">' + label +
                "  (" + Math.max(1, Math.round(list[i].size / 1024)) + " KB)</option>";
      }
      elSel.innerHTML = html;
      if (elBtn) elBtn.disabled = (list.length === 0);
      setStatus(list.length + " payloads found in includes/payloads/Bins", "");
    };
    x.onerror = function () {
      setStatus("cannot reach /bins.json -- start this folder with: python host.py", "bad");
    };
    x.send(null);
  }

  // ---- GoldHEN binloader presence probe ----------------------------------------
  function probe() {
    setProbe("GoldHEN binloader (127.0.0.1:9090): checking ...", "");
    var x = new XMLHttpRequest();
    var done = false;
    var t = setTimeout(function () {
      if (!done) { done = true; probeDone(false, "timeout"); }
    }, 4000);
    x.open("GET", LOADER_URL, true);
    x.onload = function () {
      if (!done) { done = true; clearTimeout(t); probeDone(true, "HTTP " + x.status); }
    };
    x.onerror = function () {
      if (!done) { done = true; clearTimeout(t); probeDone(false, "unreachable"); }
    };
    x.ontimeout = function () {
      if (!done) { done = true; clearTimeout(t); probeDone(false, "timeout"); }
    };
    try { x.send(null); }
    catch (e) { if (!done) { done = true; clearTimeout(t); probeDone(false, "error"); } }
  }
  function probeDone(online, detail) {
    if (online) {
      setProbe("GoldHEN binloader (127.0.0.1:9090): ONLINE (" + detail + ")", "#060");
    } else {
      setProbe("GoldHEN binloader (127.0.0.1:9090): OFFLINE (" + detail +
               ") -- run the jailbreak with GoldHEN first", "#b00");
    }
    // The box exists only while it is USABLE: visible exactly when the
    // GoldHEN binloader is online ("ready"); hidden during the jailbreak
    // logs and before GoldHEN has ever loaded.
    if (elBox) elBox.style.display = online ? "" : "none";
  }

  // ---- run ---------------------------------------------------------------------
  function runSelected() {
    var path = elSel.value;
    if (!path) { setStatus("pick a payload first", "bad"); return; }
    var url = BIN_BASE + path;
    setStatus("fetching " + path + " ...");
    if (typeof getPayload !== "function") {
      setStatus("engine helper getPayload missing", "bad"); return;
    }
    getPayload(url, function (req) {
      if (!req || (req.status !== 200 && req.status !== 304) || !req.response) {
        setStatus("could not fetch " + path + " from the host", "bad");
        return;
      }
      if (/\.elf$/i.test(path)) runElf(path, url);
      else runBin(path, req.response);
    });
  }

  function runBin(path, bytes) {
    if (typeof sendPayloadWithTimeout !== "function") {
      setStatus("engine helper sendPayloadWithTimeout missing", "bad"); return;
    }
    setStatus("POSTing " + path + " (" + (bytes.byteLength || 0) +
              " B) to GoldHEN binloader 127.0.0.1:9090 ...");
    sendPayloadWithTimeout(LOADER_URL, bytes, 5000, function (ok) {
      if (ok) setStatus("LOADED: " + path + " (GoldHEN binloader confirmed)", "ok");
      else setStatus("binloader did not confirm " + path +
                     " -- is GoldHEN running?", "bad");
      probe();
    });
  }

  function runElf(path, url) {
    // elfldr.elf selected? That IS the loader -- boot it, don't send it anywhere.
    if (/^elfldr\.elf$/i.test(path)) { bootElfldrOnly(); return; }
    if (typeof probeElfLoader !== "function") {
      setStatus("engine elfldr helpers missing", "bad"); return;
    }
    setStatus("ELF selected: probing ELF Loader 127.0.0.1:9021 ...");
    probeElfLoader().then(function (running) {
      if (running) { sendElfNow(path, url); return; }
      setStatus("elfldr not running -- booting it via GoldHEN binloader ...");
      bootElfldrThen(path, url, 6);
    });
  }

  // Send an ELF through elfldr with honest 2xx handling + visible replies.
  function sendElfNow(path, url) {
    try { ELFLDR = ELFLDR_URL; } catch (e) { }   // deliverPayload global
    if (typeof loadAndSend !== "function") {
      setStatus("engine helper loadAndSend missing", "bad"); return;
    }
    setStatus("sending " + path + " to ELF Loader 127.0.0.1:9021 ...");
    loadAndSend(url, function (status, body) {
      var ok = (status >= 200 && status < 300);
      if (ok) {
        setStatus("LOADED: " + path + " (elfldr HTTP " + status + ")", "ok");
      } else if (status === 0) {
        setStatus("sent " + path + " but elfldr's reply was unreadable (CORS?) -- " +
                  "check the console; it may have loaded anyway", "");
      } else {
        setStatus("elfldr replied " + status + " for " + path + ": " +
                  String(body || "").slice(0, 120), "bad");
      }
      probe();
    }, path);
  }

  function bootElfldrThen(path, url, tries) {
    getPayload("./includes/payloads/Bins/elfldr.elf", function (req) {
      if (!req || !req.response) { setStatus("could not fetch elfldr.elf", "bad"); return; }
      try { ELFLDR = ELFLDR_URL; } catch (e) { }
      sendPayloadWithTimeout(LOADER_URL, req.response, 5000, function (ok) {
        if (!ok) {
          setStatus("GoldHEN binloader unreachable -- load GoldHEN first", "bad");
          return;
        }
        setStatus("elfldr sent via binloader -- waiting for port 9021 ...");
        pollElfldr(path, url, (tries == null ? 6 : tries));
      });
    });
  }

  // Poll instead of a blind 3 s wait; if the probe stays unreadable (CORS),
  // attempt the send anyway rather than fake-failing.
  function pollElfldr(path, url, tries) {
    probeElfLoader().then(function (running) {
      if (running) { sendElfNow(path, url); return; }
      if (tries > 0) {
        setTimeout(function () { pollElfldr(path, url, tries - 1); }, 2000);
      } else {
        setStatus("elfldr never confirmed -- sending anyway (probe may be CORS-blocked)");
        sendElfNow(path, url);
      }
    });
  }

  function bootElfldrOnly() {
    setStatus("booting Elf Loader via GoldHEN binloader ...");
    getPayload("./includes/payloads/Bins/elfldr.elf", function (req) {
      if (!req || !req.response) { setStatus("could not fetch elfldr.elf", "bad"); return; }
      try { ELFLDR = ELFLDR_URL; } catch (e) { }
      sendPayloadWithTimeout(LOADER_URL, req.response, 5000, function (ok) {
        setStatus(ok ? "Elf Loader sent via binloader (port 9021) -- .elf payloads can run now"
                     : "binloader did not confirm elfldr -- is GoldHEN running?",
                  ok ? "ok" : "bad");
        probe();
      });
    });
  }

  // ---- wire ---------------------------------------------------------------------
  if (elBtn) elBtn.onclick = function () { runSelected(); };
  elSel.onchange = function () { popupFor(elSel.value); };

  // Re-probe periodically so the box APPEARS the moment the binloader comes
  // up (e.g., right after a successful jailbreak) and disappears again if
  // the console reboots out from under it.
  setInterval(probe, 10000);

  // Speed up the "ready" moment: the chain logs JB-DONE when all 7 gates
  // passed -- probe immediately instead of waiting for the next tick.
  var jbDoneSeen = false;
  var consoleEl = document.getElementById("console");
  if (consoleEl && window.MutationObserver) {
    try {
      new MutationObserver(function () {
        if (jbDoneSeen) return;
        if ((consoleEl.textContent || "").indexOf("JB-DONE") >= 0) {
          jbDoneSeen = true;
          probe();
        }
      }).observe(consoleEl, { childList: true, characterData: true, subtree: true });
    } catch (e) { }
  }

  loadBins();
  probe();
})();