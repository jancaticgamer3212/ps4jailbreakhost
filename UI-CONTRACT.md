# OrbisHost UI contract — what a new index.html must provide

`orbishost.js` is the brain; `index.html` is the skin. If you rewrite the
page, keep these agreements and everything keeps working.

## 1. Required element IDs

| id | element | used for |
|---|---|---|
| `fwselect` | `<select>` | firmware dropdown (JS fills options + reads `.value`) |
| `chaininfo` | any container | chain/range info text (JS writes innerHTML) |
| `hencards` | any container | HEN cards (JS builds `.card` children, binds clicks) |
| `modelpanel` | `<section>`/div | model panel — JS toggles `style.display` for 14.04 only |
| `modelbtns` | container | Fat/Slim/Pro `<button data-model="fat|slim|pro">` |
| `runbtn` | `<button>` | RUN (JS sets `.disabled`, binds `.onclick`) |
| `runstatus` | any container | status line (JS sets textContent + className `bad`/`ok`/``) |
| `fwstatus` | any container | console-detection line (JS writes innerHTML/textContent) |
| `console` | `<pre>` or div | **the log target** — engine `log()` and the `ui` bridge write here |

Missing IDs = the corresponding feature silently does nothing (the JS null-
guards most of them, but `runbtn`/`fwselect`/`console` are load-bearing).

## 2. Script order (end of `<body>`, keep as-is)

```html
<script src="./includes/js/storage.js"></script>
<script src="./includes/js/testMode.js"></script>
<script src="./includes/js/firmware.js"></script>
<script src="./includes/js/utilities.js"></script>
<script src="./includes/js/deliverPayload.js"></script>
<script src="./orbishost.js"></script>
<script src="./payload-loader.js"></script>
```

`orbishost.js` binds the UI on init; `payload-loader.js` comes after it.

## 2b. Payload Loader box (added 2026-12-22)

IDs: `payloadloader` (fieldset — lives OUTSIDE `#setup` so it survives the
fullscreen running mode; CSS turns it into a fixed bottom-right overlay card
when `body.running` is set), `binselect`, `binrunbtn`, `binstatus`,
`binprobe`. `payload-loader.js` no-ops gracefully if `#binselect` is missing.

- Dropdown is filled from **`/bins.json`** — a live listing of
  `includes/payloads/Bins` served by host.py (adds/removes show up on reload).
- Run: `.bin` → raw POST to `http://127.0.0.1:9090/` (GoldHEN binloader,
  success = HTTP 200/202). `.elf` → ELF Loader on `:9021`, auto-booting
  `elfldr.elf` through the binloader when needed.
- Reuses deliverPayload.js primitives (`getPayload`,
  `sendPayloadWithTimeout`, `sendElfToElfldr`, `probeElfLoader`) + shims the
  two `window.lang` keys those helpers dereference.

## 3. Globals (who provides what)

**orbishost.js provides:** `user` (minimal), `window.ui` bridge
(`consoleElement`/`debugConsoleElement` → `#console`, `exploitState: null`),
`mainPage`, `getReloadAfterJbValue`, the uncaught-error hook (red `JS ERROR`
lines in `#console` + `OH-ERR` posts to `/t`).

**Engine provides (do not remove these files):** `storage`, `devMode`,
`isPS4Console`/`getPs4FwVersion`, `getAvailableChains`/`getDefaultChain`/
`getChainLabel`, `EXPLOIT_CHAINS`/`FIRMWARE_RANGES`, `log`/`getScript`/
`loadScript`/`sleep`, `Loadpayloadlocal`/`getPayloadName`/`isPayloadElf`/
`probeElfLoader`, `jailbreakSuccess`.

**The 14.04 chain reads at launch:** `payload_path` (sessionStorage — RUN
writes it), `jailbreakFlavor` + `ps4Model` (localStorage — RUN writes them),
`window.log`, and `POST /t` (host.py serves it; 404 is tolerated).

## 4. Class names the JS generates (style them or update the JS)

`.card` / `.card.sel` / `.card.dis`, `.models button` / `.models button.sel`,
`.panel h2`, `.status b`. Colors come from CSS vars:
`--bg --panel --line --txt --mut --cy --vi --ok --bad --warn`.

## 5. Photo background layers (optional)

`#bgphoto` (fixed right, full height) + `#bgdim` (overlay) are pure HTML/CSS —
keep, move, or delete them freely; nothing in the JS touches them.

## 6. Testing

- PC: `http://127.0.0.1:1992/?test=1` (devMode bypasses the PS4-only guard;
  the chain will fail on PC — that's expected, you're checking wiring).
- Harness: `node %TEMP%\opencode\oh_harness.js "C:\Users\Jan\Desktop\New folder (3)"`
  stubs the DOM and clicks RUN — 5/5 PASS means the launch path is intact.
- PS4: cold boot → page → RUN. Watch `#console` and the host.py `[PS4]` feed.

**Status: published 2026-12-22 to https://github.com/jancaticgamer3212/ps4jailbreakhost
(owner's go-ahead). The separate WebKitty folder's port1404 changes remain
local-only until the owner says otherwise.**