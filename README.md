# OrbisHost

A firmware-first PS4 exploit host — **new frontend, WebKitty's engine underneath**.
Pick the firmware, see which HENs you can use, pick one, hit RUN.

**Repository:** https://github.com/jancaticgamer3212/ps4jailbreakhost

## Run it

```
python host.py
```

Open the printed PS4 URL in the PS4 browser. That's it — no PC-side steps
after that (the PC just serves files and collects the `[PS4]` log feed).

## GitHub Pages version

**https://jancaticgamer3212.github.io/ps4jailbreakhost/**

Everything is static except the two things `host.py` adds — both have
Pages-safe fallbacks:

- **`/bins.json`** — committed as a static file. `make_bins.py` regenerates
  it: run `python make_bins.py` after adding/removing payloads, then commit.
  The dropdown fetches it with a cache-buster, so it's always fresh.
- **`/t` log feed** — does not exist on Pages. The chain logs to the
  in-page console instead (fully functional; just no PC-side feed).

`index.html` carries `?v=20261222` cache stamps on the JS — **bump the
stamp** (search & replace `20261222`) whenever those files change. Pages
also holds plain files up to ~10 minutes; appending `?x=1` to the URL
forces a fresh index immediately.

## The flow

1. **Firmware** — dropdown of real firmware versions (4.50 → 14.04), or
   auto-detected from the console's user agent. The panel shows which exploit
   chain(s) the engine has for that firmware, and which one is the default.
2. **HEN** — cards for **GoldHEN / HEN / nexHEN**, each showing the exact bin
   that will load and whether it's available on the selected firmware (with
   the reason when it isn't).
3. **Console model** — Fat / Slim / Pro, **shown only for 14.04** (the only
   firmware with the Pro DMEM fix). Pro (or unset) arms the fix; the console
   still asks before any memory is released. Fat/Slim skip it.
4. **RUN** — writes the selection to the keys every chain reads
   (`payload_path`, `jailbreakFlavor`, `ps4Model`), then launches the chain.

## Firmware → chain map (from WebKitty's engine)

| Firmware | Chains (default in green at runtime) |
|---|---|
| 4.50 – 5.07 | Bpf Double Free |
| 5.08 – 5.74 | *none — gap in the engine* |
| 6.00 – 6.72 | CSSFontFace Afterglow (6.70–6.72 also Bad Hoist) |
| 6.73 – 6.99 | *none — gap* |
| 7.00 – 9.60 | PSFree Lapse (Modular ≤7.55, Bundle ≥8.00) / CSSFontFace Lapse |
| 9.00 – 11.02 | + CSSFontFace Netctrl, Wobkot Lapse/Afterglow |
| 10.00 – 12.02 | + Slopkit Lapse, Wobkot |
| 12.50 – 13.52 | Slopkit Netctrl / Relapse |
| 13.53 – 13.99 | *none — gap* |
| 14.00 – 14.02 | Slopkit Afterglow / Wobkot Afterglow |
| **14.04** | **Slopkit 14.04 (afunix) — our chain, v17** |

## The 14.04 path (hardware-verified)

Runs `src/slopkit-1404/` at its current local state (**v17**):

- **PRO_DMEM_MANUAL** Pro fix, gated by the model selector, with its
  on-console warning dialog.
- Payload routing: GoldHEN → `goldhen_port1404.bin` (stable default),
  HEN → `hen_1404_v2.bin` (proven), nexHEN → `nexHEN-ps4.bin` (verified on
  hardware). Fallbacks reachable with `&pl=goldhen_propor` /
  `&pl=goldhen_b33` / `&pl=hen1404`.
- Result popups: success alert; failure alert with cold-boot instructions.
- One run per cold boot (DMEM leaks until power cycle — by design).

## Older firmware paths (best effort)

Delegates to the same upstream chain scripts WebKitty uses (copied verbatim
into `src/`), launched by `orbishost.js` exactly the way WebKitty's
`jailbreak.js` handlers do. **Not hardware-verified inside OrbisHost** — the
UI labels them accordingly. `relapse` and `slopkit lapse` chains post to the
`/t` log feed themselves; `wobkot`/`afterglow` log to the in-page console
only. Bad Hoist (6.70–6.72) reproduces WebKitty's reload dance, including
auto-resume after the reload.

## What was copied from WebKitty (AGPL-3.0, ArabPixel)

- `src/**` — every exploit chain (badhoist, bpf-double-free, cssfontface ×2,
  kpatches, psfree-lapse, relapse, slopkit, **slopkit-1404 (ours, v17)**,
  slopkit-afterglow, wobkot)
- `includes/js/` — storage.js, testMode.js, firmware.js, utilities.js,
  deliverPayload.js
- `includes/payloads/` — HEN bins (GoldHEN lines, nexHEN, PS4HEN, hen_sc)
  and Bins (elfldr etc.)
- `host.py` — hardened server (no-cache headers, `/t` `[PS4]` feed,
  crash-proof logging)

New code (OrbisHost's own): `index.html`, `orbishost.js`, `assets/orbis.svg`.

## Credits

WebKitty (ArabPixel) — engine, chains, payloads hosting · ItsSploited / b33 /
XeMoNet — 14.04 Pro kernel R/W lineage + PRO_DMEM_MANUAL concept · GoldHEN
(SiSTR0) · nexHEN (ItsJokerZz) · ps4-hen (Scene-Collective) · the upstream
chain authors credited in `src/` headers.

## Payload Loader box

Bottom-of-page box (survives the fullscreen running mode as a fixed
bottom-right card):

- **Dropdown** = live listing of `includes/payloads/Bins` via host.py's
  `/bins.json` — labels carry the tool's name and firmware range.
- **Selecting a payload pops up** what it does, its author, firmware
  support, how it runs (binloader :9090 vs elfldr :9021), and a check of
  the console's firmware against the listed range (warns when outside).
- **Visibility follows readiness**: the box is completely hidden while
  GoldHEN's binloader is offline (before / during the jailbreak logs) and
  appears the moment the loader comes online — probes every 10 s plus an
  instant probe when the chain logs `JB-DONE`. Clean logs, box exactly
  when usable.
- **Run Selected Payload**: `.bin` → raw POST to GoldHEN's binloader
  (`http://127.0.0.1:9090/`, success = HTTP 2xx); `.elf` → ELF Loader
  (`:9021`), auto-booting `elfldr.elf` through the binloader when needed,
  polling for it instead of a blind wait, and reporting honestly when a
  reply is CORS-unreadable. `elfldr.elf` itself just boots the loader.
- Metadata comes from WebKitty's `payloadsList.js` (descriptions, authors,
  `specificFW`) plus authored entries for bins it does not list
  (`elfldr.bin`, `ps4-app-dumper.bin` — marked unverified).

## Firmware list policy

The dropdown contains **only firmware versions confirmed to exist**
(Wikipedia PS4 system-software history, ps4debug-NG support tables,
WebKitty's own range/payload data, canonical jailbreak firmwares),
grouped by era. Invented versions from the first draft (14.01, 4.51,
5.53/5.54, 5.74, 9.51, 10.70/10.71) were removed; 14.05 (current
latest) added. The console's detected version is always offered, even
if it is not on the curated list.

## Known limitations (v1)

- Firmware dropdown is a curated list; auto-detection adds the console's own
  version if it's missing. Gaps (5.08–5.74, 6.73–6.99, 13.53–13.99) show
  "no chain".
- Old-FW chains are untested in this host; if one stalls, its log lines
  (console and/or `[PS4]` feed) are the starting point.
- No AppCache/offline mode (host.py serves no-cache — simpler, always fresh).
- English only, no themes, no payload grid (the HEN matrix replaces it).