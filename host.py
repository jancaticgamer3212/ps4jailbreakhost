#!/usr/bin/env python3
"""Host WebKitty on the local network so the PS4 browser can open it.

Usage:
    python host.py            (port 1992)
    python host.py 8080
    python host.py --port 8080 --bind 0.0.0.0

Also accepts the POST /t logging endpoint used by the 14.04 exploit chain.
"""
import argparse
import hashlib
import os
import socket
import sys
import urllib.parse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))


def build_manifest(fs_path):
    with open(fs_path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    mdir = os.path.dirname(fs_path)
    h = hashlib.sha1()
    in_cache = False
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        u = s.upper()
        if u in ("CACHE:", "NETWORK:", "FALLBACK:"):
            in_cache = (u == "CACHE:")
            h.update(raw.encode("utf-8", "replace"))
            continue
        if s.startswith("#"):
            if not s.startswith("# build "):
                h.update(raw.encode("utf-8", "replace"))
            continue
        if in_cache:
            rel = s.split()[0]
            target = os.path.normpath(os.path.join(mdir, rel.lstrip("/")))
            if os.path.isdir(target):
                continue
            try:
                st = os.stat(target)
                h.update(("%s|%d|%d\n" % (rel, st.st_mtime_ns, st.st_size)).encode("utf-8"))
            except OSError:
                h.update(("%s|missing\n" % rel).encode("utf-8"))
        else:
            h.update(raw.encode("utf-8", "replace"))
    stamp = h.hexdigest()[:16]
    out = []
    inserted = False
    for raw in lines:
        if raw.strip().startswith("# build "):
            continue
        out.append(raw)
        if not inserted and raw.startswith("CACHE MANIFEST"):
            out.append("# build " + stamp)
            inserted = True
    return ("\n".join(out) + "\n").encode("utf-8")


class Handler(SimpleHTTPRequestHandler):
    extensions_map = dict(SimpleHTTPRequestHandler.extensions_map)
    extensions_map.update({
        ".manifest": "text/cache-manifest",
        ".appcache": "text/cache-manifest",
        ".js": "application/javascript",
        ".mjs": "application/javascript",
        ".json": "application/json",
        ".wasm": "application/wasm",
        ".bin": "application/octet-stream",
    })

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def send_bins_json(self):
        """Live listing of includes/payloads/Bins for the Payload Loader."""
        import json
        bins_dir = os.path.join(ROOT, "includes", "payloads", "Bins")
        items = []
        if os.path.isdir(bins_dir):
            for root, dirs, files in os.walk(bins_dir):
                dirs.sort()
                for fn in sorted(files):
                    if fn.lower().endswith((".bin", ".elf")):
                        fp = os.path.join(root, fn)
                        rel = os.path.relpath(fp, bins_dir).replace(os.sep, "/")
                        try:
                            size = os.path.getsize(fp)
                        except OSError:
                            size = 0
                        items.append({"path": rel, "size": size})
        items.sort(key=lambda it: it["path"].lower())
        body = json.dumps(items).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/bins.json":
            self.send_bins_json()
            return
        if path.lower().endswith((".manifest", ".appcache")):
            rel = urllib.parse.unquote(path).lstrip("/")
            fs_path = os.path.normpath(os.path.join(ROOT, rel))
            try:
                inside = os.path.commonpath([ROOT, fs_path]) == ROOT
            except ValueError:
                inside = False
            if inside and os.path.isfile(fs_path):
                try:
                    body = build_manifest(fs_path)
                except OSError:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/cache-manifest")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        super().do_GET()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        super().end_headers()

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 1024 * 1024:
            length = 1024 * 1024
        body = self.rfile.read(length) if length > 0 else b""
        if path in ("/t", "/t/"):
            text = body.decode("utf-8", "replace")
            if text.startswith("PS4-S4Q&"):
                text = text[len("PS4-S4Q&"):]
            q = urllib.parse.parse_qs(text, keep_blank_values=True)
            tag = (q.get("tag") or [""])[0]
            detail = (q.get("detail") or [""])[0]
            if tag or detail:
                # Logging must NEVER kill the request: when host.py runs with
                # a hidden/closed/redirected stdout (background launch, some
                # terminals), print() raises OSError and the PS4 would lose
                # its /t response mid-chain.
                try:
                    print("[PS4] %s  %s" % (tag, detail), flush=True)
                except (OSError, ValueError):
                    pass
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, fmt, *args):
        try:
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))
        except (OSError, ValueError):
            pass


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description="Host WebKitty locally for the PS4 browser.")
    ap.add_argument("port", nargs="?", type=int, default=1992, help="TCP port (default 1992)")
    ap.add_argument("-p", "--port", dest="port_opt", type=int, help="TCP port")
    ap.add_argument("--bind", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    args = ap.parse_args()
    port = args.port_opt if args.port_opt is not None else args.port

    server = ThreadingHTTPServer((args.bind, port), Handler)
    ip = lan_ip()
    print("WebKitty host running on port %d" % port)
    print("  PC:   http://127.0.0.1:%d/" % port)
    print("  PS4:  http://%s:%d/" % (ip, port))
    print("Allow Python through Windows Firewall if prompted.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
