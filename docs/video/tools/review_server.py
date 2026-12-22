#!/usr/bin/env python3
"""Serve the HACTU8 review page from this folder, on this computer only, and open it in the browser.

    python review_server.py          start it and open the page (Start review page.bat does this)
    python review_server.py --stop   stop it (Stop review page.bat does this)

It listens on 127.0.0.1 only, so nobody else on the network can reach it. It supports byte ranges, so the videos
can be skipped through. The page keeps each person's Watched and Reviewed marks and notes in their own browser,
tied to this address, which is why the port stays the same. Standard library only (Python 3.8 or later).
"""
from __future__ import annotations

import http.server
import os
import re
import sys
import threading
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

HOST, PORT = "127.0.0.1", 8765
HERE = Path(__file__).resolve().parent
PAGE = "HACTU8 review page.html"
URL = f"http://{HOST}:{PORT}/{urllib.parse.quote(PAGE)}"
STOP = "/__stop__"


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=str(HERE), **k)

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        if self.path == STOP:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"stopping")
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        rng = self.headers.get("Range")
        path = Path(self.translate_path(self.path))
        if not rng or not path.is_file():
            return super().do_GET()
        m = re.match(r"bytes=(\d*)-(\d*)$", rng.strip())
        size = path.stat().st_size
        if not m or (not m.group(1) and not m.group(2)):
            return super().do_GET()
        if m.group(1):
            start, end = int(m.group(1)), int(m.group(2)) if m.group(2) else size - 1
        else:  # the last N bytes
            start, end = max(0, size - int(m.group(2))), size - 1
        if start >= size:
            self.send_response(416)
            self.send_header("Content-Range", f"bytes */{size}")
            self.end_headers()
            return
        end = min(end, size - 1)
        self.send_response(206)
        self.send_header("Content-Type", self.guess_type(str(path)))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Length", str(end - start + 1))
        self.end_headers()
        with path.open("rb") as f:
            f.seek(start)
            left = end - start + 1
            try:
                while left > 0:
                    chunk = f.read(min(1 << 20, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
            except (BrokenPipeError, ConnectionResetError):  # the browser skipped elsewhere
                pass

    def end_headers(self):
        if not self.headers.get("Range"):
            self.send_header("Accept-Ranges", "bytes")
        super().end_headers()


Handler.extensions_map.update({".mp4": "video/mp4", ".vtt": "text/vtt", ".html": "text/html; charset=utf-8"})


def running() -> bool:
    try:
        with urllib.request.urlopen(f"http://{HOST}:{PORT}/", timeout=2):
            return True
    except Exception:
        return False


def main() -> None:
    if "--stop" in sys.argv:
        try:
            urllib.request.urlopen(f"http://{HOST}:{PORT}{STOP}", timeout=5).read()
            print("The review page is stopped.")
        except Exception:
            print("The review page was not running.")
        return
    if running():  # already started: just open the page again
        webbrowser.open(URL)
        return
    try:
        srv = http.server.ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        sys.exit(f"Port {PORT} is in use by something else ({e}). Close it and try again.")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.5, webbrowser.open, [URL]).start()
    print(f"The review page is at {URL}\nLeave this running while you review; use Stop review page to close it.")
    srv.serve_forever()


if __name__ == "__main__":
    main()
