"""D-9 / ADR-032 false-positive floor: a single-page application with a catch-all route.

Every unmatched path answers 200 with the same HTML shell, as the Python dev server,
Next.js rewrites and nginx try_files fallbacks do. /healthz answers 'ok' and the two
assets under /static/ are served with their real MIME types. Standard library only;
no network beyond the loopback port it binds.

Shells:
  react, angular, vue   a fixed shell, identical for every path
  login                 a fixed shell that renders a sign-in form for every path
  echo                  the shell names the requested path in <title> and a canonical link
"""

from __future__ import annotations

import argparse
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

SHELLS = {
    "react": (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>Acme Dashboard</title>"
        '<link rel="stylesheet" href="/static/app.css"></head>'
        "<body><noscript>You need to enable JavaScript to run this app.</noscript>"
        '<div id="root"></div><script src="/static/app.js"></script></body></html>'
    ),
    "angular": (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>AcmePortal</title>"
        '<base href="/"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<link rel="stylesheet" href="/static/app.css"></head>'
        "<body><app-root></app-root>"
        '<script src="/static/app.js" type="module"></script></body></html>'
    ),
    "vue": (
        '<!DOCTYPE html><html lang=""><head><meta charset="utf-8">'
        '<meta http-equiv="X-UA-Compatible" content="IE=edge">'
        "<title>acme-web</title>"
        '<link href="/static/app.css" rel="stylesheet"></head>'
        "<body><noscript><strong>We're sorry but acme-web doesn't work properly "
        "without JavaScript enabled.</strong></noscript>"
        '<div id="app"></div><script src="/static/app.js"></script></body></html>'
    ),
    "login": (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<title>Sign in - Acme</title></head><body><div id="root">'
        '<form action="/api/session" method="post">'
        '<input type="text" name="username"><input type="password" name="password">'
        '<button type="submit">Sign in</button></form></div>'
        '<script src="/static/app.js"></script></body></html>'
    ),
}
ECHO_SHELL = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    "<title>Acme | {path}</title>"
    '<link rel="canonical" href="https://acme.example{path}">'
    '<link rel="stylesheet" href="/static/app.css"></head>'
    '<body><div id="root"></div><script src="/static/app.js"></script></body></html>'
)
SHELL_NAMES = (*SHELLS, "echo")
ASSETS = {
    "/static/app.js": ("application/javascript", "console.log('acme');\n"),
    "/static/app.css": ("text/css", "body{margin:0}\n"),
}


def make_handler(shell: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status: int, content_type: str, body: str) -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            path = urlsplit(self.path).path or "/"
            if path == "/healthz":
                return self._send(200, "text/plain; charset=utf-8", "ok\n")
            if path in ASSETS:
                ctype, body = ASSETS[path]
                return self._send(200, ctype, body)
            if shell == "echo":
                body = ECHO_SHELL.format(path=html.escape(path, quote=True))
            else:
                body = SHELLS[shell]
            return self._send(200, "text/html; charset=utf-8", body)

        def do_HEAD(self):
            self.do_GET()

    return Handler


def start(shell: str, port: int = 0) -> ThreadingHTTPServer:
    """Start the app on 127.0.0.1 in a daemon thread; port 0 picks a free one."""
    if shell not in SHELL_NAMES:
        raise ValueError("unknown shell " + shell)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(shell))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--shell", choices=SHELL_NAMES, default="react")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.shell))
    print(f"serving {args.shell} shell on http://127.0.0.1:{args.port}/")
    server.serve_forever()


if __name__ == "__main__":
    main()
