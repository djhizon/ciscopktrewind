"""Package A test helpers: token isolation, free ports, fake Packet Tracer extensions.

Nothing here talks to a real Packet Tracer or the real bridge port: every test uses a
random free port and a test token (never the user's token file).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request

import pytest

from ciscopktrewind.transports import bridge_host

TOKEN = "test-token_" + "a1B2c3D4" * 5
OTHER_TOKEN = "other-token_" + "z9Y8x7W6" * 5
NODE = "/Users/dj/.local/bin/node" if os.path.exists("/Users/dj/.local/bin/node") else shutil.which("node")

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def isolate_token(monkeypatch, tmp_path):
    """Generator for an autouse fixture: our test token via the env override, and the
    token folder pointed at tmp_path, so the user's real token file is never touched."""
    monkeypatch.setenv(bridge_host.TOKEN_ENV, TOKEN)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    bridge_host.reset_token_cache()
    yield TOKEN
    bridge_host.reset_token_cache()


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_get(port, path, timeout=5.0):
    try:
        with _NO_PROXY_OPENER.open(f"http://127.0.0.1:{port}{path}", timeout=timeout) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, ""


def http_post(port, path, body, timeout=5.0):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body.encode("utf-8"),
                                 method="POST", headers={"Content-Type": "text/plain"})
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, ""


def echo_js(payload: str) -> str:
    """A request the stub extension recognises: it 'runs' it by echoing the payload."""
    return "reportResult(%s);" % json.dumps("ECHO:" + payload)


_RID = re.compile(r"&rid=(ciscopktrewind-[0-9a-f]{32})")
_ECHO = re.compile(r'"ECHO:([^"\\]*)"')


class StubPT(threading.Thread):
    """A Python stand-in for the extension: long-polls /next like interface.js, finds our
    requests in the batch (rid from the report URL, payload from echo_js), and posts
    replies to /result. `behave(rid, payload)` returns [(post_rid, body, delay_s), ...]
    so a test can delay, duplicate, reorder or cross-deliver replies."""

    def __init__(self, port, token=TOKEN, behave=None):
        super().__init__(daemon=True)
        self.port, self.token = port, token
        self.behave = behave or (lambda rid, p: [(rid, envelope_reply(rid, p), 0.0)])
        self.seen: list[str] = []            # payloads "run", in order
        self.batches: list[int] = []         # requests per batch
        self.statuses: list[int] = []
        self._halt = threading.Event()
        self.reverse = False
        self.hold = threading.Event()        # set: don't poll (lets requests pile into one batch)
        self.holding = False

    def run(self):
        t = urllib.parse.quote(self.token, safe="")
        while not self._halt.is_set():
            if self.hold.is_set():
                self.holding = True
                time.sleep(0.02)
                continue
            self.holding = False
            try:
                status, text = http_get(self.port, f"/next?t={t}", timeout=5.0)
            except OSError:
                time.sleep(0.05)
                continue
            self.statuses.append(status)
            if status != 200:
                time.sleep(0.05)
                continue
            if not text:
                continue
            rids, payloads = _RID.findall(text), _ECHO.findall(text)
            self.batches.append(len(rids))
            pairs = list(zip(rids, payloads))
            if self.reverse:
                pairs.reverse()
            actions = []
            for rid, payload in pairs:
                self.seen.append(payload)
                actions += self.behave(rid, payload)
            for post_rid, body, delay in actions:
                if delay:
                    threading.Timer(delay, self._post, (post_rid, body)).start()
                else:
                    self._post(post_rid, body)

    def _post(self, rid, body):
        t = urllib.parse.quote(self.token, safe="")
        try:
            http_post(self.port, f"/result?t={t}&rid={rid}", body)
        except OSError:
            pass

    def stop(self):
        self._halt.set()
        self.join(timeout=10)


def envelope_reply(rid, data, ok=True):
    return json.dumps({"rid": rid, "ok": ok, "data": data} if ok else {"rid": rid, "ok": False, "error": data})


# A cold node start on a busy Windows CI runner (antivirus scanning node.exe) can take many
# seconds before the stand-in extension's first poll.
NODE_START_S = 45.0


def wait_until(cond, timeout=8.0, step=0.02):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


# A fake extension in node that does what interface.js + core.js do: long-poll /next,
# run the whole batch with (new Function(batch))() like core.js runCode, and give the
# requests a `window.webview.evaluateJavaScriptAsync(code)` whose XMLHttpRequest posts
# with fetch, as the webview does.
NODE_EXTENSION = r"""
const fs = require("fs");
const [base, token, seconds, mode, holdfile] = process.argv.slice(2);
let posts = [];
function XHR() { this.h = {}; }
XHR.prototype.open = function (m, u) { this.m = m; this.u = u; };
XHR.prototype.setRequestHeader = function (k, v) { this.h[k] = v; };
XHR.prototype.send = function (b) { posts.push({ m: this.m, u: this.u, h: this.h, b: b }); };
globalThis.window = { webview: { evaluateJavaScriptAsync: function (code) {
  (new Function("XMLHttpRequest", code))(XHR);
} } };
const pending = [];
function fire(p) { pending.push(fetch(p.u, { method: p.m, headers: p.h, body: p.b }).catch(function () {})); }
function rid(u) { return u.split("&rid=")[1]; }
function withRid(u, r) { return u.split("&rid=")[0] + "&rid=" + r; }
// How this fake misdelivers the replies of one batch (mode): normal, reverse, dup, delay, swap.
function deliver(batch) {
  if (mode === "reverse") { batch.reverse(); }
  if (mode === "swap") {
    for (let i = 0; i + 1 < batch.length; i += 2) {
      const a = rid(batch[i].u), b = rid(batch[i + 1].u);
      batch[i].u = withRid(batch[i].u, b); batch[i + 1].u = withRid(batch[i + 1].u, a);
    }
  }
  for (const p of batch) {
    if (mode === "delay") { setTimeout(function () { fire(p); }, 1500); continue; }
    fire(p);
    if (mode === "dup") { fire(p); }
  }
}
function runCode(s) { try { (new Function(s))(); return true; } catch (e) { console.error("runCode: " + e); return false; } }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async function main() {
  const end = Date.now() + Number(seconds) * 1000;
  while (Date.now() < end) {
    // try: on Windows the test may delete the .ack while we rewrite it (delete-pending: EPERM),
    // which must not kill the fake extension.
    if (holdfile && fs.existsSync(holdfile)) { try { fs.writeFileSync(holdfile + ".ack", "1"); } catch (e) {} await sleep(20); continue; }
    try {
      const r = await fetch(base + "/next?t=" + encodeURIComponent(token));
      const t = await r.text();
      if (r.status === 200 && t) { posts = []; runCode(t); deliver(posts); }
      else if (r.status !== 200) { await sleep(100); }
    } catch (e) { await sleep(100); }
  }
  await Promise.all(pending);
})();
"""


class NodeExtension:
    def __init__(self, tmp_path, port, token=TOKEN, seconds=60, mode="normal"):
        script = tmp_path / "fake_extension.js"
        script.write_text(NODE_EXTENSION, encoding="utf-8")
        self.holdfile = tmp_path / "hold"
        self.proc = subprocess.Popen([NODE, str(script), f"http://127.0.0.1:{port}", token, str(seconds), mode,
                                      str(self.holdfile)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     encoding="utf-8", errors="replace")   # node writes UTF-8; Windows' locale is cp1252

    def hold(self):
        """Stop polling (after the poll in flight), so the next requests share one batch."""
        ack = self.holdfile.parent / "hold.ack"
        ack.unlink(missing_ok=True)
        self.holdfile.write_text("1", encoding="utf-8")
        assert wait_until(ack.exists)

    def release(self):
        self.holdfile.unlink()
        (self.holdfile.parent / "hold.ack").unlink(missing_ok=True)

    def stop(self):
        self.proc.kill()
        out, err = self.proc.communicate(timeout=10)
        return out, err


def run_node(script: str, timeout=30) -> str:
    # Through stdin, not `node -e`: a big script passed as one argument hits Linux's 128 KB
    # per-argument limit and Windows' 32 KB command line.
    out = subprocess.run([NODE, "-"], input=script, capture_output=True, text=True, encoding="utf-8",
                         timeout=timeout)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


needs_node = pytest.mark.skipif(not NODE, reason="no node here")
