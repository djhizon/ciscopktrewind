"""Send one piece of Script-Engine JS to Packet Tracer through the running bridge.

The JS must call reportResult(value) once. Prints whatever PT reports back.
Usage: PT_MCP_SRC=<src> python pt_send.py '<js>' [timeout_seconds]
"""

import os
import sys
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.environ["PT_MCP_SRC"])

from packet_tracer_mcp.infrastructure.execution.bridge_token import get_bridge_token  # noqa: E402
from packet_tracer_mcp.infrastructure.execution.live_bridge import (  # noqa: E402
    DEFAULT_PORT,
    report_result_js,
)

BASE = f"http://127.0.0.1:{DEFAULT_PORT}"


def send(js: str, timeout: float = 15.0) -> str | None:
    token = get_bridge_token()
    # Unique per call: a late reply to a timed-out call must never be read as
    # the answer to the next one.
    rid = f"spike{os.getpid()}-{uuid.uuid4().hex}"
    body = (
        report_result_js(DEFAULT_PORT, token, rid)
        + ";try{" + js + "}catch(__e){reportResult('PT_ERROR: '+__e);}"
    )
    t = urllib.parse.quote(token)
    req = urllib.request.Request(
        f"{BASE}/queue?t={t}", data=body.encode(), method="POST",
        headers={"Content-Type": "text/plain"},
    )
    urllib.request.urlopen(req, timeout=5).read()
    with urllib.request.urlopen(
        f"{BASE}/result?t={t}&rid={rid}&wait={timeout}", timeout=timeout + 5
    ) as r:
        return r.read().decode() if r.status == 200 else None


if __name__ == "__main__":
    out = send(sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 15.0)
    print(out if out is not None else "(no result: timed out)")
