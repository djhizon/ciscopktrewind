"""Run Mats2208's Packet Tracer bridge on its own, without the MCP server.

Spike helper: lets us send Script-Engine JS to Packet Tracer from plain scripts.
Usage: PT_MCP_SRC=<path to MCP-Packet-Tracer/src> python pt_bridge_server.py
"""

import os
import sys
import time

sys.path.insert(0, os.environ["PT_MCP_SRC"])

from packet_tracer_mcp.infrastructure.execution.live_bridge import PTCommandBridge  # noqa: E402

bridge = PTCommandBridge()
bridge.start()
print(f"bridge listening on 127.0.0.1:{bridge.port}", flush=True)
was = None
while True:
    now = bridge.is_connected
    if now != was:
        print("PT connected" if now else "waiting for PT", flush=True)
        was = now
    time.sleep(1)
