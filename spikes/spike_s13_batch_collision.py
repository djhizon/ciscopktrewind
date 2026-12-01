"""Spike S13b: do concurrent requests from two clients get each other's replies?

Mats2208's bridge hands PT every queued request in ONE runCode. Each request starts
with `function reportResult(d){... rid ...}`: a function DECLARATION, hoisted, so in a
batch of two the last definition wins and both requests report under one rid. This
fires N pairs of requests at the same moment from two threads, each asking PT to echo
a unique token, and counts replies that are missing or carry the other's token.
Compares the current wrapping with a sealed one (an IIFE with a local reportResult).
Read-only (each request just echoes). Usage: python spikes/spike_s13_batch_collision.py
"""

import threading

from ciscopktrewind.transports import pt_bridge

N = 40


def sealed(sender):
    """A sender whose requests define reportResult locally (not a hoisted global)."""
    import uuid
    from ciscopktrewind.transports.pt_bridge import _get, _post

    def call(js, timeout):
        rid = f"ciscopktrewind-{uuid.uuid4().hex}"
        fn = sender._report(sender.port, sender._token, rid)
        body = ("(function(){var reportResult=" + fn + ";try{" + js
                + "}catch(__e){reportResult('PT_ERROR: '+__e);}})();")
        if _post(f"{sender._base}/queue?t={sender._t}", body, 5.0) != 200:
            return None
        status, text = _get(f"{sender._base}/result?t={sender._t}&rid={rid}&wait={timeout}", timeout + 5.0)
        return text if status == 200 else None
    return call


def run(label, make):
    a, b = pt_bridge.connect(), pt_bridge.connect()
    ca, cb = make(a), make(b)
    wrong = missing = 0
    try:
        for i in range(N):
            got = {}
            go = threading.Barrier(2)

            def fire(name, call):
                go.wait()
                got[name] = call("reportResult(%r);" % f"{name}-{i}", 8)
            ts = [threading.Thread(target=fire, args=(n, c)) for n, c in (("A", ca), ("B", cb))]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            for n in ("A", "B"):
                if got[n] is None:
                    missing += 1
                elif got[n] != f"{n}-{i}":
                    wrong += 1
    finally:
        a.close(); b.close()
    print(f"{label:28} {2 * N} requests: {missing} never answered, {wrong} got the OTHER client's reply")


if __name__ == "__main__":
    run("current (hoisted global)", lambda s: s)
    run("sealed (local reportResult)", sealed)
