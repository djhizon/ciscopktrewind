"""Spike S13c: 1,000 requests from two clients at once through the 0.3 connector.

Two connections (one hosts the bridge, the other joins it) fire pairs of echo requests
at the same moment, so they share batches. Each reply must come back to its own caller
with its own token. Counts lost, misdelivered and wrong replies. Read-only.
Usage: python spikes/spike_s13c_two_clients.py [pairs=500]
"""

import sys
import threading
import time

from ciscopktrewind.transports import pt_bridge
from ciscopktrewind.transports.guard import MisdeliveredReply


def main(pairs: int) -> None:
    a = pt_bridge.connect()
    b = pt_bridge.connect()
    lost = crossed = wrong = 0
    t0 = time.time()
    try:
        for i in range(pairs):
            got, go = {}, threading.Barrier(2)

            def fire(name, conn):
                go.wait()
                try:
                    got[name] = conn.request("reportResult(%r);" % f"{name}-{i}", 10)
                except MisdeliveredReply:
                    got[name] = "MISDELIVERED"
                except Exception as exc:              # noqa: BLE001 - counted
                    got[name] = None if "NoReply" in type(exc).__name__ else f"ERR {exc}"
            ts = [threading.Thread(target=fire, args=(n, c)) for n, c in (("A", a), ("B", b))]
            [t.start() for t in ts]
            [t.join() for t in ts]
            for n in ("A", "B"):
                v = got.get(n)
                if v is None:
                    lost += 1
                elif v == "MISDELIVERED":
                    crossed += 1
                elif v != f"{n}-{i}":
                    wrong += 1
    finally:
        b.close()
        a.close()
    print(f"{2 * pairs} requests from two clients in {time.time() - t0:.0f} s: "
          f"{lost} never answered, {crossed} misdelivered (caught), {wrong} wrong reply parsed")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 500)
