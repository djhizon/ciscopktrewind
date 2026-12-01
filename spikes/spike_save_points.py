"""Spike S12: can PT save a lab checkpoint without retargeting the student's file?

1. Save the lab as the student's own file A (labs/test-lab.pkt; also persists the test lab).
2. Save a checkpoint copy B with fileSaveAsNoPrompt into a private folder.
3. Read the active file's name: still A (pass) or now B (retargeted, fail)?
Also lists method names on appWindow and the active file (prototype names only, no
enumeration of native objects, which can crash PT), times the save, and checks B on disk.
Usage: python spikes/spike_save_points.py
"""

import hashlib
import json
import time
from pathlib import Path

from ciscopktrewind.transports import pt_bridge

ROOT = Path(__file__).resolve().parents[1]
LAB_A = ROOT / "labs" / "test-lab.pkt"
CHECK_DIR = Path.home() / ".local" / "state" / "ciscopktrewind-spike" / "checkpoints"


def main() -> None:
    LAB_A.parent.mkdir(exist_ok=True)
    CHECK_DIR.mkdir(parents=True, exist_ok=True)       # PT opens a blocking modal if the folder is missing
    lab_b = CHECK_DIR / "checkpoint-1.pkt"
    send = pt_bridge.connect()

    def js(body, t=60):
        raw = send("var aw=ipc.appWindow();var o={};" + body + "reportResult(JSON.stringify(o));", t)
        if raw is None or raw.startswith("PT_ERROR"):
            raise RuntimeError(raw)
        return json.loads(raw)

    def active():
        return js("try{var f=aw.getActiveFile();o.name=f?String(f.getSavedFilename()):'';}catch(e){o.name='ERR '+e;}")["name"]

    try:
        names = js("o.aw=Object.getOwnPropertyNames(Object.getPrototypeOf(aw)).filter(function(n){return /file|save|open|export|copy/i.test(n);});"
                   "var f=aw.getActiveFile();o.file=Object.getOwnPropertyNames(Object.getPrototypeOf(f));")
        print("appWindow file methods:", names["aw"])
        print("active file methods:", names["file"])

        print("\nactive before:", repr(active()))
        t0 = time.time()
        r = js("o.r=String(aw.fileSaveAsNoPrompt(" + json.dumps(str(LAB_A)) + ",false));")
        print(f"1. save as the student's file A: returned {r['r']} in {time.time() - t0:.2f}s; active now {active()!r}")

        t0 = time.time()
        r = js("o.r=String(aw.fileSaveAsNoPrompt(" + json.dumps(str(lab_b)) + ",false));")
        dt = time.time() - t0
        after = active()
        print(f"2. save checkpoint B: returned {r['r']} in {dt:.2f}s")
        print(f"3. active file after the checkpoint: {after!r}")
        print("   RESULT:", "PASS (active file unchanged)" if after == str(LAB_A) else "FAIL (retargeted to the checkpoint)")
        for p in (LAB_A, lab_b):
            if p.exists():
                print(f"   {p.name}: {p.stat().st_size} bytes, sha256 {hashlib.sha256(p.read_bytes()).hexdigest()[:12]}")
    finally:
        send.close()


if __name__ == "__main__":
    main()
