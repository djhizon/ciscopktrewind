"""Package B (0.3): a store written by 0.1/0.2 loads and behaves the same (invariant 7).

The fixture is built by hand with 0.2's file layout and checksum rule, not with the
current code, so a change to the writer can't hide a change to the reader."""

import hashlib
import json

import pytest

from ciscopktrewind.model import DeviceIdentity, VlanEntry
from ciscopktrewind.normalize import snapshot_digest, state_digest
from ciscopktrewind.store import SnapshotStore, device_key, new_snapshot

R1 = DeviceIdentity("2911", "FTX1524S3Z2-", "R1")
TEXT = "hostname R1\n!\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n"
VLANS = [[10, "STAFF"]]
# Ids computed by the 0.2 code (before 0.3 touched anything): must stay byte-identical.
ID_02 = "513ae7845a973d697abab52209cfef870b03f76f3ff06d9cbb7a653eb1f32cb2"
ID_02_PLAIN = "3f74e780d3d9802a196995ec708380e2347bf4ea980f3b329116566bc4d969cc"
LAB = "c0ffee0123456789"


def _checksum_02(data: dict) -> str:
    body = {k: v for k, v in data.items() if k != "checksum"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


@pytest.fixture
def old_store(tmp_path):
    root = tmp_path / "state"
    key = hashlib.sha256(f"{R1.model}\0{R1.serial}".encode()).hexdigest()[:32]
    ddir = root / "devices" / key
    (ddir / "snapshots").mkdir(parents=True)
    (root / ".ciscopktrewind-store").write_text("ciscopktrewind snapshot store\n", encoding="utf-8")
    (ddir / "device.json").write_text(json.dumps({"hostname": "R1", "model": "2911", "serial": R1.serial}),
                                      encoding="utf-8")
    snap = {"format": 1, "id": ID_02, "config_text": TEXT, "vlans": VLANS,
            "identity": {"model": "2911", "serial": R1.serial, "hostname": "R1"},
            "source": "pt:R1", "origin": "captured", "taken_at": "2026-11-30T09:00:00Z"}
    snap["checksum"] = _checksum_02(snap)
    raw = json.dumps(snap, sort_keys=True, indent=1)
    (ddir / "snapshots" / f"{ID_02}.json").write_text(raw, encoding="utf-8")
    (ddir / "history.jsonl").write_text(
        json.dumps({"origin": "captured", "snapshot_id": ID_02, "source": "pt:R1",
                    "taken_at": "2026-11-30T09:00:00Z"}, sort_keys=True) + "\n", encoding="utf-8")
    ldir = root / "labs" / LAB
    (ldir / "checkpoints").mkdir(parents=True)
    (ldir / "console").mkdir()
    (ldir / "lab.json").write_text(json.dumps({"device_keys": [key], "names": ["R1"]}), encoding="utf-8")
    (ldir / "timeline.jsonl").write_text(
        json.dumps({"at": "2026-11-30T09:00:00Z", "kind": "baseline", "device": "R1", "key": key, "to": ID_02}) + "\n"
        + json.dumps({"at": "2026-11-30T09:05:00Z", "kind": "change", "device": "R1", "key": key,
                      "from": ID_02, "to": ID_02, "summary": "x", "ours": False}) + "\n",
        encoding="utf-8")
    pkt = b"old pkt bytes"
    (ldir / "checkpoints" / "20261130T090000Z.pkt").write_bytes(pkt)
    (ldir / "checkpoints" / "20261130T090000Z.json").write_text(json.dumps(
        {"name": "20261130T090000Z", "at": "2026-11-30T09:00:00Z", "reason": "at start",
         "sha256": hashlib.sha256(pkt).hexdigest(), "size": len(pkt), "devices": {"R1": ID_02}}), encoding="utf-8")
    (ldir / "console" / "20261130.jsonl").write_text(
        json.dumps({"at": "2026-11-30T09:01:00Z", "device": "R1", "kind": "cmd", "text": "conf t"}) + "\n",
        encoding="utf-8")
    (ldir / "console" / "cursor.json").write_text(json.dumps({"R1": {"h": "abc"}}), encoding="utf-8")
    return root, key, raw


def test_format_1_ids_are_unchanged():
    vl = [VlanEntry(n, name) for n, name in VLANS]
    assert state_digest(TEXT, vl) == ID_02
    assert snapshot_digest(TEXT, vl) == ID_02 and snapshot_digest(TEXT, vl, ()) == ID_02
    assert state_digest("hostname R1\n", []) == ID_02_PLAIN
    assert new_snapshot(TEXT, vl, R1, source="t").id == ID_02


def test_02_store_loads_and_behaves_the_same(old_store):
    root, key, raw = old_store
    s = SnapshotStore(root)
    assert device_key(R1) == key
    snap = s.load(R1, ID_02)
    assert snap.config_text == TEXT and snap.vlans == (VlanEntry(10, "STAFF"),) and snap.facts == ()
    assert [h.snapshot_id for h in s.history(R1)] == [ID_02]
    assert s.latest(R1).id == ID_02
    assert s.resolve(R1, ID_02[:8]) == ID_02
    assert "ip address 10.0.0.1" in s.export(R1, ID_02)

    # seeing the same state again: the old file is kept byte for byte
    again = new_snapshot(TEXT, [VlanEntry(10, "STAFF")], R1, source="pt:R1", taken_at="2026-12-01T10:00:00Z")
    assert s.save(again) is False
    assert (root / "devices" / key / "snapshots" / f"{ID_02}.json").read_text(encoding="utf-8") == raw
    assert len(s.history(R1)) == 2

    assert s.lab_for([key], ["R1"]) == LAB
    assert [e["kind"] for e in s.timeline(LAB)] == ["baseline", "change"]
    assert s.timeline_damaged(LAB) == 0
    cps = s.checkpoints(LAB)
    assert [c["name"] for c in cps] == ["20261130T090000Z"] and cps[0].get("label") is None
    assert s.checkpoint_bytes(LAB, "20261130T090000Z") == b"old pkt bytes"
    log, damaged = s.console_log(LAB)
    assert [e["text"] for e in log] == ["conf t"] and damaged == 0
    assert s.console_cursor(LAB) == {"R1": {"h": "abc"}}
    assert s.current_lab() is None                           # 0.2 had no pointer


def test_02_at_start_point_survives_new_pruning(old_store):
    root, key, _ = old_store
    s = SnapshotStore(root)
    for m in range(5):
        s.save_checkpoint(LAB, b"x", reason="change", at=f"2026-12-01T10:0{m}:00Z", devices={}, keep=1)
    names = [c["name"] for c in s.checkpoints(LAB)]
    assert names[0] == "20261130T090000Z" and names[-1] == "20261201T100400Z"


def test_02_store_accepts_new_files(old_store):
    root, key, _ = old_store
    s = SnapshotStore(root)
    s.set_current_lab(LAB, "lab.pkt", None)
    s.append_timeline(LAB, {"kind": "gap", "seconds": 5})
    assert s.timeline(LAB)[-1]["kind"] == "gap"
    # a fresh SnapshotStore on the same root still accepts it (new root files are ours)
    SnapshotStore(root).save(new_snapshot("hostname R1\n", [], R1, source="t"))
