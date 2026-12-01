"""The console log in the store: per-day files, damage-tolerant, private, cursor without text."""

import json
import os
import sys

import pytest

from ciscopktrewind.console import ConsoleTracker
from ciscopktrewind.store import SnapshotStore, StoreError

LAB = "a" * 16


def entries(*texts, at="2026-12-01T10:00:00Z"):
    return [{"device": "R1", "kind": "cmd", "at": at, "since": at, "text": t} for t in texts]


def test_round_trip_in_order_across_days(tmp_path):
    s = SnapshotStore(tmp_path / "st")
    s.append_console(LAB, entries("one", at="2026-12-01T23:59:59Z"))
    s.append_console(LAB, entries("two", "three", at="2026-12-02T00:00:01Z"))
    log, damaged = s.console_log(LAB)
    assert [e["text"] for e in log] == ["one", "two", "three"] and damaged == 0
    names = sorted(p.name for p in (s.lab_dir(LAB) / "console").iterdir())
    assert names == ["20261201.jsonl", "20261202.jsonl"]


def test_damaged_lines_are_counted_and_skipped(tmp_path):
    s = SnapshotStore(tmp_path / "st")
    s.append_console(LAB, entries("one"))
    f = s.lab_dir(LAB) / "console" / "20261201.jsonl"
    with open(f, "ab") as h:
        h.write(b"not json\n\xff\xfe\n")
    s.append_console(LAB, entries("two"))
    with open(f, "ab") as h:
        h.write(b'{"torn')                       # crash mid-write: not counted
    log, damaged = s.console_log(LAB)
    assert [e["text"] for e in log] == ["one", "two"] and damaged == 2


def test_bad_time_is_refused(tmp_path):
    with pytest.raises(StoreError):
        SnapshotStore(tmp_path / "st").append_console(LAB, [{"at": "../../x", "device": "R1"}])


def test_empty_log(tmp_path):
    assert SnapshotStore(tmp_path / "st").console_log(LAB) == ([], 0)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_log_is_private(tmp_path):
    s = SnapshotStore(tmp_path / "st")
    s.append_console(LAB, entries("x"))
    d = s.lab_dir(LAB) / "console"
    assert oct(os.stat(d).st_mode & 0o777) == "0o700"
    assert oct(os.stat(d / "20261201.jsonl").st_mode & 0o777) == "0o600"


def test_cursor_resumes_without_relogging_and_holds_no_text(tmp_path):
    s = SnapshotStore(tmp_path / "st")
    buf = "".join(f"R1#show clock {i}\n*10:00:{i:02d}\n" for i in range(40)) + "R1#"
    first = ConsoleTracker("R1")
    first.feed(buf, "R1", "a")
    s.save_console_cursor(LAB, {"R1": first.cursor()})
    raw = (s.lab_dir(LAB) / "console" / "cursor.json").read_text()
    assert "show clock" not in raw and "10:00" not in raw

    buf += "show ip route\nGateway of last resort is not set\nR1#"
    again = ConsoleTracker("R1", cursor=s.console_cursor(LAB)["R1"])
    got = again.feed(buf, "R1", "b")
    assert [(e.kind, e.text, e.earlier) for e in got] == [
        ("cmd", "show ip route", False), ("out", "Gateway of last resort is not set", False)]


def test_unknown_cursor_falls_back_to_earlier(tmp_path):
    t = ConsoleTracker("R1", cursor={"n": 512, "sha256": "0" * 64})
    got = t.feed("R1#show clock\n*10:00\nR1#", "R1", "a")
    assert got and all(e.earlier for e in got)


def test_entry_json_drops_empty_fields():
    t = ConsoleTracker("R1")
    t.feed("", "R1", "a")
    e = t.feed("R1#enable secret hunter2\nR1#", "R1", "b")[0]
    assert e.to_json("R1") == {"device": "R1", "kind": "cmd", "at": "b", "since": "a",
                               "prompt": "R1#", "text": "enable secret <redacted>"}
    assert "hunter2" not in json.dumps(e.to_json("R1"))


def test_lab_writes_claim_a_fresh_root(tmp_path):
    # regression: the log could be written before anything claimed the store, and the
    # next snapshot then refused the root as "already holds other files"
    s = SnapshotStore(tmp_path / "st")
    s.append_console(LAB, entries("x"))
    assert (tmp_path / "st" / ".ciscopktrewind-store").is_file()
    from ciscopktrewind.lab import new_snapshot
    from ciscopktrewind.model import DeviceIdentity
    s.save(new_snapshot("hostname R1\n", (), DeviceIdentity("2911", "S1", "R1"), source="t"))
