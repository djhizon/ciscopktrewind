"""Fix pass 3, group "api": stop on a shared store, save points from a fast-tier read, the
"Not watching since" note in rewind/save/log."""

from __future__ import annotations

import json

import pytest

from ciscopktrewind import api, codes, daemon
from ciscopktrewind.store import SnapshotStore
from ciscopktrewind.transports import DeviceState, LabState

from test_i_api import Lab3, factory, watch

pytestmark = pytest.mark.filterwarnings("ignore")

LAB = "0123456789abcdef"


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))
    return SnapshotStore(tmp_path / "state")


@pytest.fixture
def lab(tmp_path):
    return Lab3(tmp_path / "labs")


def remote_lock(store, pid):
    store.set_current_lab(LAB, None, pid)
    path = store.lab_dir(LAB) / "locks" / "watch.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"pid": pid, "started": "2026-12-01T10:00:00Z", "kind": "watch",
                                "host": "other-computer-xyz", "token": "t"}))
    return path


# --- (1) stop on a shared store ---------------------------------------------------------------


@pytest.mark.parametrize("pid, live", [(2_000_000_000, False), (None, True)])
def test_stop_keeps_the_lock_of_a_watcher_on_another_computer(store, monkeypatch, pid, live):
    import subprocess
    import sys
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) if live else None
    try:
        path = remote_lock(store, proc.pid if live else pid)
        sent = []
        monkeypatch.setattr(daemon, "terminate", lambda *a, **k: sent.append(a) or True)
        r = api.stop(store=store)
        assert r.code == codes.FAILED and r.data["stopped"] is False and not sent
        assert path.exists()                            # the other computer's lock is kept
        assert any("watching from another computer (other-computer-xyz); stop it there." in ln for ln in r.lines)
        assert proc is None or proc.poll() is None
    finally:
        if proc:
            proc.kill()
            proc.wait()


def test_stop_never_deletes_a_remote_lock_whatever_the_identity_check_says(store, monkeypatch):
    path = remote_lock(store, 4242)
    monkeypatch.setattr(api, "_watcher_identity", lambda *a: False)
    r = api.stop(store=store)
    assert r.code == codes.FAILED and path.exists()


# --- (2) a fast-tier save point rewinds clean --------------------------------------------------


class TierLab(Lab3):
    """svc.* keys are only read on the full tier; a fast read says they are unread."""

    def read_lab(self, console=False, startup=(), tier="fast"):
        st = super().read_lab(console=console, startup=startup, tier=tier)
        if tier == "full":
            return st
        hosts = tuple((n, DeviceState(s.identity, s.config_text, s.vlans,
                                      facts=tuple(kv for kv in s.facts if not kv[0].startswith("svc.")),
                                      unread=("svc.",))) for n, s in st.hosts)
        return LabState(st.devices, st.others, st.problems if hasattr(st, "problems") else (), hosts=hosts,
                        topology=st.topology, tier=tier)


def test_fast_tier_save_point_rewinds_to_checked(store, tmp_path):
    lab = TierLab(tmp_path / "labs")
    lab.hosts["PC1"]["svc.dns.enabled"] = True
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    m = api.take_save_point(lab, store, lab_id, api._read(lab, tier="fast"), "after changes")
    assert m["facts_unread"] and all(v == ["svc."] for v in m["facts_unread"].values())
    on_disk = [p for p in store.checkpoints(lab_id) if p["name"] == m["name"]][0]
    assert on_disk["facts_unread"] == m["facts_unread"]
    r = api.rewind(m["name"], confirm=True, store=store, lab_factory=factory(lab))
    assert r.data["result"] == "checked" and r.code == codes.OK, r.lines
    assert r.data["mismatched"] == []


def test_older_save_point_without_facts_unread_skips_services_it_never_read(store, tmp_path):
    lab = TierLab(tmp_path / "labs")
    lab.hosts["PC1"]["svc.dns.enabled"] = True
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    m = api.take_save_point(lab, store, lab_id, api._read(lab, tier="fast"), "after changes")
    path = store.lab_dir(lab_id) / "checkpoints" / f"{m['name']}.json"
    d = json.loads(path.read_text())
    d.pop("facts_unread")
    path.write_text(json.dumps(d))
    r = api.rewind(m["name"], confirm=True, store=store, lab_factory=factory(lab))
    assert r.data["result"] == "checked", r.lines


def test_a_real_difference_is_still_a_mismatch_after_a_fast_save_point(store, tmp_path):
    lab = TierLab(tmp_path / "labs")
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    m = api.take_save_point(lab, store, lab_id, api._read(lab, tier="fast"), "after changes")
    point = [p for p in store.checkpoints(lab_id) if p["name"] == m["name"]][0]
    lab.hosts["PC1"]["host.dns"] = "1.1.1.1"
    res, checks, bad = api._check_rewind(store, lab_id, point, api._read(lab, tier="full"))
    assert res == "mismatch" and "PC1 settings" in bad


class DnsTierLab(TierLab):
    """A fast read leaves host.dns unread (a prefix the old-manifest fallback does not know)."""

    def read_lab(self, console=False, startup=(), tier="fast"):
        st = Lab3.read_lab(self, console=console, startup=startup, tier=tier)
        if tier == "full":
            return st
        hosts = tuple((n, DeviceState(s.identity, s.config_text, s.vlans,
                                      facts=tuple(kv for kv in s.facts if not kv[0].startswith("host.dns")),
                                      unread=("host.dns",))) for n, s in st.hosts)
        return LabState(st.devices, st.others, st.problems if hasattr(st, "problems") else (), hosts=hosts,
                        topology=st.topology, tier=tier)


def test_check_rewind_honours_the_manifests_facts_unread(store, tmp_path):
    lab = DnsTierLab(tmp_path / "labs")
    lab.hosts["PC1"]["host.dns"] = "1.1.1.1"
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    m = api.take_save_point(lab, store, lab_id, api._read(lab, tier="fast"), "after changes")
    point = [p for p in store.checkpoints(lab_id) if p["name"] == m["name"]][0]
    assert point["facts_unread"] and all(v == ["host.dns"] for v in point["facts_unread"].values())
    res, _checks, bad = api._check_rewind(store, lab_id, point, api._read(lab, tier="full"))
    assert res == "checked" and bad == []
    older = {k: v for k, v in point.items() if k != "facts_unread"}      # without it, host.dns differs
    assert api._check_rewind(store, lab_id, older, api._read(lab, tier="full"))[0] == "mismatch"


def test_rewind_intent_keeps_facts_unread_for_crash_recovery(store, tmp_path, monkeypatch):
    lab = TierLab(tmp_path / "labs")
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    m = api.take_save_point(lab, store, lab_id, api._read(lab, tier="fast"), "after changes")
    seen = []
    real = api._intent
    monkeypatch.setattr(api, "_intent", lambda *a, **k: seen.append(k) or real(*a, **k))
    api.rewind(m["name"], confirm=True, store=store, lab_factory=factory(lab))
    pts = [k["point"] for k in seen if k.get("point")]
    assert pts and pts[0]["facts_unread"] == m["facts_unread"] and pts[0]["facts_unread"]


# --- (3) "Not watching since" in rewind, save, log ---------------------------------------------


def stopped_watching(store, lab):
    watch(store, lab, None)                             # ends: no watch lock, heartbeat kept


def test_rewind_save_and_log_say_not_watching(store, lab):
    stopped_watching(store, lab)
    r = api.save(store=store, lab_factory=factory(lab))
    assert any(ln.startswith("Not watching since ") for ln in r.lines)
    assert r.data["watching"] is False and r.data["not_watching_since"]
    r = api.rewind(store=store, lab_factory=factory(lab))
    assert any(ln.startswith("Not watching since ") for ln in r.lines)
    name = store.checkpoints(store.current_lab()["lab_id"])[-1]["name"]
    r = api.rewind(name, store=store, lab_factory=factory(lab), ask=lambda q: False)
    assert any(ln.startswith("Not watching since ") for ln in r.lines)
    assert r.data["not_watching_since"]
    r = api.log(store=store, lab_factory=factory(lab))
    assert any(ln.startswith("Not watching since ") for ln in r.lines)


def test_no_note_while_watching(store, lab):
    stopped_watching(store, lab)
    lab_id = store.current_lab()["lab_id"]
    with store.lock(lab_id, "watch"):
        r = api.save(store=store, lab_factory=factory(lab))
        assert not any(ln.startswith("Not watching") for ln in r.lines) and r.data["watching"] is True
        r = api.log(store=store, lab_factory=factory(lab))
        assert not any(ln.startswith("Not watching") for ln in r.lines)


def test_rewind_listing_ends_with_the_handle_line_even_when_not_watching(store, lab):
    stopped_watching(store, lab)
    r = api.rewind(store=store, lab_factory=factory(lab))
    assert any("Not watching since" in ln for ln in r.lines)
    assert "Rewind with: ciscopktrewind rewind " in r.lines[-1]
