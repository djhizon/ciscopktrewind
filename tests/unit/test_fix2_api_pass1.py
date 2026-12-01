"""Second review, group "api", pass 1: undo, redo, rewind, intents, save points, history/forget
lab identity, the agent rule and the legacy `pt restore`. Each test reproduces one defect."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from ciscopktrewind import api, cli, codes
from ciscopktrewind import store as store_mod
from ciscopktrewind import timeline as tl
from ciscopktrewind.transports import DeviceState, LabState, TopoNote, Topology, TransportError
from test_cli_pt import BROKEN as PT_BROKEN
from test_cli_pt import Device as PTDevice
from test_cli_pt import R1 as PT_R1
from test_i_api import ID1, IDPC, R1, SHUT, Lab3, entries, factory, key, rewrite_timeline, shut, watch
from ciscopktrewind.store import SnapshotStore

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "state"))
    return SnapshotStore(tmp_path / "state")


@pytest.fixture
def lab(tmp_path):
    return Lab3(tmp_path / "labs")


def change_numbers(store):
    return [n for n, e in enumerate(entries(store), 1) if e.get("kind") == "change"]


# --- item 0: no save point, no device removal --------------------------------------------------


def test_device_removal_is_refused_when_the_disk_is_nearly_full(store, lab, monkeypatch):
    def add(l):
        l.extra.append("PC9")
        l.links.add((("PC9", "FastEthernet0"), ("SW9", "FastEthernet0/2")))
    watch(store, lab, None, add)
    t = entries(store)
    n = next(n for n, e in enumerate(t, 1) if (e.get("op") or {}).get("kind") == "device-added")
    r = api.undo(str(n), confirm=True, store=store, lab_factory=factory(lab))
    monkeypatch.setattr(store, "has_space", lambda min_bytes: False)
    r2 = api.undo(str(n), plan_id=r.data["plan_id"], store=store, lab_factory=factory(lab))
    assert r2.code == codes.FAILED and "PC9" in lab.extra and lab.ran == []
    assert r2.data["result"] == "not-applied"
    assert not tl.open_intents(entries(store))                # closed, not left half-done


# --- items 1, 12, 38: the agent rule ------------------------------------------------------------


def test_agent_numbered_undo_refuses_when_a_later_typed_change_would_go_too(store, lab):
    watch(store, lab, None, shut, lambda l: l.ios.update(R1=SHUT.replace("hostname R1", "hostname R1\nip domain-lookup", 1)))
    first, second = change_numbers(store)[:2]
    # the second change on R1 was typed in a CLI tab by a person
    rewrite_timeline(store, lambda e: {**e, "via": "cli", "typed": ["ip domain-lookup"]}
                     if e.get("kind") == "change" and e.get("to") == entries(store)[second - 1]["to"] else e)
    r = api.undo(str(first), confirm=True, agent=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.REFUSED and lab.ran == []
    assert f"ciscopktrewind undo {second}" in r.lines[-1]
    # a person asking for the same number is not refused by this rule
    r2 = api.undo(str(first), confirm=True, store=store, lab_factory=factory(lab))
    assert r2.code in (codes.OK, codes.REFUSED, codes.FAILED) and r2.data.get("reason") != "typed_change_needs_number"


def test_agent_device_name_is_resolved_by_key_not_by_old_display_name():
    t = [{"kind": "baseline", "device": "R1", "key": "kA", "to": "a"},
         {"kind": "baseline", "device": "R1", "key": "kB", "to": "x"},
         {"kind": "change", "device": "R1", "key": "kA", "from": "a", "to": "b", "via": "outside"},
         {"kind": "change", "device": "Edge", "key": "kA", "from": "b", "to": "c", "via": "outside"},
         {"kind": "change", "device": "R1", "key": "kB", "from": "x", "to": "y", "via": "cli"}]
    choice, why = api._agent_pick(t, "R1")                 # R1 is router B now: its only change is typed
    assert choice is None and "undo 5" in why


def test_agent_never_takes_a_change_with_lost_console_text_by_bare_undo():
    t = [{"kind": "baseline", "device": "R1", "key": "k1", "to": "a"},
         {"kind": "change", "device": "R1", "key": "k1", "from": "a", "to": "b", "via": "unknown"}]
    choice, why = api._agent_pick(t, None)
    assert choice is None and "undo 2" in why


# --- item 2: reconcile of an interrupted note redo ----------------------------------------------


class _NoteLab:
    def __init__(self, notes):
        self.notes = notes

    def read_lab(self, console=False, startup=(), tier="fast"):
        return LabState((), (), (), topology=Topology((), (), tuple(self.notes)))


def test_an_interrupted_note_redo_is_not_called_reached_while_the_note_is_on_the_canvas(store):
    op = {"kind": "note-removed", "device_key": "", "before": {"id": "{old}", "text": "hello", "x": 5.0, "y": 6.0},
          "after": {}}
    intent = {"action": "redo", "scope": "topology", "op": op}
    # the undo re-added the note with a new id; the redo's removal never ran
    lab_on = _NoteLab([TopoNote("{new}", "hello", 5.0, 6.0)])
    assert api._reached(lab_on, store, "x", intent) is False
    assert api._reached(_NoteLab([]), store, "x", intent) is True


# --- item 3: a settings undo is recognised by the watcher as ours -------------------------------


def test_settings_undo_end_state_is_what_it_left_so_the_watcher_doesnt_refile_it(store, lab):
    ip, gw = "port.FastEthernet0.ip", "host.gateway"
    watch(store, lab, None, lambda l: l.hosts["PC1"].update({ip: "192.168.1.60"}),
          lambda l: l.hosts["PC1"].update({gw: "10.0.0.1"}))
    first = next(n for n, e in enumerate(entries(store), 1) if e.get("kind") == "change" and ip in (e.get("keys") or ()))
    r = api.undo(str(first), confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert lab.hosts["PC1"][ip] == "192.168.1.50" and lab.hosts["PC1"][gw] == "10.0.0.1"
    end = entries(store, "undo")[-1]
    snap = store.load(IDPC, end["to"])
    assert dict(snap.facts)[gw] == "10.0.0.1" and dict(snap.facts)[ip] == "192.168.1.50"
    before = len(entries(store))
    watch(store, lab, None)                                  # the watcher reads the lab after the undo
    new = [e for e in entries(store)[before:] if e.get("kind") in ("change", "unwatched")]
    assert not [e for e in new if not (e.get("ours") or e.get("via") == "ours")]


# --- item 4 and 14: the legacy `pt restore` -----------------------------------------------------


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CISCOPKTREWIND_HOME", str(tmp_path / "pt-state"))


def _pt_snapshot(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_connect_pt", lambda name: (PTDevice([PT_R1]), lambda: None))
    cli.main(["pt", "snapshot", "R1"])
    return capsys.readouterr().out.split()[1]


def test_pt_restore_applies_only_the_plan_that_was_shown(home, monkeypatch, capsys):
    sid = _pt_snapshot(monkeypatch, capsys)
    other = PT_BROKEN.replace("hostname R1", "hostname R1\nip domain-lookup", 1)
    dev = PTDevice([PT_BROKEN, PT_BROKEN, other, other, other])   # changed while the prompt waited
    monkeypatch.setattr(cli, "_connect_pt", lambda name: (dev, lambda: None))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert cli.main(["pt", "restore", "R1", "--to", sid]) != 0
    assert dev.typed == []
    assert "changed" in capsys.readouterr().err


def test_pt_restore_with_json_never_waits_on_a_prompt(home, monkeypatch, capsys):
    sid = _pt_snapshot(monkeypatch, capsys)
    dev = PTDevice([PT_BROKEN])
    monkeypatch.setattr(cli, "_connect_pt", lambda name: (dev, lambda: None))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    def boom(prompt):
        raise AssertionError("input() must not be called under --json")
    monkeypatch.setattr("builtins.input", boom)
    assert cli.main(["pt", "restore", "R1", "--to", sid, "--json"]) == 1
    assert dev.typed == []


# --- items 5, 9: a save point describes the bytes it stores --------------------------------------


def test_before_rewind_save_point_manifest_matches_edits_made_while_the_prompt_waited(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))

    def edit_then_yes(question):
        lab.ios["R1"] = SHUT                                 # the student keeps working during the prompt
        return True
    r = api.rewind("good", ask=edit_then_yes, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    lab_id = store.current_lab()["lab_id"]
    kept = next(p for p in store.checkpoints(lab_id) if p["name"] == r.data["kept"])
    assert store.load(ID1, kept["devices"]["R1"]).config_text == SHUT


def test_before_undo_save_point_manifest_matches_the_lab_when_it_was_taken(store, lab):
    watch(store, lab, None, shut)

    def edit_then_yes(question):
        lab.hosts["PC1"]["host.gateway"] = "10.0.0.1"       # another device changes while asked
        return True
    r = api.undo(ask=edit_then_yes, store=store, lab_factory=factory(lab))
    assert r.data.get("save_point"), r.lines
    lab_id = store.current_lab()["lab_id"]
    kept = next(p for p in store.checkpoints(lab_id) if p["name"] == r.data["save_point"])
    snap = store.load(IDPC, kept["facts_ids"][key("PC1")])
    assert dict(snap.facts)["host.gateway"] == "10.0.0.1"


# --- item 6: save points come from a full read ---------------------------------------------------


class ServerLab(Lab3):
    """A lab whose host has a service that only a full read returns."""

    def __init__(self, folder):
        super().__init__(folder)
        self.hosts["PC1"]["svc.http.enabled"] = True

    def read_lab(self, console=False, startup=(), tier="fast"):
        st = super().read_lab(console=console, startup=startup, tier=tier)
        if tier == "full":
            return st
        hosts = tuple((n, DeviceState(s.identity, s.config_text, s.vlans,
                                      facts=tuple(kv for kv in s.facts if not kv[0].startswith("svc.")),
                                      unread=("svc.",))) for n, s in st.hosts)
        return LabState(st.devices, st.others, st.links, hosts=hosts, topology=st.topology, tier="fast")


def test_rewind_to_a_watcher_save_point_is_not_a_false_mismatch_on_a_lab_with_a_server(store, tmp_path):
    lab = ServerLab(tmp_path / "labs")
    lab.before_read = [None, shut, None, None]
    r = api.start(max_polls=4, lab_factory=factory(lab), store=store, sleep=lambda s: None,
                  save_quiet=0.0, save_every=0.0, out=lambda line: None)
    assert r.code == codes.OK
    lab_id = store.current_lab()["lab_id"]
    point = next(p for p in store.checkpoints(lab_id) if p["reason"] == "after changes")
    r = api.rewind(point["name"], confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK and r.data["result"] == "checked", (r.lines, r.data.get("mismatched"))


# --- items 8, 36: rewinding a rewound copy --------------------------------------------------------


def test_stacked_rewound_suffixes_are_all_stripped():
    assert api._stem("C:\\x\\lab (rewound to 18-10) (rewound to 18-00).pkt") == "lab"
    assert api._stem("lab (rewound to 18-10) 2 (rewound to 18-00).pkt") == "lab"
    assert api._base("My Lab (rewound to 18-10).pkt") == "My Lab"


def test_a_rewind_of_a_rewind_still_accepts_the_labs_own_save_points(store, lab):
    watch(store, lab, None)
    api.save("a", store=store, lab_factory=factory(lab))
    watch(store, lab, shut)
    api.save("b", store=store, lab_factory=factory(lab))
    for name in ("a", "b", "a"):
        r = api.rewind(name, confirm=True, store=store, lab_factory=factory(lab))
        assert r.code == codes.OK, (name, r.lines)
    assert Path(lab.active).name.count("(rewound to") == 1 or "(rewound to" in Path(lab.active).name
    assert api._stem(lab.active) == "my lab"


# --- item 10: an unreadable active file is "can't tell", not "didn't finish" ----------------------


def test_reconcile_of_a_rewind_with_an_unreadable_active_file_keeps_the_intent_open(store, lab, monkeypatch):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    lab.open_raises = True
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.data["result"] == "unknown"

    def no_answer():
        raise TransportError("Packet Tracer didn't answer")
    monkeypatch.setattr(lab, "active_file", no_answer)
    r = api.undo(store=store, lab_factory=factory(lab))
    assert not entries(store, "abandoned") and tl.open_intents(entries(store))
    assert any("never reported back" in ln for ln in r.lines)


# --- item 11: a definite refusal to open the copy -------------------------------------------------


def test_a_copy_packet_tracer_refused_to_open_is_removed_and_the_intent_closed(store, lab, monkeypatch):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))

    def refuse(path):
        raise TransportError("Packet Tracer couldn't open the file (bad version)")
    monkeypatch.setattr(lab, "open_file", refuse)
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.FAILED and r.data["result"] == "not-applied"
    assert not Path(r.data["copy"]).exists()
    assert not tl.open_intents(entries(store)) and entries(store, "abandoned")
    assert "nothing was changed" in "\n".join(r.lines)


# --- item 7: the private fallback copy is announced and `forget` warns about it -------------------


def test_fallback_copy_of_an_unsaved_lab_says_where_it_is_and_forget_warns(store, lab):
    watch(store, lab, None)
    api.save("good", store=store, lab_factory=factory(lab))
    lab.active = ""                                            # never saved
    r = api.rewind("good", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.OK, r.lines
    assert any("never saved" in ln and "rewound" in ln for ln in r.lines)
    f = api.forget(store=store, lab_factory=factory(lab))
    assert any("rewound lab file" in ln for ln in f.lines)


# --- items 22, 23, 37, 39: which lab history / log / forget mean ----------------------------------


@pytest.fixture
def two_labs(store, lab, tmp_path, monkeypatch):
    lab_b = Lab3(tmp_path / "labs-b")
    lab_b.ios = {"XA": R1}
    lab_b.hosts, lab_b.extra, lab_b.links = {}, [], set()
    lab_b.active = str(tmp_path / "labs-b" / "Other.pkt")
    watch(store, lab_b, None, lambda l: l.ios.update(XA=SHUT))
    id_b = store.current_lab()["lab_id"]
    watch(store, lab, None, shut)
    id_a = store.current_lab()["lab_id"]
    assert id_a != id_b
    monkeypatch.setattr(store_mod, "HEARTBEAT_STALE", -1.0)   # nothing is watching any more
    assert not store.current_lab()["watching"]
    return lab_b, id_a, id_b


def test_history_follows_the_open_lab_not_a_stale_pointer(store, two_labs):
    lab_b, id_a, id_b = two_labs
    r = api.history(store=store, lab_factory=factory(lab_b))
    assert r.data["lab_id"] == id_b and r.data["lab_file"] == "Other.pkt"
    assert any("XA" in ln for ln in r.lines) and not any("R1" in ln for ln in r.lines)


def test_history_without_packet_tracer_names_the_lab_it_shows(store, two_labs):
    def down():
        raise TransportError("Packet Tracer isn't connected")
    r = api.history(store=store, lab_factory=down)
    assert r.data["lab_id"] == two_labs[1] and r.data["lab_verified"] is False
    assert r.data["lab_file"] == "My Lab.pkt"
    assert any("isn't reachable" in ln and "My Lab.pkt" in ln for ln in r.lines)
    log = api.log(store=store, lab_factory=down)
    assert log.data["lab_file"] == "My Lab.pkt" and log.data["lab_verified"] is False


def test_forget_deletes_the_open_lab_and_names_it(store, two_labs):
    lab_b, id_a, id_b = two_labs
    r = api.forget(confirm=True, store=store, lab_factory=factory(lab_b))
    assert r.code == codes.OK and r.data["lab_id"] == id_b and "Other.pkt" in r.lines[0]
    assert store.timeline(id_a)                                # the other lab's history is untouched


# --- item 29: the deleted-folder explanation reaches undo ------------------------------------------


def test_undo_says_the_history_folder_was_deleted(store, lab):
    watch(store, lab, None, shut)
    shutil.rmtree(store.root)
    r = api.undo(confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.NOTHING and any("no history folder" in ln for ln in r.lines)


# --- items 31, 43: PT unreachable offers the last save point ---------------------------------------


def test_unreachable_names_the_last_save_point(store, lab):
    watch(store, lab, None, shut)

    def down():
        raise TransportError("Packet Tracer isn't connected")
    for call in (api.undo, api.redo, api.rewind, api.save):
        r = call(store=store, lab_factory=down)
        assert r.code == codes.UNREACHABLE
        assert any("Your last save point is" in ln and "ciscopktrewind rewind" in ln for ln in r.lines), call
        assert r.data["last_save_point"]["handle"]


# --- item 17: a save point's file and its history entry go together -------------------------------


def test_a_save_point_whose_history_entry_cant_be_written_is_removed(store, lab, monkeypatch):
    watch(store, lab, None)
    lab_id = store.current_lab()["lab_id"]
    before = [p["name"] for p in store.checkpoints(lab_id)]
    real = store.append_timeline

    def fail(lid, entry):
        if entry.get("kind") == "savepoint":
            raise OSError(28, "No space left on device")
        return real(lid, entry)
    monkeypatch.setattr(store, "append_timeline", fail)
    state = lab.read_lab(tier="full")
    with pytest.raises(OSError):
        api.take_save_point(lab, store, lab_id, state, "after changes")
    assert [p["name"] for p in store.checkpoints(lab_id)] == before


def test_rewind_refuses_a_save_point_with_no_history_entry(store, lab):
    watch(store, lab, None, shut)
    lab_id = store.current_lab()["lab_id"]
    point = api.take_save_point(lab, store, lab_id, lab.read_lab(tier="full"), "saved by you", label="x")
    path = store.lab_dir(lab_id) / "timeline.jsonl"
    lines = [ln for ln in path.read_text().splitlines() if json.loads(ln).get("name") != point["name"]]
    path.write_text("\n".join(lines) + "\n")
    r = api.rewind("x", confirm=True, store=store, lab_factory=factory(lab))
    assert r.code == codes.FAILED and "no entry in the history" in r.lines[-1]
    assert lab.ios["R1"] == SHUT


# --- item 33: every printed handle round-trips -----------------------------------------------------


def test_names_the_redactor_would_cut_are_refused_so_handles_always_round_trip(store, lab):
    watch(store, lab, None)
    r = api.save("before password setup", store=store, lab_factory=factory(lab))
    assert r.code == codes.USAGE and r.data["reason"] == "bad_name"
    r = api.save("before vlans", store=store, lab_factory=factory(lab))
    assert r.code == codes.OK and r.data["handle"] == "before vlans"
    assert api.rewind(r.data["handle"], store=store, lab_factory=factory(lab)).code == codes.NEEDS_CONFIRM
