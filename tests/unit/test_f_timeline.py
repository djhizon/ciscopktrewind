"""timeline.py: replay (undo, redo, rewind, rewind of a rewind, intents) and choosing (package F)."""

import pytest

from ciscopktrewind.timeline import NothingToDo, choose_redo, choose_undo, live, open_intents, rewound, undoable


def chg(dev, n, key=None, scope=None, **kw):
    e = {"kind": "change", "device": dev, "from": f"f{n}", "to": f"t{n}", "ours": False}
    if key:
        e["key"] = key
    if scope:
        e["scope"] = scope
    e.update(kw)
    return e


def undo(n, result=None, **kw):
    e = {"kind": "undo", "device": "R1", "undoes": n, "to": f"f{n}"}
    if result:
        e["result"] = result
    e.update(kw)
    return e


SP = lambda name: {"kind": "savepoint", "device": "lab", "name": name, "ours": True}
RW = lambda to, **kw: {"kind": "rewind", "device": "lab", "to": to, "ours": True, **kw}
MOVE = lambda dev, n, key: chg(dev, n, key, "topology", op={"kind": "device-moved", "device_key": key,
                                                         "before": {"x": 1}, "after": {"x": 2}})


def test_only_a_checked_undo_counts():
    t = [chg("R1", 1), undo(1, "refused-stale")]
    assert live(t) == {1} and undoable(t) == [1]
    t.append(undo(1, "checked"))
    assert live(t) == set() and undoable(t) == []


def test_legacy_undo_without_result_counts():
    assert undoable([chg("R1", 1), undo(1)]) == []


def test_redo_brings_the_change_back_and_choose_redo_finds_it():
    t = [chg("R1", 1), chg("R1", 2), undo(2, "checked")]
    c = choose_redo(t)
    assert c.number == 3 and c.entry["undoes"] == 2
    t.append({"kind": "redo", "device": "R1", "redoes": 3, "result": "checked"})
    assert live(t) == {1, 2}
    with pytest.raises(NothingToDo, match="nothing to redo"):
        choose_redo(t)


def test_failed_redo_changes_nothing():
    t = [chg("R1", 1), undo(1, "checked"), {"kind": "redo", "redoes": 2, "result": "unknown"}]
    assert live(t) == set() and choose_redo(t).number == 2


def test_redo_is_superseded_by_a_later_change_on_the_same_device():
    t = [chg("R1", 1), undo(1, "checked"), chg("R1", 3)]
    with pytest.raises(NothingToDo):
        choose_redo(t)
    t2 = [chg("R1", 1), undo(1, "checked"), chg("SW1", 3)]
    assert choose_redo(t2).number == 2


def test_rewind_of_a_rewind():
    t = [chg("R1", 1), SP("A"), chg("R1", 3), SP("B"), RW("A", kept="B")]
    assert live(t) == {1} and rewound(t) == {3}
    t.append(RW("B"))                                  # rewind back to before the first rewind
    assert live(t) == {1, 3} and rewound(t) == set()
    assert choose_undo(t).number == 3


def test_failed_rewind_changes_nothing():
    t = [chg("R1", 1), SP("A"), chg("R1", 3), RW("A", result="refused")]
    assert live(t) == {1, 3}


def test_intent_targets_go_with_the_undo():
    t = [chg("R1", 1), chg("R1", 2),
         {"kind": "intent", "op_id": "op1", "action": "undo", "targets": [1, 2]},
         undo(1, "checked", op_id="op1")]
    assert live(t) == set()
    assert open_intents(t) == []
    assert open_intents(t[:3]) == [3]


def test_unwatched_is_live_but_not_undoable_and_is_reverted_too():
    t = [chg("R1", 1, key="k1"), {"kind": "unwatched", "device": "R1", "key": "k1", "from": "t1", "to": "x"}]
    assert live(t) == {1, 2} and undoable(t) == [1]
    assert choose_undo(t).also_reverts == (2,)
    with pytest.raises(NothingToDo, match="nothing was watching"):
        choose_undo(t, "2")


def test_moves_skipped_by_a_bare_undo_but_undoable_by_number():
    t = [chg("PC1", 1, key="kp", scope="facts", keys=["host.dns"]), MOVE("PC1", 2, "kp")]
    assert undoable(t) == [1] and undoable(t, include_moves=True) == [1, 2]
    assert choose_undo(t).number == 1
    assert choose_undo(t, "2").number == 2


def test_device_names_are_case_insensitive_and_typos_get_a_hint():
    t = [chg("R1", 1, key="k1"), chg("SW1", 2, key="k2")]
    assert choose_undo(t, "r1").number == 1
    with pytest.raises(NothingToDo, match=r"^No device named R11\. Did you mean R1\?$"):
        choose_undo(t, "R11")
    with pytest.raises(NothingToDo, match="nothing to undo for PC7"):
        choose_undo(t, "PC7")


def test_a_renamed_device_is_found_by_its_old_name_too():
    t = [chg("R1", 1, key="k1"), chg("Core", 2, key="k1")]
    assert choose_undo(t, "r1").number == 2              # same device (key), latest change


def test_also_reverts_for_facts_only_overlapping_keys():
    t = [chg("PC1", 1, key="kp", scope="facts", keys=["port.Fa0.ip", "port.Fa0.mask"]),
         chg("PC1", 2, key="kp", scope="facts", keys=["host.dns"]),
         chg("PC1", 3, key="kp", scope="facts", keys=["port.Fa0.ip"]),
         chg("PC2", 4, key="kq", scope="facts", keys=["port.Fa0.ip"])]
    assert choose_undo(t, "1").also_reverts == (3,)


def test_also_reverts_for_topology_same_link():
    link = {"a_key": "ka", "a_port": "Fa0", "b_key": "kb", "b_port": "Fa0/1", "cable": "8100"}
    other = {"a_key": "ka", "a_port": "Fa1", "b_key": "kc", "b_port": "Fa0/2", "cable": "8100"}
    t = [chg("PC1", 1, key="ka", scope="topology", op={"kind": "link-removed", "device_key": "ka",
                                                         "before": link, "after": {}}),
         chg("PC1", 2, key="ka", scope="topology", op={"kind": "link-added", "device_key": "ka",
                                                         "before": {}, "after": other}),
         chg("PC1", 3, key="ka", scope="topology", op={"kind": "link-added", "device_key": "ka",
                                                         "before": {}, "after": link})]
    assert choose_undo(t, "1").also_reverts == (3,)


def test_ios_also_reverts_by_key_not_name():
    t = [chg("R1", 1, key="k1"), chg("R1", 2, key="k2"), chg("R1", 3, key="k1")]
    assert choose_undo(t, "1").also_reverts == (3,)


def test_our_own_changes_are_not_live():
    t = [chg("R1", 1), undo(1, "checked"), chg("R1", 3, ours=True, via="ours")]
    assert live(t) == set()
    with pytest.raises(NothingToDo, match="ciscopktrewind itself"):
        choose_undo(t, "3")


def test_number_out_of_range_and_empty():
    with pytest.raises(NothingToDo, match="nothing to undo"):
        choose_undo([])
    with pytest.raises(NothingToDo, match="no change 9"):
        choose_undo([chg("R1", 1)], "9")


# --- review fixes ---------------------------------------------------------------------------

def test_undoing_a_device_add_takes_its_later_changes_in_every_scope():
    add = chg("R3", 1, key="k3", scope="topology", op={"kind": "device-added", "device_key": "k3",
                                                        "before": {}, "after": {"key": "k3", "name": "R3"}})
    t = [add, chg("R3", 2, key="k3"), chg("R1", 3, key="k1"), chg("PC1", 4, key="k3", scope="facts", keys=["x"])]
    assert choose_undo(t, "1").also_reverts == (2, 4)


def test_two_devices_with_the_same_latest_name_need_a_number():
    t = [chg("R1", 1, key="k1"), chg("R1", 2, key="k2")]
    with pytest.raises(NothingToDo, match="^Two devices are named R1; use the number from history$"):
        choose_undo(t, "r1")


def test_latest_name_wins_over_an_old_one():
    t = [chg("R1", 1, key="k1"), chg("Core", 2, key="k1"), chg("R1", 3, key="k2")]
    assert choose_undo(t, "R1").number == 3                     # k1 isn't called R1 any more


def test_redo_of_a_02_multi_entry_undo_is_one_redo():
    at = "2026-12-01T10:00:09Z"
    u = lambda n: {"kind": "undo", "device": "R1", "key": "k1", "undoes": n, "to": "f1", "at": at, "result": "checked"}
    t = [chg("R1", 1, key="k1"), chg("R1", 2, key="k1"), u(1), u(2)]
    assert live(t) == set()
    c = choose_redo(t)
    assert c.number == 4 and c.also_reverts == (3,)
    t.append({"kind": "redo", "device": "R1", "redoes": 4, "result": "checked"})
    assert live(t) == {1, 2}


def test_abandoned_intent_is_closed_and_its_targets_ignored():
    t = [chg("R1", 1), chg("R1", 2),
         {"kind": "intent", "op_id": "op1", "action": "undo", "targets": [1, 2]},
         {"kind": "abandoned", "op_id": "op1", "reason": "Packet Tracer closed"},
         undo(2, "checked", op_id="op1")]
    assert open_intents(t[:4]) == []
    assert live(t) == {1}


def test_a_change_already_in_the_save_point_survives_a_rewind_to_it():
    sp = dict(SP("A"), devices={"R1": "t2"}, topo_id="topo9")
    t = [chg("R1", 1), sp, chg("R1", 2), chg("R1", 3), RW("A")]   # 2 was applied before A was taken
    assert live(t) == {1, 3} and rewound(t) == {4}               # entry 3 (state t2) stays
