from ciscopktrewind.timeline import choose_undo, rewound, undoable


def _sp(**kw):
    return {"kind": "savepoint", "device": "lab", "name": "S", "ours": True, **kw}


def _chg(n, frm, to, **kw):
    return {"kind": "change", "device": "R1", "key": "k1", "from": frm, "to": to, "ours": False, **kw}


def test_change_back_to_save_point_state_is_rewound_not_kept_live():
    t = [_chg(1, "z", "A"), _sp(devices={"R1": "A"}),
         _chg(2, "A", "B"), _chg(3, "B", "A"),
         {"kind": "rewind", "device": "lab", "to": "S", "ours": True}]
    assert rewound(t) == {3, 4}
    assert undoable(t) == [1]


def test_late_recorded_change_in_save_point_stays_live():
    t = [_sp(devices={"R1": "B"}), _chg(2, "A", "B"),
         {"kind": "rewind", "device": "lab", "to": "S", "ours": True}]
    assert 2 in undoable(t)  # entry 2 (the change)


def test_facts_undo_does_not_claim_keyless_unwatched():
    f = {"scope": "facts", "device": "Server0", "key": "s0"}
    t = [{"kind": "change", "from": "a", "to": "b", "keys": ["svc.dns.a.www"], "ours": False, **f},
         {"kind": "unwatched", "from": "b", "to": "c", **f}]
    assert choose_undo(t, "1").also_reverts == ()


def test_two_late_recorded_changes_before_save_point_chain():
    t = [_sp(devices={"R1": "C"}), _chg(2, "A", "B"), _chg(3, "B", "C"),
         {"kind": "rewind", "device": "lab", "to": "S", "ours": True}]
    assert rewound(t) == {2}
    assert undoable(t) == [3]
