"""0.1/0.2 timelines replay to the same history and undo choices in 0.3 (invariant 7).

The timeline below has the exact entry shapes 0.2 wrote (lab.Watcher._record and cli.py:
baseline, change with `ours`, undo without result/op_id, savepoint, rewind, cable, added,
removed, reload, startup), built from the scenarios in test_lab.py / test_lab_console.py.
`Ref` is 0.2's own selection code, copied verbatim, so the comparison is against what
0.2 really did, not what we remember it did.
"""

import pytest

from ciscopktrewind import lab, timeline as tl


class Ref:
    """0.2 lab.py: rewound / undoable / choose_undo (verbatim, renamed)."""

    class Nothing(Exception):
        pass

    @staticmethod
    def rewound(timeline):
        out = set()
        for r, e in enumerate(timeline, 1):
            if e.get("kind") != "rewind":
                continue
            start = next((n for n, x in enumerate(timeline, 1) if n < r and x.get("kind") == "savepoint"
                          and x.get("name") == e.get("to")), None)
            if start is not None:
                out.update(range(start + 1, r))
        return out

    @staticmethod
    def undoable(timeline):
        undone = {e.get("undoes") for e in timeline if e.get("kind") == "undo"} | Ref.rewound(timeline)
        return [n for n, e in enumerate(timeline, 1)
                if e.get("kind") == "change" and not e.get("ours") and n not in undone and e.get("from")]

    @staticmethod
    def choose_undo(timeline, target=None):
        open_ = Ref.undoable(timeline)
        if target is None:
            pick = open_[-1] if open_ else None
        elif target.isdigit():
            pick = int(target) if int(target) in open_ else None
            if pick is None and 1 <= int(target) <= len(timeline):
                raise Ref.Nothing(target)
        else:
            mine = [n for n in open_ if timeline[n - 1].get("device") == target]
            pick = mine[-1] if mine else None
        if pick is None:
            raise Ref.Nothing("nothing to undo" + (f" for {target}" if target and not target.isdigit() else ""))
        entry = timeline[pick - 1]
        later = tuple(n for n in open_ if n > pick and timeline[n - 1].get("device") == entry.get("device"))
        return pick, later


K1, K2 = "a" * 32, "b" * 32
AT = "2026-12-01T10:00:%02dZ"


def _c(i, dev, key, n, ours=False, **kw):
    return {"at": AT % i, "kind": "change", "device": dev, "key": key, "from": f"{n:064x}",
            "to": f"{n + 1:064x}", "summary": "interface GigabitEthernet0/1: shutdown", "ours": ours, **kw}


V02 = [
    {"at": AT % 0, "kind": "baseline", "device": "R1", "key": K1, "from": None, "to": "0" * 64,
     "summary": "starting point", "ours": False},
    {"at": AT % 0, "kind": "baseline", "device": "SW1", "key": K2, "from": None, "to": "1" * 64,
     "summary": "starting point", "ours": False},
    {"at": AT % 1, "kind": "savepoint", "device": "lab", "name": "20261201T100001Z",
     "summary": "save point: whole lab (at start)", "ours": True},
    _c(2, "R1", K1, 10, via="cli", typed=["interface GigabitEthernet0/1", "shutdown"]),      # 4
    _c(3, "SW1", K2, 20, via="outside"),                                                      # 5
    _c(4, "R1", K1, 30, via="outside"),                                                       # 6
    {"at": AT % 5, "kind": "savepoint", "device": "lab", "name": "20261201T100005Z",
     "summary": "save point: whole lab (before undo)", "ours": True},                       # 7
    {"at": AT % 6, "kind": "undo", "device": "R1", "key": K1, "undoes": 6, "to": f"{30:064x}",
     "result": "checked"},                                                                    # 8
    _c(7, "R1", K1, 31, ours=True, summary="ciscopktrewind undo"),                            # 9
    {"at": AT % 8, "kind": "cable", "device": "PC1-SW1", "key": None, "from": None, "to": None,
     "summary": "cable PC1 FastEthernet0 - SW1 FastEthernet0/3 unplugged", "ours": False},  # 10
    {"at": AT % 9, "kind": "added", "device": "PC2", "key": None, "from": None, "to": None,
     "summary": "PC-PT added", "ours": False},                                                # 11
    {"at": AT % 10, "kind": "reload", "device": "R1", "key": K1, "from": f"{31:064x}", "to": None,
     "summary": "reloaded", "ours": False, "lost": False},                                    # 12
    _c(11, "R1", K1, 40, via="reload"),                                                       # 13
    {"at": AT % 12, "kind": "startup", "device": "R1", "key": K1, "from": "9" * 64, "to": None,
     "summary": "startup-config overwritten", "ours": False},                                 # 14
    {"at": AT % 13, "kind": "savepoint", "device": "lab", "name": "20261201T100013Z",
     "summary": "save point: whole lab (before rewind)", "ours": True},                     # 15
    {"at": AT % 14, "kind": "rewind", "device": "lab", "to": "20261201T100001Z", "kept": "20261201T100013Z",
     "ours": True, "summary": "rewound the whole lab to 10:00:01"},                          # 16
    _c(15, "SW1", K2, 50, via="cli", typed=["vlan 10"]),                                      # 17
    _c(16, "R1", K1, 60, via="outside"),                                                      # 18
    {"at": AT % 17, "kind": "undo", "device": "R1", "key": K1, "undoes": 18, "to": f"{60:064x}",
     "result": "checked"},                                                                    # 19
    _c(18, "R1", K1, 70, via="unknown"),                                                      # 20
    {"at": AT % 19, "kind": "removed", "device": "PC2", "key": None, "from": None, "to": None,
     "summary": "PC-PT removed", "ours": False},                                              # 21
]


@pytest.mark.parametrize("cut", range(1, len(V02) + 1))
def test_same_undoable_and_rewound_at_every_point(cut):
    t = V02[:cut]
    assert lab.undoable(t) == tl.undoable(t) == Ref.undoable(t)
    # 0.2 counted every entry between the save point and the rewind as rewound; the replay
    # reports the effects (changes, cables, added/removed) among them that were still in the
    # lab, which is what `history` labels (an undone one is labelled "undone" by both).
    undone = {e.get("undoes") for e in t if e.get("kind") == "undo"}
    effects = {n for n in Ref.rewound(t) if t[n - 1].get("kind") in ("change", "cable", "added", "removed")
               and not t[n - 1].get("ours") and n not in undone}
    assert lab.rewound(t) == effects


TARGETS = [None, "R1", "SW1", "PC1", "lab"] + [str(n) for n in range(1, len(V02) + 1)]


@pytest.mark.parametrize("target", TARGETS)
def test_same_undo_choice(target):
    try:
        want = Ref.choose_undo(V02, target)
    except Ref.Nothing:
        with pytest.raises(lab.NothingToUndo):
            lab.choose_undo(V02, target)
        return
    got = lab.choose_undo(V02, target)
    assert (got.number, got.also_reverts) == want


def test_same_reasons_as_02():
    msgs = {}
    for n in range(1, len(V02) + 1):
        try:
            lab.choose_undo(V02, str(n))
        except lab.NothingToUndo as exc:
            msgs[n] = str(exc)
    assert "it's a starting point" in msgs[1]
    assert "already undone" in msgs[6]
    assert "a rewind already took it back" in msgs[10]
    assert "event, not a change" in msgs[12] and "event, not a change" in msgs[14]
    assert "ciscopktrewind itself" in msgs[9]
    assert "a rewind already took it back" in msgs[13]
    with pytest.raises(lab.NothingToUndo, match="nothing to undo for Server9"):
        lab.choose_undo(V02, "Server9")
    with pytest.raises(lab.NothingToUndo, match="Did you mean PC2"):   # new in 0.3: a hint
        lab.choose_undo(V02, "PC1")


def test_intended_difference_rewind_to_before_an_undo_brings_the_change_back():
    """0.2 said "already undone" forever; the lab is back to before the undo, so the change
    is in it again and can be undone (defect 12, by replay)."""
    t = V02[:8] + [{"at": AT % 9, "kind": "rewind", "device": "lab", "to": "20261201T100005Z", "ours": True}]
    assert 6 not in Ref.undoable(t)
    assert 6 in lab.undoable(t)
