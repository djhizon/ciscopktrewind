"""Package E: the generated JS itself. Syntax of every block under node, golden args,
injected-name escaping, FNV parity Python/JS, step-boundary chunking (defect 8),
per-call save variables (defect 10), and long device names (m-row)."""

import json
import random
import re
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ciscopktrewind.model import ConfigNode, RestorePlan, Step
from ciscopktrewind.ops import Guard, Op
from ciscopktrewind.plan import to_commands
from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports import pt as ptmod
from ciscopktrewind.transports import pt_js
from ciscopktrewind.transports.pt import DeviceNameError, PTLab, PTTransport, config_fnv
from ciscopktrewind.transports.pt_js import LIB, _js, chunk_commands, op_js, read_lab_js, split_steps

from test_e_mock import NODE, lab_spec, needs_node, node_syntax_ok, run_node

ROOT = Path(__file__).resolve().parents[2]
EVIL = 'R1"\');reportResult(\'pwned\');//\\ </script> \u00e9\u2028\U0001F600'

ALL_OPS = [
    Op("o1", "set_facts", "k", EVIL, {"facts": [["port.Fa0.ip", "1.2.3.4"], ["port.Fa0.mask", "255.0.0.0"],
                                               ["svc.dhcp.Fa0.pool.P.start", "1.2.3.9"],
                                               ["svc.ftp.user.u.password", EVIL]]},
       Guard("S", (("port.Fa0.ip", "1.1.1.1"),))),
    Op("o2", "remove_facts", "k", EVIL, {"keys": ["svc.dns.a.x%2Ey", "svc.ftp.user.u.perm"]}, Guard("S")),
    Op("o3", "ios_commands", "k", EVIL, {"commands": [["global", "interface " + EVIL], ["", "description " + EVIL]]},
       Guard("S", (("config", "deadbeef"),))),
    Op("o4", "link_create", "k", EVIL, {"a_port": EVIL, "b_key": "b", "b_name": EVIL, "b_port": EVIL, "cable": 8108},
       Guard("S", (("link:" + EVIL, ""),))),
    Op("o5", "link_delete", "k", EVIL, {"a_port": EVIL}, Guard("S")),
    Op("o6", "device_remove", "k", EVIL, {"cables": []}, Guard("S")),
    Op("o7", "device_rename", "k", EVIL, {"new_name": EVIL}, Guard("S")),
    Op("o8", "device_move", "k", EVIL, {"x": 1.5, "y": 2}, Guard("S")),
    Op("o9", "device_power", "k", EVIL, {"on": True}, Guard("S")),
    Op("o10", "note_add", "", "", {"text": EVIL, "x": 1, "y": 2}),
    Op("o11", "note_remove", "", "", {"note_id": EVIL}),
    Op("o12", "note_change", "", "", {"note_id": EVIL, "text": EVIL}),
    Op("o13", "description_set", "", "", {"text": EVIL}),
]


def _strip_values(js: str) -> str:
    """The JS with every JSON string literal blanked: what's left is code, not data."""
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', js)


@needs_node
@pytest.mark.parametrize("o", ALL_OPS, ids=lambda o: o.kind)
def test_every_op_js_is_valid_and_escapes_names(o, tmp_path):
    js = op_js(o)
    ok, err = node_syntax_ok(js, str(tmp_path))
    assert ok, err
    assert "</script>" not in js and "\u2028" not in js and "\u00e9" not in js
    assert "pwned" not in _strip_values(js)               # the hostile name never becomes code
    assert all(ord(c) < 128 for c in js)


@needs_node
@pytest.mark.parametrize("tier", [True, False])
def test_read_lab_js_is_valid(tier, tmp_path):
    js = read_lab_js(True, (EVIL,), tier)
    ok, err = node_syntax_ok(js, str(tmp_path))
    assert ok, err
    assert "pwned" not in _strip_values(js) and all(ord(c) < 128 for c in js)


@needs_node
def test_other_js_is_valid(tmp_path):
    g = {"g": "__crwSave_ab12", "name": _js("__crwSave_ab12"), "a": 0, "b": 5}
    for js in (pt_js.MODES_JS, ptmod._SAVE_BEGIN % g, ptmod._SAVE_PART % g, ptmod._SAVE_END % g,
               ptmod._READ % {"dev": _js(EVIL)}, ptmod._APPLY % {"dev": _js(EVIL), "cmds": _js([["global", EVIL]])},
               ptmod._OPEN % {"path": _js(EVIL)}, ptmod._ACTIVE):
        ok, err = node_syntax_ok(js, str(tmp_path))
        assert ok, (err, js[:200])


def test_js_escaping():
    assert _js("</script>&") == '"\\u003c/script\\u003e\\u0026"'
    assert json.loads(_js(EVIL)) == EVIL


# --- golden args (what PT is asked to do, exactly) -----------------------------------------

def _args(js: str) -> dict:
    line = next(x for x in js.splitlines() if x.startswith("var A = "))
    return json.loads(line[len("var A = "):-1])


P = "svc.dhcp.Fa0.pool.P%2E1."
FACTS = [["port.Fa0.ip", "10.0.0.2"], ["host.gateway", "10.0.0.1"], [P + "network", "10.0.0.0"],
         [P + "mask", "255.0.0.0"], [P + "start", "10.0.0.9"], [P + "max", 5], ["svc.dns.a.lab%2Etest", "10.0.0.3"],
         ["svc.ftp.user.bob.perm", "RW"], ["svc.ftp.user.bob.password", "pw"]]
GOLDEN = {
    "set_facts": {"op_id": "g1", "dev": "PC1", "guard": {"serial": "S1", "expect": [["port.Fa0.ip", "1.1.1.1"]]},
                  "actions": [{"a": "port.ipmask", "port": "Fa0", "ip": "10.0.0.2"},
                              {"a": "host.gateway", "v": "10.0.0.1"},
                              {"a": "dhcp.pool", "port": "Fa0", "pool": "P.1",
                               "fields": {"network": "10.0.0.0", "mask": "255.0.0.0", "start": "10.0.0.9", "max": 5}},
                              {"a": "dns.a", "name": "lab.test", "v": "10.0.0.3"},
                              {"a": "ftp.user", "user": "bob", "perm": "RW", "password": "pw"}],
                  "keys": [k for k, _ in FACTS], "want": FACTS,
                  "touch": sorted({k for k, _ in FACTS}), "secrets": ["pw"]},
    "link_create": {"op_id": "g2", "dev": "PC1", "guard": {"serial": "S1", "expect": [["link:Fa0", ""]]},
                    "port": "Fa0", "b_name": "SW1", "b_port": "Fa0/1", "b_serial": "SW1SER", "cable": 8108,
                    "cable_read": "8102", "touch": [], "secrets": []},
}


def test_golden_set_facts_args():
    o = Op("g1", "set_facts", "k", "PC1", {"facts": FACTS}, Guard("S1", (("port.Fa0.ip", "1.1.1.1"),)))
    assert _args(op_js(o)) == GOLDEN["set_facts"]


def test_golden_link_create_args():
    o = Op("g2", "link_create", "k", "PC1", {"a_port": "Fa0", "b_key": "x", "b_name": "SW1", "b_port": "Fa0/1",
                                             "b_serial": "SW1SER", "cable": 8108}, Guard("S1", (("link:Fa0", ""),)))
    assert _args(op_js(o)) == GOLDEN["link_create"]


def test_actions_keep_the_order_facts_arrive_in():
    """facts.to_ops decides order (IPv6 addresses and auto-config before IPv6 off)."""
    acts = pt_js.set_actions([["port.Fa0.ipv6_addrs", "[]"], ["port.Fa0.ipv6_auto", False], ["port.Fa0.ipv6", False]])
    assert [a["a"] for a in acts] == ["port.ipv6_addrs", "port.ipv6_auto", "port.ipv6"]


def test_dhcp_pool_fields_go_in_setter_order():
    f = "svc.dhcp.Fa0.pool.P."
    acts = pt_js.set_actions([[f + "max", 5], [f + "start", "a"], [f + "dns", "b"], [f + "router", "c"],
                              [f + "mask", "d"], [f + "network", "e"]])
    assert len(acts) == 1
    body = pt_js._FACTS_BODY
    order = [body.index(s) for s in ("pl.setNetworkAddress(", "pl.setNetworkMask(net4,", "pl.setDefaultRouter(",
                                     "pl.setDnsServerIp(", "pl.setStartIp(", "pl.setMaxUsers(f.max)")]
    assert order == sorted(order)


# --- FNV: Python (verify.fnv1a32) and JS agree --------------------------------------------

def _texts():
    rnd = random.Random(7)
    alphabet = "ab !\n\r\t^C#\u00e9\u00a0\u2028\u4e2d\U0001F600\x00\x7f"
    out = ["", "a", "hostname R1\n", "banner motd ^CHi\u00e9^C\n"]
    out += [p.read_text(encoding="utf-8") for p in sorted((ROOT / "corpus").rglob("*.txt"))[:30]]
    out += ["".join(rnd.choice(alphabet) for _ in range(rnd.randrange(0, 60))) for _ in range(150)]
    return out


def test_fnv_known_vectors():
    assert config_fnv("") == "811c9dc5" and config_fnv("a") == "e40c292c"
    assert pt_js._fnv1a32_local("\u00e9\U0001F600x") == config_fnv("\u00e9\U0001F600x")


@needs_node
def test_fnv_parity_python_js(tmp_path):
    texts = _texts()
    js = LIB + "reportResult(JSON.stringify(%s.map(__fnv)));" % _js(texts)
    out, _ = run_node(js, lab_spec(), str(tmp_path))
    assert json.loads(out) == [config_fnv(t) for t in texts]


# --- chunking never splits a block (defect 8) ------------------------------------------------

_word = st.text("abcxyz019 ", min_size=1, max_size=8).map(str.strip).filter(bool)
_node = st.recursive(st.builds(ConfigNode, _word),
                     lambda kids: st.builds(ConfigNode, _word, st.lists(kids, max_size=3).map(tuple)), max_leaves=6)
_step = st.builds(Step, st.integers(1, 4), st.lists(_word, max_size=2).map(tuple), _word,
                  st.lists(_node, max_size=3).map(tuple))


@settings(max_examples=300, deadline=None)
@given(st.lists(_step, max_size=12), st.integers(1, 12))
def test_chunks_break_only_between_steps(steps, size):
    cmds = [list(c) for c in to_commands(RestorePlan(tuple(steps), "", ""))]
    per_step = [[list(c) for c in to_commands(RestorePlan((s,), "", ""))] for s in steps]
    assert split_steps(cmds) == per_step                      # the boundary rule = plan.Step structure
    chunks = chunk_commands(cmds, size)
    assert [c for ch in chunks for c in ch] == cmds
    for ch in chunks:
        assert ch[0][0] == "global"
        assert len(ch) <= size or len(split_steps(ch)) == 1    # only one oversized step may exceed size
    pos = 0
    bounds = []
    for ch in chunks:
        bounds.append(pos)
        pos += len(ch)
    starts, p = set(), 0
    for s in per_step:
        starts.add(p)
        p += len(s)
    assert set(bounds) <= starts                               # every chunk starts where a step starts


def test_transport_apply_never_splits_a_block():
    sent = []

    def send(js, t):
        cmds = json.loads(next(x for x in js.splitlines() if "var L = " in x).split("var L = ")[1].split(", out")[0])
        sent.append(cmds)
        return json.dumps({"found": True, "results": [[0, ""]] * len(cmds)})
    cmds = [("global", "interface Gi0/0"), ("", "description a"), ("", "no shutdown"),
            ("global", "interface Gi0/1"), ("", "description b")]
    out = PTTransport("R1", send, chunk=2).apply(cmds)
    assert len(out) == 5 and [len(c) for c in sent] == [3, 2]


# --- save points (defect 10) ---------------------------------------------------------------

def test_each_save_uses_its_own_global_and_cleans_up():
    calls = []

    def send(js, t):
        calls.append(js)
        if "fileSaveToBytes" in js:
            return json.dumps({"len": 3})
        if "slice.call" in js:
            return json.dumps([1, -1, 2])
        return "1"
    lab = PTLab(send)
    assert lab.save_to_bytes() == bytes([1, 255, 2])
    assert lab.save_to_bytes() == bytes([1, 255, 2])
    names = [re.findall(r"__crwSave_[0-9a-f]{32}", js) for js in calls]
    assert all(n for n in names)
    first, second = set(names[0] + names[1] + names[2]), set(names[3] + names[4] + names[5])
    assert len(first) == 1 and len(second) == 1 and first != second
    assert "delete g[" in calls[2]


@pytest.mark.parametrize("begin,part", [({"len": "x"}, None), ([1], None), ({"len": 3}, [1, 2]),
                                        ({"len": 3}, {"missing": True}), ({"len": 3}, [1, "a", 2]),
                                        ({"len": 3}, [1, 999, 2]), ({"len": 0}, None)])
def test_bad_save_replies_are_transport_errors(begin, part):
    ends = []

    def send(js, t):
        if "fileSaveToBytes" in js:
            return json.dumps(begin)
        if "slice.call" in js:
            return json.dumps(part)
        ends.append(1)
        return "1"
    with pytest.raises(TransportError):
        PTLab(send).save_to_bytes()
    assert ends == [1]                                          # the buffer is always released


@needs_node
def test_save_global_is_deleted_in_js(tmp_path):
    g = {"g": "__crwSave_ab12", "name": _js("__crwSave_ab12"), "a": 0, "b": 5}
    js = ("var R = []; var __rr = reportResult; reportResult = function (x) { R.push(x); };"
          + ptmod._SAVE_BEGIN % g + ptmod._SAVE_PART % g + ptmod._SAVE_END % g
          + "R.push(typeof __crwSave_ab12); __rr(JSON.stringify(R));")
    out, _ = run_node(js, lab_spec(), str(tmp_path))
    assert json.loads(out) == ['{"len":5}', "[1,-1,2,-128,127]", "1", "undefined"]


# --- long names (m-row) ------------------------------------------------------------------

def test_long_lab_names_work_in_undo_paths(monkeypatch):
    name = "PC-" + "x" * 100
    t = PTLab(lambda js, tm: json.dumps({"found": True, "results": [[0, ""]]})).device(name)
    assert t.device == name and len(t.apply([("global", "hostname a")])) == 1
    with pytest.raises(ValueError):
        PTTransport(name, lambda js, tm: None)                      # typed names keep the 64 limit
    with pytest.raises(TransportError):
        PTTransport("x" * 65, lambda js, tm: None)                  # ...and it's a TransportError too
    assert issubclass(DeviceNameError, TransportError) and issubclass(DeviceNameError, ValueError)
    from ciscopktrewind.transports import guard
    monkeypatch.setattr(guard, "guarded", lambda js, op_id, exp: js)
    sent = []
    r = PTLab(lambda js, tm: sent.append(js) or '{"op_id": "o", "outcome": "applied"}').run(
        Op("o", "device_power", "k", name, {"on": True}))
    assert r.outcome == "applied" and _js(name) in sent[0]


def test_node_available_or_skipped():
    assert NODE is None or Path(NODE).exists()
