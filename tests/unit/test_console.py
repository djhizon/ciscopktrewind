"""ConsoleTracker: real Packet Tracer reads replayed offline, plus simulated trims."""

import json
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from ciscopktrewind.console import ConsoleTracker, stitch

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "console"


def replay(name):
    d = json.loads((FIX / name).read_text())
    t = ConsoleTracker(d["hostname"])
    entries = []
    for i, r in enumerate(d["reads"]):
        entries += t.feed(r, d["hostname"], f"t{i:02d}")
    return d, entries


def test_real_session_logs_every_command_in_order():
    _, entries = replay("r1-session.json")
    cmds = [(e.prompt, e.text) for e in entries if e.kind == "cmd" and not e.earlier]
    assert cmds == [
        ("R1>", "enable"), ("R1#", "configure terminal"),
        ("R1(config)#", "interface GigabitEthernet0/2"),
        ("R1(config-if)#", "descriptoin typo here"), ("R1(config-if)#", "description uplink"),
        ("R1(config-if)#", "exit"), ("R1(config)#", "enable secret <redacted>"), ("R1(config)#", "end"),
        ("R1#", "show ip interface brief"),        # glued onto a log message by PT
    ] + [("R1#", "show version")] * 12 + [
        ("R1#", "configure terminal"), ("R1(config)#", "interface GigabitEthernet0/2"),
        ("R1(config-if)#", "no description"), ("R1(config-if)#", "exit"),
        ("R1(config)#", "no enable secret"), ("R1(config)#", "end"),
    ]


def test_real_session_survives_four_trims_without_gaps():
    d, entries = replay("r1-session.json")
    lens = [len(r) for r in d["reads"]]
    assert sum(b < a for a, b in zip(lens, lens[1:])) == 4
    assert [e for e in entries if e.kind == "gap"] == []


def test_only_the_typo_is_an_error_and_it_follows_its_command():
    _, entries = replay("r1-session.json")
    errs = [i for i, e in enumerate(entries) if e.kind == "out" and e.error and not e.earlier]
    assert len(errs) == 1
    assert entries[errs[0] - 1].text == "descriptoin typo here"
    assert "% Invalid input" in entries[errs[0]].text


def test_the_secret_never_reaches_an_entry():
    d, entries = replay("r1-session.json")
    assert any("fixtureSecret1" in r for r in d["reads"])     # it really was on screen
    for e in entries:
        assert "fixtureSecret1" not in e.text
        assert "fixtureSecret1" not in repr(e)


def test_mode_is_recorded():
    _, entries = replay("r1-session.json")
    modes = {e.text: e.mode for e in entries if e.kind == "cmd"}
    assert modes["description uplink"] == "config-if"
    assert modes["enable"] == ""


def test_text_already_there_is_marked_earlier():
    _, entries = replay("r1-session.json")
    assert entries[0].earlier and entries[0].at == "t00"
    assert all(not e.earlier for e in entries if e.at != "t00")


def test_press_return_and_dns_freeze_session():
    # Recorded by accident: R1 sat at "Press RETURN", so everything ran at R1> and `end`
    # started a DNS lookup. The half-printed "Translating..." line is never logged.
    _, entries = replay("r1-press-return-dns.json")
    cmds = [e.text for e in entries if e.kind == "cmd" and not e.earlier]
    assert cmds == ["configure terminal", "interface GigabitEthernet0/2", "descriptoin typo here",
                    "description uplink", "exit", "end"]
    assert sum(e.error for e in entries if not e.earlier) == 4
    assert not any("Translating" in e.text for e in entries if not e.earlier)


def test_half_typed_line_waits_until_enter():
    t = ConsoleTracker("R1")
    t.feed("R1#", "R1", "a")
    assert t.feed("R1#show ip ro", "R1", "b") == []
    got = t.feed("R1#show ip route\nGateway of last resort is not set\nR1#", "R1", "c")
    assert [(e.kind, e.text) for e in got] == [("cmd", "show ip route"),
                                               ("out", "Gateway of last resort is not set")]
    assert got[0].since == "b"


def test_more_pause_is_dropped():
    t = ConsoleTracker("R1")
    t.feed("", "R1", "a")
    got = t.feed("R1#show run\nline one\n --More-- \nline two\nR1#", "R1", "b")
    assert got[1].text == "line one\nline two"


def test_hostname_change_moves_the_prompt():
    t = ConsoleTracker("R1")
    t.feed("", "R1", "a")
    got = t.feed("R1(config)#hostname CORE\nCORE(config)#interface g0/0\nCORE(config-if)#", "R1", "b")
    assert [e.text for e in got if e.kind == "cmd"] == ["hostname CORE", "interface g0/0"]


def test_cleared_buffer_is_a_gap():
    t = ConsoleTracker("R1")
    t.feed("R1#show clock\n*0:00:00\n", "R1", "a")
    got = t.feed("R1#ping 10.0.0.1\n!!!!!\n", "R1", "b")
    assert got[0].kind == "gap"
    assert [e.text for e in got if e.kind == "cmd"] == ["ping 10.0.0.1"]


def test_secret_in_output_is_redacted():
    t = ConsoleTracker("R1")
    t.feed("", "R1", "a")
    got = t.feed("R1#show run\nusername bob password 0 hunter2\nR1#", "R1", "b")
    assert "hunter2" not in got[1].text


def test_stitch_cases():
    assert stitch("ab\n", "ab\ncd\n") == ("cd\n", "append")
    prev = "".join(f"line {i:04d}\n" for i in range(100))
    cur = prev[500:] + "new\n"
    assert stitch(prev, cur) == ("new\n", "trim")
    assert stitch("x" * 100, "y" * 100)[1] == "lost"


# --- simulated Packet Tracer buffer ---------------------------------------------------

def pt_buffer(text: str) -> str:
    """Trim like PT: past 10,000 characters, cut ~6,000 from the front at a line boundary."""
    while len(text) > 10_000:
        text = text[text.index("\n", 6000) + 1:]
    return text


@settings(max_examples=150, deadline=None)
@given(st.lists(st.tuples(st.sampled_from(["show version", "show ip int brief", "ping 10.0.0.1",
                                           "show clock", "conf t"]),
                          st.integers(1, 40), st.booleans()), min_size=1, max_size=80))
def test_simulated_session_logs_every_command(steps):
    t = ConsoleTracker("R1")
    buf = "R1#"
    t.feed(buf, "R1", "start")
    typed, entries = [], []
    for i, (cmd, out_lines, read_now) in enumerate(steps):
        buf = pt_buffer(buf + cmd + "\n" + "".join(f"{cmd} output {j}\n" for j in range(out_lines)) + "R1#")
        typed.append(cmd)
        if read_now or i == len(steps) - 1:
            entries += t.feed(buf, "R1", f"r{i}")
    if not any(e.kind == "gap" for e in entries):
        assert [e.text for e in entries if e.kind == "cmd"] == typed
    else:  # only when a read came after more than ~4,000 chars of unread output
        assert all(e.text in typed for e in entries if e.kind == "cmd")


def test_switch_prints_log_message_then_command_on_its_own_line():
    # SW1 in the 0.2 proof run: the echo has no prompt in front of it
    t = ConsoleTracker("Switch")
    t.feed("", "Switch", "a")
    got = t.feed("Switch(config)#end\nSwitch#\n%SYS-5-CONFIG_I: Configured from console by console\n"
                 "show vlan brief\n\nVLAN Name   Status\n1    default   active\nSwitch#", "Switch", "b")
    assert [(e.kind, e.prompt, e.text.splitlines()[0]) for e in got] == [
        ("cmd", "Switch(config)#", "end"), ("out", "", "%SYS-5-CONFIG_I: Configured from console by console"),
        ("cmd", "Switch#", "show vlan brief"), ("out", "", "VLAN Name   Status")]


def test_output_after_a_log_message_is_not_a_command_without_a_bare_prompt():
    t = ConsoleTracker("R1")
    t.feed("", "R1", "a")
    got = t.feed("R1#show logging\n%LINK-3-UPDOWN: Interface Gi0/0, changed state to up\nmore output\nR1#",
                 "R1", "b")
    assert [e.kind for e in got] == ["cmd", "out"]


def test_paused_pager_is_not_logged_until_it_continues():
    t = ConsoleTracker("Switch")
    t.feed("", "Switch", "a")
    got = t.feed("Switch#show interfaces status\nFa0/1 notconnect\n --More-- ", "Switch", "b")
    assert [e.text for e in got] == ["show interfaces status", "Fa0/1 notconnect"]
    got = t.feed("Switch#show interfaces status\nFa0/1 notconnect\nFa0/2 notconnect\n\nSwitch#", "Switch", "c")
    assert [e.text for e in got] == ["Fa0/2 notconnect"]
