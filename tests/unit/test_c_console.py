"""Package C, defect 16: console output never leaks a typed secret behind an unknown prompt."""

from ciscopktrewind.console import ConsoleTracker

SECRET = "leakMe42"


def run(tracker_name, text, feed_name=None):
    t = ConsoleTracker(tracker_name)
    t.feed("", feed_name or tracker_name, "a")
    return t, t.feed(text, feed_name or tracker_name, "b")


def assert_clean(entries):
    for e in entries:
        assert SECRET not in e.text and SECRET not in repr(e) and SECRET not in str(e.to_json("d"))


def test_display_name_differs_from_hostname():
    # The tracker knows "Router0" (display name); the prompt says R1.
    t, got = run("Router0", f"R1>enable\nR1#conf t\nR1(config)#enable secret {SECRET}\nR1(config)#", "Router0")
    assert_clean(got)
    assert "R1" in t.hostnames                       # learned from the config prompt
    assert ("cmd", "R1(config)#", "enable secret <redacted>") in [(e.kind, e.prompt, e.text) for e in got]


def test_exec_prompt_lines_in_output_are_redacted():
    # not a config prompt: stays output, but the command part is redacted
    _, got = run("Router0", f"R1#username bob password {SECRET}\nR1>en s {SECRET}\n")
    assert_clean(got)
    assert [e.kind for e in got] == ["out"]
    assert got[0].text == "R1#username bob password <redacted>\nR1>en s <redacted>"


def test_booting_device_before_prompt_is_known():
    text = ("System Bootstrap, Version 15.1\nPress RETURN to get started!\n\n"
            f"Router>en\nRouter#configure terminal\nRouter(config)#username a secret {SECRET}\n"
            f"Router(config)#line con 0\nRouter(config-line)#password {SECRET}\nRouter(config-line)#")
    t, got = run("R1", text)
    assert_clean(got)
    cmds = [e.text for e in got if e.kind == "cmd"]
    assert cmds[-2:] == ["line con 0", "password <redacted>"]


def test_hostname_changed_outside_the_console():
    # e.g. set in the Config tab: the old name is useless now
    t, got = run("R1", f"CORE(config)#enable secret {SECRET}\nCORE(config)#exit\nCORE#show run\n"
                       "hostname CORE\nCORE#")
    assert_clean(got)
    assert [(e.kind, e.text) for e in got][:3] == [("cmd", "enable secret <redacted>"), ("cmd", "exit"),
                                                   ("cmd", "show run")]


def test_odd_prompt_with_config_mode_is_redacted():
    # a prompt that _PROMPT can't parse (space in the name)
    _, got = run("R1", f"my router(config)#enable password {SECRET}\n")
    assert_clean(got)
    assert got[0].text == "my router(config)#enable password <redacted>"


def test_hostname_command_still_learns():
    t, got = run("R1", f"R1(config)#hostname EDGE\nEDGE(config)#enable secret {SECRET}\n")
    assert_clean(got)
    assert "EDGE" in t.hostnames


def test_ordinary_output_is_unchanged():
    out = "Interface  IP-Address  OK? Method Status\nGig0/0  10.0.0.1  YES manual up\n*> 10.0.0.0/8  0.0.0.0"
    _, got = run("R1", f"R1#show ip int brief\n{out}\nR1#")
    assert got[1].text == out


def test_setup_dialog_answers_are_redacted():
    text = ("Would you like to enter the initial configuration dialog? [yes/no]: yes\n"
            f"  Enter enable secret: {SECRET}\n  Enter enable password: {SECRET}x\n"
            f"  Enter virtual terminal password: {SECRET}y\nEnter host name [Router]: R9\n")
    _, got = run("R1", text)
    assert_clean(got)
    assert "  Enter enable secret: <redacted>" in got[0].text.splitlines()
    assert "Enter host name [Router]: R9" in got[0].text           # not a secret: kept


def test_prompt_glued_after_a_log_message_in_output_is_redacted():
    # the tracker doesn't know this prompt, so the glued command stays in an output block
    text = f"%SYS-5-CONFIG_I: Configured from console by consoleR1#enable secret {SECRET}\n"
    _, got = run("Router0", text, "Router0")
    assert_clean(got)
    assert got[0].text == "%SYS-5-CONFIG_I: Configured from console by consoleR1#enable secret <redacted>"
    _, got = run("Router0", "%LINK-3-UPDOWN: Interface Gi0/0, changed state to upR1>en p "
                            f"{SECRET}\n", "Router0")
    assert_clean(got)


def test_glued_command_while_a_known_prompt_waits_is_still_a_command():
    t = ConsoleTracker("R1")
    t.feed("R1(config)#", "R1", "a")
    got = t.feed(f"R1(config)#\n%SYS-5-CONFIG_I: Configured from console by consoleenable secret {SECRET}\n",
                 "R1", "b")
    assert_clean(got)
    assert ("cmd", "enable secret <redacted>") in [(e.kind, e.text) for e in got]
