import pytest

from ciscopktrewind.model import ConfigNode, ConfigTree
from ciscopktrewind.parse import ConfigParseError, parse, render


def texts(tree: ConfigTree) -> list:
    """Nested lists of text, easier to compare than dataclasses."""
    def walk(nodes):
        return [[n.text, walk(n.children)] if n.children else n.text for n in nodes]
    return walk(tree.nodes)


def test_hierarchy_follows_indentation():
    t = parse("interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\nrouter ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n")
    assert texts(t) == [
        ["interface Gi0/0", ["ip address 10.0.0.1 255.255.255.0", "no shutdown"]],
        ["router ospf 1", ["network 10.0.0.0 0.0.0.255 area 0"]],
    ]


def test_deeper_levels_and_dedent_by_more_than_one():
    t = parse("policy-map P\n class C\n  police 8000\nhostname R1\n")
    assert texts(t) == [["policy-map P", [["class C", ["police 8000"]]]], "hostname R1"]


def test_headers_comments_blank_lines_and_end_are_dropped():
    text = (
        "Building configuration...\n\nCurrent configuration : 940 bytes\n!\n"
        "! Last configuration change at 10:00\nhostname R1\n!\n!\nend\n\n"
    )
    assert texts(parse(text)) == ["hostname R1"]


def test_startup_config_header_is_dropped():
    assert texts(parse("Using 1123 bytes\n!\nhostname R1\nend\n")) == ["hostname R1"]


def test_order_and_duplicates_are_kept():
    # Numbered ACL order is meaning, not cosmetics (spike 1).
    text = "access-list 101 deny tcp any any eq telnet\naccess-list 101 permit ip any any\naccess-list 101 permit ip any any\n"
    assert texts(parse(text)) == text.splitlines()


def test_crlf_and_trailing_spaces():
    assert texts(parse("interface Gi0/0  \r\n description x \r\n")) == [["interface Gi0/0", ["description x"]]]


def test_multiline_banner_as_ios_prints_it():
    # Exactly what PT 9.0.0 printed for a two-line #-delimited banner (2026-12-01).
    text = "hostname R1\nbanner motd ^CAuthorized access only, lab R1\nSecond line^C\n!\nline con 0\n"
    assert texts(parse(text)) == [
        "hostname R1",
        "banner motd ^CAuthorized access only, lab R1\nSecond line^C",
        "line con 0",
    ]


def test_banner_body_keeps_bangs_indentation_and_blank_lines():
    text = "banner login ^C\n! not a comment\n  indented\n\nend\n^C\nhostname R1\n"
    tree = parse(text)
    assert tree.nodes[0].text == "banner login ^C\n! not a comment\n  indented\n\nend\n^C"
    assert tree.nodes[1].text == "hostname R1"


def test_single_line_banner_and_typed_delimiter():
    assert texts(parse("banner motd ^CHi^C\n")) == ["banner motd ^CHi^C"]
    assert texts(parse("banner motd #Hi\nthere#\n")) == ["banner motd #Hi\nthere#"]


def test_unclosed_banner_raises():
    with pytest.raises(ConfigParseError, match="never closes"):
        parse("banner motd ^CHello\nno end in sight\n")


def test_render_indents_one_space_per_level():
    tree = ConfigTree((ConfigNode("a", (ConfigNode("b", (ConfigNode("c"),)),)), ConfigNode("d")))
    assert render(tree) == "a\n b\n  c\nd\n"


def test_render_empty():
    assert render(ConfigTree()) == ""
    assert parse("") == ConfigTree()


def test_round_trip_is_stable():
    text = "interface Gi0/0\n description uplink, to core\n ip address 10.0.0.1 255.255.255.0\nbanner motd ^CA\nB^C\nline vty 0 4\n login\n"
    assert render(parse(text)) == text
    assert parse(render(parse(text))) == parse(text)


def test_banner_first_line_keeps_its_trailing_spaces():
    # Found by the property tests: "banner motd ^C " + newline lost the space.
    text = "banner motd ^C \nsecond line^C\n"
    assert parse(text).nodes[0].text == "banner motd ^C \nsecond line^C"
    assert parse(render(parse(text))) == parse(text)


def test_one_line_banner_drops_spaces_after_it():
    assert parse("banner motd ^CHi^C   \n").nodes[0].text == "banner motd ^CHi^C"
