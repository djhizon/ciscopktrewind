"""Every real capture in corpus/ must survive parse -> render without losing a line."""

import json
from pathlib import Path

import pytest

from ciscopktrewind.model import VlanEntry
from ciscopktrewind.normalize import canonical, state_digest
from ciscopktrewind.parse import parse, render

CORPUS = Path(__file__).resolve().parents[2] / "corpus"
CAPTURES = sorted(CORPUS.rglob("*.running-config.txt"))
NOISE_PREFIXES = ("Building configuration", "Current configuration", "Using ")


def config_lines(text: str) -> list[str]:
    """The capture's lines minus what parse is documented to drop. Captured here
    without a banner-aware state machine, so only used on banner-free regions."""
    out = []
    for ln in text.replace("\r", "").split("\n"):
        s = ln.strip()
        if not s or s.startswith("!") or s == "end" or s.startswith(NOISE_PREFIXES):
            continue
        out.append(ln.rstrip())
    return out


def test_corpus_is_not_empty():
    assert len(CAPTURES) >= 2


@pytest.mark.parametrize("path", CAPTURES, ids=lambda p: p.name)
def test_every_config_line_survives(path):
    text = path.read_text()
    assert canonical(text).splitlines() == config_lines(text)


@pytest.mark.parametrize("path", CAPTURES, ids=lambda p: p.name)
def test_round_trip_and_idempotence(path):
    text = path.read_text()
    tree = parse(text)
    assert parse(render(tree)) == tree
    assert canonical(canonical(text)) == canonical(text)


def test_r1_banner_is_one_node():
    tree = parse((CORPUS / "pt-9.0.0/r1-2911.running-config.txt").read_text())
    banners = [n.text for n in tree.nodes if n.text.startswith("banner ")]
    assert banners == ["banner motd ^CAuthorized access only, lab R1\nSecond line^C"]


def test_r1_comma_description_stays_one_line():
    tree = parse((CORPUS / "pt-9.0.0/r1-2911.running-config.txt").read_text())
    gi02 = next(n for n in tree.nodes if n.text == "interface GigabitEthernet0/2")
    assert "description uplink, to core" in [c.text for c in gi02.children]


def test_pt_2960_keeps_vlans_out_of_running_config():
    """Documents the measured PT behaviour that forces VLANs into the snapshot."""
    sw = CORPUS / "pt-9.0.0/sw1-2960-24tt"
    text = Path(f"{sw}.running-config.txt").read_text()
    assert not any(n.text.startswith("vlan ") for n in parse(text).nodes)
    vlans = [VlanEntry(v["number"], v["name"]) for v in json.loads(Path(f"{sw}.meta.json").read_text())["vlans"]]
    assert {(v.number, v.name) for v in vlans} >= {(10, "STAFF"), (20, "GUEST")}
    without_20 = [v for v in vlans if v.number != 20]
    assert state_digest(text, vlans) != state_digest(text, without_20)
