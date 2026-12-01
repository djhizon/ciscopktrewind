"""verify.py additions (package G): the shared FNV-1a definition and labels."""

from pathlib import Path

from ciscopktrewind.verify import config_guard, fact_label, fnv1a32

R1 = (Path(__file__).resolve().parents[2] / "corpus/pt-9.0.0/r1-2911.running-config.txt").read_text()


def test_fnv1a32_reference_vectors():
    # published FNV-1a 32 test vectors; package E's JS must give the same
    assert fnv1a32("") == "811c9dc5"
    assert fnv1a32("a") == "e40c292c"
    assert fnv1a32("foobar") == "bf9cf968"


def test_fnv1a32_hashes_utf8_bytes():
    assert fnv1a32("é") == fnv1a32(bytes([0xC3, 0xA9]).decode("utf-8"))
    assert fnv1a32("é") != fnv1a32("e")
    assert len(fnv1a32("x" * 10000)) == 8 and fnv1a32("A") == fnv1a32("A").lower()


def test_config_guard_is_over_the_raw_text():
    assert config_guard(R1) == fnv1a32(R1)
    # no normalisation: PT's JS hashes exactly what it reads
    assert config_guard(R1 + "end\n") != config_guard(R1)
    assert config_guard(R1.replace("hostname R1", "hostname R2")) != config_guard(R1)


def test_fact_labels_are_plain_and_unescaped():
    assert fact_label("port.FastEthernet0.ip") == "FastEthernet0 IP address"
    assert fact_label("svc.dns.a.www%2Eexample%2Ecom") == "DNS record www.example.com"
    assert fact_label("svc.ftp.user.bob.password") == "FTP user bob password"
    assert fact_label("no.such.key") == "no.such.key"


def test_vlan_text_is_canonical():
    from ciscopktrewind.model import VlanEntry
    from ciscopktrewind.verify import vlan_text
    table = (VlanEntry(20, "GUEST"), VlanEntry(1, "default"), VlanEntry(10, "STAFF"))
    assert vlan_text(table) == "1 default\n10 STAFF\n20 GUEST\n"
    assert vlan_text(()) == ""
