"""A different build in a folder setup can't write to must not be reported as 'added by hand'."""

import errno

import pytest

from ciscopktrewind import pt_setup

from test_k_setup import GOOD, go, pt


@pytest.fixture(autouse=True)
def _pin_extension(monkeypatch):
    monkeypatch.setitem(pt_setup.EXTENSION, "sha256", pt_setup.sha256(GOOD))


def _blocked(target, data):
    raise OSError(errno.EACCES, "Permission denied")


def _unwritable_other(tmp_path, monkeypatch):
    other = b"newer build for another tool"
    p = pt(tmp_path, "9.0", ext=other)
    real = type(p.extensions_dir / "x").write_bytes

    def no_bak(self, data):
        if self.name.endswith(".bak"):
            raise OSError(errno.EACCES, "Permission denied")
        return real(self, data)
    monkeypatch.setattr(type(p.extensions_dir), "write_bytes", no_bak)
    return p


def test_unwritable_different_build_is_not_called_added_by_hand(tmp_path, monkeypatch):
    p = _unwritable_other(tmp_path, monkeypatch)
    code, text, _ = go([p], answers=[True, True], repair=False, connect=lambda: ["R1"],
                       downloads=tmp_path / "dl", write=_blocked)
    assert "added by hand" not in text and "Nothing was changed" not in text
    assert "can't be changed" in text and "untested build" in text
    assert "setup --repair" in text and "Configure PT Script Modules" in text


def test_repair_exits_nonzero_when_the_different_build_cannot_be_replaced(tmp_path, monkeypatch):
    p = _unwritable_other(tmp_path, monkeypatch)
    code, text, _ = go([p], assume_yes=True, repair=True, connect=lambda: ["R1"],
                       downloads=tmp_path / "dl", write=_blocked)
    assert code != 0 and "added by hand" not in text and "NOT replaced" in text


def test_repair_with_one_replaced_and_one_untested_install_exits_nonzero(tmp_path, monkeypatch):
    p1 = pt(tmp_path, "8.2")
    p2 = _unwritable_other(tmp_path, monkeypatch)
    real = pt_setup.Path.write_bytes

    def write(target, data):
        if "PT 9.0" in str(target):
            raise OSError(errno.EACCES, "Permission denied")
        target.parent.mkdir(parents=True, exist_ok=True)     # reach the real "installed" path
        real(target, data)
    code, text, _ = go([p1, p2], assume_yes=True, repair=True, connect=lambda: ["R1"],
                       downloads=tmp_path / "dl", write=write)
    assert "Installed into Packet Tracer 8.2" in text       # one copy really was repaired...
    assert code != 0                                        # ...but an untested build stays loaded
    assert "answers, but it is running that untested build" not in text
