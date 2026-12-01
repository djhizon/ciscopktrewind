"""Transport fixes: PTTransport.apply and open_file are guarded calls (expiry, op-id ledger,
config / active-file check inside PT) and are never re-sent after a missing reply."""

import json
import re
import time

import pytest

from ciscopktrewind.transports import TransportError
from ciscopktrewind.transports.pt import PTLab, PTTransport, config_fnv

RUN = "hostname R1\n!\nend\n"
STATE = {"found": True, "run": RUN, "vlans": None, "model": "2911", "serial": "FTX1", "hostname": "R1"}


class Bridge:
    def __init__(self, *replies):
        self.replies, self.sent = list(replies), []

    def __call__(self, js, timeout):
        self.sent.append(js)
        r = self.replies.pop(0)
        return r if r is None or isinstance(r, str) else json.dumps(r)


def _expiry(js):
    return int(re.search(r"__exp=(\d+)", js).group(1))


def test_apply_is_a_guarded_call_with_expiry_and_ledger():
    b = Bridge({"found": True, "results": [[0, ""]]})
    PTTransport("R1", b, timeout=30).apply([("global", "hostname X")])
    js = b.sent[0]
    assert "__crwOpLedger" in js and "'expired'" in js
    now = time.time() * 1000
    assert now < _expiry(js) <= now + 31_000


def test_apply_after_read_state_carries_the_config_guard_and_refusal_is_an_error():
    b = Bridge(STATE, {"found": True, "refused": "stale"})
    t = PTTransport("R1", b)
    t.read_state()
    with pytest.raises(TransportError, match="changed since"):
        t.apply([("global", "hostname X")])
    assert json.dumps(config_fnv(RUN)) in b.sent[1]


def test_apply_without_a_read_has_no_config_guard_and_chunks_chain_the_hash():
    b = Bridge({"found": True, "results": [[0, ""]] * 2, "cfg": "abcd1234"},
               {"found": True, "results": [[0, ""]]})
    PTTransport("R1", b, chunk=2).apply([("global", f"ip route 10.0.{i}.0 255.255.255.0 null0") for i in range(3)])
    assert "var __wantCfg" not in b.sent[0]
    assert 'var __wantCfg = "abcd1234"' in b.sent[1]


def test_expired_or_unanswered_apply_raises_and_is_not_resent():
    b = Bridge({"op_id": "x", "outcome": "expired", "detail": "late"})
    with pytest.raises(TransportError, match="too late"):
        PTTransport("R1", b).apply([("global", "a"), ("global", "b")])
    b = Bridge(None, {"found": True, "results": [[0, ""]]})
    with pytest.raises(TransportError, match="never re-sent"):
        PTTransport("R1", b, chunk=1).apply([("global", "a"), ("global", "b")])
    assert len(b.sent) == 1


def test_open_file_is_guarded_and_checks_the_active_file():
    b = Bridge("\"lab.pkt\"", {"ok": True, "ret": "0", "file": "copy.pkt"})
    assert PTLab(b).open_file("/x/copy.pkt") == "copy.pkt"
    js = b.sent[1]
    assert "__crwOpLedger" in js and 'var __wantFile = "lab.pkt"' in js
    assert _expiry(js) <= time.time() * 1000 + 121_000


def test_open_file_expired_unanswered_or_stalled_never_resends():
    with pytest.raises(TransportError, match="too late"):
        PTLab(Bridge("\"lab.pkt\"", {"outcome": "expired"})).open_file("/x")
    b = Bridge("\"lab.pkt\"", None)
    with pytest.raises(TransportError, match="never re-sent|may or may not"):
        PTLab(b).open_file("/x")
    assert len(b.sent) == 2
    b = Bridge(None)                                     # stalled: the read fails, nothing is queued
    with pytest.raises(TransportError):
        PTLab(b).open_file("/x")
    assert len(b.sent) == 1 and "fileOpen" not in b.sent[0]
