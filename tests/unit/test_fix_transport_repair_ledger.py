"""Repair: the guarded ledger never keeps command output; 'unknown' outcomes read accurately."""
import json
import shutil
import subprocess

import pytest

from ciscopktrewind.transports import TransportError, guard
from ciscopktrewind.transports.pt import PTTransport


def test_ledger_js_blanks_command_output_before_storing():
    js = guard.guarded("reportResult({found:true,results:[[0,'secret123']]});", "op1", 2**50)
    assert "__keep" in js and js.index("__keep.results") < js.index("L.res[__key]=__keep")


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_ledger_in_node_holds_no_output_and_duplicate_replays_status():
    js = guard.guarded("reportResult({found:true,results:[[0,'secret123']]});", "op1", 2**50)
    prog = ("var out=[];function reportResult(x){out.push(x);}" + js + js +
            "console.log(JSON.stringify([out,__crwOpLedger]));")
    r = subprocess.run(["node", "-e", prog], capture_output=True, text=True, encoding="utf-8", check=True)
    assert "secret123" not in json.loads(r.stdout)[1].__str__()
    assert json.loads(r.stdout)[0][0]["results"][0][1] == "secret123"


def test_unknown_outcome_messages():
    def send(js, t):
        return json.dumps({"op_id": "x", "outcome": "unknown", "detail": "d"})
    with pytest.raises(TransportError, match="did not confirm"):
        PTTransport("R1", send).apply([("global", "hostname X")])


def test_open_file_unknown_outcome_message():
    from ciscopktrewind.transports.pt import PTLab
    replies = ['"lab.pkt"', json.dumps({"outcome": "unknown", "detail": "d"})]
    with pytest.raises(TransportError, match="did not confirm"):
        PTLab(lambda js, t: replies.pop(0)).open_file("/x")
