"""PTLab.read_lab: options reach the JS safely, booting devices are 'restarting', consoles parsed."""

import json

from ciscopktrewind.transports.pt import PTLab

REPLY = {
    "devices": [
        {"name": "R1", "model": "2911", "serial": "S1", "hostname": "R1", "booting": False, "up": 5000,
         "con": "R1#show clock\n*10:00\nR1#", "prompt": "R1#", "run": "hostname R1\n!\nend\n",
         "startup": "hostname R1\n"},
        {"name": "SW1", "model": "2960", "serial": "S2", "hostname": "SW1", "booting": True, "up": 12,
         "con": "Boot...\n", "prompt": ""},
        {"name": "SW2", "model": "2960", "serial": "S3", "hostname": "SW2", "run": "", "vlans": None},
    ],
    "others": [["PC1", "PC-PT", "P1"]], "links": [],
}


class Sender:
    def __init__(self):
        self.js = []

    def __call__(self, js, timeout):
        self.js.append(js)
        return json.dumps(REPLY)


def test_console_and_restarting():
    s = Sender()
    st = PTLab(s).read_lab(console=True, startup=("R1",))
    assert [n for n, _ in st.devices] == ["R1"]
    assert st.restarting == ("SW1", "SW2")
    con = dict(st.consoles)
    assert con["R1"].prompt == "R1#" and con["R1"].uptime_ms == 5000 and con["R1"].startup == "hostname R1\n"
    assert con["SW1"].output == "Boot...\n" and con["SW2"].output == "" and con["SW2"].uptime_ms is None
    assert 'var OPT = {"console": true, "startup": ["R1"]};' in s.js[0]


def test_default_read_asks_for_nothing_extra():
    s = Sender()
    PTLab(s).read_lab()
    assert 'var OPT = {"console": false, "startup": []};' in s.js[0]


def test_device_names_are_escaped():
    s = Sender()
    PTLab(s).read_lab(startup=("R1'];evil();//",))
    assert '["R1\'];evil();//"]' in s.js[0]


def test_startup_for_every_device():
    s = Sender()
    PTLab(s).read_lab(startup=True)
    assert 'var OPT = {"console": false, "startup": true};' in s.js[0]
