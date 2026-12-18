import json
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import netscan  # noqa: E402


# ---------------------------------------------------------------- target ---
@pytest.mark.parametrize("target", ["192.168.1.0/24", "10.1.2.3", "172.16.5.0/24", "127.0.0.1"])
def test_private_targets_allowed(target):
    netscan.check_target(target)


@pytest.mark.parametrize("target", ["8.8.8.8", "0.0.0.0/0", "1.1.1.0/24", "172.32.0.0/16", "192.168.0.0/15", "::1", "nonsense"])
def test_public_or_invalid_targets_refused(target):
    with pytest.raises(SystemExit):
        netscan.check_target(target)


def test_parse_ports():
    assert netscan.parse_ports("22, 8000,9000") == [22, 8000, 9000]
    assert netscan.parse_ports(None) == []
    for bad in ("abc", "0", "70000"):
        with pytest.raises(SystemExit):
            netscan.parse_ports(bad)


def test_parse_exclude():
    assert netscan.parse_exclude("192.168.1.1, 192.168.1.0/30") == "192.168.1.1,192.168.1.0/30"
    with pytest.raises(SystemExit):
        netscan.parse_exclude("192.168.1.1; rm -rf /")


# --------------------------------------------------------------- scoring ---
def test_host_risk_uses_worst_finding_even_if_unsorted():
    host = {"findings": [{"severity": "LOW"}, {"severity": "HIGH"}, {"severity": "INFO"}]}
    assert netscan.host_risk(host) == "HIGH"
    assert netscan.host_risk({"findings": []}) == "CLEAN"


def test_demo_results_and_summary():
    results, _ = netscan.demo_results()
    assert results[0]["score"] >= results[-1]["score"] or netscan.host_risk(results[-1]) == "CLEAN"
    counts = netscan.count_severities(results)
    assert counts["HIGH"] == 4
    issues = netscan.top_issues(results)
    assert issues[0][0][1] == "SMB" and issues[0][1] == 2  # SMB on 2 hosts is the top issue


def test_no_ansi_when_colour_disabled():
    t = netscan.Theme(False)
    assert t.purple("x") == "x" and t.severity("x", "HIGH") == "x" and t.dim("x") == "x"


def test_ansi_when_colour_enabled():
    t = netscan.Theme(True)
    assert "\033[" in t.purple("x") and "\033[" in t.severity("x", "HIGH")


# ---------------------------------------------------------------- reports ---
def test_reports_written(tmp_path):
    results, stats = netscan.demo_results()
    netscan.write_json(str(tmp_path / "r.json"), "t", results, stats)
    netscan.write_markdown(str(tmp_path / "r.md"), "t", results, stats)
    netscan.write_html(str(tmp_path / "r.html"), "t", results, stats)
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["tool"] == "netscan" and len(data["hosts"]) == len(results)
    assert "| 445 | SMB | HIGH |" in (tmp_path / "r.md").read_text()
    assert "<!doctype html>" in (tmp_path / "r.html").read_text()


def test_html_is_escaped(tmp_path):
    host = {"ip": "10.0.0.1", "hostname": "<script>alert(1)</script>", "mac": "-", "vendor": "-", "score": 0,
            "findings": [{"port": 80, "service": "HTTP", "severity": "LOW", "version": "<b>x</b>", "reason": "r"}]}
    netscan.write_html(str(tmp_path / "x.html"), "t", [host], {})
    text = (tmp_path / "x.html").read_text()
    assert "<script>alert" not in text and "&lt;script&gt;" in text


# ------------------------------------------------------------------- cli ---
def test_demo_cli_and_fail_on(capsys):
    assert netscan.main(["--demo", "--no-banner", "--no-color"]) == 0
    assert "NETSCAN REPORT" in capsys.readouterr().out
    assert netscan.main(["--demo", "--no-banner", "--no-color", "--fail-on", "HIGH"]) == 2


def test_list_ports(capsys):
    assert netscan.main(["--list-ports", "--no-banner", "--no-color"]) == 0
    assert "Telnet" in capsys.readouterr().out


# ------------------------------------------------ scan() with a fake nmap ---
class FakeHost(dict):
    def __init__(self, ports, mac=None):
        super().__init__(addresses={"mac": mac} if mac else {}, vendor={mac: "Acme"} if mac else {},
                         tcp={p: {"state": "open", "name": "svc", "product": "prod", "version": "1"} for p in ports})

    def state(self): return "up"
    def hostname(self): return "host.lan"
    def all_protocols(self): return ["tcp"]


def make_fake_nmap(calls):
    class PortScanner:
        def __init__(self): self._hosts = {}
        def scan(self, hosts, arguments):
            calls.append(arguments)
            if "-sn" in arguments:
                self._hosts = {"192.168.1.5": FakeHost([], "AA:BB:CC:00:11:22"), "192.168.1.9": FakeHost([])}
            else:
                self._hosts = {"192.168.1.5": FakeHost([23, 80, 9999]), "192.168.1.9": FakeHost([])}
        def all_hosts(self): return list(self._hosts)
        def __getitem__(self, h): return self._hosts[h]
    class PortScannerError(Exception): pass
    return types.SimpleNamespace(PortScanner=PortScanner, PortScannerError=PortScannerError)


def test_scan_two_phases(monkeypatch):
    calls = []
    monkeypatch.setitem(sys.modules, "nmap", make_fake_nmap(calls))
    results, stats = netscan.scan("192.168.1.0/24", [9999], exclude="192.168.1.1")
    assert "-sn" in calls[0] and "--exclude 192.168.1.1" in calls[0]
    assert "-sV" in calls[1] and "-Pn" in calls[1] and "9999" in calls[1]
    first = results[0]
    assert first["ip"] == "192.168.1.5" and first["vendor"] == "Acme" and first["score"] == 12
    assert [f["severity"] for f in first["findings"]] == ["HIGH", "LOW", "INFO"]
    assert results[1]["findings"] == []
    assert "elapsed" in stats
