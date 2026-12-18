#!/usr/bin/env python3
"""
NetScan - local network risk scanner.

Finds live devices on your own network, checks a list of commonly abused
ports (Telnet, FTP, SMB, RDP, databases, ...) and prints a purple, colour-coded
risk report. Reports can be saved as JSON, Markdown or a standalone HTML page.

Only scan networks you own or have written permission to test.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from datetime import datetime

__version__ = "2.0.0"
REPO = "github.com/aashishxchaudhary/netscan"

# port: (service, severity, why it is risky)
RISKY_PORTS = {
    # --- HIGH: plaintext protocols and classic worm / ransomware targets
    21: ("FTP", "HIGH", "Sends passwords in plaintext. Use SFTP instead."),
    23: ("Telnet", "HIGH", "Plaintext remote login. Use SSH instead."),
    445: ("SMB", "HIGH", "Common worm/ransomware target (e.g. EternalBlue). Patch or disable if unused."),
    2049: ("NFS", "HIGH", "Network file shares are often exported to everyone. Restrict by IP."),
    6379: ("Redis", "HIGH", "Usually has no password by default and allows remote code execution."),
    27017: ("MongoDB", "HIGH", "Old versions have no authentication by default."),
    11211: ("Memcached", "HIGH", "No authentication, abused for data leaks and DDoS."),
    9200: ("Elasticsearch", "HIGH", "Often open without authentication and leaks whole indexes."),
    # --- MEDIUM: remote access, legacy services, databases
    139: ("NetBIOS", "MEDIUM", "Legacy file sharing, leaks host information."),
    135: ("MS-RPC", "MEDIUM", "Often abused for lateral movement on Windows."),
    111: ("rpcbind", "MEDIUM", "Exposes RPC services (NFS, NIS) and leaks host information."),
    3389: ("RDP", "MEDIUM", "Brute-force target. Use a VPN, strong passwords and NLA."),
    5900: ("VNC", "MEDIUM", "Often weak or no authentication."),
    5985: ("WinRM", "MEDIUM", "Remote management. Restrict to admin hosts."),
    1433: ("MSSQL", "MEDIUM", "A database should not be exposed on the LAN."),
    3306: ("MySQL", "MEDIUM", "A database should not be exposed on the LAN."),
    5432: ("PostgreSQL", "MEDIUM", "A database should not be exposed on the LAN."),
    1883: ("MQTT", "MEDIUM", "IoT broker, frequently runs without authentication or TLS."),
    554: ("RTSP", "MEDIUM", "IP camera stream, often with default credentials."),
    # --- LOW: worth a look
    25: ("SMTP", "LOW", "Mail server. Make sure it is not an open relay."),
    80: ("HTTP", "LOW", "Unencrypted web interface. Check for default credentials."),
    8080: ("HTTP-alt", "LOW", "Often an admin panel or a dev server."),
}
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
SEVERITY_SCORE = {"HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}

# Only these IPv4 ranges can be scanned. (ipaddress.is_private is not used on
# purpose: it also covers reserved ranges and differs between Python versions.)
ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
)]
MAX_HOSTS = 1024  # /22 - bigger ranges need --force

# ---------------------------------------------------------------- banner ---
ART = r"""
███╗   ██╗███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
██╔██╗ ██║█████╗     ██║   ███████╗██║     ███████║██╔██╗ ██║
██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
██║ ╚████║███████╗   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
"""

INFO_LINES = [
    "",
    "              [ NetScan ]  LOCAL NETWORK RISK SCANNER",
    "",
    "   [+] Live device discovery  | IP, hostname, MAC vendor",
    "   [+] Risky port detection   | FTP, Telnet, SMB, RDP, VNC, databases",
    "   [+] Service & version fingerprinting (Nmap -sV)",
    "   [+] Severity rating        | HIGH, MEDIUM, LOW + risk score",
    "   [+] Safe by design         | private ranges only + ownership prompt",
    "   [+] Reports                | console, JSON, Markdown, HTML",
    "",
    f"       [ VERSION ] {__version__}     [ ENGINE ] NMAP     [ MODE ] LOCAL SCAN",
    "",
    "       SCAN  >  DETECT  >  FLAG  >  REPORT",
    "",
    f"       {REPO}",
    "",
]


def banner_text() -> str:
    """Plain-text banner (used for README and non-colour output)."""
    return ART.strip("\n") + "\n" + "\n".join(INFO_LINES)


class Theme:
    """Tiny ANSI colour helper. Everything is purple: violet -> lavender."""

    START = (126, 34, 206)    # deep violet
    END = (233, 213, 255)     # light lavender
    SHADES_256 = [93, 99, 135, 141, 177, 183]
    # level: (truecolor RGB, 256-colour code, bold)
    SEVERITY = {
        "HIGH": ((255, 85, 225), 207, True),      # hot magenta
        "MEDIUM": ((190, 120, 255), 141, False),  # bright violet
        "LOW": ((215, 190, 255), 183, False),     # lavender
        "INFO": ((150, 130, 190), 103, False),    # muted purple-grey
        "CLEAN": ((140, 255, 190), 121, False),   # mint, so "all good" stands out
    }

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.truecolor = (
            os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")
            or os.name == "nt"
            or "WT_SESSION" in os.environ
        )

    def paint(self, text: str, sgr: str) -> str:
        return f"\033[{sgr}m{text}\033[0m" if self.enabled else text

    def _fg(self, rgb: tuple, code256: int) -> str:
        return f"38;2;{rgb[0]};{rgb[1]};{rgb[2]}" if self.truecolor else f"38;5;{code256}"

    def purple(self, text: str, t: float = 0.5, bold: bool = False) -> str:
        """Purple shade: t=0 deep violet ... t=1 light lavender."""
        if not self.enabled:
            return text
        t = max(0.0, min(1.0, t))
        if self.truecolor:
            r, g, b = (int(a + (z - a) * t) for a, z in zip(self.START, self.END))
            sgr = f"38;2;{r};{g};{b}"
        else:
            sgr = f"38;5;{self.SHADES_256[min(int(t * 6), 5)]}"
        return self.paint(text, ("1;" if bold else "") + sgr)

    def severity(self, text: str, level: str) -> str:
        rgb, code, bold = self.SEVERITY.get(level, self.SEVERITY["INFO"])
        return self.paint(text, ("1;" if bold else "") + self._fg(rgb, code))

    def dim(self, text: str) -> str:
        return self.paint(text, "38;5;103" if not self.truecolor else "38;2;140;125;175")


class Spinner:
    """Purple spinner shown while nmap works (only on a real terminal)."""

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, theme: Theme, message: str):
        self.theme, self.message = theme, message
        self.live = theme.enabled and sys.stdout.isatty()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _run(self) -> None:
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            sys.stdout.write(f"\r{self.theme.purple(frame, (i % 10) / 9, bold=True)} "
                             f"{self.theme.purple(self.message, 0.65)}")
            sys.stdout.flush()
            i += 1
            time.sleep(0.08)

    def __enter__(self) -> "Spinner":
        if self.live:
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        else:
            print(f"[*] {self.message}")
        return self

    def __exit__(self, *exc) -> None:
        if self._thread:
            self._stop.set()
            self._thread.join()
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()


def print_banner(t: Theme) -> None:
    art = ART.strip("\n").split("\n")
    for i, line in enumerate(art):
        print(t.purple(line, i / (len(art) - 1)))
    for i, line in enumerate(INFO_LINES):
        print(t.purple(line, 0.55 + 0.45 * i / len(INFO_LINES)))


# --------------------------------------------------------------- helpers ---
def get_local_subnet() -> str:
    """Guess our own /24 subnet (no packet is actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except OSError:
        # No default route (offline LAN). Fall back to the hostname's address.
        ip = socket.gethostbyname(socket.gethostname())
    finally:
        s.close()
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def check_target(target: str) -> ipaddress.IPv4Network:
    """Return the parsed network, or exit if it is invalid / not a private range."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        sys.exit(f"[!] '{target}' is not a valid IP address or CIDR range.")
    if net.version != 4:
        sys.exit("[!] Only IPv4 targets are supported.")
    if not any(net.subnet_of(allowed) for allowed in ALLOWED_NETS):
        sys.exit("[!] Refusing to scan a public IP range. NetScan is for your own local network only.")
    return net


def parse_ports(text: str | None) -> list[int]:
    if not text:
        return []
    try:
        ports = [int(p) for p in text.split(",") if p.strip()]
    except ValueError:
        sys.exit("[!] --ports must be comma-separated numbers, e.g. 22,8000,9000")
    if any(p < 1 or p > 65535 for p in ports):
        sys.exit("[!] Ports must be between 1 and 65535.")
    return ports


def parse_exclude(text: str | None) -> str:
    """Validate --exclude (IPs / CIDRs only) so nothing odd reaches nmap."""
    if not text:
        return ""
    items = [x.strip() for x in text.split(",") if x.strip()]
    for item in items:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            sys.exit(f"[!] --exclude: '{item}' is not a valid IP address or CIDR range.")
    return ",".join(items)


def host_risk(host: dict) -> str:
    if not host["findings"]:
        return "CLEAN"
    return min((f["severity"] for f in host["findings"]), key=SEVERITY_ORDER.__getitem__)


def host_score(findings: list[dict]) -> int:
    return sum(SEVERITY_SCORE[f["severity"]] for f in findings)


def top_issues(results: list[dict], limit: int = 5) -> list[tuple[tuple, int]]:
    """Most important problems across the network: ((port, service, severity, reason), host_count)."""
    seen: dict[tuple, int] = {}
    for host in results:
        for f in host["findings"]:
            if f["severity"] == "INFO":
                continue
            key = (f["port"], f["service"], f["severity"], f["reason"])
            seen[key] = seen.get(key, 0) + 1
    ordered = sorted(seen.items(), key=lambda kv: (SEVERITY_ORDER[kv[0][2]], -kv[1], kv[0][0]))
    return ordered[:limit]


def count_severities(results: list[dict]) -> dict[str, int]:
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for host in results:
        for f in host["findings"]:
            counts[f["severity"]] += 1
    return counts


# ------------------------------------------------------------------ scan ---
def build_findings(info) -> list[dict]:
    """Turn one python-nmap host entry into a sorted list of findings."""
    findings = []
    for proto in info.all_protocols():
        for port, pinfo in info[proto].items():
            if pinfo["state"] != "open":
                continue
            name, severity, reason = RISKY_PORTS.get(
                port, (pinfo.get("name") or "unknown", "INFO", "Custom port you asked to check.")
            )
            version = f"{pinfo.get('product', '')} {pinfo.get('version', '')}".strip()
            findings.append({
                "port": port,
                "service": name,
                "severity": severity,
                "version": version or "unknown",
                "reason": reason,
            })
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["port"]))
    return findings


def sort_results(results: list[dict]) -> None:
    results.sort(key=lambda h: (SEVERITY_ORDER.get(host_risk(h), 4), ipaddress.ip_address(h["ip"])))


def scan(target: str, extra_ports: list[int], *, exclude: str = "", timing: int = 4,
         host_timeout: int = 90, version_detect: bool = True, ping: bool = True,
         theme: Theme | None = None) -> tuple[list[dict], dict]:
    """Phase 1: find live hosts. Phase 2: check the risky ports on those hosts."""
    import nmap  # imported here so --demo / --help / tests work without nmap installed

    theme = theme or Theme(False)
    ports = ",".join(map(str, sorted(set(RISKY_PORTS) | set(extra_ports))))
    excl = f" --exclude {exclude}" if exclude else ""
    started = time.monotonic()
    nm = nmap.PortScanner()

    macs: dict[str, tuple[str, str]] = {}
    if ping:
        with Spinner(theme, f"Phase 1/2  discovering live devices on {target}"):
            nm.scan(hosts=target, arguments=f"-sn -T{timing}{excl}")
            live = [h for h in nm.all_hosts() if nm[h].state() == "up"]
            for h in live:
                mac = nm[h].get("addresses", {}).get("mac", "")
                macs[h] = (mac, (nm[h].get("vendor") or {}).get(mac, ""))
        print(theme.purple(f"[+] {len(live)} live device(s) found", 0.7))
        if not live:
            return [], {"elapsed": round(time.monotonic() - started, 1)}
        hosts_arg = " ".join(live)
    else:
        hosts_arg = target  # --no-ping: treat every address as up (slow)

    args = f"-Pn -T{timing} --host-timeout {host_timeout}s -p {ports}{excl}"
    if version_detect:
        args += " -sV --version-intensity 2"
    with Spinner(theme, f"Phase 2/2  checking {len(ports.split(','))} risky ports"):
        nm.scan(hosts=hosts_arg, arguments=args)

        results = []
        for host in nm.all_hosts():
            mac, vendor = macs.get(host, ("", ""))
            if not mac:
                mac = nm[host].get("addresses", {}).get("mac", "")
                vendor = (nm[host].get("vendor") or {}).get(mac, "")
            findings = build_findings(nm[host])
            results.append({
                "ip": host,
                "hostname": nm[host].hostname() or "-",
                "mac": mac or "-",
                "vendor": vendor or "-",
                "score": host_score(findings),
                "findings": findings,
            })

    sort_results(results)
    return results, {"elapsed": round(time.monotonic() - started, 1)}


def demo_results() -> tuple[list[dict], dict]:
    """Fake data so you can see the report without nmap or a network."""
    def f(port, version="unknown"):
        service, severity, reason = RISKY_PORTS[port]
        return {"port": port, "service": service, "severity": severity, "version": version, "reason": reason}

    hosts = [
        ("192.168.1.1", "router.lan", "A4:2B:B0:11:22:33", "TP-Link", [f(80, "lighttpd 1.4"), f(23, "BusyBox telnetd")]),
        ("192.168.1.12", "office-pc", "3C:52:82:44:55:66", "HP", [f(445, "Microsoft Windows SMB"), f(3389, "Microsoft RDP"), f(135)]),
        ("192.168.1.20", "nas", "00:11:32:77:88:99", "Synology", [f(21, "vsftpd 3.0.3"), f(80, "nginx 1.18"), f(445, "Samba 4.13")]),
        ("192.168.1.35", "pi-hole", "DC:A6:32:AA:BB:CC", "Raspberry Pi", [f(80, "lighttpd 1.4")]),
        ("192.168.1.42", "-", "F0:18:98:DD:EE:FF", "Apple", []),
    ]
    for *_, fs in hosts:
        fs.sort(key=lambda x: (SEVERITY_ORDER[x["severity"]], x["port"]))
    results = [{"ip": ip, "hostname": name, "mac": mac, "vendor": vendor,
                "score": host_score(fs), "findings": fs} for ip, name, mac, vendor, fs in hosts]
    sort_results(results)
    return results, {"elapsed": 12.4}


# ---------------------------------------------------------------- output ---
def print_ports_table(t: Theme) -> None:
    print(t.purple(f"  {'PORT':<7}{'SERVICE':<15}{'SEVERITY':<10}WHY", 0.5, bold=True))
    rows = sorted(RISKY_PORTS.items(), key=lambda kv: (SEVERITY_ORDER[kv[1][1]], kv[0]))
    for port, (service, severity, reason) in rows:
        print(f"  {port:<7}{service:<15}{t.severity(f'{severity:<10}', severity)}{t.dim(reason)}")


def print_report(results: list[dict], stats: dict, t: Theme, target: str = "") -> None:
    width = 68
    print("\n" + t.purple("━" * width, 0.15))
    print(t.purple(f"  NETSCAN REPORT   {datetime.now():%Y-%m-%d %H:%M}   {target}", 0.5, bold=True))
    print(t.purple("━" * width, 0.15))

    for host in results:
        risk = host_risk(host)
        label = t.severity(f"[ {risk} ]", risk)
        who = host["hostname"] if host["hostname"] != "-" else ""
        hw = "" if host["mac"] == "-" else f"{host['mac']} {host['vendor'] if host['vendor'] != '-' else ''}".strip()
        meta = "  ".join(x for x in (who, hw) if x)
        print(f"\n{t.purple('▸', 0.4, bold=True)} {t.purple(host['ip'], 0.8, bold=True)}"
              f"{'  ' + t.dim(meta) if meta else ''}  {label}"
              f"{'  ' + t.dim('score ' + str(host['score'])) if host['findings'] else ''}")
        if not host["findings"]:
            print(t.dim("    no risky ports open"))
            continue
        for f in host["findings"]:
            sev = t.severity(f"{f['severity']:<6}", f["severity"])
            print(f"    {sev} {t.purple(str(f['port']), 0.7)}/{f['service']}  {t.dim('(' + f['version'] + ')')}")
            print(f"           {t.dim('↳ ' + f['reason'])}")

    counts = count_severities(results)
    with_findings = sum(1 for h in results if h["findings"])
    print("\n" + t.purple("─" * width, 0.15))
    print(t.purple("  SUMMARY", 0.5, bold=True))
    print(f"  Hosts up: {len(results)}   Hosts with findings: {with_findings}   "
          f"Scan time: {stats.get('elapsed', '?')}s")
    biggest = max(counts.values()) or 1
    for level in ("HIGH", "MEDIUM", "LOW", "INFO"):
        bar = "█" * max(1 if counts[level] else 0, round(20 * counts[level] / biggest))
        print("  " + t.severity(f"{level:<7}{counts[level]:>3}  {bar}", level))

    issues = top_issues(results)
    if issues:
        print("\n" + t.purple("  FIX THESE FIRST", 0.5, bold=True))
        for (port, service, severity, reason), n in issues:
            where = f"{n} host{'s' if n != 1 else ''}"
            print(f"  {t.severity('●', severity)} {port}/{service} on {where}  {t.dim('- ' + reason)}")
    if counts["HIGH"]:
        print("\n" + t.severity("  Fix the HIGH items first: they are the most commonly exploited.", "HIGH"))
    elif not any(counts.values()):
        print("\n" + t.severity("  No risky ports found. Nice.", "CLEAN"))
    print(t.purple("─" * width, 0.15))


def write_markdown(path: str, target: str, results: list[dict], stats: dict | None = None) -> None:
    counts = count_severities(results)
    out = ["# NetScan report\n",
           f"- **Target:** `{target}`",
           f"- **Time:** {datetime.now():%Y-%m-%d %H:%M}",
           f"- **Hosts up:** {len(results)}",
           f"- **Findings:** {counts['HIGH']} high, {counts['MEDIUM']} medium, "
           f"{counts['LOW']} low, {counts['INFO']} info\n"]
    for host in results:
        extra = "" if host["mac"] == "-" else f" - {host['mac']} {host['vendor'] if host['vendor'] != '-' else ''}".rstrip()
        out.append(f"## {host['ip']} ({host['hostname']}): {host_risk(host)}{extra}\n")
        if not host["findings"]:
            out.append("No risky ports open.\n")
            continue
        out.append("| Port | Service | Severity | Version | Why it matters |")
        out.append("|------|---------|----------|---------|----------------|")
        for f in host["findings"]:
            cells = [str(f["port"]), f["service"], f["severity"], f["version"], f["reason"]]
            out.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
        out.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))


HTML_CSS = """
:root{--bg:#120a1f;--card:#1c1230;--line:#34214f;--text:#e9ddff;--dim:#9a86bd;
--high:#ff55e1;--medium:#be78ff;--low:#d7beff;--info:#9682be;--clean:#8cffbe}
*{box-sizing:border-box}body{margin:0;padding:32px 16px;background:radial-gradient(1200px 600px at 50% -10%,#2a1450,var(--bg));
color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:920px;margin:auto}h1{margin:0;font-size:28px;letter-spacing:.5px;
background:linear-gradient(90deg,#7e22ce,#e9d5ff);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--dim);margin:4px 0 24px}.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}
.stat{flex:1;min-width:120px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.stat b{display:block;font-size:26px}.stat span{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:1px}
.host{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:14px}
.host header{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.ip{font-weight:700;font-size:17px}
.meta{color:var(--dim);font-size:13px}.pill{margin-left:auto;padding:2px 10px;border-radius:999px;font-size:12px;
font-weight:700;border:1px solid currentColor}table{width:100%;border-collapse:collapse;margin-top:12px;font-size:14px}
th{color:var(--dim);text-align:left;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:1px}
td,th{padding:6px 8px;border-top:1px solid var(--line)}.HIGH{color:var(--high)}.MEDIUM{color:var(--medium)}
.LOW{color:var(--low)}.INFO{color:var(--info)}.CLEAN{color:var(--clean)}.ok{color:var(--dim);margin:10px 0 0}
footer{color:var(--dim);font-size:12px;text-align:center;margin-top:28px}
"""


def write_html(path: str, target: str, results: list[dict], stats: dict) -> None:
    esc = html.escape
    counts = count_severities(results)
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>NetScan report</title><style>", HTML_CSS, "</style></head><body><main>",
        "<h1>NetScan report</h1>",
        f"<p class='sub'>Target {esc(target)} &middot; {datetime.now():%Y-%m-%d %H:%M} &middot; "
        f"scan time {esc(str(stats.get('elapsed', '?')))}s</p>",
        "<div class='stats'>",
        f"<div class='stat'><b>{len(results)}</b><span>Hosts up</span></div>",
    ]
    for level in ("HIGH", "MEDIUM", "LOW", "INFO"):
        parts.append(f"<div class='stat'><b class='{level}'>{counts[level]}</b><span>{level}</span></div>")
    parts.append("</div>")
    for host in results:
        risk = host_risk(host)
        meta = " &middot; ".join(esc(x) for x in (host["hostname"], host["mac"], host["vendor"]) if x != "-")
        parts.append(f"<section class='host'><header><span class='ip'>{esc(host['ip'])}</span>"
                     f"<span class='meta'>{meta}</span><span class='pill {risk}'>{risk}</span></header>")
        if not host["findings"]:
            parts.append("<p class='ok'>No risky ports open.</p></section>")
            continue
        parts.append("<table><tr><th>Port</th><th>Service</th><th>Severity</th><th>Version</th><th>Why it matters</th></tr>")
        for f in host["findings"]:
            parts.append(f"<tr><td>{f['port']}</td><td>{esc(f['service'])}</td>"
                         f"<td class='{f['severity']}'>{f['severity']}</td><td>{esc(f['version'])}</td>"
                         f"<td>{esc(f['reason'])}</td></tr>")
        parts.append("</table></section>")
    parts.append(f"<footer>Generated by NetScan {__version__} &middot; {esc(REPO)}</footer></main></body></html>")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(parts))


def write_json(path: str, target: str, results: list[dict], stats: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"tool": "netscan", "version": __version__, "target": target,
                   "time": datetime.now().isoformat(timespec="seconds"),
                   "scan_seconds": stats.get("elapsed"), "hosts": results}, fh, indent=2)


# ------------------------------------------------------------------ main ---
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netscan",
        description="Scan your own local network for risky open ports.",
        epilog="Only scan networks you own or have permission to test.",
    )
    p.add_argument("-t", "--target", help="IP or CIDR to scan (default: your local /24)")
    p.add_argument("-p", "--ports", help="extra ports to check, comma separated (e.g. 22,8000)")
    p.add_argument("--exclude", metavar="LIST", help="IPs/CIDRs to skip, comma separated (e.g. 192.168.1.1,192.168.1.50)")
    p.add_argument("-o", "--output", metavar="FILE", help="save a JSON report")
    p.add_argument("--md", metavar="FILE", help="save a Markdown report")
    p.add_argument("--html", metavar="FILE", help="save a standalone HTML report")
    p.add_argument("--timing", type=int, choices=range(1, 6), default=4, metavar="1-5",
                   help="nmap speed: 1 slowest/stealthiest ... 5 fastest (default 4)")
    p.add_argument("--host-timeout", type=int, default=90, metavar="SEC", help="give up on a single host after SEC seconds (default 90)")
    p.add_argument("--no-version", action="store_true", help="skip service/version detection (faster)")
    p.add_argument("--no-ping", action="store_true", help="skip discovery and treat every address as up (slow, finds firewalled hosts)")
    p.add_argument("--fail-on", choices=("HIGH", "MEDIUM", "LOW"), help="exit with code 2 if a finding of this level or worse exists (for CI / cron)")
    p.add_argument("--force", action="store_true", help=f"allow ranges larger than {MAX_HOSTS} addresses")
    p.add_argument("--yes", action="store_true", help="skip the ownership confirmation prompt")
    p.add_argument("--demo", action="store_true", help="show a sample report (no nmap or network needed)")
    p.add_argument("--list-ports", action="store_true", help="show which ports NetScan checks, then exit")
    p.add_argument("--no-banner", action="store_true", help="do not print the banner")
    p.add_argument("--color", action="store_true", help="force colours even when piping output")
    p.add_argument("--no-color", action="store_true", help="disable colours")
    p.add_argument("-V", "--version", action="version", version=f"NetScan {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    try:  # make unicode (banner) work on Windows consoles
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = build_parser().parse_args(argv)

    enabled = (sys.stdout.isatty() or args.color) and not args.no_color and "NO_COLOR" not in os.environ
    if enabled and os.name == "nt":
        os.system("")  # turns on ANSI colours in older Windows terminals
    theme = Theme(enabled)

    if not args.no_banner:
        print_banner(theme)

    if args.list_ports:
        print()
        print_ports_table(theme)
        return 0

    if args.demo:
        results, stats = demo_results()
        target = "192.168.1.0/24 (demo data)"
        print(theme.dim("\n[demo] sample data, nothing was scanned"))
    else:
        extra_ports = parse_ports(args.ports)
        exclude = parse_exclude(args.exclude)
        try:
            target = args.target or get_local_subnet()
        except OSError:
            sys.exit("[!] Could not detect your network. Are you connected? Use -t 192.168.x.0/24")
        net = check_target(target)
        if net.num_addresses > MAX_HOSTS and not args.force:
            sys.exit(f"[!] {target} has {net.num_addresses} addresses. Use a smaller range or add --force.")

        if not args.yes:
            answer = input(f"\nScan {target}? Type 'yes' only if you own this network: ")
            if answer.strip().lower() != "yes":
                sys.exit("Aborted.")

        if enabled and os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
            print(theme.dim("\n[i] tip: run with sudo to also see MAC addresses and get more accurate discovery"))
        print("\n" + theme.purple(f"[*] Scanning {target} ... this can take a minute.", 0.6))
        try:
            import nmap
            results, stats = scan(target, extra_ports, exclude=exclude, timing=args.timing,
                                  host_timeout=args.host_timeout, version_detect=not args.no_version,
                                  ping=not args.no_ping, theme=theme)
        except ImportError:
            sys.exit("[!] python-nmap is missing. Install it with: pip install python-nmap")
        except nmap.PortScannerError as e:
            sys.exit(f"[!] nmap error: {e}\n    Is nmap installed and in your PATH? (https://nmap.org/download)")
        except KeyboardInterrupt:
            sys.exit("\n[!] Scan cancelled.")

    print_report(results, stats, theme, target)

    if args.output:
        write_json(args.output, target, results, stats)
        print(theme.purple(f"[+] JSON report saved to {args.output}", 0.7))
    if args.md:
        write_markdown(args.md, target, results, stats)
        print(theme.purple(f"[+] Markdown report saved to {args.md}", 0.7))
    if args.html:
        write_html(args.html, target, results, stats)
        print(theme.purple(f"[+] HTML report saved to {args.html}", 0.7))

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] <= limit for h in results for f in h["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
