# NetScan

[![CI](https://github.com/aashishxchaudhary/netscan/actions/workflows/ci.yml/badge.svg)](https://github.com/aashishxchaudhary/netscan/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.8%2B-7e22ce)
![License](https://img.shields.io/badge/license-MIT-7e22ce)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-7e22ce)

**A local network risk scanner.** NetScan finds the devices on your own network,
checks them for commonly abused open ports (Telnet, FTP, SMB, RDP, databases, ...)
and prints a purple, colour-coded report that tells you what to fix first.

```text
███╗   ██╗███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
██╔██╗ ██║█████╗     ██║   ███████╗██║     ███████║██╔██╗ ██║
██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
██║ ╚████║███████╗   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝

              [ NetScan ]  LOCAL NETWORK RISK SCANNER

   [+] Live device discovery  | IP, hostname, MAC vendor
   [+] Risky port detection   | FTP, Telnet, SMB, RDP, VNC, databases
   [+] Service & version fingerprinting (Nmap -sV)
   [+] Severity rating        | HIGH, MEDIUM, LOW + risk score
   [+] Safe by design         | private ranges only + ownership prompt
   [+] Reports                | console, JSON, Markdown, HTML

       [ VERSION ] 2.0.0     [ ENGINE ] NMAP     [ MODE ] LOCAL SCAN

       SCAN  >  DETECT  >  FLAG  >  REPORT

       github.com/aashishxchaudhary/netscan

```

## Features

- **Live device discovery**: IP, hostname and (when run as admin/root) MAC address and vendor
- **Risky port detection**: 22 commonly abused ports, plus any custom ports you add
- **Service and version fingerprinting** with Nmap `-sV`
- **Severity rating** (HIGH / MEDIUM / LOW / INFO) and a per-host **risk score**
- **"Fix these first" list** that groups the same issue across all hosts
- **Safe by design**: only private IPv4 ranges are accepted, and you must confirm you own the network
- **Reports** as console output, JSON, Markdown or a standalone purple HTML page
- **CI / cron friendly**: `--fail-on HIGH` returns exit code 2 when something serious is found
- **Demo mode**: `--demo` shows a sample report without nmap or a network
- Honours `NO_COLOR`, works on Windows, Linux and macOS

## Quick start (automatic setup)

One script creates a virtual environment, installs the Python dependency, installs nmap and runs a self-test. It works the same on every OS.

**Linux / macOS / WSL**

```bash
git clone https://github.com/aashishxchaudhary/netscan.git
cd netscan
bash setup.sh          # add --yes to skip all questions
./run.sh --demo        # sample report, no network touched
./run.sh               # scan your own network
```

**Windows** (PowerShell or Command Prompt)

```bat
git clone https://github.com/aashishxchaudhary/netscan.git
cd netscan
setup.bat
run.bat --demo
run.bat
```

No git? Click **Code > Download ZIP** on GitHub, unzip it, then double-click `setup.bat` (Windows) or run `bash setup.sh` (Linux / macOS).

`run.sh` / `run.bat` always use the virtual environment, so you never have to activate it. For MAC addresses run `sudo ./run.sh` (Windows: open the terminal as Administrator). You can run the setup script again at any time; it only fixes what is missing.

| Setup option | What it does |
|---|---|
| `--yes` / `-Yes` | Install missing packages without asking |
| `--no-nmap` / `-NoNmap` | Skip the nmap check (demo mode still works) |
| `--dev` / `-Dev` | Also install pytest for development |
| `--recreate` / `-Recreate` | Delete and rebuild the `.venv` folder |

### Manual setup

If you prefer to do it yourself:

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python netscan.py --demo
```

On recent Debian, Ubuntu and Kali, `pip install` outside a virtual environment is blocked ("externally-managed-environment"), so use the venv above.

### Installing nmap by hand

`setup.sh` / `setup.ps1` already do this for you. NetScan is a friendly front-end for [Nmap](https://nmap.org), so the `nmap` program must be installed and on your `PATH`.

| OS | Command |
|----|---------|
| Windows | Download the installer from <https://nmap.org/download> and tick "add to PATH" (or `winget install Insecure.Nmap`) |
| Debian / Ubuntu / Kali | `sudo apt install nmap` |
| Fedora | `sudo dnf install nmap` |
| Arch | `sudo pacman -S nmap` |
| macOS | `brew install nmap` |

Check it with `nmap --version`.

### Optional: install as a command

```bash
pip install .
netscan --demo
```

## Usage

```bash
python netscan.py [options]
```

| I want to... | Command |
|--------------|---------|
| Scan my own network | `python netscan.py` |
| Scan a specific range | `python netscan.py -t 192.168.0.0/24` |
| Scan one device | `python netscan.py -t 192.168.1.20` |
| Also check SSH and a custom port | `python netscan.py -p 22,8000` |
| See MAC addresses (needs admin) | `sudo python netscan.py` (Windows: run the terminal as Administrator) |
| Skip my router and printer | `python netscan.py --exclude 192.168.1.1,192.168.1.50` |
| Save all report types | `python netscan.py -o report.json --md report.md --html report.html` |
| Scan faster (no version detection) | `python netscan.py --no-version --timing 5` |
| Find devices that hide from ping | `python netscan.py --no-ping` (slow) |
| Use in a script or cron job | `python netscan.py --yes --no-banner --fail-on HIGH` |
| See which ports are checked | `python netscan.py --list-ports` |

Open the HTML report in any browser. It is a single self-contained file.

### All options

| Option | Description |
|--------|-------------|
| `-t, --target` | IP or CIDR to scan. Default: your local /24 |
| `-p, --ports` | Extra ports to check, comma separated |
| `--exclude` | IPs or CIDRs to skip, comma separated |
| `-o, --output FILE` | Save a JSON report |
| `--md FILE` | Save a Markdown report |
| `--html FILE` | Save a standalone HTML report |
| `--timing 1-5` | Nmap speed: 1 slowest and quietest, 5 fastest. Default 4 |
| `--host-timeout SEC` | Give up on one host after SEC seconds. Default 90 |
| `--no-version` | Skip service/version detection (faster) |
| `--no-ping` | Skip discovery and treat every address as up (slow, finds firewalled hosts) |
| `--fail-on LEVEL` | Exit with code 2 if a finding of `HIGH`, `MEDIUM` or `LOW` (or worse) exists |
| `--force` | Allow ranges larger than 1024 addresses |
| `--yes` | Skip the ownership confirmation prompt |
| `--demo` | Show a sample report, nothing is scanned |
| `--list-ports` | Show the ports NetScan checks and exit |
| `--no-banner` | Do not print the banner |
| `--color` / `--no-color` | Force or disable colours (the `NO_COLOR` variable is respected too) |
| `-V, --version` | Show the version |

## What it checks

| Port | Service | Severity | Why it matters |
|------|---------|----------|----------------|
| 21 | FTP | HIGH | Sends passwords in plaintext. Use SFTP instead. |
| 23 | Telnet | HIGH | Plaintext remote login. Use SSH instead. |
| 445 | SMB | HIGH | Common worm/ransomware target (e.g. EternalBlue). Patch or disable if unused. |
| 2049 | NFS | HIGH | Network file shares are often exported to everyone. Restrict by IP. |
| 6379 | Redis | HIGH | Usually has no password by default and allows remote code execution. |
| 9200 | Elasticsearch | HIGH | Often open without authentication and leaks whole indexes. |
| 11211 | Memcached | HIGH | No authentication, abused for data leaks and DDoS. |
| 27017 | MongoDB | HIGH | Old versions have no authentication by default. |
| 111 | rpcbind | MEDIUM | Exposes RPC services (NFS, NIS) and leaks host information. |
| 135 | MS-RPC | MEDIUM | Often abused for lateral movement on Windows. |
| 139 | NetBIOS | MEDIUM | Legacy file sharing, leaks host information. |
| 554 | RTSP | MEDIUM | IP camera stream, often with default credentials. |
| 1433 | MSSQL | MEDIUM | A database should not be exposed on the LAN. |
| 1883 | MQTT | MEDIUM | IoT broker, frequently runs without authentication or TLS. |
| 3306 | MySQL | MEDIUM | A database should not be exposed on the LAN. |
| 3389 | RDP | MEDIUM | Brute-force target. Use a VPN, strong passwords and NLA. |
| 5432 | PostgreSQL | MEDIUM | A database should not be exposed on the LAN. |
| 5900 | VNC | MEDIUM | Often weak or no authentication. |
| 5985 | WinRM | MEDIUM | Remote management. Restrict to admin hosts. |
| 25 | SMTP | LOW | Mail server. Make sure it is not an open relay. |
| 80 | HTTP | LOW | Unencrypted web interface. Check for default credentials. |
| 8080 | HTTP-alt | LOW | Often an admin panel or a dev server. |

Any port you add with `-p` is reported as **INFO** when it is open.

**Risk score per host:** HIGH = 10, MEDIUM = 5, LOW = 2, INFO = 0, summed over all open ports.
A host's overall level is the worst finding it has.

## Sample output

This is real output from `python netscan.py --demo` (colours not shown here):

```text
[demo] sample data, nothing was scanned

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  NETSCAN REPORT   2026-12-18 22:30   192.168.1.0/24 (demo data)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

▸ 192.168.1.1  router.lan  A4:2B:B0:11:22:33 TP-Link  [ HIGH ]  score 12
    HIGH   23/Telnet  (BusyBox telnetd)
           ↳ Plaintext remote login. Use SSH instead.
    LOW    80/HTTP  (lighttpd 1.4)
           ↳ Unencrypted web interface. Check for default credentials.

▸ 192.168.1.12  office-pc  3C:52:82:44:55:66 HP  [ HIGH ]  score 20
    HIGH   445/SMB  (Microsoft Windows SMB)
           ↳ Common worm/ransomware target (e.g. EternalBlue). Patch or disable if unused.
    MEDIUM 135/MS-RPC  (unknown)
           ↳ Often abused for lateral movement on Windows.
    MEDIUM 3389/RDP  (Microsoft RDP)
           ↳ Brute-force target. Use a VPN, strong passwords and NLA.

▸ 192.168.1.20  nas  00:11:32:77:88:99 Synology  [ HIGH ]  score 22
    HIGH   21/FTP  (vsftpd 3.0.3)
           ↳ Sends passwords in plaintext. Use SFTP instead.
    HIGH   445/SMB  (Samba 4.13)
           ↳ Common worm/ransomware target (e.g. EternalBlue). Patch or disable if unused.
    LOW    80/HTTP  (nginx 1.18)
           ↳ Unencrypted web interface. Check for default credentials.

▸ 192.168.1.35  pi-hole  DC:A6:32:AA:BB:CC Raspberry Pi  [ LOW ]  score 2
    LOW    80/HTTP  (lighttpd 1.4)
           ↳ Unencrypted web interface. Check for default credentials.

▸ 192.168.1.42  F0:18:98:DD:EE:FF Apple  [ CLEAN ]
    no risky ports open

────────────────────────────────────────────────────────────────────
  SUMMARY
  Hosts up: 5   Hosts with findings: 4   Scan time: 12.4s
  HIGH     4  ████████████████████
  MEDIUM   2  ██████████
  LOW      3  ███████████████
  INFO     0  

  FIX THESE FIRST
  ● 445/SMB on 2 hosts  - Common worm/ransomware target (e.g. EternalBlue). Patch or disable if unused.
  ● 21/FTP on 1 host  - Sends passwords in plaintext. Use SFTP instead.
  ● 23/Telnet on 1 host  - Plaintext remote login. Use SSH instead.
  ● 135/MS-RPC on 1 host  - Often abused for lateral movement on Windows.
  ● 3389/RDP on 1 host  - Brute-force target. Use a VPN, strong passwords and NLA.

  Fix the HIGH items first: they are the most commonly exploited.
────────────────────────────────────────────────────────────────────
```

## How it works

1. **Phase 1 - discovery.** `nmap -sn` finds which addresses answer (ARP on your LAN when run as admin, TCP/ICMP probes otherwise).
2. **Phase 2 - port check.** Only the live hosts are scanned for the risky port list, with light version detection (`-sV --version-intensity 2`).
3. **Rating.** Each open port is matched against the table above, hosts are scored and sorted worst first, and the report is printed.

Safety checks run before anything is sent: the target must be inside `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `169.254.0.0/16` or `127.0.0.0/8`. Public ranges and IPv6 are refused, and
you have to type `yes` to confirm you own the network (skip with `--yes` in your own scripts).

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `python-nmap is missing` | `pip install python-nmap` |
| `nmap error ... Is nmap installed` | Install nmap and make sure `nmap --version` works in the same terminal |
| `Could not detect your network` | You are offline. Pass the range yourself: `-t 192.168.1.0/24` |
| Fewer devices than expected | Run as admin/root (uses ARP), or try `--no-ping`. Phones often sleep and ignore probes |
| No MAC / vendor shown | Needs admin/root |
| Scan is slow | Use `--no-version --timing 5`, or exclude slow devices with `--exclude` |
| Garbled banner on Windows | Use Windows Terminal, or run with `--no-banner` |
| Colours look wrong | Try `--no-color`, or set `COLORTERM=truecolor` if your terminal supports it |

## Responsible use

Only scan networks that you own or have **written permission** to test. Scanning other people's networks
can be illegal and can disturb fragile devices. NetScan is provided as-is, without warranty, and the
authors are not responsible for misuse.

An open port is a lead, not proof of a vulnerability. Check what is actually running before you change anything.

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use a fake nmap, so you do not need nmap installed to run them.

```text
netscan/
├── netscan.py              # the whole tool (single file)
├── tests/test_netscan.py   # unit tests
├── setup.sh / setup.ps1 / setup.bat   # one-step installers
├── run.sh / run.bat        # launchers (use the .venv)
├── requirements.txt
├── requirements-dev.txt
├── pyproject.toml          # lets you `pip install .`
├── .github/workflows/ci.yml
├── LICENSE
└── README.md
```

Ideas, bug reports and pull requests are welcome. Adding a new risky port is a one-line change in `RISKY_PORTS`.

## License

[MIT](LICENSE)
