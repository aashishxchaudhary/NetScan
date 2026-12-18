#!/usr/bin/env bash
# NetScan - one-step setup for Linux, macOS and WSL.
#
#   bash setup.sh            interactive (asks before installing system packages)
#   bash setup.sh --yes      no questions, install everything that is missing
#
# It will: find/install Python 3.8+, create a virtual environment (.venv),
# install the Python dependency, install nmap, and run a self-test.
# Safe to run again at any time.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

ASSUME_YES=0
SKIP_NMAP=0
DEV=0
RECREATE=0

usage() {
  cat <<'EOF'
NetScan setup

Usage: bash setup.sh [options]

  -y, --yes        do not ask questions, install missing packages automatically
      --no-nmap    do not check / install nmap
      --dev        also install test dependencies (pytest)
      --recreate   delete and rebuild the .venv folder
  -h, --help       show this help
EOF
}

for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    --no-nmap) SKIP_NMAP=1 ;;
    --dev) DEV=1 ;;
    --recreate) RECREATE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $arg"; usage; exit 1 ;;
  esac
done

# ------------------------------------------------------------- output ---
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  P=$'\033[38;5;141m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; D=$'\033[2m'; N=$'\033[0m'
else
  P=""; G=""; Y=""; R=""; D=""; N=""
fi
say()  { printf '%s[*]%s %s\n' "$P" "$N" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[!]%s %s\n' "$Y" "$N" "$*"; }
die()  { printf '%s[x]%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

confirm() {  # confirm "question"  -> returns 0 for yes
  [ "$ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || return 0                       # no keyboard attached: assume yes
  local a
  read -r -p "    $1 [Y/n] " a || return 0
  case "${a:-y}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

printf '\n%s  NetScan setup%s\n\n' "$P" "$N"

# ----------------------------------------------------------------- OS ---
OS="$(uname -s)"
PM=""
case "$OS" in
  Linux)
    for pm in apt-get dnf yum pacman zypper apk; do
      if command -v "$pm" >/dev/null 2>&1; then PM="$pm"; break; fi
    done
    ;;
  Darwin)
    if command -v brew >/dev/null 2>&1; then PM="brew"; fi
    ;;
  MINGW*|MSYS*|CYGWIN*)
    die "This is a Windows shell. Please run setup.bat instead (double-click it, or type: setup.bat)"
    ;;
  *)
    warn "Unrecognised OS '$OS'. I will try anyway, but you may need to install Python and nmap yourself."
    ;;
esac
say "System: $OS${PM:+ (package manager: $PM)}"

# Running as root needs no sudo. Otherwise use sudo if it exists.
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi
fi
CAN_INSTALL=1
if [ "$PM" = "" ]; then
  CAN_INSTALL=0
elif [ "$PM" != "brew" ] && [ "$(id -u)" -ne 0 ] && [ -z "$SUDO" ]; then
  CAN_INSTALL=0
fi

pm_install() {  # pm_install pkg...
  case "$PM" in
    apt-get)
      $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
      $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf)    $SUDO dnf install -y "$@" ;;
    yum)    $SUDO yum install -y "$@" ;;
    pacman) $SUDO pacman -S --noconfirm --needed "$@" ;;
    zypper) $SUDO zypper --non-interactive install "$@" ;;
    apk)    $SUDO apk add "$@" ;;
    brew)   brew install "$@" ;;
    *)      return 1 ;;
  esac
}

python_pkgs() {
  case "$PM" in
    apt-get) echo "python3 python3-venv python3-pip" ;;
    dnf|yum|zypper) echo "python3 python3-pip" ;;
    pacman) echo "python python-pip" ;;
    apk)    echo "python3 py3-pip" ;;
    brew)   echo "python" ;;
  esac
}

manual_hint() {  # manual_hint "what"
  case "$PM" in
    apt-get) echo "sudo apt install $1" ;;
    dnf)     echo "sudo dnf install $1" ;;
    pacman)  echo "sudo pacman -S $1" ;;
    brew)    echo "brew install $1" ;;
    *)       echo "install $1 with your package manager" ;;
  esac
}

# ------------------------------------------------------------- Python ---
PYTHON=""
find_python() {
  local c
  for c in python3 python python3.13 python3.12 python3.11 python3.10 python3.9 python3.8; do
    if command -v "$c" >/dev/null 2>&1 \
       && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
      PYTHON="$c"; return 0
    fi
  done
  return 1
}

if find_python; then
  ok "Python found: $("$PYTHON" --version 2>&1) ($(command -v "$PYTHON"))"
else
  warn "Python 3.8 or newer was not found."
  if [ "$CAN_INSTALL" = 1 ] && confirm "Install Python now?"; then
    # shellcheck disable=SC2046
    pm_install $(python_pkgs) || die "Python install failed. Install Python 3.8+ manually, then run this script again."
    find_python || die "Python was installed but is not on PATH yet. Open a new terminal and run this script again."
    ok "Python installed: $("$PYTHON" --version 2>&1)"
  else
    if [ "$OS" = "Darwin" ] && [ -z "$PM" ]; then
      die "Install Homebrew (https://brew.sh) or Python (https://www.python.org/downloads/) and run this script again."
    fi
    die "Python 3.8+ is required. Try: $(manual_hint "python3 python3-venv python3-pip")"
  fi
fi

# --------------------------------------------------------------- venv ---
if [ "$RECREATE" = 1 ] && [ -d .venv ]; then
  say "Removing old virtual environment (--recreate)"
  rm -rf .venv
fi

if [ -x .venv/bin/python ] && .venv/bin/python -c 'pass' >/dev/null 2>&1; then
  ok "Virtual environment already exists (.venv) - reusing it"
else
  say "Creating virtual environment in .venv ..."
  rm -rf .venv
  if ! "$PYTHON" -m venv .venv >/dev/null 2>&1; then
    rm -rf .venv
    # Debian/Ubuntu ship Python without the venv module in a separate package.
    if [ "$PM" = "apt-get" ] && [ "$CAN_INSTALL" = 1 ]; then
      warn "The Python 'venv' module is missing. Installing python3-venv ..."
      pm_install python3-venv python3-pip || true
    fi
    "$PYTHON" -m venv .venv || die "Could not create a virtual environment. On Debian/Ubuntu try: sudo apt install python3-venv"
  fi
  ok "Virtual environment created"
fi

VPY=".venv/bin/python"

# ------------------------------------------------------- dependencies ---
say "Installing Python packages ..."
"$VPY" -m pip install --disable-pip-version-check -q --upgrade pip >/dev/null 2>&1 || warn "Could not upgrade pip (continuing)"
REQ="requirements.txt"
[ "$DEV" = 1 ] && REQ="requirements-dev.txt"
if ! "$VPY" -m pip install --disable-pip-version-check -q -r "$REQ"; then
  die "pip could not install the packages. Check your internet connection and run this script again."
fi
"$VPY" -c 'import nmap' >/dev/null 2>&1 || die "python-nmap did not install correctly."
ok "python-nmap installed"

# --------------------------------------------------------------- nmap ---
NMAP_OK=0
if [ "$SKIP_NMAP" = 1 ]; then
  warn "Skipping nmap check (--no-nmap). Real scans will not work until nmap is installed."
elif command -v nmap >/dev/null 2>&1; then
  ok "nmap found: $(nmap --version 2>/dev/null | head -n1)"
  NMAP_OK=1
else
  warn "nmap is not installed (NetScan needs it for real scans)."
  if [ "$CAN_INSTALL" = 1 ] && confirm "Install nmap now?"; then
    if pm_install nmap && command -v nmap >/dev/null 2>&1; then
      ok "nmap installed: $(nmap --version 2>/dev/null | head -n1)"
      NMAP_OK=1
    else
      warn "nmap install failed. Install it yourself: $(manual_hint nmap)"
    fi
  else
    if [ "$OS" = "Darwin" ] && [ -z "$PM" ]; then
      warn "Install Homebrew from https://brew.sh, then run: brew install nmap"
    else
      warn "Install it yourself: $(manual_hint nmap)"
    fi
  fi
fi

# ---------------------------------------------------------- self-test ---
say "Running self-test ..."
if "$VPY" netscan.py --demo --no-banner --no-color >/dev/null 2>&1; then
  ok "Self-test passed"
else
  die "Self-test failed. Run:  .venv/bin/python netscan.py --demo   to see the error."
fi

chmod +x run.sh setup.sh 2>/dev/null || true

# -------------------------------------------------------------- done ---
printf '\n%s  All set!%s\n\n' "$P" "$N"
cat <<EOF
  Try the demo (no network touched):   ./run.sh --demo
  Scan your own network:               ./run.sh
  Also show MAC addresses (root):      sudo ./run.sh
  See all options:                     ./run.sh --help

  ${D}(If ./run.sh says "permission denied", use: bash run.sh --demo)${N}
EOF
if [ "$NMAP_OK" = 0 ] && [ "$SKIP_NMAP" = 0 ]; then
  printf '\n  %sNote:%s demo mode works now, but install nmap before scanning for real.\n' "$Y" "$N"
fi
echo
