#!/usr/bin/env python3
"""OpsDeck — local-only SSH monitoring and control dashboard.

Binds to 127.0.0.1 by default. Every remote action is executed with the local
`ssh`/`scp` binaries using the generated inventory/ssh_config, so existing keys,
agents, ProxyJump hosts and known_hosts are honoured.
"""
import argparse
import base64
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

import auth

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / "inventory" / "servers.yaml"
SSH_CONFIG = ROOT / "inventory" / "ssh_config"
STATIC = Path(__file__).resolve().parent / "static"

MAX_BODY = 80 * 1024 * 1024  # 80 MB upload limit
MAX_OUTPUT = 400 * 1024
SSH_CONNECT_TIMEOUT = 8

STATUS_TTL = 8.0
_status_cache: dict[str, tuple[float, dict]] = {}
_status_lock = threading.Lock()

WORKLOADS_TTL = 12.0
_workloads_cache: tuple[float, dict] | None = None
_workloads_lock = threading.Lock()

_server_workloads_cache: dict[str, tuple[float, dict]] = {}
_server_workloads_lock = threading.Lock()

INSIGHTS_TTL = 15.0
_insights_cache: dict[str, tuple[float, dict]] = {}
_insights_lock = threading.Lock()

DOMAINS_TTL = 300.0
_domains_cache: dict[str, tuple[float, dict]] = {}
_domains_lock = threading.Lock()
_domains_inflight: set[str] = set()
_domains_version: dict[str, int] = {}
_domains_semaphore = threading.Semaphore(6)


def _invalidate_workloads_cache() -> None:
    global _workloads_cache
    _workloads_cache = None
    with _server_workloads_lock:
        _server_workloads_cache.clear()

# Passwords are kept in memory only (never written to inventory files) and are
# cleared whenever the dashboard process restarts. Keys are inventory ids or
# jump endpoints such as "user@203.0.113.10".
_credentials: dict[str, str] = {}
_credentials_lock = threading.Lock()
ASKPASS = Path(__file__).resolve().parent / "askpass.py"

ALERTS_FILE = ROOT / "inventory" / "alerts.yaml"
WATCHLIST_FILE = ROOT / "inventory" / "watchlist.yaml"
_alerts_lock = threading.Lock()
_watchlist_lock = threading.Lock()

DEFAULT_ALERT_THRESHOLDS = {
    "offline": True,
    "mem_pct": 90.0,
    "disk_pct": 85.0,
    "load_pct": 100.0,
    "latency_ms": 5000.0,
}
NUMERIC_ALERT_KEYS = ("mem_pct", "disk_pct", "load_pct", "latency_ms")

UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:\-]{0,199}$")
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,199}$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,99}$")

STATUS_SCRIPT = """printf 'HOST=%s\\n' "$(hostname 2>/dev/null)"
printf 'UPTIME=%s\\n' "$(uptime -p 2>/dev/null | sed 's/^up //' || true)"
printf 'LOAD=%s\\n' "$(awk '{print $1" "$2" "$3}' /proc/loadavg 2>/dev/null)"
printf 'MEM=%s\\n' "$(free -m 2>/dev/null | awk '/^Mem:/{print $3" / "$2" MB"}')"
printf 'DISK=%s\\n' "$(df -P / 2>/dev/null | awk 'NR==2{print $3" / "$2" ("$5")"}')"
printf 'CPUS=%s\\n' "$(nproc 2>/dev/null)"
printf 'KERNEL=%s\\n' "$(uname -sr 2>/dev/null)"
printf 'WHOAMI=%s\n' "$(id -un 2>/dev/null)"
printf 'LOAD1=%s\n' "$(awk '{print $1}' /proc/loadavg 2>/dev/null)"
printf 'LOAD5=%s\n' "$(awk '{print $2}' /proc/loadavg 2>/dev/null)"
printf 'LOAD15=%s\n' "$(awk '{print $3}' /proc/loadavg 2>/dev/null)"
printf 'MEM_USED_MB=%s\n' "$(free -m 2>/dev/null | awk '/^Mem:/{print $3}')"
printf 'MEM_TOTAL_MB=%s\n' "$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')"
printf 'DISK_USED_KB=%s\n' "$(df -Pk / 2>/dev/null | awk 'NR==2{print $3}')"
printf 'DISK_TOTAL_KB=%s\n' "$(df -Pk / 2>/dev/null | awk 'NR==2{print $2}')"
printf 'DISK_PCT=%s\n' "$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}')"
"""


INSIGHTS_SCRIPT = r"""export LC_ALL=C
echo "===CPUS==="
nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1
echo "===CPU==="
ps -eo pid=,user=,pcpu=,comm= --sort=-pcpu 2>/dev/null | head -n 10
echo "===MEM==="
ps -eo pid=,user=,pmem=,rss=,comm= --sort=-rss 2>/dev/null | head -n 10
echo "===DISK_TOTAL==="
df -Pk / 2>/dev/null | awk 'NR==2{print $2}'
echo "===DISK_USED==="
df -Pk / 2>/dev/null | awk 'NR==2{print $3}'
echo "===DISK_AVAIL==="
df -Pk / 2>/dev/null | awk 'NR==2{print $4}'
echo "===DISK==="
timeout 15 du -x -k --max-depth=2 / 2>/dev/null | awk '$2 != "/"' | sort -nr
"""



DISCOVERY_SCRIPT = r"""echo "===SERVICES==="
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-units --type=service --state=running,failed --no-legend --no-pager --plain 2>/dev/null | while read -r unit load active sub desc; do
    if [ -n "$unit" ]; then
      printf 'SVC\t%s\t%s\t%s\t%s\n' "$unit" "$active" "$sub" "$desc"
    fi
  done
fi
echo "===DOCKER==="
DOCKER_BIN=""
for cand in "$(command -v docker 2>/dev/null || true)" /usr/bin/docker /usr/local/bin/docker /snap/bin/docker; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then DOCKER_BIN="$cand"; break; fi
done
if [ -z "$DOCKER_BIN" ]; then
  printf '__OPSDECK_DOCKER_MISSING__\n'
else
  DOCKER_OUT=""
  DOCKER_ERR=""
  DOCKER_RC=1
  DOCKER_MODE=""
  DOCKER_PREFIX=""
  DOCKER_OUT="$("$DOCKER_BIN" ps -a --format '{{json .}}' 2>&1)"; DOCKER_RC=$?
  if [ $DOCKER_RC -eq 0 ]; then
    DOCKER_MODE="direct"
  else
    DOCKER_ERR="$DOCKER_OUT"
    SOCK=""
    if [ -S "/run/user/$(id -u)/docker.sock" ]; then
      SOCK="/run/user/$(id -u)/docker.sock"
    elif [ -n "${HOME:-}" ] && [ -S "$HOME/.docker/run/docker.sock" ]; then
      SOCK="$HOME/.docker/run/docker.sock"
    fi
    if [ -n "$SOCK" ]; then
      DOCKER_OUT="$(DOCKER_HOST="unix://$SOCK" "$DOCKER_BIN" ps -a --format '{{json .}}' 2>&1)"; DOCKER_RC=$?
      if [ $DOCKER_RC -eq 0 ]; then
        DOCKER_MODE="rootless"
        DOCKER_PREFIX="DOCKER_HOST=unix://$SOCK "
      fi
    fi
    if [ $DOCKER_RC -ne 0 ] && command -v sudo >/dev/null 2>&1; then
      DOCKER_OUT="$(sudo -n "$DOCKER_BIN" ps -a --format '{{json .}}' 2>&1)"; DOCKER_RC=$?
      if [ $DOCKER_RC -eq 0 ]; then
        DOCKER_MODE="sudo"
        DOCKER_PREFIX="sudo -n "
      else
        [ -n "$DOCKER_OUT" ] && DOCKER_ERR="$DOCKER_ERR | sudo: $DOCKER_OUT"
        # Retry without -n: when OpsDeck holds a sudo password it feeds it to
        # sudo over stdin (never argv), otherwise sudo fails fast on EOF.
        DOCKER_OUT="$(sudo "$DOCKER_BIN" ps -a --format '{{json .}}' 2>&1)"; DOCKER_RC=$?
        if [ $DOCKER_RC -eq 0 ]; then
          DOCKER_MODE="sudo"
          DOCKER_PREFIX="sudo "
        else
          [ -n "$DOCKER_OUT" ] && DOCKER_ERR="$DOCKER_ERR | sudo: $DOCKER_OUT"
        fi
      fi
    fi
  fi
  if [ $DOCKER_RC -eq 0 ]; then
    printf '__OPSDECK_DOCKER_MODE__%s\n' "$DOCKER_MODE"
    printf '__OPSDECK_DOCKER_PREFIX__%s\n' "$DOCKER_PREFIX"
    printf '%s\n' "$DOCKER_OUT"
  else
    printf '__OPSDECK_DOCKER_ERROR__%s\n' "$(printf '%s' "${DOCKER_ERR:-$DOCKER_OUT}" | tr '\n' ' ' | cut -c1-300)"
  fi
fi
"""


DOMAIN_DISCOVERY_SCRIPT = r"""printf '\n__OPSDECK_NGINX_HOST_BEGIN__\n'
NGX=""
for cand in "$(command -v nginx 2>/dev/null)" /usr/sbin/nginx /usr/local/nginx/sbin/nginx /usr/local/openresty/nginx/sbin/nginx; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then NGX="$cand"; break; fi
done
DUMP=""
if [ -n "$NGX" ]; then
  DUMP="$("$NGX" -T 2>/dev/null || sudo -n "$NGX" -T 2>/dev/null || sudo "$NGX" -T 2>/dev/null || true)"
  if [ -n "$DUMP" ]; then printf '%s\n' "$DUMP"; fi
fi
INCLUDED="$(printf '%s\n' "$DUMP" | sed -n 's/^# configuration file \(.*\):$/\1/p')"
{
  printf '%s\n' /etc/nginx/nginx.conf
  find /etc/nginx -type f \( -name '*.conf' -o -path '*/sites-enabled/*' -o -path '*/sites-available/*' \) 2>/dev/null || true
  printf '%s\n' /usr/local/openresty/nginx/conf/nginx.conf /usr/local/nginx/conf/nginx.conf
} | sort -u | while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$INCLUDED" in
    *"$f"*) continue ;;
  esac
  printf '\n# OPSDECK FILE %s\n' "$f"
  cat "$f" 2>/dev/null || sudo -n cat "$f" 2>/dev/null || sudo cat "$f" 2>/dev/null || true
done
printf '\n__OPSDECK_NGINX_HOST_END__\n'
printf '\n__OPSDECK_LOCAL_IPS_BEGIN__\n'
if command -v hostname >/dev/null 2>&1; then
  hostname -I 2>/dev/null | tr ' ' '\n' | sed '/^$/d' || true
fi
if command -v ip >/dev/null 2>&1; then
  ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true
fi
printf '\n__OPSDECK_LOCAL_IPS_END__\n'
printf '\n__OPSDECK_NGINX_DOCKER_BEGIN__\n'
DOCKER_BIN=""
for cand in "$(command -v docker 2>/dev/null || true)" /usr/bin/docker /usr/local/bin/docker /snap/bin/docker; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then DOCKER_BIN="$cand"; break; fi
done
DOCKER_RUN=""
if [ -n "$DOCKER_BIN" ]; then
  if "$DOCKER_BIN" ps --format '{{.Names}}' >/dev/null 2>&1; then
    DOCKER_RUN="$DOCKER_BIN"
  elif [ -S "/run/user/$(id -u)/docker.sock" ] && DOCKER_HOST="unix:///run/user/$(id -u)/docker.sock" "$DOCKER_BIN" ps --format '{{.Names}}' >/dev/null 2>&1; then
    DOCKER_RUN="env DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock $DOCKER_BIN"
  elif [ -n "${HOME:-}" ] && [ -S "$HOME/.docker/run/docker.sock" ] && DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" "$DOCKER_BIN" ps --format '{{.Names}}' >/dev/null 2>&1; then
    DOCKER_RUN="env DOCKER_HOST=unix://$HOME/.docker/run/docker.sock $DOCKER_BIN"
  elif command -v sudo >/dev/null 2>&1 && sudo -n "$DOCKER_BIN" ps --format '{{.Names}}' >/dev/null 2>&1; then
    DOCKER_RUN="sudo -n $DOCKER_BIN"
  elif command -v sudo >/dev/null 2>&1 && sudo "$DOCKER_BIN" ps --format '{{.Names}}' >/dev/null 2>&1; then
    DOCKER_RUN="sudo $DOCKER_BIN"
  fi
fi
if [ -n "$DOCKER_RUN" ]; then
  TO=""
  if command -v timeout >/dev/null 2>&1; then TO="timeout 8"; fi
  for c in $($DOCKER_RUN ps --format '{{.Names}}' 2>/dev/null); do
    out="$($TO $DOCKER_RUN exec "$c" sh -c '
DUMP=""
NGX=""
for cand in "$(command -v nginx 2>/dev/null)" /usr/sbin/nginx /usr/local/openresty/nginx/sbin/nginx /usr/local/nginx/sbin/nginx; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then NGX="$cand"; break; fi
done
if [ -n "$NGX" ]; then
  DUMP="$("$NGX" -T 2>/dev/null || true)"
  if [ -n "$DUMP" ]; then printf "%s\n" "$DUMP"; fi
fi
INCLUDED="$(printf "%s\n" "$DUMP" | sed -n "s/^# configuration file \(.*\):$/\1/p")"
{
  printf "%s\n" /etc/nginx/nginx.conf
  find /etc/nginx -type f \( -name "*.conf" -o -path "*/sites-enabled/*" -o -path "*/sites-available/*" \) 2>/dev/null || true
  printf "%s\n" /usr/local/openresty/nginx/conf/nginx.conf /usr/local/nginx/conf/nginx.conf
} | sort -u | while IFS= read -r f; do
  [ -f "$f" ] || continue
  case "$INCLUDED" in
    *"$f"*) continue ;;
  esac
  printf "\n# OPSDECK FILE %s\n" "$f"
  cat "$f" 2>/dev/null || true
done
' 2>/dev/null)" || true
    [ -n "$out" ] || continue
    printf '\n__OPSDECK_CT_BEGIN__%s\n' "$c"
    printf '%s\n' "$out"
    printf '\n__OPSDECK_CT_PORTS_BEGIN__%s\n' "$c"
    $DOCKER_RUN port "$c" 2>/dev/null || true
    printf '__OPSDECK_NETMODE__%s\n' "$($DOCKER_RUN inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null || true)"
    printf '\n__OPSDECK_CT_END__%s\n' "$c"
  done
fi
printf '\n__OPSDECK_NGINX_DOCKER_END__\n'
"""


def ensure_config() -> None:
    if (not SSH_CONFIG.exists()) or (SSH_CONFIG.stat().st_mtime < INVENTORY.stat().st_mtime):
        subprocess.run([sys.executable, str(ROOT / "generate_config.py")], check=True)


def load_servers() -> list[dict]:
    data = yaml.safe_load(INVENTORY.read_text()) or {}
    return data.get("servers") or []


def server_by_id(sid: str) -> dict:
    for s in load_servers():
        if str(s["id"]) == sid:
            return s
    raise ValueError(f"unknown server id: {sid!r}")


PUBKEY_RE = re.compile(
    r"^(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r"\s+[A-Za-z0-9+/]+={0,3}(?:\s+[^\r\n]*)?$"
)
SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HOST_RE = re.compile(r"^[A-Za-z0-9._:%\-]{1,255}$")
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
PROXY_RE = re.compile(r"^[A-Za-z0-9@._:%\-]{1,255}$")


def local_public_keys() -> list[dict]:
    ssh_dir = Path.home() / ".ssh"
    keys: list[dict] = []
    if not ssh_dir.is_dir():
        return keys
    for pub in sorted(ssh_dir.glob("*.pub")):
        try:
            line = pub.read_text(encoding="utf-8", errors="replace").strip().splitlines()[0].strip()
        except Exception:
            continue
        if not line:
            continue
        parts = line.split(None, 2)
        key_type = parts[0] if len(parts) > 0 else ""
        comment = parts[2] if len(parts) > 2 else ""
        fingerprint = ""
        try:
            proc = subprocess.run(
                ["ssh-keygen", "-lf", str(pub)],
                capture_output=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if proc.returncode == 0:
                fingerprint = proc.stdout.decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        keys.append({
            "name": pub.name,
            "path": str(pub),
            "type": key_type,
            "comment": comment,
            "fingerprint": fingerprint,
            "public_key": line,
        })
    return keys


def append_server_to_inventory(entry: dict) -> None:
    """Append a server entry to servers.yaml while keeping existing comments."""
    text = INVENTORY.read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    existing = data.get("servers") or []
    sid = str(entry["id"])
    if any(str(s.get("id", "")).lower() == sid.lower() for s in existing):
        raise ValueError(f"server id already exists: {sid!r}")

    # Build an indented YAML list item for the servers: section.
    dumped = yaml.safe_dump(entry, sort_keys=False, default_flow_style=False, allow_unicode=True)
    lines = dumped.rstrip("\n").splitlines()
    block_lines = []
    for i, line in enumerate(lines):
        block_lines.append(("  - " if i == 0 else "    ") + line)
    block = "\n".join(block_lines) + "\n"

    markers = ["\n# Hosts that were commented out", "\ninactive_servers:"]
    insert_at = -1
    for marker in markers:
        idx = text.find(marker)
        if idx != -1:
            insert_at = idx
            break
    if insert_at == -1:
        new_text = text.rstrip("\n") + "\n" + block
    else:
        before = text[:insert_at].rstrip("\n")
        after = text[insert_at:]
        new_text = before + "\n\n" + block + after

    # Validate result before committing.
    parsed = yaml.safe_load(new_text)
    if not parsed or len(parsed.get("servers") or []) != len(existing) + 1:
        raise ValueError("failed to build valid inventory update")

    _write_inventory_and_regenerate(new_text, text)


def _write_inventory_and_regenerate(new_text: str, backup: str) -> None:
    try:
        INVENTORY.write_text(new_text, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(ROOT / "generate_config.py")],
            capture_output=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise ValueError(f"could not regenerate ssh config: {err}")
    except Exception:
        INVENTORY.write_text(backup, encoding="utf-8")
        try:
            subprocess.run(
                [sys.executable, str(ROOT / "generate_config.py")],
                capture_output=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            pass
        raise


def validate_server_entry(data: dict) -> dict:
    sid = str(data.get("id") or "").strip()
    if not SERVER_ID_RE.match(sid):
        raise ValueError("id must be 1-64 chars: letters, numbers, dot, underscore or hyphen")
    host = str(data.get("host") or "").strip()
    if not HOST_RE.match(host):
        raise ValueError("host is required (hostname or IP)")
    user = str(data.get("user") or "root").strip()
    if not USER_RE.match(user):
        raise ValueError("invalid user")
    try:
        port = int(data.get("port") or 22)
    except (TypeError, ValueError) as exc:
        raise ValueError("port must be a number") from exc
    if not (1 <= port <= 65535):
        raise ValueError("port must be between 1 and 65535")
    label = str(data.get("label") or sid).strip()[:160] or sid
    group = str(data.get("group") or "Custom").strip()[:80] or "Custom"
    note = str(data.get("note") or "").strip()
    if len(note) > 1000:
        raise ValueError("note is too long (max 1000 chars)")
    entry: dict = {
        "id": sid,
        "label": label,
        "group": group,
        "host": host,
        "port": port,
        "user": user,
    }
    proxy = str(data.get("proxy_jump") or "").strip()
    if proxy:
        if not PROXY_RE.match(proxy):
            raise ValueError("invalid proxy_jump (use an alias or user@host)")
        entry["proxy_jump"] = proxy
    for field in ("identity", "certificate"):
        val = str(data.get(field) or "").strip()
        if val:
            if len(val) > 300 or "\n" in val or "\r" in val:
                raise ValueError(f"invalid {field} path")
            entry[field] = val
    if note:
        entry["note"] = note
    return entry


def update_server_in_inventory(original_id: str, entry: dict) -> dict:
    """Rewrite one server entry in servers.yaml, preserving surrounding comments."""
    if not original_id:
        raise ValueError("original_id is required")
    text = INVENTORY.read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    servers = data.get("servers") or []
    target = next((s for s in servers if str(s.get("id")) == original_id), None)
    if target is None:
        raise ValueError(f"server not found: {original_id!r}")

    new_id = str(entry["id"])
    if new_id != original_id:
        if any(str(s.get("id", "")).lower() == new_id.lower() for s in servers):
            raise ValueError(f"server id already exists: {new_id!r}")

    edits: dict[str, dict] = {original_id: entry}
    updated_refs: list[str] = []
    if new_id != original_id:
        for s in servers:
            sid = str(s.get("id", ""))
            if sid == original_id:
                continue
            if str(s.get("proxy_jump") or "") == original_id:
                changed = dict(s)
                changed["proxy_jump"] = new_id
                edits[sid] = changed
                updated_refs.append(sid)

    root = yaml.compose(text)
    lines = text.splitlines(keepends=True)
    spans: dict[str, tuple[int, int]] = {}
    if isinstance(root, yaml.MappingNode):
        for key_node, value_node in root.value:
            if key_node.value != "servers" or not isinstance(value_node, yaml.SequenceNode):
                continue
            for item in value_node.value:
                if not isinstance(item, yaml.MappingNode):
                    continue
                sid = None
                for kk, vv in item.value:
                    if kk.value == "id" and isinstance(vv, yaml.ScalarNode):
                        sid = str(vv.value)
                if sid in edits and sid not in spans:
                    spans[sid] = (item.start_mark.line, item.end_mark.line)
    missing = [sid for sid in edits if sid not in spans]
    if missing:
        raise ValueError(f"could not locate inventory entry: {missing[0]!r}")

    replacements = []
    for sid, new_entry in edits.items():
        start_line, end_line = spans[sid]
        end = end_line
        while end > start_line and (
            lines[end - 1].strip() == "" or lines[end - 1].lstrip().startswith("#")
        ):
            end -= 1
        dumped = yaml.safe_dump(
            new_entry, sort_keys=False, default_flow_style=False, allow_unicode=True
        )
        block_lines = []
        for i, line in enumerate(dumped.rstrip("\n").splitlines()):
            block_lines.append(("  - " if i == 0 else "    ") + line + "\n")
        if end < len(lines) and lines[end].strip() != "":
            block_lines.append("\n")
        replacements.append((start_line, end, block_lines))

    for start, end, block in sorted(replacements, key=lambda x: x[0], reverse=True):
        lines[start:end] = block

    new_text = "".join(lines)
    parsed = yaml.safe_load(new_text) or {}
    plist = parsed.get("servers") or []
    if len(plist) != len(servers) or not any(str(s.get("id")) == new_id for s in plist):
        raise ValueError("failed to build valid inventory update")

    _write_inventory_and_regenerate(new_text, text)
    return {"server": entry, "updated_references": updated_refs}


def authorize_public_key(server: dict, public_key: str) -> dict:
    key = public_key.strip()
    if not key or len(key) > 16384 or "\n" in key or "\r" in key:
        raise ValueError("invalid public key")
    if not PUBKEY_RE.match(key):
        raise ValueError("public key must be a single OpenSSH public key line")
    key_b64 = base64.b64encode(key.encode("utf-8")).decode("ascii")
    remote_cmd = (
        "umask 077; mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
        "touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
        f"k=$(printf '%s' {shlex.quote(key_b64)} | base64 -d) && "
        "if grep -qxF \"$k\" ~/.ssh/authorized_keys; then echo ALREADY_AUTHORIZED; "
        "else printf '%s\\n' \"$k\" >> ~/.ssh/authorized_keys && echo AUTHORIZED; fi"
    )
    result = run_remote(str(server["id"]), remote_cmd, timeout=30, server=server)
    if not result["ok"]:
        err = (result["stderr"] or result["stdout"] or "authorization failed").strip()
        raise ValueError(f"remote authorization failed: {err[-500:]}")
    out = result["stdout"]
    if "ALREADY_AUTHORIZED" in out:
        status = "already_authorized"
    elif "AUTHORIZED" in out:
        status = "authorized"
    else:
        raise ValueError(f"unexpected remote response: {out.strip()[:300]}")
    return {"status": status, "output": out.strip(), "exit_code": result["exit_code"]}


def _key_removal_command(public_keys: list[str]) -> str:
    """Build a remote POSIX-sh script that removes the given public keys from
    the login user's ~/.ssh/authorized_keys, matching by key type + blob so
    options/comments/whitespace differences do not leave a working key behind."""
    cores: list[str] = []
    for raw in public_keys or []:
        key = str(raw or "").strip()
        if not key or len(key) > 16384 or "\n" in key or "\r" in key:
            continue
        if not PUBKEY_RE.match(key):
            continue
        core = auth.public_key_core(key)
        if core and core not in cores:
            cores.append(core)
    if not cores:
        raise ValueError("no valid public keys to remove")
    payload = base64.b64encode(("\n".join(cores) + "\n").encode("utf-8")).decode("ascii")
    awk_program = (
        'FNR == NR { if (NF >= 2) core[$1 " " $2] = 1; next } '
        '{ keep = 1; for (i = 1; i < NF; i++) '
        '{ if (($i " " $(i + 1)) in core) { keep = 0; break } } '
        'if (keep) print }'
    )
    return (
        'umask 077; AK="$HOME/.ssh/authorized_keys"; '
        'if [ ! -f "$AK" ]; then echo NO_AUTHORIZED_KEYS; exit 0; fi; '
        'KF="${AK}.opsdeck-keys.$$"; TF="${AK}.opsdeck-tmp.$$"; '
        "trap 'rm -f \"$KF\" \"$TF\"' 0 1 2 15; "
        f"printf '%s' {shlex.quote(payload)} | base64 -d > \"$KF\" || "
        '{ echo DECODE_FAILED; exit 2; }; '
        f"if awk {shlex.quote(awk_program)} \"$KF\" \"$AK\" > \"$TF\"; then "
        'if cmp -s "$AK" "$TF"; then echo NOT_AUTHORIZED; '
        'else cat "$TF" > "$AK" || { echo WRITE_FAILED; exit 2; }; '
        'chmod 600 "$AK" 2>/dev/null || true; echo REMOVED; fi; '
        'else echo FILTER_FAILED; exit 2; fi'
    )


def unauthorize_public_keys(server: dict, public_keys: list[str], timeout: int = 30) -> dict:
    """Remove matching public keys from ~/.ssh/authorized_keys on the server."""
    remote_cmd = _key_removal_command(public_keys)
    result = run_remote(str(server["id"]), remote_cmd, timeout=timeout, server=server)
    if not result["ok"]:
        err = (result["stderr"] or result["stdout"] or "key removal failed").strip()
        raise ValueError(f"remote key removal failed: {err[-500:]}")
    out = result["stdout"]
    if "REMOVED" in out:
        status = "removed"
    elif "NOT_AUTHORIZED" in out or "NO_AUTHORIZED_KEYS" in out:
        status = "not_found"
    else:
        raise ValueError(f"unexpected remote response: {out.strip()[:300]}")
    return {"status": status, "output": out.strip(), "exit_code": result["exit_code"]}


def _credential_for(key: str) -> str | None:
    with _credentials_lock:
        return _credentials.get(str(key))


def _sudo_password_for(server: dict | None) -> str | None:
    """Return the sudo password for a server: explicit sudo credential first,
    then that server's saved SSH password as a convenience fallback."""
    if not isinstance(server, dict):
        return None
    sid = str(server.get("id") or "")
    if not sid:
        return None
    explicit = _credential_for("sudo:" + sid)
    if explicit:
        return explicit
    return _credential_for(sid)


_SUDO_WRAPPER_PROLOGUE = r"""OPSDECK_SUDO_PW=""
IFS= read -r OPSDECK_SUDO_PW || true
if command -v sudo >/dev/null 2>&1; then
  sudo() {
    _opsdeck_has_stdin=0
    for _opsdeck_arg in "$@"; do
      if [ "$_opsdeck_arg" = "-n" ] || [ "$_opsdeck_arg" = "--non-interactive" ]; then
        command sudo "$@"
        return $?
      fi
      if [ "$_opsdeck_arg" = "-S" ] || [ "$_opsdeck_arg" = "--stdin" ]; then
        _opsdeck_has_stdin=1
      fi
    done
    if [ "$_opsdeck_has_stdin" = "1" ]; then
      printf '%s\n' "$OPSDECK_SUDO_PW" | command sudo -p '' "$@"
    else
      printf '%s\n' "$OPSDECK_SUDO_PW" | command sudo -S -p '' "$@"
    fi
  }
fi
"""


def _wrap_remote_command(server: dict | None, command: str) -> tuple[str, bytes | None]:
    """Prefix a remote command with a sudo helper fed by stdin when a sudo
    password is available. The password itself never appears in argv."""
    password = _sudo_password_for(server)
    if not password:
        return command, None
    return _SUDO_WRAPPER_PROLOGUE + command, (password + "\n").encode("utf-8")


def _proxy_keys(server: dict) -> list[str]:
    """Return jump endpoints/aliases used by a server, outermost first."""
    keys: list[str] = []
    seen: set[str] = set()
    pj = server.get("proxy_jump")
    servers = {str(s["id"]): s for s in load_servers()}
    while pj and str(pj) not in seen:
        seen.add(str(pj))
        keys.append(str(pj))
        jump_server = servers.get(str(pj))
        pj = jump_server.get("proxy_jump") if jump_server else None
    return keys


def _askpass_setup(server: dict) -> tuple[dict | None, Path | None]:
    """Create a temporary credential file + env for SSH_ASKPASS.

    Returns (env, temp_path). When no password is stored for this server or its
    jump hosts, returns (None, None) so plain BatchMode SSH is used.
    """
    keys = [str(server["id"])] + _proxy_keys(server)
    servers = {str(s["id"]): s for s in load_servers()}
    entries = []
    default = None
    for key in keys:
        password = _credential_for(key)
        if not password:
            continue
        matches = [key]
        srv = servers.get(key)
        if srv:
            matches.append(f"{srv.get('user', 'root')}@{srv['host']}")
            matches.append(str(srv["host"]))
        elif "@" in key:
            matches.append(key.split("@", 1)[1])
        entries.append({"matches": list(dict.fromkeys(matches)), "password": password})
        if key == str(server["id"]):
            default = password

    if not entries:
        return None, None

    # Prefer the most specific (longest) match first.
    entries.sort(key=lambda e: max((len(m) for m in e["matches"]), default=0), reverse=True)
    tmp_dir = Path(tempfile.gettempdir()) / "opsdeck-creds"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, path_str = tempfile.mkstemp(prefix="creds-", suffix=".json", dir=str(tmp_dir))
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"entries": entries, "default": default}, fh)
    env = os.environ.copy()
    env["SSH_ASKPASS"] = str(ASKPASS)
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env["OPSDECK_ASKPASS_CREDS"] = path_str
    env.setdefault("DISPLAY", ":0")
    return env, Path(path_str)


def _cleanup(path: Path | None) -> None:
    if path:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def ssh_base(server: dict | None = None) -> list[str]:
    use_password = False
    if server is not None:
        keys = [str(server["id"])] + _proxy_keys(server)
        use_password = any(_credential_for(k) for k in keys)
    args = [
        "ssh",
        "-F", str(SSH_CONFIG),
        "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if use_password:
        args += ["-o", "NumberOfPasswordPrompts=1"]
    else:
        args += ["-o", "BatchMode=yes"]
    return args


def scp_base(server: dict | None = None) -> list[str]:
    use_password = False
    if server is not None:
        keys = [str(server["id"])] + _proxy_keys(server)
        use_password = any(_credential_for(k) for k in keys)
    args = [
        "scp",
        "-F", str(SSH_CONFIG),
        "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if use_password:
        args += ["-o", "NumberOfPasswordPrompts=1"]
    else:
        args += ["-o", "BatchMode=yes"]
    return args


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT:
        return text
    return text[:MAX_OUTPUT] + f"\n… [truncated {len(text) - MAX_OUTPUT} chars]"


def run_remote(sid: str, command: str, timeout: float = 120.0, server: dict | None = None) -> dict:
    srv = server or server_by_id(sid)
    env, cred_path = _askpass_setup(srv)
    remote_cmd, stdin_data = _wrap_remote_command(srv, command)
    args = ssh_base(srv) + [sid, remote_cmd]
    started = time.monotonic()
    try:
        run_kwargs: dict = {
            "capture_output": True,
            "timeout": timeout,
            "env": env,
        }
        if stdin_data is not None:
            run_kwargs["input"] = stdin_data
        else:
            run_kwargs["stdin"] = subprocess.DEVNULL
        proc = subprocess.run(args, **run_kwargs)
        duration_ms = int((time.monotonic() - started) * 1000)
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": _truncate(stdout),
            "stderr": _truncate(stderr),
            "duration_ms": duration_ms,
        }
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        out = (exc.stdout or b"").decode("utf-8", errors="replace")
        err = (exc.stderr or b"").decode("utf-8", errors="replace")
        return {
            "ok": False,
            "exit_code": -1,
            "stdout": _truncate(out),
            "stderr": _truncate(err) + f"\n[command timed out after {int(timeout)}s]",
            "duration_ms": duration_ms,
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {
            "ok": False,
            "exit_code": -1,
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    finally:
        _cleanup(cred_path)


def check_status(server: dict, force: bool = False) -> dict:
    sid = str(server["id"])
    now = time.monotonic()
    if not force:
        with _status_lock:
            cached = _status_cache.get(sid)
        if cached:
            # A failed/unauthorized server is not retried automatically: the
            # cached failure is served until the user triggers a manual check
            # (force=True) or changes credentials/inventory.
            if (now - cached[0]) < STATUS_TTL or not cached[1].get("ok"):
                return cached[1]

    result = run_remote(sid, STATUS_SCRIPT, timeout=SSH_CONNECT_TIMEOUT + 4, server=server)
    parsed: dict[str, str] = {}
    for line in result["stdout"].splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()

    def num(key: str):
        try:
            return float(parsed.get(key, ""))
        except (TypeError, ValueError):
            return None

    mem_used = num("MEM_USED_MB")
    mem_total = num("MEM_TOTAL_MB")
    disk_used_kb = num("DISK_USED_KB")
    disk_total_kb = num("DISK_TOTAL_KB")
    mem_pct = round(mem_used / mem_total * 100, 1) if mem_used is not None and mem_total else None
    disk_pct = num("DISK_PCT")
    if disk_pct is None and disk_used_kb is not None and disk_total_kb:
        disk_pct = round(disk_used_kb / disk_total_kb * 100, 1)
    cpus_num = num("CPUS")
    status = {
        "id": sid,
        "ok": result["ok"],
        "latency_ms": result["duration_ms"],
        "exit_code": result["exit_code"],
        "error": None if result["ok"] else (result["stderr"] or result["stdout"]).strip()[-600:],
        "checked_at": int(time.time()),
        "hostname": parsed.get("HOST", ""),
        "uptime": parsed.get("UPTIME", ""),
        "load": parsed.get("LOAD", ""),
        "memory": parsed.get("MEM", ""),
        "disk": parsed.get("DISK", ""),
        "cpus": parsed.get("CPUS", ""),
        "kernel": parsed.get("KERNEL", ""),
        "whoami": parsed.get("WHOAMI", ""),
        "load1": num("LOAD1"),
        "load5": num("LOAD5"),
        "load15": num("LOAD15"),
        "mem_used_mb": mem_used,
        "mem_total_mb": mem_total,
        "mem_pct": mem_pct,
        "disk_used_kb": disk_used_kb,
        "disk_total_kb": disk_total_kb,
        "disk_pct": disk_pct,
        "cpu_count": int(cpus_num) if cpus_num is not None else None,
    }
    with _status_lock:
        _status_cache[sid] = (time.monotonic(), status)
    return status


def check_all_status(force: bool = False, servers: list[dict] | None = None) -> dict[str, dict]:
    servers = load_servers() if servers is None else servers
    results: dict[str, dict] = {}
    if not servers:
        return results
    with ThreadPoolExecutor(max_workers=min(12, max(1, len(servers)))) as pool:
        futures = {pool.submit(check_status, s, force): str(s["id"]) for s in servers}
        for fut, sid in futures.items():
            try:
                results[sid] = fut.result()
            except Exception as exc:  # pragma: no cover - defensive
                results[sid] = {
                    "id": sid,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "checked_at": int(time.time()),
                }
    return results


def _parse_compose_labels(labels: str) -> dict:
    out = {}
    for part in (labels or "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip()
            if k.startswith("com.docker.compose."):
                out[k] = v.strip()
    return out


_DOCKER_PREFIX_RE = re.compile(r"^(?:sudo(?: -n)?|DOCKER_HOST=unix:///[A-Za-z0-9._/\-]+\.sock)$")


def _docker_prefix(raw) -> str:
    """Return a shell-safe prefix for docker commands discovered on a server."""
    prefix = str(raw or "").strip()
    if not prefix or len(prefix) > 200:
        return ""
    if not _DOCKER_PREFIX_RE.match(prefix):
        return ""
    return prefix + " "


def _docker_prefix_for_container(server: dict, name: str) -> str:
    try:
        res = discover_workloads_for_server(server)
    except Exception:
        return ""
    for container in res.get("docker") or []:
        if str(container.get("name") or "") == name:
            return _docker_prefix(container.get("docker_prefix"))
    return ""


def _docker_prefix_for_discovery(res: dict) -> str:
    prefix = _docker_prefix(res.get("docker_prefix"))
    if prefix:
        return prefix
    for container in res.get("docker") or []:
        prefix = _docker_prefix(container.get("docker_prefix"))
        if prefix:
            return prefix
    mode = str(res.get("docker_mode") or "")
    if mode == "sudo":
        return "sudo -n "
    return ""


def discover_server_workloads(server: dict) -> dict:
    sid = str(server["id"])
    result = run_remote(
        sid, DISCOVERY_SCRIPT, timeout=SSH_CONNECT_TIMEOUT + 8, server=server
    )
    services: list[dict] = []
    docker: list[dict] = []
    docker_error: str | None = None
    docker_installed: bool | None = None
    docker_mode = ""
    docker_prefix = ""
    if not result["ok"]:
        err = (result["stderr"] or result["stdout"] or "discovery failed").strip()
        return {
            "services": services,
            "docker": docker,
            "error": err[-400:],
            "docker_error": None,
            "docker_installed": None,
            "docker_mode": "",
            "docker_prefix": "",
        }

    section = None
    for raw_line in result["stdout"].splitlines():
        line = raw_line.rstrip("\r")
        if line.strip() == "===SERVICES===":
            section = "services"
            continue
        if line.strip() == "===DOCKER===":
            section = "docker"
            continue
        if line.startswith("__OPSDECK_DOCKER_MISSING__"):
            docker_installed = False
            continue
        if line.startswith("__OPSDECK_DOCKER_PREFIX__"):
            docker_prefix = line[len("__OPSDECK_DOCKER_PREFIX__"):].strip()
            docker_installed = True
            continue
        if line.startswith("__OPSDECK_DOCKER_MODE__"):
            docker_mode = line[len("__OPSDECK_DOCKER_MODE__"):].strip()
            continue
        if line.startswith("__OPSDECK_DOCKER_ERROR__"):
            docker_error = line[len("__OPSDECK_DOCKER_ERROR__"):].strip()[:400] or "docker discovery failed"
            docker_installed = True
            continue
        if section == "services" and line.startswith("SVC\t"):
            parts = line.split("\t")
            if len(parts) >= 5 and parts[1]:
                services.append({
                    "server": sid,
                    "name": parts[1].strip(),
                    "active": parts[2].strip(),
                    "sub": parts[3].strip(),
                    "description": " ".join(parts[4:]).strip(),
                })
        elif section == "docker" and line.strip().startswith("{"):
            try:
                obj = json.loads(line.strip())
            except Exception:
                continue
            name = str(obj.get("Names") or "").lstrip("/").split(",")[0].strip()
            if not name:
                continue
            labels_raw = str(obj.get("Labels") or "")
            labels = _parse_compose_labels(labels_raw)
            compose_project = labels.get("com.docker.compose.project", "")
            docker.append({
                "server": sid,
                "name": name,
                "id": str(obj.get("ID") or "")[:12],
                "image": str(obj.get("Image") or ""),
                "state": str(obj.get("State") or "").lower(),
                "status": str(obj.get("Status") or ""),
                "ports": str(obj.get("Ports") or ""),
                "compose_project": compose_project,
                "compose_workdir": labels.get(
                    "com.docker.compose.project.working_dir", ""
                ) if compose_project else "",
                "compose_config": labels.get(
                    "com.docker.compose.project.config_files", ""
                ) if compose_project else "",
                # Prefix needed to talk to the daemon this container was found on
                # (empty for direct access, "sudo -n " or a DOCKER_HOST=... prefix).
                "docker_prefix": docker_prefix,
                "docker_mode": docker_mode or ("direct" if docker_prefix == "" else ""),
            })
    if docker_installed is None:
        docker_installed = bool(docker or docker_error)
    return {
        "services": services,
        "docker": docker,
        "error": None,
        "docker_error": docker_error,
        "docker_installed": docker_installed,
        "docker_mode": docker_mode,
        "docker_prefix": docker_prefix,
    }


def discover_all_workloads(force: bool = False) -> dict:
    global _workloads_cache
    now = time.monotonic()
    if not force:
        with _workloads_lock:
            cached = _workloads_cache
        if cached and (now - cached[0]) < WORKLOADS_TTL:
            return cached[1]

    servers = load_servers()
    with _status_lock:
        status_snapshot = {k: v[1] for k, v in _status_cache.items()}

    to_scan = []
    skipped = []
    for s in servers:
        sid = str(s["id"])
        st = status_snapshot.get(sid)
        if st is not None and not st.get("ok"):
            skipped.append(sid)
            continue
        to_scan.append(s)

    services: list[dict] = []
    docker: list[dict] = []
    errors: dict[str, str] = {}
    docker_errors: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=min(12, max(1, len(to_scan)))) as pool:
        futures = {pool.submit(discover_server_workloads, s): str(s["id"]) for s in to_scan}
        for fut, sid in futures.items():
            try:
                res = fut.result()
            except Exception as exc:  # pragma: no cover - defensive
                errors[sid] = f"{type(exc).__name__}: {exc}"
                continue
            services.extend(res["services"])
            docker.extend(res["docker"])
            if res.get("error"):
                errors[sid] = res["error"]
            elif res.get("docker_error"):
                docker_errors[sid] = res["docker_error"]

    services.sort(key=lambda x: (x["server"].lower(), x["name"].lower()))
    docker.sort(key=lambda x: (x["server"].lower(), x["name"].lower()))
    result = {
        "ok": True,
        "services": services,
        "docker": docker,
        "scanned": [str(s["id"]) for s in to_scan],
        "skipped": skipped,
        "errors": errors,
        "docker_errors": docker_errors,
        "scanned_at": int(time.time()),
    }
    with _workloads_lock:
        _workloads_cache = (time.monotonic(), result)
    return result


def discover_workloads_for_server(server: dict, force: bool = False) -> dict:
    sid = str(server["id"])
    now = time.monotonic()
    if not force:
        with _server_workloads_lock:
            cached = _server_workloads_cache.get(sid)
        if cached:
            failed = (
                bool(cached[1].get("error"))
                or bool(cached[1].get("errors"))
                or bool(cached[1].get("docker_error"))
            )
            if (now - cached[0]) < WORKLOADS_TTL or failed:
                return cached[1]
    res = discover_server_workloads(server)
    result = {
        "ok": True,
        "services": res["services"],
        "docker": res["docker"],
        "scanned": [sid],
        "skipped": [],
        "errors": {sid: res["error"]} if res.get("error") else {},
        "docker_error": res.get("docker_error"),
        "docker_installed": res.get("docker_installed"),
        "docker_mode": res.get("docker_mode") or "",
        "docker_prefix": res.get("docker_prefix") or "",
        "scanned_at": int(time.time()),
    }
    with _server_workloads_lock:
        _server_workloads_cache[sid] = (time.monotonic(), result)
    return result


def get_server_insights(server: dict, force: bool = False) -> dict:
    sid = str(server["id"])
    now = time.monotonic()
    if not force:
        with _insights_lock:
            cached = _insights_cache.get(sid)
        if cached and (now - cached[0]) < INSIGHTS_TTL:
            return cached[1]

    result = run_remote(sid, INSIGHTS_SCRIPT, timeout=25, server=server)
    if not result["ok"]:
        err = (result["stderr"] or result["stdout"] or "insights check failed").strip()
        payload = {
            "server": sid,
            "available": False,
            "error": err[-500:],
            "cpu": [],
            "mem": [],
            "disk": [],
            "cpu_count": None,
            "disk_total_kb": None,
            "disk_used_kb": None,
            "disk_avail_kb": None,
            "disk_pct": None,
            "collected_at": int(time.time()),
        }
    else:
        cpu: list[dict] = []
        mem: list[dict] = []
        disk: list[dict] = []
        disk_entries: list[dict] = []
        cpu_count: int | None = None
        disk_total_kb: int | None = None
        disk_used_kb: int | None = None
        disk_avail_kb: int | None = None
        section = None
        for raw_line in result["stdout"].splitlines():
            line = raw_line.strip()
            if line in ("===CPUS===", "===CPU===", "===MEM===", "===DISK_TOTAL===",
                        "===DISK_USED===", "===DISK_AVAIL===", "===DISK==="):
                section = line.strip("=").lower()
                continue
            if not line:
                continue
            if section == "cpus":
                try:
                    cpu_count = max(1, int(line.split()[0]))
                except (ValueError, IndexError):
                    pass
            elif section == "cpu":
                parts = line.split(None, 3)
                if len(parts) < 4:
                    continue
                try:
                    pid = int(parts[0])
                    pcpu = float(parts[2])
                except ValueError:
                    continue
                cpu.append({
                    "pid": pid,
                    "user": parts[1],
                    "cpu_pct": round(pcpu, 1),
                    "name": parts[3].strip(),
                })
            elif section == "mem":
                parts = line.split(None, 4)
                if len(parts) < 5:
                    continue
                try:
                    pid = int(parts[0])
                    pmem = float(parts[2])
                    rss_kb = int(parts[3])
                except ValueError:
                    continue
                mem.append({
                    "pid": pid,
                    "user": parts[1],
                    "mem_pct": pmem,
                    "rss_mb": round(rss_kb / 1024.0, 1),
                    "name": parts[4].strip(),
                })
            elif section == "disk_total":
                try:
                    disk_total_kb = int(line.split()[0])
                except (ValueError, IndexError):
                    pass
            elif section == "disk_used":
                try:
                    disk_used_kb = int(line.split()[0])
                except (ValueError, IndexError):
                    pass
            elif section == "disk_avail":
                try:
                    disk_avail_kb = int(line.split()[0])
                except (ValueError, IndexError):
                    pass
            elif section == "disk":
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                try:
                    size_kb = int(parts[0])
                except ValueError:
                    continue
                disk_entries.append({
                    "path": parts[1].strip(),
                    "size_mb": round(size_kb / 1024.0, 1),
                    "size_kb": size_kb,
                })
        # ps %CPU is per core; normalize to a share of the whole machine.
        cores = cpu_count or 1
        for item in cpu:
            item["cpu_share_pct"] = round(min(100.0, item["cpu_pct"] / cores), 1)
        cpu.sort(key=lambda x: x["cpu_pct"], reverse=True)
        # du reports depth-1 directories plus depth-2 entries. Keep the top
        # level directories and annotate each with its largest direct child.
        top_dirs: dict[str, dict] = {}
        top_children: dict[str, dict] = {}
        for item in disk_entries:
            path = item["path"]
            if not path.startswith("/"):
                continue
            rel = path.lstrip("/").rstrip("/")
            if not rel:
                continue
            parts = rel.split("/")
            if len(parts) == 1:
                top_dirs[path] = item
            elif len(parts) == 2:
                parent = "/" + parts[0]
                prev = top_children.get(parent)
                if prev is None or item["size_kb"] > prev["size_kb"]:
                    top_children[parent] = item
        for path, item in top_dirs.items():
            child = top_children.get(path)
            if child:
                parent_size = item["size_kb"]
                item["top_child"] = {
                    "path": child["path"],
                    "size_mb": child["size_mb"],
                    "size_kb": child["size_kb"],
                    "pct_of_parent": (
                        round(child["size_kb"] / parent_size * 100, 1)
                        if parent_size > 0 else None
                    ),
                }
            else:
                item["top_child"] = None
        disk = sorted(top_dirs.values(), key=lambda x: x["size_kb"], reverse=True)
        if disk_total_kb:
            for item in disk:
                item["pct"] = round(item["size_kb"] / disk_total_kb * 100, 1)
        disk_pct = (
            round(disk_used_kb / disk_total_kb * 100, 1)
            if disk_total_kb and disk_used_kb is not None
            else None
        )
        payload = {
            "server": sid,
            "available": True,
            "error": None,
            "cpu": cpu[:10],
            "mem": mem[:10],
            "disk": disk[:12],
            "cpu_count": cpu_count,
            "disk_total_kb": disk_total_kb,
            "disk_used_kb": disk_used_kb,
            "disk_avail_kb": disk_avail_kb,
            "disk_pct": disk_pct,
            "collected_at": int(time.time()),
        }
    with _insights_lock:
        _insights_cache[sid] = (time.monotonic(), payload)
    return payload


def _write_yaml_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(
            yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True),
            encoding="utf-8",
        )
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _parse_bool(value, label: str = "value") -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{label} must be true or false")


def _parse_threshold(value, key: str) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be a number") from exc
    if key in ("mem_pct", "disk_pct"):
        if not (1 <= num <= 100):
            raise ValueError(f"{key} must be between 1 and 100")
    elif key == "load_pct":
        if not (1 <= num <= 10000):
            raise ValueError("load_pct must be between 1 and 10000")
    elif key == "latency_ms":
        if not (50 <= num <= 600000):
            raise ValueError("latency_ms must be between 50 and 600000")
    return num


def normalize_alert_config(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError("alert config must be an object")
    thresholds = dict(DEFAULT_ALERT_THRESHOLDS)
    raw_t = data.get("thresholds")
    if raw_t is not None:
        if not isinstance(raw_t, dict):
            raise ValueError("thresholds must be an object")
        if "offline" in raw_t:
            thresholds["offline"] = _parse_bool(raw_t["offline"], "offline")
        for key in NUMERIC_ALERT_KEYS:
            if key in raw_t and raw_t[key] not in (None, ""):
                thresholds[key] = _parse_threshold(raw_t[key], key)

    servers_out: dict[str, dict] = {}
    raw_servers = data.get("servers") or {}
    if not isinstance(raw_servers, dict):
        raise ValueError("servers overrides must be an object")
    for sid, override in raw_servers.items():
        sid = str(sid)
        if not SERVER_ID_RE.match(sid):
            raise ValueError(f"invalid server id in overrides: {sid!r}")
        if not isinstance(override, dict):
            continue
        clean: dict = {}
        if "offline" in override and override["offline"] not in (None, ""):
            clean["offline"] = _parse_bool(override["offline"], "offline")
        for key in NUMERIC_ALERT_KEYS:
            if key in override and override[key] not in (None, ""):
                clean[key] = _parse_threshold(override[key], key)
        if clean:
            servers_out[sid] = clean
    return {"thresholds": thresholds, "servers": servers_out}


def load_alert_config() -> dict:
    with _alerts_lock:
        raw = None
        if ALERTS_FILE.exists():
            try:
                raw = yaml.safe_load(ALERTS_FILE.read_text(encoding="utf-8"))
            except Exception:
                raw = None
        try:
            return normalize_alert_config(raw or {})
        except ValueError:
            return normalize_alert_config({})


def save_alert_config(data: dict) -> dict:
    cfg = normalize_alert_config(data)
    with _alerts_lock:
        _write_yaml_atomic(ALERTS_FILE, cfg)
    return cfg


def _normalize_watchlist(raw) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    if not isinstance(raw, dict):
        return out
    items = raw.get("watchlist", raw)
    if not isinstance(items, dict):
        return out
    for sid, entries in items.items():
        sid = str(sid)
        if not isinstance(entries, list):
            continue
        seen: set[tuple[str, str]] = set()
        clean: list[dict] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            typ = str(entry.get("type") or "").strip()
            name = str(entry.get("name") or "").strip()
            if typ == "service":
                if not UNIT_RE.match(name):
                    continue
            elif typ == "docker":
                if not DOCKER_NAME_RE.match(name):
                    continue
            else:
                continue
            key = (typ, name)
            if key in seen:
                continue
            seen.add(key)
            clean.append({"type": typ, "name": name})
        if clean:
            out[sid] = clean
    return out


def load_watchlist() -> dict[str, list[dict]]:
    with _watchlist_lock:
        if not WATCHLIST_FILE.exists():
            return {}
        try:
            raw = yaml.safe_load(WATCHLIST_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
        return _normalize_watchlist(raw)


def save_watchlist(watchlist: dict[str, list[dict]]) -> None:
    with _watchlist_lock:
        _write_yaml_atomic(WATCHLIST_FILE, {"watchlist": _normalize_watchlist(watchlist)})


def update_watchlist(sid: str, typ: str, name: str, pinned: bool) -> dict[str, list[dict]]:
    server_by_id(sid)
    typ = str(typ or "").strip()
    name = str(name or "").strip()
    if typ == "service":
        if not UNIT_RE.match(name):
            raise ValueError("invalid service name")
    elif typ == "docker":
        if not DOCKER_NAME_RE.match(name):
            raise ValueError("invalid container name")
    else:
        raise ValueError("type must be 'service' or 'docker'")
    watch = load_watchlist()
    current = watch.get(sid, [])
    filtered = [e for e in current if not (e["type"] == typ and e["name"] == name)]
    if pinned:
        filtered.append({"type": typ, "name": name})
    if filtered:
        watch[sid] = filtered
    else:
        watch.pop(sid, None)
    save_watchlist(watch)
    return watch


def _status_snapshot() -> dict[str, dict]:
    with _status_lock:
        return {k: v[1] for k, v in _status_cache.items()}


def _cached_workloads(sid: str) -> dict | None:
    with _server_workloads_lock:
        cached = _server_workloads_cache.get(str(sid))
    return cached[1] if cached else None


def _refresh_pinned_workloads(snapshot: dict[str, dict], watch: dict[str, list[dict]]) -> None:
    """Scan online servers that have pinned workloads (uses short cache TTL)."""
    targets = []
    for s in load_servers():
        sid = str(s["id"])
        if not watch.get(sid):
            continue
        st = snapshot.get(sid)
        if not st or not st.get("ok"):
            continue
        targets.append(s)
    if not targets:
        return
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        futures = [pool.submit(discover_workloads_for_server, s, False) for s in targets]
        for fut in futures:
            try:
                fut.result()
            except Exception:
                pass


def _eval_watch_item(sid: str, typ: str, name: str, snapshot: dict, wl: dict | None) -> tuple[str, str]:
    st = snapshot.get(sid)
    if st and not st.get("ok"):
        return "offline", "server unreachable"
    if wl is None:
        return "unknown", "not scanned yet"
    if typ == "service":
        item = next((x for x in wl.get("services", []) if x.get("name") == name), None)
        if item is None:
            return "missing", "service not found in running/failed units"
        detail = f"{item.get('active', '?')}/{item.get('sub', '?')}"
        up = item.get("active") == "active" and item.get("sub") == "running"
        return ("up" if up else "down"), detail
    item = next((x for x in wl.get("docker", []) if x.get("name") == name), None)
    if item is None:
        return "missing", "container not found"
    state = str(item.get("state") or "").lower()
    detail = item.get("status") or state or "unknown"
    return ("up" if state == "running" else "down"), detail


def evaluate_watchlist(snapshot: dict[str, dict] | None = None, watch: dict | None = None) -> list[dict]:
    snapshot = snapshot if snapshot is not None else _status_snapshot()
    watch = watch if watch is not None else load_watchlist()
    items: list[dict] = []
    for sid in sorted(watch.keys()):
        wl = _cached_workloads(sid)
        for entry in watch[sid]:
            status, detail = _eval_watch_item(sid, entry["type"], entry["name"], snapshot, wl)
            items.append({
                "server": sid,
                "type": entry["type"],
                "name": entry["name"],
                "status": status,
                "detail": detail,
            })
    return items


def evaluate_alerts(
    snapshot: dict[str, dict] | None = None,
    config: dict | None = None,
    watch_eval: list[dict] | None = None,
) -> list[dict]:
    snapshot = snapshot if snapshot is not None else _status_snapshot()
    config = config if config is not None else load_alert_config()
    if watch_eval is None:
        watch_eval = evaluate_watchlist(snapshot)
    base_thresholds = config.get("thresholds") or DEFAULT_ALERT_THRESHOLDS
    overrides = config.get("servers") or {}
    alerts: list[dict] = []
    for srv in load_servers():
        sid = str(srv["id"])
        st = snapshot.get(sid)
        if not st:
            continue
        eff = {**base_thresholds, **(overrides.get(sid) or {})}
        if not st.get("ok"):
            if eff.get("offline", True):
                alerts.append({
                    "id": f"{sid}|offline",
                    "server": sid,
                    "type": "offline",
                    "severity": "critical",
                    "title": "Server unreachable",
                    "message": "SSH connection failed",
                    "detail": (st.get("error") or "")[:300],
                    "value": None,
                    "threshold": None,
                })
            continue
        mem_pct = st.get("mem_pct")
        if mem_pct is not None and mem_pct >= eff["mem_pct"]:
            alerts.append({
                "id": f"{sid}|mem",
                "server": sid,
                "type": "memory",
                "severity": "critical" if mem_pct >= eff["mem_pct"] + 8 else "warning",
                "title": "High memory usage",
                "message": f"Memory at {mem_pct}% (threshold {eff['mem_pct']:g}%)",
                "detail": st.get("memory") or "",
                "value": mem_pct,
                "threshold": eff["mem_pct"],
                "unit": "%",
            })
        disk_pct = st.get("disk_pct")
        if disk_pct is not None and disk_pct >= eff["disk_pct"]:
            alerts.append({
                "id": f"{sid}|disk",
                "server": sid,
                "type": "disk",
                "severity": "critical" if disk_pct >= eff["disk_pct"] + 8 else "warning",
                "title": "High disk usage",
                "message": f"Root disk at {disk_pct}% (threshold {eff['disk_pct']:g}%)",
                "detail": st.get("disk") or "",
                "value": disk_pct,
                "threshold": eff["disk_pct"],
                "unit": "%",
            })
        cpu_pct = cpu_load_percent(st)
        if cpu_pct is not None and cpu_pct >= eff["load_pct"]:
            alerts.append({
                "id": f"{sid}|load",
                "server": sid,
                "type": "load",
                "severity": "critical" if cpu_pct >= eff["load_pct"] * 1.5 else "warning",
                "title": "High CPU load",
                "message": f"Load at {cpu_pct}% of {st.get('cpu_count')} cores (threshold {eff['load_pct']:g}%)",
                "detail": st.get("load") or "",
                "value": cpu_pct,
                "threshold": eff["load_pct"],
                "unit": "%",
            })
        latency = st.get("latency_ms")
        if latency is not None and latency >= eff["latency_ms"]:
            alerts.append({
                "id": f"{sid}|latency",
                "server": sid,
                "type": "latency",
                "severity": "warning",
                "title": "Slow SSH connection",
                "message": f"Latency {int(latency)} ms (threshold {eff['latency_ms']:g} ms)",
                "detail": "",
                "value": latency,
                "threshold": eff["latency_ms"],
                "unit": "ms",
            })
    for item in watch_eval:
        if item["status"] not in ("down", "missing"):
            continue
        st = snapshot.get(item["server"])
        if not st or not st.get("ok"):
            continue
        alerts.append({
            "id": f"{item['server']}|watch|{item['type']}|{item['name']}",
            "server": item["server"],
            "type": "watchlist",
            "severity": "critical" if item["status"] == "down" else "warning",
            "title": f"Pinned {item['type']} {item['status']}",
            "message": f"{item['name']} is {item['status']} ({item['detail']})",
            "detail": f"Health watchlist · {item['type']}",
            "value": None,
            "threshold": None,
        })
    severity_rank = {"critical": 0, "warning": 1}
    type_rank = {"watchlist": 0, "memory": 1, "disk": 1, "load": 1, "latency": 2, "offline": 3}
    alerts.sort(
        key=lambda a: (
            severity_rank.get(a["severity"], 2),
            type_rank.get(a["type"], 2),
            a["server"].lower(),
            a["type"],
        )
    )
    return alerts


def cpu_load_percent(st: dict) -> float | None:
    try:
        load1 = float(st.get("load1"))
        cores = float(st.get("cpu_count"))
    except (TypeError, ValueError):
        return None
    if not cores or cores <= 0:
        return None
    return round(load1 / cores * 100, 1)


def alerts_payload() -> dict:
    snapshot = _status_snapshot()
    config = load_alert_config()
    watch = load_watchlist()
    _refresh_pinned_workloads(snapshot, watch)
    snapshot = _status_snapshot()
    watch_eval = evaluate_watchlist(snapshot, watch)
    alerts = evaluate_alerts(snapshot, config, watch_eval)
    return {
        "ok": True,
        "config": config,
        "alerts": alerts,
        "watchlist": watch_eval,
        "evaluated_at": int(time.time()),
    }


def _compose_base_from_info(info: dict) -> str:
    project = str(info.get("compose_project") or "").strip()
    if not PROJECT_RE.match(project):
        raise ValueError(f"invalid compose project name: {project!r}")
    args = ["docker", "compose", "-p", project]
    config = str(info.get("compose_config") or "").strip()
    if config:
        files = [f.strip() for f in config.split(",") if f.strip()]
        for f in files:
            if "\n" in f or "\r" in f:
                continue
            args += ["-f", f]
    base = _docker_prefix(info.get("docker_prefix")) + " ".join(shlex.quote(a) for a in args)
    workdir = str(info.get("compose_workdir") or "").strip()
    if workdir and "\n" not in workdir and "\r" not in workdir:
        return f"cd {shlex.quote(workdir)} && {base}"
    return base


def find_compose_info(server: dict, project: str, force: bool = False) -> dict:
    project = str(project or "").strip()
    if not PROJECT_RE.match(project):
        raise ValueError("invalid compose project")
    res = discover_workloads_for_server(server, force=force)
    for container in res.get("docker", []):
        if str(container.get("compose_project") or "") == project:
            return {
                "compose_project": project,
                "compose_workdir": container.get("compose_workdir") or "",
                "compose_config": container.get("compose_config") or "",
                "docker_prefix": container.get("docker_prefix") or res.get("docker_prefix") or "",
            }
    raise ValueError(f"compose project not found: {project!r}")


def _invalidate_server_workloads(sid: str) -> None:
    with _server_workloads_lock:
        _server_workloads_cache.pop(str(sid), None)


def build_log_command(server: dict, kind: str, name: str, project: str, tail: int) -> str:
    tail = max(10, min(int(tail), 2000))
    if kind == "service":
        name = str(name or "").strip()
        if not UNIT_RE.match(name):
            raise ValueError("invalid service name")
        return f"journalctl -u {shlex.quote(name)} -n {tail} --no-pager -f"
    if kind == "docker":
        name = str(name or "").strip()
        if not DOCKER_NAME_RE.match(name):
            raise ValueError("invalid container name")
        prefix = _docker_prefix_for_container(server, name)
        return f"{prefix}docker logs --tail {tail} -f {shlex.quote(name)} 2>&1"
    if kind == "compose":
        info = find_compose_info(server, project)
        base = _compose_base_from_info(info)
        return f"{base} logs --tail {tail} -f"
    raise ValueError("kind must be service, docker or compose")


def perform_workload_action(server: dict, data: dict) -> dict:
    sid = str(server["id"])
    kind = str(data.get("kind") or "").strip()
    action = str(data.get("action") or "").strip()
    name = str(data.get("name") or "").strip()
    project = str(data.get("project") or "").strip()
    try:
        timeout = float(data.get("timeout") or 120)
    except (TypeError, ValueError):
        timeout = 120.0
    timeout = max(5.0, min(timeout, 600.0))
    affected: list[str] = []
    cmd = ""
    state_changing = True

    if kind == "service":
        if not UNIT_RE.match(name):
            raise ValueError("invalid service name")
        if action not in ("start", "stop", "restart", "reload", "enable", "disable"):
            raise ValueError("unsupported service action")
        cmd = f"systemctl {action} {shlex.quote(name)}"
        affected = [name]

    elif kind == "docker":
        if not DOCKER_NAME_RE.match(name):
            raise ValueError("invalid container name")
        if action not in ("start", "stop", "restart"):
            raise ValueError("unsupported container action")
        prefix = _docker_prefix_for_container(server, name)
        cmd = f"{prefix}docker {action} {shlex.quote(name)}"
        affected = [name]

    elif kind == "compose":
        info = find_compose_info(server, project)
        base = _compose_base_from_info(info)
        action_map = {
            "up": f"{base} up -d",
            "down": f"{base} down",
            "restart": f"{base} restart",
            "stop": f"{base} stop",
            "start": f"{base} start",
            "pull_up": f"{base} pull && {base} up -d",
            "ps": f"{base} ps",
        }
        if action not in action_map:
            raise ValueError("unsupported compose action")
        cmd = action_map[action]
        affected = [project]
        if action in ("ps",):
            state_changing = False

    elif kind == "bulk":
        res = discover_workloads_for_server(server, force=True)
        if res.get("error") and not res.get("services") and not res.get("docker"):
            return {
                "ok": False,
                "exit_code": -1,
                "stdout": "",
                "stderr": str(res.get("error")),
                "duration_ms": 0,
                "id": sid,
                "kind": kind,
                "action": action,
                "affected": [],
            }
        services = res.get("services", [])
        docker = res.get("docker", [])
        bulk_docker_prefix = _docker_prefix_for_discovery(res)
        if action in ("services_failed_start", "services_failed_restart"):
            names = [
                s["name"] for s in services
                if (s.get("active") == "failed" or s.get("sub") == "failed") and UNIT_RE.match(str(s.get("name") or ""))
            ]
            if not names:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "No failed services found.",
                    "stderr": "",
                    "duration_ms": 0,
                    "id": sid,
                    "kind": kind,
                    "action": action,
                    "affected": [],
                }
            verb = "start" if action == "services_failed_start" else "restart"
            cmd = f"systemctl {verb} " + " ".join(shlex.quote(n) for n in names)
            affected = names
        elif action == "docker_start_stopped":
            names = [
                c["name"] for c in docker
                if str(c.get("state") or "").lower() in ("exited", "created", "dead")
                and DOCKER_NAME_RE.match(str(c.get("name") or ""))
            ]
            if not names:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "No stopped containers found.",
                    "stderr": "",
                    "duration_ms": 0,
                    "id": sid,
                    "kind": kind,
                    "action": action,
                    "affected": [],
                }
            cmd = f"{bulk_docker_prefix}docker start " + " ".join(shlex.quote(n) for n in names)
            affected = names
        elif action == "docker_restart_all":
            names = [c["name"] for c in docker if DOCKER_NAME_RE.match(str(c.get("name") or ""))]
            if not names:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "No containers found.",
                    "stderr": "",
                    "duration_ms": 0,
                    "id": sid,
                    "kind": kind,
                    "action": action,
                    "affected": [],
                }
            cmd = f"{bulk_docker_prefix}docker restart " + " ".join(shlex.quote(n) for n in names)
            affected = names
        elif action == "docker_stop_all":
            names = [
                c["name"] for c in docker
                if str(c.get("state") or "").lower() == "running"
                and DOCKER_NAME_RE.match(str(c.get("name") or ""))
            ]
            if not names:
                return {
                    "ok": True,
                    "exit_code": 0,
                    "stdout": "No running containers found.",
                    "stderr": "",
                    "duration_ms": 0,
                    "id": sid,
                    "kind": kind,
                    "action": action,
                    "affected": [],
                }
            cmd = f"{bulk_docker_prefix}docker stop " + " ".join(shlex.quote(n) for n in names)
            affected = names
        else:
            raise ValueError("unsupported bulk action")

    elif kind == "maintenance":
        maintenance = {
            "docker_df": "docker system df",
            "docker_prune_containers": "docker container prune -f",
            "docker_prune_images": "docker image prune -af",
            "docker_prune_builder": "docker builder prune -af",
            "journal_vacuum": "journalctl --vacuum-time=7d --no-pager",
        }
        if action not in maintenance:
            raise ValueError("unsupported maintenance action")
        prefix = ""
        if action.startswith("docker_"):
            try:
                wres = discover_workloads_for_server(server)
                prefix = _docker_prefix_for_discovery(wres)
            except Exception:
                prefix = ""
        cmd = prefix + maintenance[action]
        if action == "docker_df":
            state_changing = False

    else:
        raise ValueError("kind must be service, docker, compose, bulk or maintenance")

    result = run_remote(sid, cmd, timeout=timeout, server=server)
    if state_changing:
        _invalidate_server_workloads(sid)
        _invalidate_server_domains(sid)
        with _status_lock:
            _status_cache.pop(sid, None)
    return {
        **result,
        "id": sid,
        "kind": kind,
        "action": action,
        "affected": affected,
    }


def stream_logs(handler: "Handler", qs: dict) -> None:
    sid = (qs.get("id") or [""])[0]
    kind = (qs.get("kind") or ["docker"])[0]
    name = (qs.get("name") or [""])[0]
    project = (qs.get("project") or [""])[0]
    try:
        tail = int((qs.get("tail") or ["200"])[0])
    except (TypeError, ValueError):
        tail = 200
    if not sid:
        raise ValueError("id is required")
    srv = server_by_id(sid)
    command = build_log_command(srv, kind, name, project, tail)
    env, cred_path = _askpass_setup(srv)
    remote_cmd, stdin_data = _wrap_remote_command(srv, command)
    proc = None
    try:
        proc = subprocess.Popen(
            ssh_base(srv) + [sid, remote_cmd],
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            bufsize=0,
            start_new_session=True,
        )
        if stdin_data is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_data)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass
    except Exception:
        _cleanup(cred_path)
        raise

    def send_event(payload: dict | None = None, raw: bytes | None = None) -> None:
        if raw is not None:
            handler.wfile.write(raw)
        else:
            handler.wfile.write(f"data: {json.dumps(payload)}\n\n".encode("utf-8"))
        handler.wfile.flush()

    try:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
        handler.send_header("Cache-Control", "no-cache, no-store")
        handler.send_header("Connection", "keep-alive")
        handler.send_header("X-Accel-Buffering", "no")
        handler.end_headers()
        send_event(raw=b": connected\n\n")
        last_ping = time.monotonic()
        while True:
            ready, _, _ = select.select([proc.stdout], [], [], 1.0)
            if ready:
                raw_line = proc.stdout.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                send_event({"type": "line", "text": text})
                last_ping = time.monotonic()
            else:
                if proc.poll() is not None:
                    break
                if time.monotonic() - last_ping >= 8.0:
                    send_event(raw=b": ping\n\n")
                    last_ping = time.monotonic()
        code = proc.wait(timeout=3)
        send_event({"type": "exit", "code": code})
    except Exception:
        pass
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        _cleanup(cred_path)


def _invalidate_domains_cache() -> None:
    with _domains_lock:
        sids = set(_domains_cache) | set(_domains_version) | set(_domains_inflight)
        _domains_cache.clear()
        for sid in sids:
            _domains_version[sid] = _domains_version.get(sid, 0) + 1


def _invalidate_server_domains(sid: str) -> None:
    sid = str(sid)
    with _domains_lock:
        _domains_cache.pop(sid, None)
        _domains_version[sid] = _domains_version.get(sid, 0) + 1


def _cached_domains(sid: str) -> tuple[float, dict] | None:
    with _domains_lock:
        return _domains_cache.get(str(sid))


def _domains_worker(sid: str, server: dict, version: int) -> None:
    try:
        with _domains_semaphore:
            result = discover_server_domains(server)
    except Exception as exc:  # pragma: no cover - defensive
        result = {
            "id": sid,
            "ok": True,
            "reachable": False,
            "domains": [],
            "error": f"{type(exc).__name__}: {exc}"[:300],
            "checked_at": int(time.time()),
        }
    with _domains_lock:
        if _domains_version.get(sid, 0) == version:
            _domains_cache[sid] = (time.monotonic(), result)
        _domains_inflight.discard(sid)


def _start_domain_discovery(server: dict, force: bool = False) -> bool:
    sid = str(server["id"])
    now = time.monotonic()
    with _domains_lock:
        if sid in _domains_inflight:
            return False
        cached = _domains_cache.get(sid)
        if cached and not force:
            failed = cached[1].get("reachable") is False
            if (now - cached[0]) < DOMAINS_TTL or failed:
                return False
        _domains_inflight.add(sid)
        version = _domains_version.get(sid, 0)
    threading.Thread(
        target=_domains_worker,
        args=(sid, dict(server), version),
        daemon=True,
        name=f"opsdeck-domains-{sid}",
    ).start()
    return True


def _strip_nginx_comments(text: str) -> str:
    lines: list[str] = []
    for line in text.splitlines():
        quote: str | None = None
        escaped = False
        cut = len(line)
        for i, ch in enumerate(line):
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
            else:
                if ch in "\"'":
                    quote = ch
                elif ch == "#":
                    cut = i
                    break
        lines.append(line[:cut])
    return "\n".join(lines)


def _nginx_server_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    start_re = re.compile(r"(?<![A-Za-z0-9_])server\s*\{")
    n = len(text)
    for m in start_re.finditer(text):
        i = m.end()
        depth = 1
        quote: str | None = None
        escaped = False
        while i < n and depth > 0:
            ch = text[i]
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
            else:
                if ch in "\"'":
                    quote = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        if depth == 0:
            blocks.append(text[m.end():i - 1])
    return blocks


def _nginx_directives(body: str) -> list[str]:
    directives: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in body:
        if quote:
            if depth == 0:
                buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            if depth == 0:
                buf.append(ch)
            continue
        if ch == "{":
            depth += 1
            buf = []
            continue
        if ch == "}":
            if depth > 0:
                depth -= 1
            buf = []
            continue
        if depth > 0:
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                directives.append(stmt)
            buf = []
        else:
            buf.append(ch)
    return directives


def _nginx_tokens(rest: str) -> list[str]:
    try:
        return shlex.split(rest, comments=False, posix=True)
    except ValueError:
        return rest.split()


def _normalize_bind_host(host: str) -> str:
    host = host.strip().strip("\"'")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host in ("", "*"):
        return "0.0.0.0"
    if host == "localhost":
        return "127.0.0.1"
    return host


def _nginx_listen_port(tokens: list[str]) -> dict | None:
    if not tokens:
        return None
    addr = tokens[0].strip()
    if not addr or addr.startswith("unix:"):
        return None
    flags = {t.lower() for t in tokens[1:]}
    proto = "udp" if ("udp" in flags or "quic" in flags) else "tcp"
    host = "0.0.0.0"
    port: int | None = None
    if addr.startswith("["):
        m = re.match(r"^\[([^\]]*)\](?::(\d+))?$", addr)
        if not m:
            return None
        host = _normalize_bind_host(m.group(1))
        port = int(m.group(2)) if m.group(2) else 80
    elif ":" in addr:
        host_text, _, port_text = addr.rpartition(":")
        if not port_text.isdigit():
            return None
        host = _normalize_bind_host(host_text)
        port = int(port_text)
    elif addr.isdigit():
        port = int(addr)
    else:
        host = _normalize_bind_host(addr)
        port = 80
    if port is None or not (1 <= port <= 65535):
        return None
    return {"port": port, "proto": proto, "ips": [host]}


def _normalize_server_name(token: str) -> str | None:
    token = token.strip().strip("\"'")
    if not token:
        return None
    if token.startswith("."):
        token = "*" + token
    token = token.rstrip(".").lower()
    if not token or token in ("_", "localhost", "default_server") or token.isdigit():
        return None
    if token.startswith("~") or "$" in token:
        return None
    if "_" in token or re.fullmatch(r"\d+(?:\.\d+)*[a-z]?", token):
        return None
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", token) or ":" in token:
        return None
    if token.startswith("*."):
        rest = token[2:]
    else:
        if "*" in token:
            return None
        rest = token
    if not rest:
        return None
    label = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
    if not re.fullmatch(rf"{label}(?:\.{label})*", rest):
        return None
    return token


def _merge_port(ports: list[dict], item: dict) -> None:
    for existing in ports:
        if existing["port"] == item["port"] and existing["proto"] == item["proto"]:
            ips = existing.setdefault("ips", [])
            for ip in item.get("ips") or []:
                if ip not in ips:
                    ips.append(ip)
            return
    entry = {"port": item["port"], "proto": item["proto"], "ips": []}
    for ip in item.get("ips") or []:
        if ip not in entry["ips"]:
            entry["ips"].append(ip)
    ports.append(entry)


def _parse_nginx_dump(text: str) -> dict[str, list[dict]]:
    domains: dict[str, list[dict]] = {}
    clean = _strip_nginx_comments(text)
    for block in _nginx_server_blocks(clean):
        names: list[str] = []
        ports: list[dict] = []
        for stmt in _nginx_directives(block):
            parts = stmt.split(None, 1)
            if not parts:
                continue
            key = parts[0].lower()
            rest = parts[1] if len(parts) > 1 else ""
            if key == "server_name":
                for token in _nginx_tokens(rest):
                    name = _normalize_server_name(token)
                    if name and name not in names:
                        names.append(name)
            elif key == "listen":
                port = _nginx_listen_port(_nginx_tokens(rest))
                if port:
                    _merge_port(ports, port)
        if not names:
            continue
        if not ports:
            ports = [{"port": 80, "proto": "tcp", "ips": ["0.0.0.0"]}]
        for name in names:
            bucket = domains.setdefault(name, [])
            for port in ports:
                _merge_port(bucket, port)
    return domains


def _nginx_location_blocks(body: str) -> list[tuple[str, str]]:
    """Return (location_spec, block_body) pairs for location blocks in a server block."""
    out: list[tuple[str, str]] = []
    pattern = re.compile(r"(?<![A-Za-z0-9_])location\s+([^{};]+?)\s*\{")
    n = len(body)
    pos = 0
    while True:
        m = pattern.search(body, pos)
        if not m:
            break
        i = m.end()
        depth = 1
        quote: str | None = None
        escaped = False
        while i < n and depth > 0:
            ch = body[i]
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
            else:
                if ch in "\"'":
                    quote = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        if depth != 0:
            break
        out.append((m.group(1).strip(), body[m.end():i - 1]))
        pos = i
    return out


def _parse_proxy_target(raw: str) -> dict | None:
    target = (raw or "").strip().strip("\"'")
    if not target:
        return None
    scheme = ""
    host = ""
    port: int | None = None
    target_path = ""
    if "://" in target:
        try:
            parts = urllib.parse.urlsplit(target)
            scheme = (parts.scheme or "").lower()
            host = parts.hostname or ""
            try:
                port = parts.port
            except ValueError:
                port = None
            target_path = parts.path or ""
        except Exception:
            scheme = ""
            host = ""
    elif target.startswith("unix:"):
        return {
            "proxy_pass": target,
            "scheme": "unix",
            "target_host": target[5:].split(":", 1)[0],
            "target_port": None,
            "target_path": "",
        }
    if not scheme:
        scheme = "http"
    if port is None and not target.startswith("unix:") and "$" not in host:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return {
        "proxy_pass": target,
        "scheme": scheme,
        "target_host": host,
        "target_port": port,
        "target_path": target_path,
    }


def _nginx_location_label(spec: str) -> tuple[str, str]:
    tokens = _nginx_tokens(spec)
    if not tokens:
        return "", "/"
    modifiers = {"=", "~", "~*", "^~"}
    if tokens[0] in modifiers and len(tokens) > 1:
        modifier = tokens[0]
        path = " ".join(tokens[1:])
        return modifier, path
    return "", " ".join(tokens)


def _nginx_proxy_routes_by_domain(text: str) -> dict[str, list[dict]]:
    """Map server_name domains to their location -> proxy_pass upstream routes."""
    routes: dict[str, list[dict]] = {}
    clean = _strip_nginx_comments(text)
    for block in _nginx_server_blocks(clean):
        names: list[str] = []
        for stmt in _nginx_directives(block):
            parts = stmt.split(None, 1)
            if not parts or parts[0].lower() != "server_name":
                continue
            rest = parts[1] if len(parts) > 1 else ""
            for token in _nginx_tokens(rest):
                name = _normalize_server_name(token)
                if name and name not in names:
                    names.append(name)
        if not names:
            continue
        block_routes: list[dict] = []
        for spec, loc_body in _nginx_location_blocks(block):
            proxy_raw = None
            for stmt in _nginx_directives(loc_body):
                parts = stmt.split(None, 1)
                if not parts or parts[0].lower() != "proxy_pass":
                    continue
                rest = parts[1] if len(parts) > 1 else ""
                tokens = _nginx_tokens(rest)
                proxy_raw = (tokens[0] if tokens else rest).strip()
                break
            if not proxy_raw:
                continue
            parsed = _parse_proxy_target(proxy_raw)
            if not parsed:
                continue
            modifier, loc_path = _nginx_location_label(spec)
            location = f"{modifier} {loc_path}".strip() if modifier in ("=", "^~") else (
                f"{modifier} {loc_path}".strip() if modifier else loc_path
            )
            route = {
                "location": location or "/",
                "path": loc_path or "/",
                "modifier": modifier,
                **parsed,
            }
            if route not in block_routes:
                block_routes.append(route)
        if not block_routes:
            continue
        for name in names:
            bucket = routes.setdefault(name, [])
            for route in block_routes:
                if route not in bucket:
                    bucket.append(route)
    return routes


def _parse_docker_port_lines(text: str) -> dict[tuple[int, str], list[dict]]:
    mapping: dict[tuple[int, str], list[dict]] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)/(tcp|udp)\s*->\s*(.+):(\d+)\s*$", line, re.I)
        if not m:
            continue
        container_port = int(m.group(1))
        proto = m.group(2).lower()
        host_port = int(m.group(4))
        if not (1 <= host_port <= 65535):
            continue
        item = {"port": host_port, "proto": proto, "ips": [_normalize_bind_host(m.group(3))]}
        bucket = mapping.setdefault((container_port, proto), [])
        _merge_port(bucket, item)
    for bucket in mapping.values():
        bucket.sort(key=lambda p: (p["port"], p["proto"]))
    return mapping


def _ip_sort_key(ip: str) -> tuple:
    if ip in ("0.0.0.0", "::"):
        return (0, ip)
    if ip.startswith("127.") or ip == "::1":
        return (2, ip)
    return (1, ip)


def _dedupe_ports(ports: list[dict]) -> list[dict]:
    out: list[dict] = []
    for port in ports or []:
        _merge_port(out, port)
    for entry in out:
        entry["ips"] = sorted(set(entry.get("ips") or []), key=_ip_sort_key)
    return sorted(out, key=lambda p: (p["port"], p["proto"]))


def _combine_domains(domain_sources: list[tuple[dict, dict[str, list[dict]]]]) -> list[dict]:
    merged: dict[str, dict] = {}
    for source, dom_map in domain_sources:
        routes_map = source.get("routes_map") or {}
        for domain, listen_ports in dom_map.items():
            entry = merged.setdefault(domain, {"domain": domain, "ports": [], "sources": [], "routes": []})
            listen = _dedupe_ports(list(listen_ports))
            if source["type"] == "service":
                host_ports: list[dict] = []
                effective = listen
            else:
                host_map = source.get("host_map") or {}
                host_network = bool(source.get("host_network"))
                host_ports = []
                effective = []
                for listen_port in listen:
                    if host_network:
                        mapped = [listen_port]
                    else:
                        mapped = host_map.get((listen_port["port"], listen_port["proto"])) or []
                    if mapped:
                        host_ports.extend(mapped)
                        effective.extend(mapped)
                    else:
                        effective.append(listen_port)
                host_ports = _dedupe_ports(host_ports)
                effective = _dedupe_ports(effective)
            src = {
                "type": source["type"],
                "name": source["name"],
                "listen": listen,
                "host": host_ports,
                "ports": effective,
            }
            if src not in entry["sources"]:
                entry["sources"].append(src)
            for port in effective:
                if port not in entry["ports"]:
                    entry["ports"].append(port)
            for route in routes_map.get(domain) or []:
                item = dict(route)
                item["source_type"] = source["type"]
                item["source_name"] = source["name"]
                key = (
                    item.get("location"),
                    item.get("proxy_pass"),
                    item.get("source_type"),
                    item.get("source_name"),
                )
                existing = {
                    (r.get("location"), r.get("proxy_pass"), r.get("source_type"), r.get("source_name"))
                    for r in entry["routes"]
                }
                if key not in existing:
                    entry["routes"].append(item)
    out = []
    for domain in sorted(merged):
        entry = merged[domain]
        entry["ports"] = _dedupe_ports(entry["ports"])
        entry["routes"] = entry.get("routes") or []
        out.append(entry)
    return out


def _parse_local_ips(text: str) -> list[str]:
    out: list[str] = []
    for token in re.split(r"\s+", text or ""):
        token = token.strip().strip("[]")
        if not token:
            continue
        candidate = token.split("/", 1)[0]
        try:
            ip = str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
    return out


def discover_server_domains(server: dict) -> dict:
    sid = str(server["id"])
    started = time.monotonic()
    res = run_remote(sid, DOMAIN_DISCOVERY_SCRIPT, timeout=45, server=server)
    duration_ms = int((time.monotonic() - started) * 1000)
    if not res.get("ok"):
        err = (res.get("stderr") or res.get("stdout") or "domain discovery failed").strip()
        return {
            "id": sid,
            "ok": True,
            "reachable": False,
            "domains": [],
            "error": err[:300],
            "checked_at": int(time.time()),
            "duration_ms": duration_ms,
        }
    out = res.get("stdout") or ""
    domain_sources: list[tuple[dict, dict[str, list[dict]]]] = []
    local_match = re.search(
        r"__OPSDECK_LOCAL_IPS_BEGIN__\n(.*?)\n__OPSDECK_LOCAL_IPS_END__",
        out,
        re.S,
    )
    local_ips = _parse_local_ips(local_match.group(1)) if local_match else []
    host_match = re.search(
        r"__OPSDECK_NGINX_HOST_BEGIN__\n(.*?)\n__OPSDECK_NGINX_HOST_END__",
        out,
        re.S,
    )
    host_map = _parse_nginx_dump(host_match.group(1)) if host_match else {}
    host_routes = _nginx_proxy_routes_by_domain(host_match.group(1)) if host_match else {}
    if host_map:
        domain_sources.append((
            {"type": "service", "name": "nginx", "routes_map": host_routes},
            host_map,
        ))
    container_re = re.compile(
        r"__OPSDECK_CT_BEGIN__(?P<name>[^\n]+)\n"
        r"(?P<dump>.*?)\n__OPSDECK_CT_PORTS_BEGIN__(?P=name)\n"
        r"(?P<ports>.*?)\n__OPSDECK_CT_END__(?P=name)",
        re.S,
    )
    containers: list[str] = []
    for match in container_re.finditer(out):
        name = match.group("name").strip()
        if not DOCKER_NAME_RE.match(name):
            continue
        dom_map = _parse_nginx_dump(match.group("dump"))
        if not dom_map:
            continue
        routes_map = _nginx_proxy_routes_by_domain(match.group("dump"))
        ports_text = match.group("ports")
        net_match = re.search(r"^__OPSDECK_NETMODE__([^\n]*)$", ports_text, re.M)
        netmode = net_match.group(1).strip() if net_match else ""
        ports_text = re.sub(r"^__OPSDECK_NETMODE__.*$", "", ports_text, flags=re.M)
        host_map_ct = _parse_docker_port_lines(ports_text)
        domain_sources.append((
            {
                "type": "docker", "name": name, "host_map": host_map_ct,
                "host_network": netmode == "host", "routes_map": routes_map,
            },
            dom_map,
        ))
        containers.append(name)
    return {
        "id": sid,
        "ok": True,
        "reachable": True,
        "domains": _combine_domains(domain_sources),
        "nginx_found": bool(host_map or containers),
        "containers": containers,
        "local_ips": local_ips,
        "checked_at": int(time.time()),
        "duration_ms": duration_ms,
    }


def domains_payload(force: bool = False, sid: str | None = None,
                    allowed_ids: set[str] | None = None) -> dict:
    servers = load_servers()
    if allowed_ids is not None:
        servers = [s for s in servers if str(s["id"]) in allowed_ids]
    snapshot = _status_snapshot()
    now = time.monotonic()
    target_sid = str(sid).strip() if sid else None
    if target_sid and not any(str(s["id"]) == target_sid for s in servers):
        raise ValueError(f"unknown server id: {target_sid!r}")

    for srv in servers:
        s_id = str(srv["id"])
        if target_sid is not None and s_id != target_sid:
            continue
        st = snapshot.get(s_id)
        if not st or not st.get("ok"):
            continue
        cached = _cached_domains(s_id)
        fresh = bool(cached and (now - cached[0]) < DOMAINS_TTL)
        should_force = force and (target_sid is None or target_sid == s_id)
        if should_force or not fresh:
            _start_domain_discovery(srv, force=should_force)

    results: dict[str, dict] = {}
    refreshing_any = False
    for srv in servers:
        s_id = str(srv["id"])
        st = snapshot.get(s_id)
        with _domains_lock:
            cached = _domains_cache.get(s_id)
            inflight = s_id in _domains_inflight
        cached_domains = cached[1].get("domains", []) if cached else []
        if st and not st.get("ok"):
            results[s_id] = {
                "id": s_id,
                "ok": True,
                "reachable": False,
                "domains": cached_domains,
                "local_ips": cached[1].get("local_ips", []) if cached else [],
                "cached": bool(cached),
                "error": "server offline",
                "checked_at": int(time.time()),
                "refreshing": False,
            }
            continue
        if not st:
            results[s_id] = {
                "id": s_id,
                "ok": True,
                "reachable": False,
                "pending": True,
                "domains": cached_domains,
                "local_ips": cached[1].get("local_ips", []) if cached else [],
                "error": "status not checked yet",
                "checked_at": int(time.time()),
                "refreshing": inflight,
            }
            refreshing_any = refreshing_any or inflight
            continue
        if cached:
            entry = dict(cached[1])
            entry["refreshing"] = inflight
            if inflight and (now - cached[0]) >= DOMAINS_TTL:
                entry["stale"] = True
        else:
            entry = {
                "id": s_id,
                "ok": True,
                "reachable": True,
                "pending": True,
                "domains": [],
                "error": "domain scan pending",
                "checked_at": int(time.time()),
                "refreshing": inflight,
            }
        refreshing_any = refreshing_any or inflight
        results[s_id] = entry

    return {
        "ok": True,
        "domains": results,
        "checked_at": int(time.time()),
        "refreshing": refreshing_any,
    }


def safe_filename(name: str, fallback: str = "download") -> str:
    base = os.path.basename(name.replace("\\", "/")).strip()
    base = base.replace('"', "").replace("\r", "").replace("\n", "")
    return base or fallback


# ---------------------------------------------------------------- provisioning & permissions

GET_PERMS = {
    "/api/inventory": "servers.view",
    "/api/credentials": "credentials.manage",
    "/api/keys": "ssh.authorize",
    "/api/workloads": "workloads.view",
    "/api/insights": "insights.view",
    "/api/domains": "domains.view",
    "/api/alerts": "alerts.view",
    "/api/watchlist": "alerts.view",
    "/api/logs/stream": "logs.view",
    "/api/status": "status.view",
    "/api/download": "download.files",
    "/api/admin/users": "users.manage",
    "/api/admin/users/ssh-config": "users.manage",
    "/api/admin/roles": None,
    "/api/admin/settings": "settings.manage",
    "/api/admin/audit": "audit.view",
}

POST_PERMS = {
    "/api/servers": "servers.manage",
    "/api/servers/update": "servers.manage",
    "/api/authorize-key": "ssh.authorize",
    "/api/alerts/config": "alerts.manage",
    "/api/watchlist": "alerts.manage",
    "/api/workloads/action": "workloads.manage",
    "/api/credentials": "credentials.manage",
    "/api/exec": "command.run",
    "/api/upload": "upload.files",
    "/api/admin/users": "users.manage",
    "/api/admin/users/update": "users.manage",
    "/api/admin/users/delete": "users.manage",
    "/api/admin/users/provision": "users.manage",
    "/api/admin/users/revoke": "users.manage",
    "/api/admin/roles": "roles.manage",
    "/api/admin/roles/delete": "roles.manage",
    "/api/admin/settings": "settings.manage",
    "/api/admin/settings/test-email": "settings.manage",
}

_provision_lock = threading.Lock()
_provision_state: dict[tuple[int, str], dict] = {}
_provision_semaphore = threading.Semaphore(4)


def _provision_set(uid: int, sid: str, state: dict) -> None:
    payload = dict(state)
    payload["user_id"] = int(uid)
    payload["server_id"] = str(sid)
    payload["updated_at"] = int(time.time())
    with _provision_lock:
        _provision_state[(int(uid), str(sid))] = payload


def _provision_get(uid: int, sid: str) -> dict:
    with _provision_lock:
        return dict(_provision_state.get((int(uid), str(sid))) or {})


def provisioning_for_user(uid: int) -> list[dict]:
    with _provision_lock:
        entries = [
            dict(v) for (u, _sid), v in _provision_state.items() if u == int(uid)
        ]
    entries.sort(key=lambda e: str(e.get("server_id") or "").lower())
    return entries


def _key_brief(key: str, index: int) -> dict:
    parts = key.split(None, 2)
    return {
        "index": index,
        "type": parts[0] if parts else "ssh-key",
        "comment": (parts[2] if len(parts) > 2 else "")[:120],
    }


def _provision_worker(uid: int, server: dict, keys: list[str], actor_email: str) -> None:
    sid = str(server["id"])
    _provision_set(uid, sid, {
        "status": "running", "ok": None, "keys_total": len(keys),
        "keys_authorized": 0, "keys_already": 0, "errors": [], "results": [],
    })
    results: list[dict] = []
    errors: list[str] = []
    authorized = 0
    already = 0
    with _provision_semaphore:
        for idx, key in enumerate(keys, start=1):
            brief = _key_brief(key, idx)
            try:
                res = authorize_public_key(server, key)
                status = str(res.get("status") or "authorized")
                if status == "already_authorized":
                    already += 1
                else:
                    authorized += 1
                results.append({**brief, "status": status})
            except Exception as exc:
                msg = f"key {idx}: {exc}"
                errors.append(msg[:500])
                results.append({**brief, "status": "error", "error": str(exc)[:300]})
                # A failed remote command usually means the server is unreachable;
                # don't repeat the same connection failure for every remaining key.
                break
    if not errors:
        status = "ok"
    elif authorized or already:
        status = "partial"
    else:
        status = "failed"
    _provision_set(uid, sid, {
        "status": status,
        "ok": not errors,
        "keys_total": len(keys),
        "keys_authorized": authorized,
        "keys_already": already,
        "errors": errors,
        "results": results,
    })
    try:
        auth.log_event(
            {"id": uid, "email": actor_email or "system"},
            "user.keys_provision",
            sid,
            f"status={status} authorized={authorized} already={already} errors={len(errors)}",
        )
    except Exception:
        pass


def provision_user_keys(user_id: int, server_ids, actor: dict | None = None) -> list[dict]:
    """Install a user's public keys on the given inventory servers in the background."""
    uid = int(user_id)
    try:
        keys = auth.get_user_keys(uid)
    except Exception:
        keys = []
    servers_by_id = {str(s["id"]): s for s in load_servers()}
    targets: list[str] = []
    for raw in server_ids or []:
        sid = str(raw or "").strip()
        if sid and sid not in targets:
            targets.append(sid)
    out: list[dict] = []
    actor_email = (actor or {}).get("email") or "system"
    if keys:
        try:
            auth.record_user_key_servers(uid, [sid for sid in targets if sid in servers_by_id])
        except Exception:
            pass
    for sid in targets:
        if sid not in servers_by_id:
            _provision_set(uid, sid, {
                "status": "failed", "ok": False, "keys_total": len(keys),
                "keys_authorized": 0, "keys_already": 0,
                "errors": ["server is not in the inventory"], "results": [],
            })
            out.append(_provision_get(uid, sid))
            continue
        if not keys:
            _provision_set(uid, sid, {
                "status": "skipped", "ok": False, "keys_total": 0,
                "keys_authorized": 0, "keys_already": 0,
                "errors": ["user has no SSH public keys"], "results": [],
            })
            out.append(_provision_get(uid, sid))
            continue
        _provision_set(uid, sid, {
            "status": "queued", "ok": None, "keys_total": len(keys),
            "keys_authorized": 0, "keys_already": 0, "errors": [], "results": [],
        })
        out.append(_provision_get(uid, sid))
        threading.Thread(
            target=_provision_worker,
            args=(uid, dict(servers_by_id[sid]), list(keys), actor_email),
            daemon=True,
            name=f"opsdeck-provision-{uid}-{sid}",
        ).start()
    return out


def _rename_provision_state(old_id: str, new_id: str) -> None:
    if old_id == new_id:
        return
    with _provision_lock:
        moved = []
        for (uid, sid), value in list(_provision_state.items()):
            if sid == old_id:
                moved.append((uid, dict(value)))
                del _provision_state[(uid, sid)]
        for uid, value in moved:
            value["server_id"] = new_id
            _provision_state[(uid, new_id)] = value


def _remove_provision_state(user_id: int, server_id: str | None = None) -> None:
    with _provision_lock:
        if server_id is None:
            for key in [k for k in _provision_state if k[0] == int(user_id)]:
                del _provision_state[key]
        else:
            _provision_state.pop((int(user_id), str(server_id)), None)


# ---- SSH key removal when access is revoked ----
_revoke_lock = threading.Lock()
_revoke_state: dict[tuple[int, str], dict] = {}
_revoke_keys: dict[tuple[int, str], list[str]] = {}
_revoke_semaphore = threading.Semaphore(4)


def _revoke_set(uid: int, sid: str, state: dict) -> None:
    payload = dict(state)
    payload["user_id"] = int(uid)
    payload["server_id"] = str(sid)
    payload["updated_at"] = int(time.time())
    with _revoke_lock:
        _revoke_state[(int(uid), str(sid))] = payload


def _revoke_get(uid: int, sid: str) -> dict:
    with _revoke_lock:
        return dict(_revoke_state.get((int(uid), str(sid))) or {})


def _remember_revoke_keys(uid: int, sid: str, keys: list[str]) -> None:
    with _revoke_lock:
        _revoke_keys[(int(uid), str(sid))] = list(keys)


def _revoke_keys_for(uid: int, sid: str | None = None) -> list[str]:
    """Public keys involved in a pending/failed revocation. Kept out of the
    admin JSON payloads so admins never see raw key material."""
    with _revoke_lock:
        if sid is not None:
            return list(_revoke_keys.get((int(uid), str(sid))) or [])
        out: list[str] = []
        for (u, _sid), keys in _revoke_keys.items():
            if u != int(uid):
                continue
            for key in keys:
                if key not in out:
                    out.append(key)
        return out


def revocations_for_user(uid: int) -> list[dict]:
    with _revoke_lock:
        entries = [
            dict(v) for (u, _sid), v in _revoke_state.items() if u == int(uid)
        ]
    entries.sort(key=lambda e: str(e.get("server_id") or "").lower())
    return entries


def _failed_revocation_servers(uid: int) -> list[str]:
    with _revoke_lock:
        return sorted(
            sid for (u, sid), v in _revoke_state.items()
            if u == int(uid) and v.get("status") == "failed"
        )


def _shared_key_cores(user_id: int, server_id: str, keys: list[str]) -> set[str]:
    """Key cores that must stay authorized because another active user with
    access to this server also has the same public key."""
    wanted = {auth.public_key_core(k) for k in keys if auth.public_key_core(k)}
    if not wanted:
        return set()
    kept: set[str] = set()
    try:
        users = auth.list_users_admin()
    except Exception:
        users = []
    for other in users:
        try:
            if int(other.get("id") or 0) == int(user_id):
                continue
        except (TypeError, ValueError):
            continue
        if other.get("status") != "active":
            continue
        if not auth.can_access_server(other, server_id):
            continue
        try:
            other_keys = auth.get_user_keys(int(other["id"]))
        except Exception:
            other_keys = []
        for key in other_keys:
            core = auth.public_key_core(key)
            if core in wanted:
                kept.add(core)
    return kept


def _revoke_worker(uid: int, server: dict, keys: list[str], actor_email: str) -> None:
    sid = str(server["id"])
    _revoke_set(uid, sid, {
        "status": "running", "ok": None, "keys_total": len(keys),
        "keys_removed": 0, "keys_kept_shared": 0, "errors": [],
        "detail": "",
    })
    errors: list[str] = []
    status = "failed"
    removed = 0
    kept_shared = 0
    detail = ""
    with _revoke_semaphore:
        try:
            shared = _shared_key_cores(uid, sid, keys)
            to_remove: list[str] = []
            for key in keys:
                if auth.public_key_core(key) in shared:
                    kept_shared += 1
                else:
                    to_remove.append(key)
            if not to_remove:
                status = "kept_shared"
                detail = "public key is still assigned to another active user with access"
            else:
                res = unauthorize_public_keys(server, to_remove)
                status = str(res.get("status") or "failed")
                if status == "removed":
                    removed = len(to_remove)
                    detail = f"{removed} key(s) removed from authorized_keys"
                elif status == "not_found":
                    detail = "no matching key was present in authorized_keys"
        except Exception as exc:
            errors.append(str(exc)[:500])
            status = "failed"
            detail = str(exc)[:500]
    _revoke_set(uid, sid, {
        "status": status,
        "ok": not errors,
        "keys_total": len(keys),
        "keys_removed": removed,
        "keys_kept_shared": kept_shared,
        "errors": errors,
        "detail": detail,
    })
    try:
        auth.log_event(
            {"id": uid, "email": actor_email or "system"},
            "user.keys_revoke",
            sid,
            f"status={status} keys={len(keys)} removed={removed} kept_shared={kept_shared} errors={len(errors)}",
        )
    except Exception:
        pass


def revoke_user_keys(user_id: int, server_ids, actor: dict | None = None,
                     keys: list[str] | None = None) -> list[dict]:
    """Remove a user's public keys from the given servers in the background."""
    uid = int(user_id)
    if keys is None:
        try:
            keys = auth.get_user_keys(uid)
        except Exception:
            keys = []
    clean_keys: list[str] = []
    for raw in keys or []:
        key = str(raw or "").strip()
        if key and key not in clean_keys:
            clean_keys.append(key)
    servers_by_id = {str(s["id"]): s for s in load_servers()}
    targets: list[str] = []
    for raw in server_ids or []:
        sid = str(raw or "").strip()
        if sid and sid not in targets:
            targets.append(sid)
    out: list[dict] = []
    actor_email = (actor or {}).get("email") or "system"
    for sid in targets:
        if sid not in servers_by_id:
            _revoke_set(uid, sid, {
                "status": "failed", "ok": False, "keys_total": len(clean_keys),
                "keys_removed": 0, "keys_kept_shared": 0,
                "errors": ["server is not in the inventory"], "detail": "server is not in the inventory",
            })
            out.append(_revoke_get(uid, sid))
            continue
        if not clean_keys:
            _revoke_set(uid, sid, {
                "status": "skipped", "ok": False, "keys_total": 0,
                "keys_removed": 0, "keys_kept_shared": 0,
                "errors": ["user has no SSH public keys"], "detail": "user has no SSH public keys",
            })
            out.append(_revoke_get(uid, sid))
            continue
        _remember_revoke_keys(uid, sid, clean_keys)
        _revoke_set(uid, sid, {
            "status": "queued", "ok": None, "keys_total": len(clean_keys),
            "keys_removed": 0, "keys_kept_shared": 0, "errors": [], "detail": "",
        })
        out.append(_revoke_get(uid, sid))
        threading.Thread(
            target=_revoke_worker,
            args=(uid, dict(servers_by_id[sid]), list(clean_keys), actor_email),
            daemon=True,
            name=f"opsdeck-revoke-{uid}-{sid}",
        ).start()
    return out


def _config_value(value, default: str = "") -> str:
    text = str(value if value is not None else default)
    return text.replace("\r", " ").replace("\n", " ").strip()


def _example_identity_path(user: dict) -> str:
    """Usual private-key filename for the user's first configured key type.

    This is only an example path placed in generated ~/.ssh/config snippets;
    raw public key material is never included in the config file."""
    try:
        keys = auth.get_user_keys(int(user.get("id") or 0))
    except Exception:
        keys = []
    usual = {
        "ssh-ed25519": "~/.ssh/id_ed25519",
        "ssh-rsa": "~/.ssh/id_rsa",
        "ssh-dss": "~/.ssh/id_dsa",
    }
    for raw in keys:
        kind = str(raw or "").strip().split(None, 1)[0] if str(raw or "").strip() else ""
        if kind in usual:
            return usual[kind]
        if kind.startswith("ecdsa-sha2-"):
            return "~/.ssh/id_ecdsa"
        if kind.startswith("sk-ssh-ed25519"):
            return "~/.ssh/id_ed25519_sk"
        if kind.startswith("sk-ecdsa-sha2-"):
            return "~/.ssh/id_ecdsa_sk"
    return "~/.ssh/id_ed25519"


def _accessible_servers_for_user(user: dict) -> list[dict]:
    if not user:
        return []
    servers = load_servers()
    if user.get("all_servers"):
        return servers
    allowed = {str(sid) for sid in (user.get("allowed_servers") or [])}
    return [s for s in servers if str(s.get("id")) in allowed]


def user_ssh_config(user: dict) -> dict:
    """Generate an example OpenSSH client config for one user's servers."""
    email = _config_value(user.get("email")) or f"user-{user.get('id', '')}"
    servers = _accessible_servers_for_user(user)
    identity = _example_identity_path(user)
    lines = [
        f"# OpsDeck SSH config for {email}",
        f"# {len(servers)} server(s) available to this account.",
        "# Save as ~/.ssh/config or include this file from ~/.ssh/config.",
        f"# IdentityFile is an example ({identity}); change it to match your private key.",
        "",
    ]
    if not servers:
        lines.extend([
            "# No servers are currently assigned to this account.",
            "",
        ])
    last_group = None
    for server in servers:
        group = _config_value(server.get("group")) or "Servers"
        if group != last_group:
            if lines[-1] != "":
                lines.append("")
            lines.extend([f"# ---- {group} ----"])
            last_group = group
        sid = _config_value(server.get("id"))
        host = _config_value(server.get("host"))
        login = _config_value(server.get("user"), "root") or "root"
        port = _config_value(server.get("port"), "22") or "22"
        lines.extend([
            f"Host {sid}",
            f"    HostName {host}",
            f"    User {login}",
            f"    Port {port}",
        ])
        proxy = _config_value(server.get("proxy_jump"))
        if proxy:
            lines.append(f"    ProxyJump {proxy}")
        lines.extend([
            f"    IdentityFile {identity}",
            "    IdentitiesOnly yes",
            "",
        ])
    safe = re.sub(r"[^a-z0-9._-]+", "-", email.lower()).strip("-._") or f"user-{user.get('id', 'config')}"
    return {
        "config": "\n".join(lines),
        "filename": f"{safe[:80]}-ssh-config.conf",
        "host_count": len(servers),
        "identity_example": identity,
    }


def _user_accessible_server_ids(user: dict | None) -> set[str]:
    if not user:
        return set()
    known = {str(s["id"]) for s in load_servers()}
    if user.get("all_servers"):
        return known
    return {str(sid) for sid in (user.get("allowed_servers") or []) if str(sid) in known}


def _user_associated_server_ids(user: dict | None, uid: int | None = None) -> set[str]:
    """Every inventory server connected to a user's keys: current access,
    servers their keys were previously provisioned to, and any server with
    provisioning/revocation state for this user."""
    if not user and uid is None:
        return set()
    try:
        known = {str(s["id"]) for s in load_servers()}
    except Exception:
        known = set()
    ids = set(_user_accessible_server_ids(user))
    try:
        if uid is None and user is not None:
            uid = int(user.get("id"))
        elif uid is not None:
            uid = int(uid)
    except (TypeError, ValueError):
        uid = None
    if uid is not None:
        try:
            ids.update(auth.get_user_key_servers(uid))
        except Exception:
            pass
        with _provision_lock:
            ids.update(sid for (u, sid) in _provision_state if u == uid)
        with _revoke_lock:
            ids.update(sid for (u, sid) in _revoke_state if u == uid)
    return {sid for sid in ids if sid in known}


def _role_members_key_snapshot(role_id: int) -> dict[int, dict]:
    """Capture access + keys for every user assigned to a role before an
    edit that can change all-server access."""
    snapshot: dict[int, dict] = {}
    rid = int(role_id or 0)
    if not rid:
        return snapshot
    try:
        users = auth.list_users_admin()
    except Exception:
        return snapshot
    for u in users:
        role = u.get("role") or {}
        try:
            if int(role.get("id") or 0) != rid:
                continue
            uid = int(u["id"])
        except (TypeError, ValueError):
            continue
        snapshot[uid] = {
            "status": u.get("status"),
            "access": _user_accessible_server_ids(u),
            "keys": auth.get_user_keys(uid),
        }
    return snapshot


def _reconcile_role_member_keys(snapshot: dict[int, dict], actor: dict | None) -> tuple[list[dict], list[dict]]:
    """After a role permission edit, remove keys from servers members lost
    and install keys on servers they gained (e.g. adding/removing `*`)."""
    revocations: list[dict] = []
    provisionings: list[dict] = []
    for uid, before in snapshot.items():
        current = auth.get_user_admin(uid)
        if not current:
            continue
        was_active = before.get("status") == "active"
        is_active = current.get("status") == "active"
        keys = before.get("keys") or []
        if not keys:
            continue
        before_access = before.get("access") or set()
        now_access = _user_accessible_server_ids(current) if is_active else set()
        lost = (before_access - now_access) if was_active else set()
        if lost:
            revocations.extend(revoke_user_keys(uid, sorted(lost), actor=actor, keys=keys))
        gained = (now_access - before_access) if is_active else set()
        if gained:
            provisionings.extend(provision_user_keys(uid, sorted(gained), actor=actor))
    return revocations, provisionings


def validate_server_id_list(raw) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("servers must be a list")
    known = {str(s["id"]) for s in load_servers()}
    out: list[str] = []
    for item in raw:
        sid = str(item or "").strip()
        if not sid:
            continue
        if sid not in known:
            raise ValueError(f"unknown server id: {sid!r}")
        if sid not in out:
            out.append(sid)
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "OpsDeck"
    sys_version = ""

    # Response headers applied to every reply (JSON, static files, SSE,
    # downloads and errors) to keep the browser surface tight.
    SECURITY_HEADERS = (
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        (
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'",
        ),
    )

    def end_headers(self) -> None:
        for key, value in self.SECURITY_HEADERS:
            self.send_header(key, value)
        super().end_headers()

    # ---------- low-level helpers ----------
    def send_json(self, obj: dict, status: int = 200,
                  extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or []):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path: Path, content_type: str | None = None) -> None:
        if not path.is_file():
            self.send_json({"ok": False, "error": "not found"}, 404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type or mimetypes.guess_type(str(path))[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_redirect(self, location: str, status: int = 302,
                      extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        for key, value in (extra_headers or []):
            self.send_header(key, value)
        self.end_headers()

    def read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise ValueError("empty request body")
        if length > MAX_BODY:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("OPSDECK_VERBOSE"):
            super().log_message(fmt, *args)

    # ---------- auth helpers ----------
    def client_ip(self) -> str:
        return str((self.client_address or ("",))[0] or "")

    def user_agent(self) -> str:
        return str(self.headers.get("User-Agent") or "")

    def cookie_value(self, name: str) -> str | None:
        raw = self.headers.get("Cookie") or ""
        if not raw:
            return None
        try:
            jar = SimpleCookie()
            jar.load(raw)
            morsel = jar.get(name)
            return morsel.value if morsel and morsel.value else None
        except Exception:
            return None

    def session_token(self) -> str | None:
        return self.cookie_value(auth.SESSION_COOKIE)

    def _cookie_secure(self) -> bool:
        if os.environ.get("OPSDECK_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes", "on"):
            return True
        proto = str(self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if proto == "https":
            return True
        return False

    def session_cookie(self, token: str | None = None, clear: bool = False) -> str:
        secure = "; Secure" if self._cookie_secure() else ""
        if clear or not token:
            return f"{auth.SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure}"
        return (
            f"{auth.SESSION_COOKIE}={token}; Path=/; Max-Age={auth.SESSION_TTL}; "
            f"HttpOnly; SameSite=Lax{secure}"
        )

    def oidc_state_cookie(self, state: str | None = None, clear: bool = False) -> str:
        secure = "; Secure" if self._cookie_secure() else ""
        path = "/api/auth/oidc/callback"
        if clear or not state:
            return f"{auth.OIDC_STATE_COOKIE}=; Path={path}; Max-Age=0; HttpOnly; SameSite=Lax{secure}"
        return (
            f"{auth.OIDC_STATE_COOKIE}={state}; Path={path}; "
            f"Max-Age={auth.OIDC_STATE_TTL}; HttpOnly; SameSite=Lax{secure}"
        )

    def oidc_redirect_uri(self) -> str:
        cfg = auth.oidc_config()
        if cfg.get("redirect_uri"):
            return str(cfg["redirect_uri"])
        base = str(cfg.get("public_url") or "").strip().rstrip("/")
        if not base:
            proto = str(self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            if proto not in ("http", "https"):
                proto = "http"
            host = str(
                self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
            ).split(",")[0].strip()
            if not host:
                port = getattr(self.server, "server_port", 8787)
                host = f"127.0.0.1:{port}"
            base = f"{proto}://{host}"
        return base + "/api/auth/oidc/callback"

    def oidc_error_redirect(self, message: str, clear_state: bool = True) -> None:
        params = urllib.parse.urlencode({"oidc_error": str(message)[:500]})
        headers = [("Set-Cookie", self.oidc_state_cookie(clear=True))] if clear_state else []
        self.send_redirect("/?" + params, extra_headers=headers)

    def require_user(self, perm: str | None = None, allow_password_change: bool = False,
                     any_perms: list[str] | None = None) -> dict:
        token = self.session_token()
        user = auth.get_user_by_session(token) if token else None
        if not user:
            raise auth.AuthError("Authentication required", 401)
        user.pop("_token_hash", None)
        if user.get("must_change_password") and not allow_password_change:
            raise auth.AuthError("You must change your password before continuing", 403)
        if perm and not auth.has_perm(user, perm):
            raise auth.AuthError(f"Permission denied: {perm} required", 403)
        if any_perms and not any(auth.has_perm(user, p) for p in any_perms):
            raise auth.AuthError("Permission denied", 403)
        return user

    def allowed_servers(self, user: dict) -> list[dict]:
        return [s for s in load_servers() if auth.can_access_server(user, str(s["id"]))]

    def allowed_server_ids(self, user: dict) -> set[str]:
        return {str(s["id"]) for s in self.allowed_servers(user)}

    def require_server(self, user: dict, sid: str | None) -> dict:
        sid = str(sid or "").strip()
        if not sid:
            raise ValueError("id is required")
        if not auth.can_access_server(user, sid):
            raise auth.AuthError(f"You do not have access to server {sid!r}", 403)
        return server_by_id(sid)

    def allowed_credential_keys(self, user: dict) -> set[str]:
        keys: set[str] = set()
        for srv in self.allowed_servers(user):
            sid = str(srv["id"])
            keys.add(sid)
            # Optional sudo password for privileged Docker/nginx commands.
            keys.add(f"sudo:{sid}")
            try:
                keys.update(_proxy_keys(srv))
            except Exception:
                pass
        return keys

    def filter_alerts_payload(self, user: dict, payload: dict) -> dict:
        allowed = self.allowed_server_ids(user)
        config = dict(payload.get("config") or {})
        if isinstance(config.get("servers"), dict):
            config["servers"] = {
                sid: ov for sid, ov in config["servers"].items() if str(sid) in allowed
            }
        out = dict(payload)
        out["config"] = config
        out["alerts"] = [
            a for a in (payload.get("alerts") or []) if str(a.get("server")) in allowed
        ]
        out["watchlist"] = [
            w for w in (payload.get("watchlist") or []) if str(w.get("server")) in allowed
        ]
        return out

    def filter_workloads_payload(self, user: dict, payload: dict) -> dict:
        allowed = self.allowed_server_ids(user)
        out = dict(payload)
        out["services"] = [
            s for s in (payload.get("services") or []) if str(s.get("server")) in allowed
        ]
        out["docker"] = [
            d for d in (payload.get("docker") or []) if str(d.get("server")) in allowed
        ]
        out["scanned"] = [s for s in (payload.get("scanned") or []) if str(s) in allowed]
        out["skipped"] = [s for s in (payload.get("skipped") or []) if str(s) in allowed]
        out["errors"] = {
            str(k): v for k, v in (payload.get("errors") or {}).items() if str(k) in allowed
        }
        out["docker_errors"] = {
            str(k): v for k, v in (payload.get("docker_errors") or {}).items() if str(k) in allowed
        }
        return out

    # ---------- GET ----------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            if path in ("/", "/index.html"):
                self.send_file(STATIC / "index.html", "text/html; charset=utf-8")
                return
            if path == "/app.js":
                self.send_file(STATIC / "app.js", "application/javascript; charset=utf-8")
                return
            if path == "/theme-init.js":
                self.send_file(STATIC / "theme-init.js", "application/javascript; charset=utf-8")
                return
            if path == "/style.css":
                self.send_file(STATIC / "style.css", "text/css; charset=utf-8")
                return

            if path == "/api/auth/status":
                data = auth.auth_status(self.session_token())
                data["permissions_catalog"] = auth.PERMISSIONS
                self.send_json(data)
                return

            if path == "/api/auth/oidc/start":
                try:
                    if auth.setup_required():
                        raise auth.AuthError(
                            "Complete the initial OpsDeck administrator setup before signing in with Keycloak.",
                            403,
                        )
                    redirect_uri = self.oidc_redirect_uri()
                    state, url = auth.oidc_prepare_login(redirect_uri)
                except auth.AuthError as exc:
                    self.oidc_error_redirect(str(exc), clear_state=False)
                    return
                self.send_redirect(
                    url,
                    extra_headers=[("Set-Cookie", self.oidc_state_cookie(state))],
                )
                return

            if path == "/api/auth/oidc/callback":
                state = (qs.get("state") or [""])[0]
                code = (qs.get("code") or [""])[0]
                oidc_error = (qs.get("error") or [""])[0]
                oidc_error_desc = (qs.get("error_description") or [""])[0]
                try:
                    if oidc_error:
                        raise auth.AuthError(
                            oidc_error_desc or f"Keycloak sign-in failed: {oidc_error}",
                            400,
                        )
                    if not state:
                        raise auth.AuthError("Keycloak sign-in response is missing state.", 400)
                    cookie_state = self.cookie_value(auth.OIDC_STATE_COOKIE)
                    if not cookie_state or not hmac.compare_digest(cookie_state, state):
                        raise auth.AuthError(
                            "Keycloak sign-in state did not match this browser. Please try again.",
                            400,
                        )
                    state_record = auth.oidc_consume_state(state)
                    if not code:
                        raise auth.AuthError(
                            "Keycloak did not return an authorization code.", 400
                        )
                    result = auth.oidc_complete_login(
                        code, state_record, self.client_ip(), self.user_agent()
                    )
                    token = result.pop("token", None)
                    if not token:
                        raise auth.AuthError("Could not create session", 500)
                except auth.AuthError as exc:
                    auth.log_event(
                        None, "user.login.failed", "",
                        f"provider=oidc error={str(exc)[:300]}",
                    )
                    self.oidc_error_redirect(str(exc))
                    return
                self.send_redirect(
                    "/",
                    extra_headers=[
                        ("Set-Cookie", self.session_cookie(token)),
                        ("Set-Cookie", self.oidc_state_cookie(clear=True)),
                    ],
                )
                return

            if not path.startswith("/api/"):
                self.send_json({"ok": False, "error": "not found"}, 404)
                return

            user = self.require_user()
            if path == "/api/admin/roles":
                if not (auth.has_perm(user, "users.manage") or auth.has_perm(user, "roles.manage")):
                    raise auth.AuthError("Permission denied", 403)
            else:
                perm = GET_PERMS.get(path)
                if perm and not auth.has_perm(user, perm):
                    raise auth.AuthError(f"Permission denied: {perm} required", 403)

            if path == "/api/auth/ssh-config":
                self.send_json({
                    "ok": True,
                    **user_ssh_config(user),
                    "user_id": user["id"],
                    "email": user.get("email") or "",
                })
                return

            if path == "/api/admin/users/ssh-config":
                raw_uid = (qs.get("id") or [""])[0]
                try:
                    target_uid = int(raw_uid)
                except (TypeError, ValueError):
                    raise ValueError("user id is required")
                if not target_uid:
                    raise ValueError("user id is required")
                target_user = auth.get_user_admin(target_uid)
                if not target_user:
                    raise auth.AuthError("User not found", 404)
                self.send_json({
                    "ok": True,
                    **user_ssh_config(target_user),
                    "user_id": target_user["id"],
                    "email": target_user.get("email") or "",
                })
                return

            if path == "/api/inventory":
                servers = self.allowed_servers(user)
                self.send_json({"ok": True, "servers": servers, "count": len(servers)})
                return

            if path == "/api/credentials":
                allowed_keys = self.allowed_credential_keys(user)
                with _credentials_lock:
                    keys = sorted(k for k in _credentials.keys() if k in allowed_keys)
                self.send_json({"ok": True, "keys": keys})
                return

            if path == "/api/keys":
                self.send_json({"ok": True, "keys": local_public_keys()})
                return

            if path == "/api/workloads":
                force = (qs.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                sid = (qs.get("id") or [""])[0]
                if sid:
                    srv = self.require_server(user, sid)
                    self.send_json(discover_workloads_for_server(srv, force))
                else:
                    res = discover_all_workloads(force)
                    self.send_json(self.filter_workloads_payload(user, res))
                return

            if path == "/api/insights":
                sid = (qs.get("id") or [""])[0]
                srv = self.require_server(user, sid)
                force = (qs.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                self.send_json({"ok": True, **get_server_insights(srv, force)})
                return

            if path == "/api/domains":
                force = (qs.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                sid = (qs.get("id") or [None])[0]
                if sid:
                    self.require_server(user, sid)
                    self.send_json(domains_payload(force, sid, allowed_ids={str(sid)}))
                else:
                    self.send_json(domains_payload(force, None, allowed_ids=self.allowed_server_ids(user)))
                return

            if path == "/api/alerts":
                self.send_json(self.filter_alerts_payload(user, alerts_payload()))
                return

            if path == "/api/watchlist":
                allowed = self.allowed_server_ids(user)
                items = [w for w in evaluate_watchlist() if str(w.get("server")) in allowed]
                self.send_json({"ok": True, "watchlist": items})
                return

            if path == "/api/logs/stream":
                sid = (qs.get("id") or [""])[0]
                self.require_server(user, sid)
                stream_logs(self, qs)
                return

            if path == "/api/status":
                sid = (qs.get("id") or [None])[0]
                force = (qs.get("force") or ["0"])[0] in ("1", "true", "yes")
                if sid:
                    server = self.require_server(user, sid)
                    self.send_json({"ok": True, "statuses": {str(server["id"]): check_status(server, force)}})
                else:
                    statuses = check_all_status(force, self.allowed_servers(user))
                    self.send_json({"ok": True, "statuses": statuses, "checked_at": int(time.time())})
                return

            if path == "/api/download":
                sid = (qs.get("id") or [""])[0]
                remote_path = (qs.get("path") or [""])[0]
                if not remote_path or "\n" in remote_path or "\r" in remote_path:
                    raise ValueError("a valid remote path is required")
                srv = self.require_server(user, sid)
                tmp_dir = Path(tempfile.gettempdir()) / "opsdeck-downloads"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                local_tmp = tmp_dir / f"{uuid.uuid4().hex}-{safe_filename(remote_path)}"
                env, cred_path = _askpass_setup(srv)
                try:
                    proc = subprocess.run(
                        scp_base(srv) + [f"{sid}:{remote_path}", str(local_tmp)],
                        capture_output=True,
                        timeout=180,
                        stdin=subprocess.DEVNULL,
                        env=env,
                    )
                    if proc.returncode != 0 or not local_tmp.exists():
                        err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
                        self.send_json({"ok": False, "error": err or "download failed"}, 502)
                        return
                    data = local_tmp.read_bytes()
                finally:
                    _cleanup(cred_path)
                    try:
                        local_tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                filename = safe_filename(remote_path)
                ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header(
                    "Content-Disposition",
                    f"attachment; filename=\"{filename}\"; filename*=UTF-8''{urllib.parse.quote(filename)}",
                )
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
                return

            if path == "/api/admin/users":
                users = auth.list_users_admin()
                for u in users:
                    u["provisioning"] = provisioning_for_user(u["id"])
                    u["revocations"] = revocations_for_user(u["id"])
                self.send_json({"ok": True, "users": users, "permissions_catalog": auth.PERMISSIONS})
                return

            if path == "/api/admin/roles":
                self.send_json({
                    "ok": True,
                    "roles": auth.list_roles(),
                    "permissions_catalog": auth.PERMISSIONS,
                })
                return

            if path == "/api/admin/settings":
                self.send_json({"ok": True, "smtp": auth.public_smtp_settings()})
                return

            if path == "/api/admin/audit":
                try:
                    limit = int((qs.get("limit") or ["200"])[0])
                except ValueError:
                    limit = 200
                self.send_json({"ok": True, "entries": auth.list_audit(limit)})
                return

            self.send_json({"ok": False, "error": "not found"}, 404)
        except auth.AuthError as exc:
            self.send_json({"ok": False, "error": str(exc)}, exc.status)
        except ValueError as exc:
            self.send_json({"ok": False, "error": str(exc)}, 400)
        except Exception as exc:
            self.send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)

    # ---------- DELETE ----------
    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            if parsed.path == "/api/credentials":
                user = self.require_user("credentials.manage")
                key = (qs.get("key") or [""])[0]
                if not key:
                    raise ValueError("key is required")
                if key not in self.allowed_credential_keys(user):
                    raise auth.AuthError("You do not have access to that credential", 403)
                with _credentials_lock:
                    _credentials.pop(key, None)
                with _status_lock:
                    _status_cache.clear()
                _invalidate_workloads_cache()
                _invalidate_domains_cache()
                self.send_json({"ok": True, "key": key})
                return
            self.send_json({"ok": False, "error": "not found"}, 404)
        except auth.AuthError as exc:
            self.send_json({"ok": False, "error": str(exc)}, exc.status)
        except ValueError as exc:
            self.send_json({"ok": False, "error": str(exc)}, 400)
        except Exception as exc:
            self.send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)

    # ---------- POST ----------
    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            # ---- public auth endpoints ----
            if path == "/api/auth/setup":
                data = self.read_json()
                result = auth.setup_admin(data)
                token = auth.create_session(result["user_id"], self.client_ip(), self.user_agent())
                user = auth.get_user_by_session(token)
                if user:
                    user.pop("_token_hash", None)
                self.send_json(
                    {"ok": True, "user": user},
                    extra_headers=[("Set-Cookie", self.session_cookie(token))],
                )
                return

            if path == "/api/auth/register":
                data = self.read_json()
                self.send_json({"ok": True, **auth.register_user(data)})
                return

            if path == "/api/auth/verify-signup":
                data = self.read_json()
                self.send_json({"ok": True, **auth.verify_signup(data)})
                return

            if path == "/api/auth/resend-otp":
                data = self.read_json()
                self.send_json({"ok": True, **auth.resend_otp(data)})
                return

            if path == "/api/auth/login":
                data = self.read_json()
                result = auth.login_start(data, self.client_ip())
                self.send_json({"ok": True, **result})
                return

            if path == "/api/auth/login/verify":
                data = self.read_json()
                result = auth.login_verify(data, self.client_ip(), self.user_agent())
                token = result.pop("token", None)
                if not token:
                    raise auth.AuthError("Could not create session", 500)
                self.send_json(
                    {"ok": True, **result},
                    extra_headers=[("Set-Cookie", self.session_cookie(token))],
                )
                return

            if path == "/api/auth/logout":
                auth.logout(self.session_token())
                self.send_json(
                    {"ok": True},
                    extra_headers=[("Set-Cookie", self.session_cookie(clear=True))],
                )
                return

            if path == "/api/auth/change-password":
                user = self.require_user(allow_password_change=True)
                data = self.read_json()
                result = auth.change_password(user["id"], data, current_token=self.session_token())
                self.send_json({"ok": True, **result})
                return

            if not path.startswith("/api/"):
                self.send_json({"ok": False, "error": "not found"}, 404)
                return

            user = self.require_user()
            perm = POST_PERMS.get(path)
            if perm and not auth.has_perm(user, perm):
                raise auth.AuthError(f"Permission denied: {perm} required", 403)

            if path == "/api/auth/notifications":
                data = self.read_json()
                result = auth.update_own_notifications(user["id"], data.get("enabled"))
                self.send_json({"ok": True, **result})
                return

            if path == "/api/auth/keys":
                data = self.read_json()
                old_keys = auth.get_user_keys(user["id"])
                associated_before = _user_associated_server_ids(user, user["id"])
                result = auth.update_own_keys(user["id"], data)
                new_user = result["user"]
                new_keys = auth.get_user_keys(user["id"])
                old_cores = {auth.public_key_core(k) for k in old_keys if auth.public_key_core(k)}
                new_cores = {auth.public_key_core(k) for k in new_keys if auth.public_key_core(k)}
                removed_keys = [k for k in old_keys if auth.public_key_core(k) not in new_cores]
                added_keys = [k for k in new_keys if auth.public_key_core(k) not in old_cores]
                targets = sorted(_user_accessible_server_ids(new_user))
                revoke_targets = sorted(
                    associated_before | _user_associated_server_ids(new_user, user["id"])
                )
                prov = provision_user_keys(user["id"], targets, actor=user) if added_keys and targets else []
                revocations = (
                    revoke_user_keys(user["id"], revoke_targets, actor=user, keys=removed_keys)
                    if removed_keys and revoke_targets
                    else []
                )
                self.send_json({
                    "ok": True,
                    **result,
                    "provisioning": prov,
                    "revocations": revocations,
                })
                return

            if path == "/api/servers":
                data = self.read_json()
                entry = validate_server_entry(data)
                append_server_to_inventory(entry)
                with _status_lock:
                    _status_cache.clear()
                _invalidate_workloads_cache()
                _invalidate_domains_cache()
                auth.log_event(user, "server.create", entry["id"], f"{entry.get('user', 'root')}@{entry.get('host')}")
                self.send_json({"ok": True, "server": entry})
                return

            if path == "/api/servers/update":
                data = self.read_json()
                original_id = str(data.get("original_id") or "").strip()
                if not original_id:
                    raise ValueError("original_id is required")
                entry = validate_server_entry(data)
                result = update_server_in_inventory(original_id, entry)
                if original_id != entry["id"]:
                    with _credentials_lock:
                        old_pw = _credentials.pop(original_id, None)
                        if old_pw:
                            _credentials[entry["id"]] = old_pw
                    watch = load_watchlist()
                    if original_id in watch:
                        watch[entry["id"]] = watch.pop(original_id)
                        save_watchlist(watch)
                    cfg = load_alert_config()
                    if original_id in (cfg.get("servers") or {}):
                        cfg["servers"][entry["id"]] = cfg["servers"].pop(original_id)
                        save_alert_config(cfg)
                    auth.rename_server_access(original_id, entry["id"])
                    _rename_provision_state(original_id, entry["id"])
                with _status_lock:
                    _status_cache.clear()
                _invalidate_workloads_cache()
                _invalidate_domains_cache()
                auth.log_event(user, "server.update", entry["id"], f"renamed_from={original_id}" if original_id != entry["id"] else "")
                self.send_json({"ok": True, **result})
                return

            if path == "/api/authorize-key":
                data = self.read_json()
                sid = str(data.get("id") or "")
                public_key = str(data.get("public_key") or "")
                if not sid:
                    raise ValueError("id is required")
                srv = self.require_server(user, sid)
                result = authorize_public_key(srv, public_key)
                auth.log_event(user, "ssh.authorize", sid, str(result.get("status") or ""))
                self.send_json({"ok": True, "id": sid, **result})
                return

            if path == "/api/alerts/config":
                data = self.read_json()
                if not user.get("all_servers"):
                    allowed = self.allowed_server_ids(user)
                    overrides = data.get("servers")
                    if isinstance(overrides, dict):
                        for sid in overrides:
                            if str(sid) not in allowed:
                                raise auth.AuthError(f"You do not have access to server {sid!r}", 403)
                save_alert_config(data)
                self.send_json(self.filter_alerts_payload(user, alerts_payload()))
                return

            if path == "/api/watchlist":
                data = self.read_json()
                sid = str(data.get("server") or data.get("id") or "").strip()
                typ = str(data.get("type") or "").strip()
                name = str(data.get("name") or "").strip()
                pinned = _parse_bool(data.get("pinned", True), "pinned")
                self.require_server(user, sid)
                update_watchlist(sid, typ, name, pinned)
                self.send_json(self.filter_alerts_payload(user, alerts_payload()))
                return

            if path == "/api/workloads/action":
                data = self.read_json()
                sid = str(data.get("id") or "").strip()
                srv = self.require_server(user, sid)
                result = perform_workload_action(srv, data)
                auth.log_event(user, "workload.action", sid, f"{result.get('kind')}:{result.get('action')}")
                self.send_json({"ok": True, "result": result})
                return

            if path == "/api/credentials":
                data = self.read_json()
                key = str(data.get("key") or "").strip()
                password = data.get("password")
                if not key or len(key) > 300 or "\n" in key or "\r" in key:
                    raise ValueError("valid credential key is required")
                if key not in self.allowed_credential_keys(user):
                    raise auth.AuthError("You do not have access to that credential", 403)
                if not isinstance(password, str) or not password:
                    raise ValueError("password is required")
                if "\n" in password or "\r" in password:
                    raise ValueError("password must not contain newlines")
                with _credentials_lock:
                    _credentials[key] = password
                with _status_lock:
                    _status_cache.clear()
                # A new password may fix Docker/sudo/nginx discovery: retry.
                _invalidate_workloads_cache()
                _invalidate_domains_cache()
                self.send_json({"ok": True, "key": key})
                return

            if path == "/api/exec":
                data = self.read_json()
                sid = str(data.get("id") or "")
                command = str(data.get("command") or "").strip()
                if not command:
                    raise ValueError("command is required")
                srv = self.require_server(user, sid)
                timeout = float(data.get("timeout") or 120)
                timeout = max(1.0, min(timeout, 600.0))
                result = run_remote(str(srv["id"]), command, timeout=timeout, server=srv)
                result["id"] = sid
                if re.search(
                    r"systemctl\s+(?:start|stop|restart|reload|enable|disable)"
                    r"|docker\s+(?:start|stop|restart|rm)"
                    r"|docker\s+compose\s+.*\b(?:up|down|restart|start|stop)\b"
                    r"|nginx\s+-s\s+reload",
                    command,
                ):
                    _invalidate_server_domains(sid)
                    _invalidate_server_workloads(sid)
                auth.log_event(user, "server.exec", sid, command[:300])
                self.send_json(result)
                return

            if path == "/api/upload":
                data = self.read_json()
                sid = str(data.get("id") or "")
                remote_path = str(data.get("remote_path") or "").strip()
                filename = safe_filename(str(data.get("filename") or "upload.bin"), "upload.bin")
                b64 = data.get("content_base64")
                if not remote_path or "\n" in remote_path or "\r" in remote_path:
                    raise ValueError("a valid remote path is required")
                if not isinstance(b64, str):
                    raise ValueError("content_base64 is required")
                srv = self.require_server(user, sid)
                try:
                    payload = base64.b64decode(b64, validate=True)
                except Exception as exc:
                    raise ValueError("content_base64 is not valid base64") from exc
                if remote_path.endswith("/"):
                    target = remote_path + filename
                else:
                    target = remote_path
                tmp_dir = Path(tempfile.gettempdir()) / "opsdeck-uploads"
                tmp_dir.mkdir(parents=True, exist_ok=True)
                local_tmp = tmp_dir / f"{uuid.uuid4().hex}-{filename}"
                local_tmp.write_bytes(payload)
                env, cred_path = _askpass_setup(srv)
                try:
                    proc = subprocess.run(
                        scp_base(srv) + [str(local_tmp), f"{sid}:{target}"],
                        capture_output=True,
                        timeout=300,
                        stdin=subprocess.DEVNULL,
                        env=env,
                    )
                    if proc.returncode != 0:
                        err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
                        self.send_json({"ok": False, "error": err or "upload failed"}, 502)
                        return
                finally:
                    _cleanup(cred_path)
                    try:
                        local_tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                auth.log_event(user, "server.upload", sid, f"{target} ({len(payload)} bytes)")
                self.send_json({
                    "ok": True,
                    "id": sid,
                    "target": target,
                    "bytes": len(payload),
                    "filename": filename,
                })
                return

            # ---- admin: users ----
            if path == "/api/admin/users":
                data = self.read_json()
                if "servers" in data:
                    data["servers"] = validate_server_id_list(data.get("servers"))
                result = auth.create_user_admin(user, data)
                targets = list(result.get("new_servers") or [])
                if result["user"].get("all_servers"):
                    targets = [str(s["id"]) for s in load_servers()]
                if result["user"].get("status") != "active":
                    targets = []
                prov = provision_user_keys(result["user"]["id"], targets, actor=user) if targets else []
                result["provisioning"] = prov
                if result.get("temporary_password"):
                    result["message"] = "User created. Share the temporary password securely; they must change it on first sign-in."
                self.send_json({"ok": True, **result})
                return

            if path == "/api/admin/users/update":
                data = self.read_json()
                try:
                    uid = int(data.get("id") or 0)
                except (TypeError, ValueError):
                    raise ValueError("user id is required")
                if not uid:
                    raise ValueError("user id is required")
                if "servers" in data:
                    data["servers"] = validate_server_id_list(data.get("servers"))
                previous = auth.get_user_admin(uid)
                previous_all = bool(previous and previous.get("all_servers"))
                previous_active = bool(previous and previous.get("status") == "active")
                previous_keys = auth.get_user_keys(uid) if previous else []
                before_access = _user_accessible_server_ids(previous)
                previous_associated = _user_associated_server_ids(previous, uid)
                result = auth.update_user_admin(user, uid, data)
                updated_user = result["user"]
                new_keys = auth.get_user_keys(uid)
                old_cores = {auth.public_key_core(k) for k in previous_keys if auth.public_key_core(k)}
                new_cores = {auth.public_key_core(k) for k in new_keys if auth.public_key_core(k)}
                removed_keys = [k for k in previous_keys if auth.public_key_core(k) not in new_cores]
                added_keys = [k for k in new_keys if auth.public_key_core(k) not in old_cores]
                now_active = bool(updated_user.get("status") == "active")
                now_all = bool(updated_user.get("all_servers"))
                if now_active:
                    after_access = _user_accessible_server_ids(updated_user)
                else:
                    # Any non-active state denies dashboard and SSH access.
                    after_access = set()
                if now_active:
                    lost_access = before_access - after_access
                elif previous and previous.get("status") != "active":
                    # Already denied (e.g. editing a disabled user): avoid
                    # repeating the same removal on every unrelated edit.
                    lost_access = set()
                else:
                    # Disabling an active account revokes its keys from every
                    # server it is associated with, not only current access.
                    lost_access = set(before_access) | set(previous_associated)
                targets: set[str] = set(result.get("new_servers") or [])
                if added_keys and now_active:
                    targets.update(after_access)
                if now_all and not previous_all and now_active:
                    targets.update(after_access)
                if now_active and not previous_active and new_keys:
                    # Re-activated account: install its keys again on every
                    # server it currently has access to.
                    targets.update(after_access)
                if not now_active:
                    # Never install keys for a non-active (disabled/pending) user.
                    targets.clear()
                for sid in (result.get("removed_servers") or []):
                    _remove_provision_state(uid, sid)
                revocations: list[dict] = []
                if lost_access and previous_keys:
                    revocations.extend(
                        revoke_user_keys(uid, sorted(lost_access), actor=user, keys=previous_keys)
                    )
                associated_after = (
                    previous_associated | _user_associated_server_ids(updated_user, uid)
                )
                removed_targets = sorted(associated_after - lost_access)
                if removed_keys and removed_targets:
                    revocations.extend(
                        revoke_user_keys(uid, removed_targets, actor=user, keys=removed_keys)
                    )
                prov = provision_user_keys(uid, sorted(targets), actor=user) if targets else []
                result["provisioning"] = prov
                result["revocations"] = revocations
                updated_user["revocations"] = revocations
                self.send_json({"ok": True, **result})
                return

            if path == "/api/admin/users/delete":
                data = self.read_json()
                try:
                    uid = int(data.get("id") or 0)
                except (TypeError, ValueError):
                    raise ValueError("user id is required")
                if not uid:
                    raise ValueError("user id is required")
                previous = auth.get_user_admin(uid)
                previous_keys = auth.get_user_keys(uid) if previous else []
                targets = sorted(_user_associated_server_ids(previous, uid))
                result = auth.delete_user_admin(user, uid)
                _remove_provision_state(uid)
                revocations = (
                    revoke_user_keys(uid, targets, actor=user, keys=previous_keys)
                    if targets and previous_keys
                    else []
                )
                result["revocations"] = revocations
                self.send_json({"ok": True, **result})
                return

            if path == "/api/admin/users/provision":
                data = self.read_json()
                try:
                    uid = int(data.get("id") or 0)
                except (TypeError, ValueError):
                    raise ValueError("user id is required")
                target_user = auth.get_user_admin(uid)
                if not target_user:
                    raise auth.AuthError("User not found", 404)
                if "servers" in data:
                    targets = validate_server_id_list(data.get("servers"))
                elif data.get("all"):
                    targets = [str(s["id"]) for s in load_servers()] if target_user.get("all_servers") else list(target_user.get("allowed_servers") or [])
                else:
                    targets = list(target_user.get("allowed_servers") or [])
                prov = provision_user_keys(uid, targets, actor=user)
                self.send_json({"ok": True, "provisioning": prov})
                return

            if path == "/api/admin/users/revoke":
                data = self.read_json()
                try:
                    uid = int(data.get("id") or 0)
                except (TypeError, ValueError):
                    raise ValueError("user id is required")
                if not uid:
                    raise ValueError("user id is required")
                target_user = auth.get_user_admin(uid)
                if not target_user and not revocations_for_user(uid):
                    raise auth.AuthError("User not found", 404)
                if "servers" in data:
                    targets = validate_server_id_list(data.get("servers"))
                else:
                    targets = _failed_revocation_servers(uid)
                current_keys = auth.get_user_keys(uid) if target_user else []
                all_stored_keys = _revoke_keys_for(uid)
                revocations: list[dict] = []
                for sid in targets:
                    keys = _revoke_keys_for(uid, sid) or current_keys or all_stored_keys
                    revocations.extend(revoke_user_keys(uid, [sid], actor=user, keys=keys))
                self.send_json({"ok": True, "revocations": revocations})
                return

            # ---- admin: roles ----
            if path == "/api/admin/roles":
                data = self.read_json()
                try:
                    editing_role_id = int(data.get("id") or 0)
                except (TypeError, ValueError):
                    editing_role_id = 0
                role_snapshot = _role_members_key_snapshot(editing_role_id) if editing_role_id else {}
                result = auth.save_role(user, data)
                revocations, provisionings = _reconcile_role_member_keys(role_snapshot, user)
                self.send_json({
                    "ok": True,
                    "role": result,
                    "revocations": revocations,
                    "provisioning": provisionings,
                })
                return

            if path == "/api/admin/roles/delete":
                data = self.read_json()
                try:
                    rid = int(data.get("id") or 0)
                except (TypeError, ValueError):
                    raise ValueError("role id is required")
                if not rid:
                    raise ValueError("role id is required")
                result = auth.delete_role(user, rid)
                self.send_json({"ok": True, **result})
                return

            # ---- admin: SMTP settings ----
            if path == "/api/admin/settings":
                data = self.read_json()
                smtp = auth.save_smtp_settings(data)
                auth.log_event(user, "settings.smtp", "smtp", "SMTP settings updated")
                self.send_json({"ok": True, "smtp": smtp})
                return

            if path == "/api/admin/settings/test-email":
                data = self.read_json()
                result = auth.send_test_email(user, str(data.get("email") or ""))
                self.send_json({**result, "ok": True})
                return

            self.send_json({"ok": False, "error": "not found"}, 404)
        except auth.AuthError as exc:
            self.send_json({"ok": False, "error": str(exc)}, exc.status)
        except ValueError as exc:
            self.send_json({"ok": False, "error": str(exc)}, 400)
        except Exception as exc:
            self.send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)


def main() -> None:
    parser = argparse.ArgumentParser(description="OpsDeck SSH operations dashboard")
    parser.add_argument("--host", default=os.environ.get("OPSDECK_HOST", "127.0.0.1"))
    try:
        default_port = int(os.environ.get("OPSDECK_PORT", "8787"))
    except ValueError:
        default_port = 8787
    parser.add_argument("--port", type=int, default=default_port)
    args = parser.parse_args()

    ensure_config()
    if not INVENTORY.exists():
        raise SystemExit(f"inventory not found: {INVENTORY}")
    auth.ensure_db()

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"OpsDeck running at http://{args.host}:{args.port}")
    print(f"Using inventory: {INVENTORY}")
    print(f"Using SSH config: {SSH_CONFIG}")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping…")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
