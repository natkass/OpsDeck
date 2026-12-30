#!/usr/bin/env python3
"""Generate a normalized SSH config from inventory/servers.yaml.

This does not touch ~/.ssh/config. The dashboard uses the generated file with
`ssh -F inventory/ssh_config <id>` / `scp -F inventory/ssh_config ...`.
"""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
INVENTORY = ROOT / "inventory" / "servers.yaml"
OUTPUT = ROOT / "inventory" / "ssh_config"


def main() -> None:
    data = yaml.safe_load(INVENTORY.read_text()) or {}
    servers = data.get("servers") or []

    seen: set[str] = set()
    lines = [
        "# AUTO-GENERATED from inventory/servers.yaml — do not edit by hand.",
        "# Regenerate with: python3 generate_config.py",
        "# Use with: ssh -F inventory/ssh_config <id>",
        "",
    ]

    for s in servers:
        sid = str(s["id"])
        if sid.lower() in seen:
            raise SystemExit(f"duplicate host id (case-insensitive): {sid}")
        seen.add(sid.lower())

        lines.append(f"Host {sid}")
        lines.append(f"    HostName {s['host']}")
        lines.append(f"    User {s.get('user', 'root')}")
        lines.append(f"    Port {s.get('port', 22)}")
        if s.get("proxy_jump"):
            lines.append(f"    ProxyJump {s['proxy_jump']}")
        if s.get("identity"):
            lines.append(f"    IdentityFile {s['identity']}")
            lines.append("    IdentitiesOnly yes")
        if s.get("certificate"):
            lines.append(f"    CertificateFile {s['certificate']}")
        lines.append("    ServerAliveInterval 15")
        lines.append("    ServerAliveCountMax 3")
        lines.append("")

    OUTPUT.write_text("\n".join(lines))
    OUTPUT.chmod(0o600)
    print(f"wrote {OUTPUT} ({len(servers)} hosts)")


if __name__ == "__main__":
    main()
