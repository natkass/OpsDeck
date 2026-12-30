#!/usr/bin/env python3
"""SSH_ASKPASS helper used by OpsDeck.

Reads passwords from the 0600 JSON file passed in OPSDECK_ASKPASS_CREDS and
matches the prompt text to a jump/target endpoint.
"""
import json
import os
import sys


def main() -> int:
    prompt = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else ""
    path = os.environ.get("OPSDECK_ASKPASS_CREDS", "")
    data = {}
    if path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            data = {}

    low = prompt.lower()
    for entry in data.get("entries", []) or []:
        for token in entry.get("matches", []) or []:
            if token and str(token).lower() in low:
                print(entry.get("password", ""))
                return 0
    default = data.get("default")
    if default:
        print(default)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
