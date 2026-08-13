#!/usr/bin/env python3
"""Synthetic security event generator for SentinelX.

Usage:
    python simulator/generate_events.py --scenario normal
    python simulator/generate_events.py --scenario brute-force
    python simulator/generate_events.py --scenario password-spray
    python simulator/generate_events.py --scenario powershell
    python simulator/generate_events.py --scenario multi-stage --count 1000
    python simulator/generate_events.py --scenario normal --dry-run
"""

import argparse
import json
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from simulator.scenarios import get_scenario


def send_via_api(events: list[dict], api_url: str, token: str | None = None):
    """Send events to the SentinelX API."""
    import httpx

    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    with httpx.Client(base_url=api_url, headers=headers, timeout=30) as client:
        batch_size = 100
        total = len(events)
        for i in range(0, total, batch_size):
            batch = events[i : i + batch_size]
            resp = client.post("/api/v1/events/bulk", json=batch)
            if resp.status_code != 201:
                print(f"Error sending batch {i // batch_size + 1}: {resp.status_code} {resp.text}")
            else:
                result = resp.json()
                print(f"  Batch {i // batch_size + 1}: {result['ingested']} events ingested")
        print(f"Total: {total} events sent")


def main():
    parser = argparse.ArgumentParser(description="SentinelX Synthetic Event Generator")
    parser.add_argument("--scenario", choices=["normal", "brute-force", "password-spray", "powershell", "multi-stage"], default="normal")
    parser.add_argument("--count", type=int, default=50, help="Number of events to generate")
    parser.add_argument("--dry-run", action="store_true", help="Print events without sending")
    parser.add_argument("--api-url", default="http://localhost:8000", help="SentinelX API URL")
    parser.add_argument("--token", help="JWT token for authentication")
    args = parser.parse_args()

    print(f"Generating {args.count} events for scenario: {args.scenario}")
    events = get_scenario(args.scenario, args.count)
    print(f"Generated {len(events)} events")

    if args.dry_run:
        for event in events[:5]:
            print(json.dumps(event, indent=2, default=str))
        if len(events) > 5:
            print(f"... and {len(events) - 5} more events")
        return

    send_via_api(events, args.api_url, args.token)


if __name__ == "__main__":
    main()
