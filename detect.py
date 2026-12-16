"""Defensive offline Windows authentication detector (standard library only)."""
import argparse
import csv
import ipaddress
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIELDS = {"timestamp", "event_id", "src_ip", "user"}
PLACEHOLDERS = {"", "-", "unknown", "n/a", "null"}


def normalized_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if ip.is_unspecified:
        return None
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def parse_time(value):
    # Legacy offset-free lab timestamps are interpreted as UTC.
    t = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def detect(rows, threshold=5, window_minutes=5):
    """Alert at each upward threshold crossing, including the exact window boundary.

    Input is finite, ordered internally by UTC time; equal timestamps retain input
    order. Only valid 4625 source/account pairs are considered. Account matching
    is case-insensitive; supply domain-qualified accounts when available.
    """
    if type(threshold) is not int or threshold < 1:
        raise ValueError("threshold must be a positive integer")
    if type(window_minutes) is not int or window_minutes < 1:
        raise ValueError("window_minutes must be a positive integer")
    duration = timedelta(minutes=window_minutes)
    events = []
    for line, row in enumerate(rows, 2):
        if not FIELDS.issubset(row) or any(row[k] is None for k in FIELDS):
            raise ValueError(f"CSV record {line}: missing required field")
        if str(row["event_id"]).strip() != "4625":
            continue
        ip = normalized_ip(row["src_ip"])
        user = str(row["user"]).strip().casefold()
        if ip is None or user in PLACEHOLDERS:
            continue
        try:
            t = parse_time(row["timestamp"])
        except (ValueError, AttributeError, OverflowError) as exc:
            raise ValueError(f"CSV record {line}: invalid ISO timestamp") from exc
        events.append((t, ip, user, row["timestamp"].strip()))
    events.sort(key=lambda event: event[0])
    windows = defaultdict(deque)
    alerts = []
    for t, ip, user, raw_timestamp in events:
        q = windows[(ip, user)]
        while q and t - q[0] > duration:
            q.popleft()
        q.append(t)
        if len(q) == threshold:
            alerts.append({
                "timestamp": raw_timestamp, "src_ip": ip, "user": user,
                "failures": len(q), "technique": "T1110.001",
            })
    return alerts


def positive_int(value):
    result = int(value)
    if result < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=Path("sample-logs.csv"))
    parser.add_argument("--threshold", type=positive_int, default=5)
    parser.add_argument("--window-minutes", type=positive_int, default=5)
    parser.add_argument("--json", action="store_true", help="emit a JSON array without text")
    args = parser.parse_args(argv)
    try:
        with args.csv_file.open(newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            if not FIELDS.issubset(reader.fieldnames or []):
                raise ValueError("required CSV columns: timestamp,event_id,src_ip,user")
            alerts = detect(reader, args.threshold, args.window_minutes)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(alerts, indent=2))
    else:
        for alert in alerts:
            print("ALERT:", alert)
        print(f"Total alerts: {len(alerts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
