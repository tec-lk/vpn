import base64
import bisect
import csv
import io
import ipaddress
import json
import os
import random
import socket
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

DB_URLS = [
    "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4.csv",
    "https://cdn.jsdelivr.net/npm/@ip-location-db/geolite2-country/geolite2-country-ipv4.csv",
]


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def b64d(s):
    s = "".join(s.split())
    s += "=" * (-len(s) % 4)
    if "-" in s or "_" in s:
        return base64.urlsafe_b64decode(s)
    return base64.b64decode(s)


def decode(text):
    t = text.strip()
    if "://" in t:
        return t
    try:
        return b64d(t).decode("utf-8", "ignore")
    except Exception:
        return t


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)


class Geo:
    def init(self):
        self.rows = []
        self.starts = []
        for url in DB_URLS:
            try:
                text = fetch(url, timeout=90)
                rows = []
                for row in csv.reader(io.StringIO(text)):
                    if len(row) < 3:
                        continue
                    try:
                        s = int(ipaddress.IPv4Address(row[0].strip()))
                        e = int(ipaddress.IPv4Address(row[1].strip()))
                    except Exception:
                        continue
                    rows.append((s, e, row[2].strip()))
                if rows:
                    rows.sort()
                    self.rows = rows
                    self.starts = [r[0] for r in rows]
                    print(f"Loaded {len(rows)} country ranges from {url}")
                    return
            except Exception as ex:
                print("Country database failed:", url, ex)
        print("WARNING: no country database loaded, unknown countries will be XX")

    def host_country(self, host):
        try:
            ip = socket.gethostbyname(host)
            n = int(ipaddress.IPv4Address(ip))
        except Exception:
            return host, None
        i = bisect.bisect_right(self.starts, n) - 1
        if i >= 0 and n <= self.rows[i][1]:
            return host, self.rows[i][2]
        return host, None

    def lookup_hosts(self, hosts):
        geo = {}
        if not self.rows:
            return geo
        with ThreadPoolExecutor(max_workers=20) as ex:
            for host, cc in ex.map(self.host_country, hosts):
                if cc:
                    geo[host] = cc
        print(f"Country found for {len(geo)} / {len(hosts)} hosts")
        return geo


def pick_candidates(cands, state, max_test):
    if len(cands) <= max_test:
        return cands
    prev = [c for c in cands if c["key"] in state]
    rest = [c for c in cands if c["key"] not in state]
    random.shuffle(rest)
    return prev + rest[:max(0, max_test - len(prev))]


def run_parallel(fn, items, workers):
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(fn, items))


def wait_port(proc, port, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False
