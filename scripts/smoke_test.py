#!/usr/bin/env python3
"""Smoke test for a FirmScope website and/or API. Standard library only.

    python scripts/smoke_test.py --site https://firmscope-lac.vercel.app
    python scripts/smoke_test.py --api https://firmscope-scanner.vercel.app
    python scripts/smoke_test.py --api http://127.0.0.1:8000 --scan firmware.bin   (local installs only)

Read-only unless --scan is given: no account is created and nothing is uploaded. The one POST is a
forged cross-site logout without a session, which the server must refuse.
--scan signs in with FIRMSCOPE_USER and FIRMSCOPE_PASSWORD (not needed when login is off), sends
AICUXORA_API_KEY if set, uploads the file, waits for the result and deletes the scan again.
Exit code 0 if every check passed, 1 if one failed, 2 for a usage error.
"""

from __future__ import annotations

import argparse
import gzip
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit

BUDGET_S = 60
REQUEST_S = 20
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
FINISHED = {"completed", "partial", "inconclusive", "failed", "cancelled"}

_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
_deadline = 0.0


def request(url: str, method: str = "GET", headers: dict[str, str] | None = None, data: bytes | None = None):
    """(status, headers, body). An HTTP error status is an answer, not an exception."""
    left = _deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("the time budget is used up")
    req = urllib.request.Request(url, data, {"User-Agent": "firmscope-smoke-test", **(headers or {})}, method=method)
    try:
        response = _opener.open(req, timeout=min(REQUEST_S, left))
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = response.read()
        if response.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        return response.status, response.headers, body


def expect(status: int, wanted: int) -> None:
    if status != wanted:
        raise AssertionError(f"HTTP {status}, expected {wanted}")


def check_site(site: str) -> str:
    status, headers, _ = request(site + "/")
    expect(status, 200)
    problems = [n for n in ("Content-Security-Policy", "Referrer-Policy") if not headers.get(n)]
    if (headers.get("X-Content-Type-Options") or "").lower() != "nosniff":
        problems.append("X-Content-Type-Options")
    if (headers.get("X-Frame-Options") or "").upper() != "DENY":
        problems.append("X-Frame-Options")
    if site.startswith("https://") and not headers.get("Strict-Transport-Security"):
        problems.append("Strict-Transport-Security")
    if problems:
        raise AssertionError("missing or wrong headers: " + ", ".join(problems))
    return "200 with security headers"


def check_samples(site: str) -> str:
    status, _, body = request(site + "/demo/scans.json")
    expect(status, 200)
    scans = json.loads(body)["scans"]
    if not scans:
        raise AssertionError("the sample list is empty")
    status, _, body = request(f"{site}/demo/scans/{scans[0]['id']}/scan.json")
    expect(status, 200)
    json.loads(body)
    return f"{len(scans)} sample scans, the first one opens"


def check_health(api: str) -> str:
    for path in ("/api/health", "/health"):  # local API, online scanner
        status, _, body = request(api + path)
        if status != 404:
            break
    expect(status, 200)
    if json.loads(body).get("status") != "ok":
        raise AssertionError("status is not ok")
    return f"{path} is ok"


def account_base(address: str) -> str:
    """On the scanner Vercel keeps /api for itself, so the account routes are under /site there."""
    return address if request(address + "/api/auth/me")[0] != 404 else address + "/site"


def check_accounts(api: str) -> str:
    status, _, body = request(account_base(api) + "/api/auth/me")
    expect(status, 200)
    if json.loads(body).get("accounts") is not True:
        raise AssertionError("the server reports that accounts are not available")
    return "available"


def check_protected(api: str) -> str:
    status, _, _ = request(account_base(api) + "/api/library")  # any non-public /api path is behind the login gate
    expect(status, 401)
    return "401 without a session"


def check_cross_site(api: str) -> str:
    headers = {"Origin": "https://cross-site.invalid", "Content-Type": "text/plain"}
    status, _, _ = request(account_base(api) + "/api/auth/logout", "POST", headers, b"")
    expect(status, 403)
    return "403 for another origin"


def check_scan(api: str, path: Path, timeout_s: int) -> str:
    global _deadline
    _deadline = time.monotonic() + timeout_s
    ours = {"X-FirmScope": "1"}
    if os.getenv("AICUXORA_API_KEY"):
        ours["X-API-Key"] = os.environ["AICUXORA_API_KEY"]
    user, password = os.getenv("FIRMSCOPE_USER"), os.getenv("FIRMSCOPE_PASSWORD")
    if user and password:
        body = json.dumps({"username": user, "password": password}).encode()
        status, _, _ = request(api + "/api/auth/login", "POST", {**ours, "Content-Type": "application/json"}, body)
        expect(status, 200)
    boundary = uuid.uuid4().hex
    name = "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in path.name)
    start = f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n\r\n'
    data = start.encode() + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    content = {**ours, "Content-Type": f"multipart/form-data; boundary={boundary}"}
    status, _, body = request(api + "/api/scans", "POST", content, data)
    expect(status, 202)
    url = f"{api}/api/scans/{json.loads(body)['id']}"
    state = "queued"
    try:
        while state not in FINISHED:
            time.sleep(1)
            status, _, body = request(url, headers=ours)
            expect(status, 200)
            state = json.loads(body)["status"]
    finally:
        _deadline = max(_deadline, time.monotonic() + 10)
        if state not in FINISHED:
            request(url + "/cancel", "POST", ours, b"")
        request(url, "DELETE", ours)
    if state in ("failed", "cancelled"):
        raise AssertionError(f"the scan ended as {state}")
    return f"ended as {state}, then deleted"


def main(argv: list[str] | None = None) -> int:
    global _deadline
    parser = argparse.ArgumentParser(description="Smoke test for FirmScope.")
    parser.add_argument("--site", help="website address")
    parser.add_argument("--api", help="API or scanner address")
    parser.add_argument("--scan", type=Path, help="local installs only: upload this file, then delete the scan")
    parser.add_argument("--scan-timeout", type=int, default=600, help="seconds allowed for --scan")
    args = parser.parse_args(argv)
    site, api = (value.rstrip("/") if value else None for value in (args.site, args.api))
    if not site and not api:
        parser.error("give --site, --api or both")
    for address in filter(None, (site, api)):
        if urlsplit(address).scheme not in ("http", "https"):
            parser.error("addresses must start with http:// or https://")
    if args.scan and (not api or urlsplit(api).hostname not in LOCAL_HOSTS or not args.scan.is_file()):
        parser.error("--scan needs an existing file and --api on localhost")

    checks = []
    if site:
        checks += [("site", check_site, site), ("sample data", check_samples, site)]
    if api:
        checks.append(("api health", check_health, api))
    # Through the website too when it is given: that also covers its /api rewrite to the scanner.
    for label, base in (("site", site), ("api", api)):
        if base:
            checks += [
                (f"{label} accounts", check_accounts, base),
                (f"{label} protected route", check_protected, base),
                (f"{label} cross-site write", check_cross_site, base),
            ]
    if args.scan:
        checks.append(("scan", lambda base: check_scan(base, args.scan, args.scan_timeout), api))

    _deadline = time.monotonic() + BUDGET_S
    failed = 0
    for name, check, base in checks:
        try:
            print(f"PASS  {name}: {check(base)}", flush=True)
        except Exception as error:  # every failure is a result, and the other checks still run
            failed += 1
            print(f"FAIL  {name} ({base}): {type(error).__name__}: {error}", flush=True)
    print(f"{len(checks) - failed} of {len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
