#!/usr/bin/env python3
"""Report which browser security headers one web address does not send.

Standard library only. It requests the given address (following redirects) and
sends nothing anywhere else.
"""
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


def missing_headers(final_url, headers):
    """Return the names of the headers that are absent from a response."""
    have = {k.lower(): str(v) for k, v in headers.items()}
    csp = have.get("content-security-policy", "").lower()
    missing = []
    for name in HEADERS:
        key = name.lower()
        if key == "strict-transport-security" and not final_url.lower().startswith("https://"):
            ok = False  # browsers ignore HSTS sent over plain http
        elif key == "x-frame-options":
            ok = key in have or "frame-ancestors" in csp
        elif key == "x-content-type-options":
            ok = "nosniff" in have.get(key, "").lower()
        else:
            ok = key in have
        if not ok:
            missing.append(name)
    return missing


def fetch(url, timeout=20):
    """One GET. Returns (final_url, status, headers). Error pages count too."""
    req = urllib.request.Request(url, headers={"User-Agent": "security-headers-action"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.geturl(), resp.status, resp.headers
    except urllib.error.HTTPError as err:
        return err.geturl(), err.code, err.headers


def main(env=None, fetcher=fetch):
    env = os.environ if env is None else env
    url = env.get("INPUT_URL", "").strip()
    fail = env.get("INPUT_FAIL_ON_MISSING", "false").strip().lower()
    if urllib.parse.urlsplit(url).scheme.lower() not in ("http", "https"):
        print("::error::url must start with http:// or https://")
        return 2
    if fail not in ("true", "false"):
        print("::error::fail-on-missing must be true or false")
        return 2
    try:
        final_url, status, headers = fetcher(url)
    except (OSError, ValueError) as err:
        print(f"::error::could not load the address: {type(err).__name__}")
        return 2
    missing = missing_headers(final_url, headers)
    print(f"HTTP {status}; {len(missing)} of {len(HEADERS)} security headers missing")
    for name in missing:
        print(f"missing: {name}")
    out = env.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"missing-count={len(missing)}\nmissing={','.join(missing)}\n")
    return 1 if missing and fail == "true" else 0


if __name__ == "__main__":
    sys.exit(main())
