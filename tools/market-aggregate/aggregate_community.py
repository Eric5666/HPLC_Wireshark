#!/usr/bin/env python3
"""Aggregate community BPLC plugins into dist/community.json.

Runs in the official market repository (aron566/BPLC_Plugin_Market), see
README.md next to this file. Pure Python 3 standard library.

What it does (same rules as the C++ client, src/plugin/market/market_discovery.cpp):
  1. GitHub search: topic:<topic> archived:false fork:false, sorted by stars,
     paginated; archived / disabled / fork repositories and repositories of the
     official owner are skipped; owner / name / default_branch are validated.
  2. For each repository (at most --max-repos, most stars first) read
     https://raw.githubusercontent.com/<owner>/<repo>/<default_branch>/market.json
     (<= 1 MiB). Only plugins with a safe name and at least one version that has a
     64-hex sha256 and an https package URL are kept; other versions are dropped;
     a non-https readme_url is removed; all other fields (min_app_version,
     min_api_version, min_wire_version, platforms, abi, ...) are kept as written.
  3. Write {"version": 1, "generated": <RFC3339 UTC>, "topic": <topic>,
            "plugins": [{"repo", "owner", "default_branch", "stars", "pushed",
                         "source", "entries": [...]}]}
     sorted by stars (descending).

The client rejects the catalog when generated is older than 48 h, so the
workflow refreshes it at least daily even when nothing changed (--previous).

Exit codes: 0 = written (or unchanged, see --github-output), 1 = search failed
(the previous catalog is left as it is), 2 = usage error.
"""

import argparse
import datetime as _dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CATALOG_VERSION = 1
DEFAULT_TOPIC = "bplc-plugin"
DEFAULT_OFFICIAL_OWNER = "aron566"
MAX_REPOS = 50                   # market_discovery::kTopicMaxRepos
MAX_FEED_BYTES = 1024 * 1024     # market_discovery::kMaxRepoFeedBytes
PER_PAGE = 100
MAX_PAGES = 10                   # GitHub search returns at most 1000 results
REFRESH_UNCHANGED_SECS = 24 * 3600
USER_AGENT = "BPLC_Plugin_Market-community-aggregate"

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")   # plugin_name_is_safe
_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_TOPIC_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,49}$")


# ----------------------------------------------------------------- validation

def valid_owner(s):
    return isinstance(s, str) and bool(_OWNER_RE.match(s))


def valid_repo_name(s):
    return isinstance(s, str) and bool(_REPO_RE.match(s)) and s not in (".", "..")


def valid_branch(s):
    return (isinstance(s, str) and bool(_BRANCH_RE.match(s)) and ".." not in s
            and not s.startswith("/") and not s.endswith("/") and "//" not in s)


def plugin_name_is_safe(s):
    return isinstance(s, str) and bool(_NAME_RE.match(s))


def is_https_url(s):
    if not isinstance(s, str):
        return False
    u = urllib.parse.urlsplit(s)
    return u.scheme.lower() == "https" and bool(u.hostname)


def raw_market_url(owner, name, branch):
    return "https://raw.githubusercontent.com/%s/%s/%s/market.json" % (owner, name, branch)


def search_url(topic, page):
    q = urllib.parse.quote("topic:%s archived:false fork:false" % topic, safe=":")
    return ("https://api.github.com/search/repositories?q=%s&sort=stars&order=desc"
            "&per_page=%d&page=%d" % (q, PER_PAGE, page))


def filter_entries(feed, log=None):
    """Keep only entries the client would list (see parse_unofficial)."""
    if not isinstance(feed, dict) or not isinstance(feed.get("plugins"), list):
        return None
    out = []
    for p in feed["plugins"]:
        if not isinstance(p, dict):
            continue
        name = p.get("name")
        if not plugin_name_is_safe(name):
            if log:
                log("drop entry with unsafe name %r" % (name,))
            continue
        versions = p.get("versions")
        kept = []
        if isinstance(versions, list):
            for v in versions:
                if (isinstance(v, dict) and isinstance(v.get("sha256"), str)
                        and _SHA_RE.match(v["sha256"]) and is_https_url(v.get("url"))):
                    kept.append(v)
        if not kept:
            if log:
                log("drop %s: no version with valid sha256 and https url" % name)
            continue
        q = dict(p)
        q["versions"] = kept
        if "readme_url" in q and not is_https_url(q["readme_url"]):
            del q["readme_url"]
        out.append(q)
    return out


def parse_search_items(items, official_owner):
    """Validated repositories from search items (input order kept)."""
    out = []
    for o in items:
        if not isinstance(o, dict):
            continue
        if o.get("archived") or o.get("disabled") or o.get("fork"):
            continue
        owner = (o.get("owner") or {}).get("login")
        name = o.get("name")
        branch = o.get("default_branch")
        if not (valid_owner(owner) and valid_repo_name(name) and valid_branch(branch)):
            continue
        if owner.lower() == official_owner.lower():
            continue
        out.append({
            "owner": owner,
            "name": name,
            "default_branch": branch,
            "stars": max(0, int(o.get("stargazers_count") or 0)),
            "pushed": o.get("pushed_at") or "",
        })
    return out


# ----------------------------------------------------------------- network

class FetchError(Exception):
    pass


def http_get(url, token=None, max_bytes=MAX_FEED_BYTES, api=False):
    """GET url -> (status, headers, body). Raises FetchError on transport errors."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if api:
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if token:
            req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read(max_bytes + 1)
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read(max_bytes + 1)
    except (urllib.error.URLError, OSError) as e:
        raise FetchError(str(e))


def is_rate_limited(status, headers, body):
    if status == 429:
        return True
    if status != 403:
        return False
    if str(headers.get("X-RateLimit-Remaining", headers.get("x-ratelimit-remaining", ""))).strip() == "0":
        return True
    return b"rate limit" in (body or b"").lower()


def search_repos(topic, official_owner, token, get=http_get, sleep=time.sleep,
                 log=print, max_wait=120):
    """All validated repositories for the topic, most stars first."""
    repos, seen = [], set()
    page = 1
    retried = False
    while page <= MAX_PAGES:
        status, headers, body = get(search_url(topic, page), token=token,
                                    max_bytes=8 * MAX_FEED_BYTES, api=True)
        if is_rate_limited(status, headers, body):
            reset = headers.get("X-RateLimit-Reset") or headers.get("x-ratelimit-reset")
            retry_after = headers.get("Retry-After") or headers.get("retry-after")
            wait = 60
            try:
                if retry_after:
                    wait = int(retry_after)
                elif reset:
                    wait = int(reset) - int(time.time()) + 1
            except ValueError:
                pass
            if retried or wait > max_wait:
                raise FetchError("GitHub search rate limited (wait %ss)" % wait)
            log("rate limited, waiting %ss" % max(1, wait))
            sleep(max(1, wait))
            retried = True
            continue
        retried = False
        if status != 200:
            raise FetchError("GitHub search HTTP %s: %s" % (status, body[:200]))
        doc = json.loads(body.decode("utf-8"))
        items = doc.get("items")
        if not isinstance(items, list):
            raise FetchError("GitHub search: no items (%s)" % doc.get("message"))
        for r in parse_search_items(items, official_owner):
            key = (r["owner"] + "/" + r["name"]).lower()
            if key not in seen:
                seen.add(key)
                repos.append(r)
        if len(items) < PER_PAGE:
            break
        page += 1
    repos.sort(key=lambda r: -r["stars"])   # stable: ties keep search order
    return repos


def build_catalog(topic, repos, now, get=http_get, log=print, max_repos=MAX_REPOS):
    plugins = []
    for r in repos[:max_repos]:
        full = r["owner"] + "/" + r["name"]
        src = raw_market_url(r["owner"], r["name"], r["default_branch"])
        try:
            status, _h, body = get(src, max_bytes=MAX_FEED_BYTES)
        except FetchError as e:
            log("%s: market.json unreachable (%s)" % (full, e))
            continue
        if status != 200:
            log("%s: no market.json (HTTP %s)" % (full, status))
            continue
        if len(body) > MAX_FEED_BYTES:
            log("%s: market.json larger than 1 MiB, skipped" % full)
            continue
        try:
            feed = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            log("%s: market.json is not valid JSON" % full)
            continue
        entries = filter_entries(feed, log=lambda m, f=full: log("%s: %s" % (f, m)))
        if not entries:
            log("%s: no listable entry" % full)
            continue
        plugins.append({
            "repo": full,
            "owner": r["owner"],
            "default_branch": r["default_branch"],
            "stars": r["stars"],
            "pushed": r["pushed"],
            "source": src,
            "entries": entries,
        })
    return {
        "version": CATALOG_VERSION,
        "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "topic": topic,
        "plugins": plugins,
    }


def needs_write(new, previous, now):
    """False when the plugins are identical and the previous catalog is < 24 h old."""
    if not isinstance(previous, dict) or previous.get("version") != CATALOG_VERSION:
        return True
    if previous.get("topic") != new.get("topic") or previous.get("plugins") != new.get("plugins"):
        return True
    try:
        gen = _dt.datetime.strptime(previous.get("generated", ""), "%Y-%m-%dT%H:%M:%SZ")
        gen = gen.replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return True
    return (now - gen).total_seconds() >= REFRESH_UNCHANGED_SECS


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--topic", default=os.environ.get("BPLC_TOPIC", DEFAULT_TOPIC))
    ap.add_argument("--official-owner", default=os.environ.get("BPLC_OFFICIAL_OWNER",
                                                               DEFAULT_OFFICIAL_OWNER))
    ap.add_argument("--out", required=True, help="path of community.json to write")
    ap.add_argument("--previous", help="current community.json (skip rewrite when unchanged)")
    ap.add_argument("--max-repos", type=int, default=MAX_REPOS)
    ap.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"),
                    help="append changed=true|false here (GitHub Actions)")
    a = ap.parse_args(argv)
    if not _TOPIC_RE.match(a.topic) or not valid_owner(a.official_owner):
        print("invalid --topic or --official-owner", file=sys.stderr)
        return 2
    token = os.environ.get("GITHUB_TOKEN") or None
    now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    try:
        repos = search_repos(a.topic, a.official_owner, token)
    except (FetchError, ValueError) as e:
        print("search failed: %s" % e, file=sys.stderr)
        return 1
    print("topic %s: %d repositories" % (a.topic, len(repos)))
    catalog = build_catalog(a.topic, repos, now, max_repos=a.max_repos)
    print("catalog: %d repositories with listable plugins" % len(catalog["plugins"]))
    previous = None
    if a.previous and os.path.exists(a.previous):
        try:
            with open(a.previous, encoding="utf-8") as f:
                previous = json.load(f)
        except (OSError, ValueError):
            previous = None
    changed = needs_write(catalog, previous, now)
    if changed:
        tmp = a.out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(catalog, f, ensure_ascii=False, indent=1, sort_keys=False)
            f.write("\n")
        os.replace(tmp, a.out)
        print("written %s" % a.out)
    else:
        print("unchanged and fresh, not rewritten")
    if a.github_output:
        with open(a.github_output, "a", encoding="utf-8") as f:
            f.write("changed=%s\n" % ("true" if changed else "false"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
