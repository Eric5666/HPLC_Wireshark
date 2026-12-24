#!/usr/bin/env python3
"""Offline self-test for aggregate_community.py (no network; fake HTTP).

    python3 tools/market-aggregate/test_aggregate_community.py
"""
import datetime as dt
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aggregate_community as ag  # noqa: E402

SHA = "a" * 64


def ver(v, sha=SHA, url=None, **extra):
    d = {"version": v, "url": url or "https://example.invalid/p-%s.zip" % v, "sha256": sha}
    d.update(extra)
    return d


def item(owner, name, stars=0, branch="main", **flags):
    d = {"owner": {"login": owner}, "name": name, "default_branch": branch,
         "stargazers_count": stars, "pushed_at": "2026-12-20T00:00:00Z",
         "archived": False, "disabled": False, "fork": False}
    d.update(flags)
    return d


class FakeGet:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, token=None, max_bytes=ag.MAX_FEED_BYTES, api=False):
        self.calls.append(url)
        r = self.routes.get(url)
        if r is None:
            return 404, {}, b"Not Found"
        if isinstance(r, list):
            r = r.pop(0)
        return r


def ok(obj):
    return 200, {}, json.dumps(obj).encode()


class AggregateTest(unittest.TestCase):
    def test_validation_matches_client(self):
        self.assertTrue(ag.valid_owner("alice") and not ag.valid_owner("../x"))
        self.assertTrue(ag.valid_repo_name("bplc.a_b-c") and not ag.valid_repo_name(".."))
        self.assertTrue(ag.valid_branch("dev/v2"))
        for b in ("a/../b", "/x", "x/", "a//b", "-x y"):
            self.assertFalse(ag.valid_branch(b), b)
        self.assertTrue(ag.plugin_name_is_safe("js-topo") and not ag.plugin_name_is_safe("../evil"))
        self.assertTrue(ag.is_https_url("https://h/x") and not ag.is_https_url("http://h/x"))

    def test_filter_entries(self):
        feed = {"plugins": [
            {"name": "a", "readme_url": "http://x/README.md",
             "versions": [ver("1.0.0", sha=""), ver("1.1.0", min_wire_version=12, min_app_version="2.0.0")]},
            {"name": "nosha", "versions": [ver("1.0.0", sha="xyz")]},
            {"name": "http", "versions": [ver("1.0.0", url="http://x/p.zip")]},
            {"name": "../evil", "versions": [ver("1.0.0")]},
            {"name": "b", "readme_url": "https://x/README.md", "author": "Mallory",
             "versions": [ver("2.0.0", sha="A" * 64)]},
        ]}
        out = ag.filter_entries(feed)
        self.assertEqual([p["name"] for p in out], ["a", "b"])
        self.assertEqual([v["version"] for v in out[0]["versions"]], ["1.1.0"])
        self.assertEqual(out[0]["versions"][0]["min_wire_version"], 12)   # min_* kept
        self.assertNotIn("readme_url", out[0])                             # non-https removed
        self.assertEqual(out[1]["readme_url"], "https://x/README.md")
        self.assertIsNone(ag.filter_entries({"items": []}))

    def test_search_skips_and_sorts(self):
        items = [item("low", "r", 1), item("forker", "r", 99, fork=True),
                 item("old", "r", 98, archived=True), item("aron566", "other", 97),
                 item("ARON566", "BPLC_Plugin_Market", 96), item("../x", "r", 95),
                 item("high", "r", 30), item("tie1", "r", 5), item("tie2", "r", 5),
                 item("HIGH", "R", 30)]
        get = FakeGet({ag.search_url("bplc-plugin", 1): ok({"items": items})})
        repos = ag.search_repos("bplc-plugin", "aron566", None, get=get, log=lambda m: None)
        self.assertEqual([r["owner"] for r in repos], ["high", "tie1", "tie2", "low"])
        self.assertIn("archived:false", get.calls[0])
        self.assertIn("fork:false", get.calls[0])

    def test_search_paginates(self):
        p1 = [item("u%d" % i, "r", 200 - i) for i in range(ag.PER_PAGE)]
        p2 = [item("v1", "r", 1)]
        get = FakeGet({ag.search_url("bplc-plugin", 1): ok({"items": p1}),
                       ag.search_url("bplc-plugin", 2): ok({"items": p2})})
        repos = ag.search_repos("bplc-plugin", "aron566", None, get=get, log=lambda m: None)
        self.assertEqual(len(repos), ag.PER_PAGE + 1)
        self.assertEqual(len(get.calls), 2)

    def test_rate_limit_waits_once_then_fails(self):
        url = ag.search_url("bplc-plugin", 1)
        limited = (403, {"X-RateLimit-Remaining": "0", "Retry-After": "3"}, b"API rate limit exceeded")
        slept = []
        get = FakeGet({url: [limited, ok({"items": [item("a", "r")]})]})
        repos = ag.search_repos("bplc-plugin", "aron566", "tok", get=get,
                                sleep=slept.append, log=lambda m: None)
        self.assertEqual(slept, [3])
        self.assertEqual(len(repos), 1)
        get = FakeGet({url: [limited, limited]})
        with self.assertRaises(ag.FetchError):
            ag.search_repos("bplc-plugin", "aron566", None, get=get,
                            sleep=lambda s: None, log=lambda m: None)

    def test_build_catalog_format(self):
        now = dt.datetime(2026, 12, 24, 2, 0, 0, tzinfo=dt.timezone.utc)
        repos = [{"owner": "bob", "name": "b", "default_branch": "dev/v2", "stars": 9, "pushed": "p"},
                 {"owner": "alice", "name": "a", "default_branch": "main", "stars": 2, "pushed": "q"},
                 {"owner": "carol", "name": "c", "default_branch": "main", "stars": 1, "pushed": ""},
                 {"owner": "dave", "name": "d", "default_branch": "main", "stars": 0, "pushed": ""}]
        get = FakeGet({
            ag.raw_market_url("bob", "b", "dev/v2"): ok({"plugins": [{"name": "x", "versions": [ver("1.0.0")]}]}),
            ag.raw_market_url("alice", "a", "main"): ok({"plugins": [{"name": "x", "versions": [ver("2.0.0")]}]}),
            ag.raw_market_url("carol", "c", "main"): (200, {}, b"not json"),
            # dave: 404
        })
        cat = ag.build_catalog("bplc-plugin", repos, now, get=get, log=lambda m: None)
        self.assertEqual(cat["version"], 1)
        self.assertEqual(cat["generated"], "2026-12-24T02:00:00Z")
        self.assertEqual(cat["topic"], "bplc-plugin")
        self.assertEqual([p["repo"] for p in cat["plugins"]], ["bob/b", "alice/a"])
        b = cat["plugins"][0]
        self.assertEqual(b["source"], "https://raw.githubusercontent.com/bob/b/dev/v2/market.json")
        self.assertEqual((b["owner"], b["default_branch"], b["stars"]), ("bob", "dev/v2", 9))
        self.assertEqual(b["entries"][0]["name"], "x")

    def test_needs_write(self):
        now = dt.datetime(2026, 12, 24, 2, 0, 0, tzinfo=dt.timezone.utc)
        new = {"version": 1, "generated": "2026-12-24T02:00:00Z", "topic": "t", "plugins": [1]}
        fresh = dict(new, generated="2026-12-23T12:00:00Z")
        old = dict(new, generated="2026-12-23T01:00:00Z")
        self.assertFalse(ag.needs_write(new, fresh, now))
        self.assertTrue(ag.needs_write(new, old, now))                     # refresh daily
        self.assertTrue(ag.needs_write(new, dict(fresh, plugins=[2]), now))
        self.assertTrue(ag.needs_write(new, None, now))

    def test_main_writes_output_flag(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "community.json")
            gh = os.path.join(d, "gh_output")
            orig = ag.search_repos
            ag.search_repos = lambda *a, **k: []
            try:
                self.assertEqual(ag.main(["--out", out, "--github-output", gh]), 0)
            finally:
                ag.search_repos = orig
            with open(out, encoding="utf-8") as f:
                cat = json.load(f)
            self.assertEqual((cat["version"], cat["plugins"]), (1, []))
            with open(gh, encoding="utf-8") as f:
                self.assertIn("changed=true", f.read())
            self.assertEqual(ag.main(["--out", out, "--topic", "Bad Topic"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
