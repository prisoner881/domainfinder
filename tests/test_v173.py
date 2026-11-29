"""1.7.3: one cache lifetime (default 30 days) for every answer; a source's
own lifetime is a minimum on top of it."""

import time

from domainfinder.cache import Cache
from domainfinder.config import Settings

DAY = 86400


def aged(tmp_path, ttl, age, **kw):
    c = Cache(tmp_path / "c.sqlite", ttl, **kw)
    c.set("k", {"v": 1})
    c._db.execute("UPDATE kv SET t = ?", (time.time() - age,))
    return c


def test_default_lifetime_is_30_days(monkeypatch):
    monkeypatch.delenv("DOMAINFINDER_CACHE_TTL_HOURS", raising=False)
    assert Settings().cache_ttl_hours == 720
    assert Settings.from_env(load_dotenv_file=False).cache_ttl_hours == 720


def test_a_short_source_ttl_no_longer_expires_an_answer_inside_the_lifetime(tmp_path):
    c = aged(tmp_path, 30 * DAY, 10 * DAY)
    assert c.get("k", 6 * 3600) == {"v": 1}  # e.g. DNS asked for 6 hours
    assert c.get("k") == {"v": 1}


def test_the_lifetime_still_expires_answers_and_source_minimums_still_hold(tmp_path):
    c = aged(tmp_path, 30 * DAY, 31 * DAY)
    assert c.get("k") is None and c.get("k", 3 * DAY) is None
    short = aged(tmp_path / "s", 3600, 3 * DAY)
    assert short.get("k") is None
    assert short.get("k", 7 * DAY) == {"v": 1}  # a quota-limited source keeps its 7 days
    assert short.get("k", 0) == {"v": 1}  # 0 still means any age


def test_fresh_answers_are_never_pruned(tmp_path):
    c = Cache(tmp_path / "c.sqlite", 90 * DAY, max_stale=30 * DAY)
    assert c.max_stale == 90 * DAY
