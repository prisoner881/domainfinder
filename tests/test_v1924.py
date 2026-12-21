"""1.9.24: fixes from the NAICS expansion (on 1.9.23).

* T3: a crt.sh answer cut off at its row limit keeps what earlier answers saw.
* T6: a name with "and" is searched with "&", which finds both spellings.
* C3: a copyright holder ends at its legal form when a sentence goes on.
"""

from domainfinder.cache import CACHE_FILE, Cache
from domainfinder.http import Http
from domainfinder.sources.crtsh import crtsh_json, merge_earlier
from domainfinder.sources.crtsh_db import CURRENT

ORG = "Zyntara Data Processing, Inc."


def row(cn, until="2099-01-01T00:00:00", cid=1):
    return {"id": cid, "name_value": ORG, "common_name": cn, "not_after": until, "result_count": 1}


def test_earlier_certificates_are_added_once_with_their_latest_expiry():
    old = [row("a.com"), row("b.com", "2020-01-01T00:00:00", 2), row("b.com", "2021-01-01T00:00:00", 3)]
    got = merge_earlier([row("a.com", cid=9)], old)
    assert [(r["common_name"], r["id"]) for r in got] == [("a.com", 9), ("b.com", 3)]
    # a search for current certificates gets no expired ones back
    assert [r["common_name"] for r in merge_earlier([row("a.com")], old, current_only=True)] == ["a.com"]


class FakeDb:
    disabled_reason = ""
    limit = 2

    def __init__(self, *answers):
        self.answers = list(answers)

    async def search(self, params, timeout):
        return self.answers.pop(0)


async def test_only_a_cut_off_answer_is_completed(tmp_path, monkeypatch):
    from domainfinder.sources import crtsh

    monkeypatch.setattr(crtsh, "CT_TTL", 0.0001)  # ask the database every time
    for second, want in (([row("c.com"), row("d.com", cid=4)], {"a.com", "b.com", "c.com", "d.com"}),  # cut off again
                         ([row("c.com")], {"c.com"})):  # complete: the answer itself
        http = Http(cache=Cache(tmp_path / f"{len(want)}{CACHE_FILE}", 1))
        monkeypatch.setattr(http.cache, "get", lambda *a, **k: None)
        tok = CURRENT.set(FakeDb([row("a.com"), row("b.com", cid=2)], second))
        try:
            await crtsh_json(http, {"O": ORG}, 5)
            rows = await crtsh_json(http, {"O": ORG}, 5)
            assert {r["common_name"] for r in rows} == want
        finally:
            CURRENT.reset(tok)
            await http.aclose()


def test_a_name_with_and_is_searched_with_an_ampersand():
    from domainfinder.sources.crtsh import search_forms

    assert search_forms(["Zyntara and Quillon Inc"]) == [["Zyntara & Quillon Inc", "Zyntara and Quillon Inc"]]
    # both spellings known: one search; a word containing "and" is left alone
    assert search_forms(["Zyntara & Quillon", "Zyntara and Quillon", "Brandland Inc"]) == [
        ["Zyntara & Quillon"], ["Brandland Inc"]]


async def test_the_second_spelling_is_asked_only_when_the_first_is_cut_off(monkeypatch):
    from test_sources import ctx_for

    from domainfinder.sources import crtsh
    from domainfinder.sources.crtsh import CrtshOrgSource, CtRows

    for cap, searches in ((50_000, ["Zyntara & Quillon"]), (1, ["Zyntara & Quillon", "Zyntara and Quillon"])):
        asked = []

        async def fake(http, params, timeout):
            asked.append(params["O"])
            return CtRows([dict(row("quillon.com"), name_value="Zyntara & Quillon")], "database", cap)
        monkeypatch.setattr(crtsh, "crtsh_json", fake)
        ctx = ctx_for()
        ctx.org_names = ["Zyntara and Quillon"]
        out = await CrtshOrgSource(ctx.settings).candidates(ctx)
        assert asked == searches * 2  # current certificates, then all
        assert [c.domain for c in out] == ["quillon.com"]


def test_a_sentence_after_the_copyright_holder_is_not_its_name():
    from domainfinder.collectors.web import extract_copyright

    for text, want in (("Zyntara Inc. is an equal opportunity employer", "Zyntara Inc"),
                       ("Zyntara Corporation and its affiliates", "Zyntara Corporation"),
                       ("Zyntara Company Stores LLC", "Zyntara Company Stores LLC"),
                       ("Zyntara Data", "Zyntara Data")):
        assert extract_copyright(f"<footer>© 2026 {text}</footer>") == [want], text



def test_the_candidate_cap_is_10000():
    import inspect

    from domainfinder import pipeline

    assert inspect.signature(pipeline.run).parameters["max_candidates"].default == 10000
