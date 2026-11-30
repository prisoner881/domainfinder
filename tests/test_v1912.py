"""1.9.12: the seed's own registrar retry and WHOIS run before its organization
is worked out; a registrant whose leading words as written (legal-suffix words
such as 'Group' kept) spell the brand label is the brand, not another company."""

from helpers import seed_fp

from domainfinder.verify import Scorer, SeedProfile
def test_brand_org_with_a_suffix_word_in_the_label():
    s = Scorer(SeedProfile.build(seed_fp(), [], ["zdpgroup"]), 70, 40)
    assert s._brand_org("ZDP Group, Inc.")
    assert not s._brand_org("Zone Development Partners Group")


def test_short_brands_still_need_three_letters():
    s = Scorer(SeedProfile.build(seed_fp(), [], ["pg"]), 70, 40)
    assert not s._brand_org("PG ehf.")

