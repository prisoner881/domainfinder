"""1.9.10: role mailboxes with a run-together prefix; candidates whose NS answer
matches the seed's delegation are re-read; Episerver hosting is shared."""

from domainfinder.data import load
from domainfinder.pipeline import ns_partial
from domainfinder.verify import ROLE_MAILBOX


def test_long_role_words_with_a_prefix():
    for m in ("ZdpDNSAdmin", "zdphostmaster", "corpwebmaster", "zdpdomainadmin", "admins", "dns2"):
        assert ROLE_MAILBOX.match(m), m


def test_role_compounds_stay_roles():
    # Role words run together with more role-ish words, as seen in registrations.
    for m in ("ipadmin", "domainops", "techops", "networkadmin", "domainadministrator", "domainregistration",
              "domainnameadmin", "networkmanagementsystems", "dnsbilling", "contactus", "abusecomplaints",
              "domain-contact_ww_grp", "corporate.internet.domain.name.coordinator", "dl-it-ip-admin"):
        assert ROLE_MAILBOX.match(m), m


def test_short_role_words_run_together_are_names():
    for m in ("ipatel", "itzel", "webb", "dnsmith", "techford", "domainsmith", "jsmith42",
              "brian.webb", "tate.brandt", "charles.brandon", "andy.webster", "nick", "nickchang"):
        assert not ROLE_MAILBOX.match(m), m


def test_candidate_matching_the_seed_delegation_is_reread():
    delegation = ["ns1.zdpnet.com", "ns2.zdpnet.com"]
    zone_set = ["ns1.a0.example-dns.net", "ns1.a1.example-dns.net", "ns1.a2.example-dns.net"]
    # Seed re-read from its own nameservers: zone_set. The candidate's resolver
    # answer is the delegation, which shares nothing with zone_set.
    assert not ns_partial(delegation, zone_set)
    assert ns_partial(delegation, zone_set, delegation)
    # Already the same as the seed's re-read set: nothing to do.
    assert not ns_partial(zone_set, zone_set, delegation)


def test_episerver_hosting_is_shared():
    for name in ("EPiServer Hosting SE", "SE-EPISERVER-STOCKHOLM", "Optimizely"):
        assert load().is_shared_hosting_org(name), name
