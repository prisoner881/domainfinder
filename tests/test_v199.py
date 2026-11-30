"""1.9.9: a registrant email at the seed's domain is control evidence only for a
role mailbox (dnsadmin@, hostmaster@, domains@, ...). A person's own mailbox
there is medium evidence: staff and students register domains of their own
with their work or school address (a university's former lab project, now an
independent foundation's, was owned on a researcher's address)."""

from helpers import cand, fp, rdap, seed_fp

from domainfinder.models import Classification as C
from domainfinder.models import RdapInfo
from domainfinder.verify import ROLE_MAILBOX, Scorer, SeedProfile


def scorer():
    return Scorer(SeedProfile.build(seed_fp(), ["Zyntara Data Processing, Inc."], ["zdp"]), 70, 40)


def with_contact(email):
    info = RdapInfo(available=True, registrar="Example Registrar", registrant_region="CO", registrant_country="US")
    info.contacts = [{"role": "registrant", "email": email}]
    return info


def kinds(r):
    return {e.kind for e in r.evidence}


def test_role_mailboxes():
    for m in ("dnsadmin", "hostmaster", "domains", "domain.admin", "it-ops", "trademarks", "corp-domains"):
        assert ROLE_MAILBOX.match(m), m
    for m in ("shanemc", "jane.smith", "jsmith42", "pat"):
        assert not ROLE_MAILBOX.match(m), m


def test_role_mailbox_at_the_seed_is_control():
    r = scorer().score(fp("zdp-legacy.com", rdap=with_contact("dnsadmin@zdp.com")), cand("zdp-legacy.com"), set())
    assert "whois_email" in kinds(r)


def test_personal_mailbox_at_the_seed_is_not_control():
    d = fp("labproject.ly", rdap=with_contact("shanemc@media.zdp.com"))
    r = scorer().score(d, cand("labproject.ly"), set())
    assert "whois_email_person" in kinds(r) and "whois_email" not in kinds(r)
    assert r.classification is not C.OWNED
