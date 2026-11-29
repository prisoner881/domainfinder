"""1.7.2 / 1.7.4: certificates for the seed's own site (the seed itself or
www.seed) always name the seed's organization; a subdomain's certificate only
when its organization fits the seed's name, so a service provider operating a
subdomain under its own name never becomes the seed's organization."""

import respx
from test_v120 import COLS, LATER, WHEN, _der_with_org, db_with, using

from domainfinder.http import Http
from domainfinder.sources.crtsh import seed_org_from_ct

OV = "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1"


async def orgs_for(rows, *ders):
    db = db_with((COLS, rows), *[(["certificate"], [(d,)]) for d in ders])
    http = Http()
    with respx.mock(assert_all_called=False) as mock:
        mock.get(url__startswith="https://crt.sh/").respond(404)
        out = await using(db, seed_org_from_ct(http, "zdp.com"))
    await http.aclose()
    return out, db


async def test_a_providers_certificates_on_subdomains_do_not_name_the_seed():
    rows = [(1, OV, "click.mail.zdp.com", "click.mail.zdp.com", 41, WHEN, LATER, 2),
            (1, OV, "view.mail.zdp.com", "view.mail.zdp.com", 40, WHEN, LATER, 2)]
    out, _ = await orgs_for(rows, _der_with_org("Mailplatform, Inc."), _der_with_org("Mailplatform, Inc."))
    assert out == []


async def test_the_seeds_own_certificates_on_subdomains_still_name_it():
    rows = [(1, OV, "intranet.zdp.com", "intranet.zdp.com", 41, WHEN, LATER, 1)]
    out, _ = await orgs_for(rows, _der_with_org("Zyntara Data Processing, Inc."))
    assert out == ["Zyntara Data Processing, Inc."]  # 'zdp' = the name's initials


async def test_the_seeds_own_site_certificate_still_names_it():
    rows = [(1, OV, "click.mail.zdp.com", "click.mail.zdp.com", 41, "2026-03-01T00:00:00", LATER, 2),
            (1, OV, "zdp.com", "zdp.com\nwww.zdp.com", 42, WHEN, LATER, 2)]
    out, db = await orgs_for(rows, _der_with_org("Zyntara Data Processing, Inc."))
    assert out == ["Zyntara Data Processing, Inc."]
    assert db.conns[0].calls[1][1] == {"id": 42}


async def test_a_www_only_or_wildcard_certificate_counts_as_the_seeds_site():
    for cn, names in (("www.zdp.com", "www.zdp.com"), ("*.zdp.com", "*.zdp.com")):
        out, _ = await orgs_for([(1, OV, cn, names, 42, WHEN, LATER, 1)],
                                _der_with_org("Zyntara Data Processing, Inc."))
        assert out == ["Zyntara Data Processing, Inc."], cn


def test_org_fits_brand():
    from domainfinder.orgnames import org_fits_brand

    assert org_fits_brand("Zyntara Foods Company, Inc.", "zyntara")  # starts a word
    assert org_fits_brand("Zyntara Data Processing, Inc.", "zdp")  # initials
    assert org_fits_brand("Monte Verde Fresh Produce N.A., Inc.", "freshmonteverde")  # whole words, any order
    assert not org_fits_brand("Mailplatform, Inc.", "zyntara")
    assert not org_fits_brand("Education Partners", "cat")  # only inside a word
    assert not org_fits_brand("Shiftlane Software, LLC", "zdp")
