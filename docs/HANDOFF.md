# domainfinder: project handoff

As of 2026-12-30 (release 1.9.30). This document is for whoever picks up
development next: a new Claude Code session, a cloud session or a person. Read
it once in full, then use it as a reference alongside [README.md](README.md)
(behavior) and [CHANGELOG.md](CHANGELOG.md) (every change).

The repository is public, so this copy names no analyzed companies and no
personal details; examples use generic descriptions. A fuller private copy,
with the validation corpus and per-company notes, is kept outside the
repository on the maintainer's machine.

---

## 1. At a glance

| | |
|---|---|
| What | **domainfinder**: a Python CLI. Give it one root domain, and it lists the other domains the same organization owns or operates, each with a score and its evidence. |
| Repository | `prisoner881/domainfinder`, public, MIT license. Changes go straight to `main`. |
| Released version | 1.9.30 |
| Language / deps | Python ≥ 3.11: httpx, dnspython, tldextract, cryptography, rich, python-dotenv, idna, psycopg (crt.sh's public database). Dev: pytest, respx. |
| Size | About 9,300 lines in `src/`; more than 500 offline tests |
| Current activity | The NAICS expansion: 15 more companies in each of the 20 sectors, each audited against researched ground truth; every proposed rule is re-run over all prior companies before release (section 8). The first validation run (~100 companies) is complete (section 7). |

---

## 2. Project rules and policies

### Product principles
- **Precision first, and conservative.** "Owned" output is consumed
  automatically and must be near-certain. Never trade false positives for
  recall. "Needs review" is never counted as owned.
- **No static company lists, and never guess organization names.** Small lists
  of infrastructure providers (registrars, DNS hosts, privacy proxies, shared
  hosting, parking services, certificate placeholders) are fine, and live in
  `src/domainfinder/data/*.txt`.
- **No company-specific tuning.** Every fix is a general rule, measured across
  the whole validation corpus for side effects before release. A fix that helps
  one company but costs others genuine domains is rejected.
- **Owned means owned and operated by the organization itself** (maintainer,
  2026-12-24, replacing the earlier "operated by" rule). Affiliates,
  practices, franchises, and client buildings or properties are
  independently owned and are **not** owned, even when the organization runs
  their DNS, mail, hosting or certificates; where firm evidence cannot be
  established, they go to *needs review*. A customer of a telecom, hosting or
  marketing-mail provider is rejected once shown to be a customer's. But
  "don't overcorrect": a domain moves only on a positive sign that it is
  someone else's, never on a hidden registrant, a missing notice or a
  building-like name alone. 1.9.29 rejects the clearest case (names under
  school, library and community-college zones); 1.9.30 adds the affiliates
  and franchise rule (`independent_business`), another listed company
  (`other_listed_company`) and the provider-customer rules. Member firms of a
  professional-services network (one network's firms in many countries) stay
  owned (maintainer, 2026-12-27).
- **A false "owned" is worse than a miss** (maintainer, 2026-12-29): the
  owned list feeds further automated scanning, so one wrong domain
  contaminates every later step. In doubt, review. Missing some obscure
  domains to find all the obvious ones is acceptable; the opposite is not.
- **Characteristics over lists** (maintainer, 2026-12-29): where a reliable,
  queryable characteristic exists (a registrant, a filing, a DNS record),
  prefer it to a static list of exceptions; lists stay where they work best.
- **Judging results** (maintainer, 2026-12-24): missing an owned domain is
  acceptable when the public evidence is very weak or contradictory; missing
  obvious evidence for or against ownership is a bug. Every wrong result in
  an audit is labelled one or the other, and the second kind must reach zero.
- **Divested or spun-off businesses' domains stay owned while the seller still
  controls them** through live shared infrastructure (registration, mail
  tenant, DNS, certificates, IP space, CDN). Deliberate, and documented under
  Known limitations.
- **No acquisition-filing-based discovery.** Newly acquired companies appear
  only once infrastructure links them. Deliberate, and documented.
- **GLEIF:** the corporate family only goes *down* from the seed's
  organization. If that organization is itself a subsidiary, the report says
  so loudly (banner, CSV column, JSON field) and names the parent. If the
  seed's domain is named after the parent, the parent is the seed's
  organization.
- **Attested domains** (`--attested`, `--attested-domain`: domains the
  organization itself vouches for) are owned at 100, with warnings. Discovery
  does not expand from them, because they may number in the thousands.
- **Approved features:** homepage copyright footer (1.8.0) and reverse-IP
  source (1.9.0).
- **Rejected features:** crawling site pages beyond the homepage (the tool is
  not a page crawler). Paid API keys are never required (free-quota misses are
  accepted), but SecurityTrails and DomainTools are implemented, inert unless
  a key is set (maintainer's request, 2026-12-09).
- **Rejected design** (built and reverted): "subsidiary names match only
  equal-or-more-specific names".

### Engineering conventions
- **Versioning:** bug fixes bump the last number (1.9.x); significant features
  bump the middle one. The version lives in `src/domainfinder/__init__.py`,
  and `tests/test_cli.py` asserts it.
- **Documentation is part of every push.** `tests/test_docs.py` fails when a
  setting, option, source, data file, module or scoring weight is missing from
  the docs or differs from them. What it cannot see (limitations, open work,
  status, this file's prose) is read before each release.
- **Every code change** updates `docs/CHANGELOG.md` and the README where
  behavior changes, and adds tests in `tests/test_v<version>.py`
  (`test_source_proxy.py` for 1.9.25, `test_v1926.py` for 1.9.26).
- **No real company names in the repository** (docs, code, tests, commit
  messages). Use the fictional "Zyntara Data Processing, Inc." / `zdp.com`
  and generic descriptions ("a payments processor"). The maintainer's commit
  tool refuses a commit that names an analyzed company. The history was
  rewritten on 2026-12-14 to remove such names, so clones made before that day
  must be deleted and cloned again, never merged. Infrastructure providers
  may be named (MarkMonitor, CSC, Cloudflare, Akamai, Proofpoint, crt.sh,
  GLEIF, SEC EDGAR, WhoisXML, HackerTarget, ...).
- **A fix release does not restart the validation run.** A company with a
  result on any version of the current minor line (1.9.x) needs no re-run;
  verify fixes with targeted trials on the affected companies plus a few
  others. A new full pass (for example for a 1.10.0 line) is the maintainer's
  call.
- **Privacy:** never put the maintainer's name or email in requests to outside
  services. The User-Agent is the generic
  `domainfinder/<version> (passive domain-ownership research)`. API keys never
  appear in logs or error messages.

---

## 3. What the tool does

```
seed domain
  └─ 1. fingerprint the seed (DNS, RDAP/WHOIS, IP networks, homepage, TLS)
  └─ organization names: --org, live certificate O=, registrant, CT certificates
       (own site, or subdomains whose O= fits the brand), homepage copyright,
       netblock owner; then GLEIF family and SEC Exhibit 21 subsidiaries
  └─ 2. candidate sources (crt.sh org/SAN, TLD sweeps, seed links, EDGAR,
       Wikidata, reverse NS, reverse IP, optional paid sources)
  └─ fingerprint every candidate (up to --max-candidates, default 10000)
  └─ 3. score: evidence → channels → gates → owned / review / rejected
  └─ second pass from owned/review domains: CSP, certificate SANs,
       redirect targets, acquisition CT search, then re-score to a fixpoint
  └─ report: rich table, CSV, JSON; notes; warnings (root check, parent)
```

### Module map (`src/domainfinder/`)

| Module | Role |
|---|---|
| `cli.py` | Arguments, banner, output, exit codes (3 = root-domain warning) |
| `pipeline.py` | Runs everything: seed, organization names, GLEIF, sources, fingerprinting, scoring, second pass, notes |
| `fingerprint.py` | Per-domain fingerprint; the RDAP, IP, web and TLS parts fail independently |
| `verify.py` | **Scoring**: WEIGHTS, CHANNELS, Scorer, classification gates, fixpoint `score_all` |
| `models.py` | Fingerprint, Evidence, Result, Classification, RdapInfo, CertInfo, WebInfo, Netblock |
| `orgnames.py` | Name normalization, `same_org` / `any_match`, `brand_fit` / `org_fits_brand`, placeholder names |
| `rootcheck.py` | Is the supplied domain the organization's real root (parked, held, redirecting)? |
| `provider.py` | Provider seeds (1.9.17): the trigger, provider keywords, listed domains kept as candidates, the seed's own provider-listed infrastructure |
| `entra.py` | Microsoft Entra tenants (1.9.18): the seed's tenant from its OpenID configuration, and the tenant a site's sign-in redirect goes to (`sso_tenant`) |
| `report.py` | Table, CSV, JSON, banners |
| `dns.py` | System resolver with DNS-over-HTTPS fallback; answers cached for the record's TTL |
| `http.py` | httpx client: per-host rate limits, retries, cache, stale fallback, safe redirect handling |
| `source_proxy.py` | Optional shared source cache (sourcecache): proxy and CA settings, WHOIS through its proxy port, the start-up check |
| `cache.py` | SQLite cache (WAL, zlib); 30-day lifetime with per-source minimums |
| `domains.py` | Registrable domains (tldextract), IDN, safe URL parsing (`url_host`, `join_url`) |
| `contacts.py`, `config.py`, `candidates_io.py` | E-mail and redaction helpers; settings from `.env`; `--import` / `--attested` files |
| `collectors/rdap.py` | RDAP registry → registrar, deferred registrar lookups, 429 back-off stored in the cache, WHOIS fallback, IP networks |
| `collectors/whois.py` | Port-43 WHOIS (registry → registrar), ICANN-format parsing |
| `collectors/gleif.py` | GLEIF entity (exact name match), family, parent preference |
| `collectors/web.py`, `tls.py`, `dnsinfo.py` | Homepage (links, canonical, CSP, analytics, copyright); live certificate; DNS records |
| `sources/base.py`, `crtsh.py`, `crtsh_db.py` | The source interface; crt.sh searches through its public database or web API, merging cut-off answers |
| `sources/cctld.py`, `links.py`, `provider_infra.py` | TLD sweeps and the organization's full names as .com; links, CSP and certificate of the seed; a provider seed's own service domains |
| `sources/edgar.py`, `wikidata.py` | SEC Exhibit 21 subsidiaries and the registrant's name; Wikidata subsidiaries |
| `sources/reverse_ns.py`, `whoisxml.py`, `paid.py` | HackerTarget and ViewDNS reverse NS and reverse IP; WhoisXML; SecurityTrails and DomainTools |
| `banner.py`, `__main__.py` | The start banner; `python -m domainfinder` |
| `data/*.txt` | Provider lists: brand-protection registrars, registrar families, holding pages, parking, privacy proxies, shared DNS/hosting/mail/SPF, selectable DNS, ccTLD and gTLD lists, common third parties |

### Candidate sources

| Source | Default | What it finds |
|---|---|---|
| `crtsh-org` | on | Certificates whose `O=` is the organization (crt.sh database first, web API fallback) |
| `crtsh-san` | on | Other domains in the SANs of the seed's certificates |
| `cctld`, `gtld` | on | The brand label on about 80 ccTLDs and 35 gTLDs (NS/SOA check first; DNS errors retried) |
| `seed-links` | on | Domains linked from the seed's homepage, CSP and live certificate |
| `csp`, `cert-san`, `redirect-target`, `acq-ct` | on | Second pass from owned/review domains |
| `edgar` | on | SEC Exhibit 21 subsidiaries; their names also count as the organization's |
| `wikidata` | on | Subsidiaries' official websites |
| `hackertarget` | on | Reverse NS; capped lists merged and DNS-checked |
| `hackertarget-ip` | on | Reverse IP, only on the organization's own networks |
| `hackertarget-ns` | on | Second pass (1.9.18): reverse NS on the organization's own nameserver hosts that the seed no longer uses |
| `viewdns`, `whoisxml`, `securitytrails`, `domaintools` | key needed | Optional; completely inert without a key |

### Scoring (details in README "Scoring" and "Evidence channels")
- **Weighted evidence kinds** (`verify.WEIGHTS`), each with a strength. For
  example:
  - redirect to the seed 60; RDAP registrant is the organization 60;
  - certificate link 55;
  - same NS set / netblock / mail tenant / verification token / certificate
    `O=` 50;
  - current CT certificate 45;
  - SOA contact 25; `registrar_dns` 25; brand in the name 5;
  - negatives: different-organization registrant −40, different-organization
    certificate −20, parked −50.
- **Channels:** delegation, zone, mail, hosting, token, certificate, website,
  registration, name.
  - Within a channel, the second item counts 50% and the rest 25%.
  - Agreement across channels earns +5 per extra channel, up to +15.
- **Thresholds:** owned ≥ 70, review ≥ 40.
- **Gates:**
  - **Control evidence required for owned:** infrastructure, a certificate in
    the organization's name, a registrant match, or a role mailbox at the seed
    in the registration.
  - **Another organization named:** stays in review unless two strong
    infrastructure channels match.
  - **Redirect only:** a redirect plus name evidence is review.
  - **Operated for a client:** a client's domain carrying the seed's
    certificate is review.
  - **Held domains:** a holding page address, or holding nameservers with
    nothing published, counts as held.
  - **Delegation-only second tie (`inhouse_ns_only`, 1.9.18):** delegation to
    the organization's nameservers is not enough on its own when they serve
    200+ zones (R6), when most registrant-published zones on them belong to
    others (a hosting business, G3), or for a gTLD at a retail registrar when
    the seed uses a brand-protection one (G2).
  - **A certificate not valid for the domain** (`cert_elsewhere`, 1.9.18)
    never counts as another organization's claim.

### Running it

```bash
source start-venv.sh                             # creates .venv on first use
domainfinder example.com                         # table
domainfinder example.com -v -o out.csv           # plus rejected and notes; CSV or .json
domainfinder example.com --org "Example, Inc."   # supply the organization name
domainfinder --list-sources
```

- **Useful flags:** `--attested`, `--attested-domain`, `--import`,
  `--candidate`, `--brand`, `--all-tlds`, `--max-candidates`, `--no-gleif`,
  `--no-whois`, `--no-tls`, `--no-csp`, `--no-crtsh-db`, `--no-cache`,
  `--cache-ttl HOURS`, `--dns auto|system|doh`, `--debug`.
- **Configuration:** `.env` (see `.env.example`). An old `.env` with
  `DOMAINFINDER_CACHE_TTL_HOURS=24` overrides the 30-day default.

### Cache and rate limits
- **File:** `domainfinder-cache.sqlite` in the working directory; it grows to
  hundreds of MB over a large corpus.
- **Lifetimes:** non-DNS answers are reused for 30 days; DNS follows each
  record's TTL.
- **Validated before caching:** error bodies are never stored.
- **Stale fallback:** when a lookup fails, an answer up to 30 days old is used
  instead.
- **Registrar RDAP 429s** set a per-host back-off stored in the cache.
  - Lookups then use the WHOIS fallback.
  - Some registrar groups block an address for 24 hours and appear to share
    one limit across their brands. Others block for about an hour.
  - A flood of unrelated candidates trips many registrars at once (section 11).

---

## 4. Development workflow

- **Real runs need an unfiltered network:** genuine TLS certificates, and
  outbound ports 43 (WHOIS) and 5432 (crt.sh's database).
  - Cloud sandboxes that re-sign TLS certificates through an egress proxy
    produce wrong certificate evidence and can't do WHOIS. Use them for code
    changes only.
- **The maintainer's machine** runs the validation corpus. Development happens
  in a separate git worktree (`.worktrees/dev`, branch `dev`), so a running
  batch keeps using the installed release.
  - A small local release script commits, fast-forwards `main` from `dev`,
    pushes and reinstalls (no run restart).
  - Commits pushed to `main` from elsewhere must be synced into `dev` first.
- **Tests:** `python -m pytest -q`. Offline: a conftest blocks network access,
  and HTTP is mocked with respx.
- **Lint:** `ruff check`. The codebase has some pre-existing warnings, so only
  avoid adding new ones.
- **Before releasing a rule change,** measure it across the whole corpus's
  latest results for side effects. The maintainer keeps corpus scanners for
  this locally.

---

## 5. Operations: validation batches

- **Corpus and runner:** a local, git-excluded script lists the corpus (20
  NAICS sectors, about 5 seeds each) and runs it.
- **Output:** `naics-results/v<version>/<NN_sector>/<domain>.csv` and `.log`,
  plus one archive per sector.
  - Folders are named by version, so results never mix versions.
  - Seeds that already have results are skipped, so runs resume.
- **Run batches detached** (`setsid nohup … &`) and follow the runner's log.
  Never press Ctrl-C in the terminal that started a batch.
- **Per-seed logs stay empty until the run ends.** A traceback usually means one
  candidate failed, not that the run stopped.
- **To see what a slow run is doing,** read the cache's newest keys
  (read-only):

```bash
python - <<'EOF'
import sqlite3, time
db = sqlite3.connect("file:domainfinder-cache.sqlite?mode=ro", uri=True); now = time.time()
for k, t in db.execute("select k, t from kv order by t desc limit 25"): print(int(now - t), k[:150])
EOF
```

---

## 6. Version history (summary; details in CHANGELOG.md)

### Before the validation run (1.0–1.7.0)
- **1.3:** WHOIS contacts.
- **1.4:** evidence channels; acquisition CT weighting; certificate hops only
  from owned domains; redirect-only rule.
- **1.5.0:** SQLite cache.
- **1.5.1:** operated-for-client rule.
- **1.5.2:** max candidates 3000.
- **1.6.0:** registrar RDAP back-off and WHOIS fallback.
- **1.7.0:** GLEIF family and parent warning.

### During the validation run (2026-11-29 → 12-01)
- **1.7.1:** malformed URLs no longer discard a fingerprint.
- **1.7.2 / 1.7.4:** a service provider's subdomain certificate never names the
  seed's organization; subdomain `O=` counts only when it fits the brand.
- **1.7.3:** 30-day cache; DNS follows the record TTL.
- **1.7.4:**
  - Live domains on brand-registrar DNS are not "held"; `registrar_dns`
    evidence added.
  - Placeholder `O=` values are ignored.
  - A privacy proxy is named in the header.
  - The GLEIF parent is preferred when the domain is named after it.
- **1.7.5–1.7.6:** regional sibling registrants; WHOIS proxy names; a
  same-named GLEIF parent; more proxies.
- **1.8.0:** organization from the homepage copyright notice; copyright
  evidence on candidates.
- **1.8.1–1.8.3:** table-less Exhibit 21 documents; "Privacy Customer"
  registrants; capped reverse-NS lists merged and checked; more client-DNS and
  holding infrastructure; `.eu` / `.asia`.
- **1.9.0–1.9.1:** reverse-IP candidates, on the organization's own networks
  only.
- **1.9.2–1.9.4:** held-domain registrar credit; hyphenated labels; pooled NS
  sets filtered by zone administrator; GLEIF parent by current legal name;
  two-letter initials; "plc"; the `.ai` expiry auction counts as for sale.
- **1.9.5–1.9.8:**
  - The seed's own nameservers are never shared.
  - HTML entities decoded.
  - Exhibit 21 names count as the organization's.
  - `localhost` MX placeholders.
  - Parking text on the organization's own infrastructure ignored.
  - More shared DNS and hosting providers.
  - TLD-sweep DNS errors retried.
  - Former legal names are not the organization's.
- **1.9.9–1.9.12:**
  - Only a role mailbox at the seed is control evidence; a person's mailbox is
    medium.
  - Prefixed role mailboxes.
  - Registry versus zone NS re-reads.
  - Staff mailboxes with the seed's phone and street.
  - WHOIS fills a blank RDAP organization.
  - Registrar holding names are proxies.
  - Subsidiary-name-only matches are not control.
  - Brand-named registrants with a suffix word.
- **1.9.13:** reverse-NS DNS checks retry; a brand-protection provider's
  regional entities are one registrar.
- **1.9.14:**
  - Own-network nameservers.
  - Former names are neutral.
  - Old-name networks are medium evidence.
  - Exact name deduplication.
  - Parenthesized names are split.
  - GLEIF legal-form and country checks.
  - Shared hosting recognized by network name.
  - Government agency and suffix rules.
- **1.9.15:** the most specific learned IP network wins; carrier blocks larger
  than a /16 are not reused; missing netblocks get one more try.
- **1.9.16:** the registry's NS delegation is read for candidates it could
  change, and "nameservers under the seed" counts from either the delegation
  or the zone's own NS set; a registry answering without a referral no longer
  counts towards disabling direct DNS.
- **1.9.17:** provider seeds (organization name on the shared-hosting list,
  or domain on a provider list; `provider.py`). Their customer networks
  (`netblock_provider`) and DNS service's default SOA contact
  (`soa_provider`), and records pointing at its customer-facing service
  hosts (`*_provider`), count but are not control evidence; a candidate with
  nothing else (or only weak hints), or with negative evidence (another
  organization's registrant or certificate, a redirect to an unrelated
  organization) and no control evidence, is rejected (`provider_customer`). DMARC to the seed + brand +
  provider evidence together is control (`provider_combo`; owner's decision
  2026-12-05). Their own listed service
  domains are kept as candidates, and `provider-infra` adds the domains of
  their NS/MX/SPF hosts. Reverse NS / reverse IP are still skipped on their
  shared infrastructure, so a service domain named for neither the provider
  nor anything the seed references is only found with `--candidate`.
- **1.9.18** (first NAICS expansion batch): the organization's own large DNS
  counts again (R6) and its other nameserver hosts are asked for their zones
  (R5, `hackertarget-ns`), behind the second-tie guard (R6, G2, G3); SEC
  subsidiary names on the organization's infrastructure (R7), at its
  brand-protection registrar with a certificate or registrant in its name
  (R8, R9), or old and redirecting (R1) are owned; sign-in to the seed's own
  Entra tenant is control evidence (E1); fixes for managed-DNS pools (F1,
  F1a), other organizations at the seed's registrar (F2), SEC title tags
  (F3), certificate-history-only links (F5), redacted regions (F7), lazy
  registrar lookups for SEC names (F6), carrier-reassigned networks (F8) and
  certificates not valid for the domain (O7).
- **1.9.19:** a name whose own nameservers never answer exists when the
  registry delegates it (D2); NXDOMAIN with a registry RDAP record is
  "registered, not in DNS", judged on its registration (H1); Constellix's
  default nameservers are shared; CT certificates expired within the 400-day
  window read "recently expired" (W1).
- **1.9.20:** HackerTarget can be answered from the cache only
  (`DOMAINFINDER_HACKERTARGET_CACHE_ONLY`, for re-runs); a candidate the
  resolver gave no NS answer (a lame zone) gets its registry delegation (R11).
- **1.9.21:** exact brand in a zone or DMARC account the organization runs
  (S1, D1); valid CT certificate with the brand-protection registrar or an
  SEC-filed subsidiary's name (K2, K3); the seed's nameserver set or past
  certificates with that registrar (K5 owned, K4 review); the seed's Cloudflare pair (C2); new
  source `org-name` (O7); reverse IP without a cap on the organization's own
  network (P1); wrong NXDOMAINs rechecked (R12); www pages (W2) and recent
  pages (R14) stand in for a failing site; SEC exhibit names cleaned (E1);
  an older crt.sh database answer instead of a truncated web one (R15);
  answered redirects kept when their target is too slow (R16);
  name-only matches need review (N3);
  registrar privacy mailboxes are no shared contact (K1); more privacy services
  (V1); names on the organization's own certificate (S2);
  BrandShelter as corporate DNS (B1); no .gov/.mil names from
  certificates alone (G1).
- **1.9.22:** H1 (one nameserver's HackerTarget error no longer ends reverse
  NS), N1 (the organization's name from SEC EDGAR when the seed names none:
  one company went from about 0 to 54 owned, another from 1 to 8);
  SecurityTrails and DomainTools sources (inert without keys).
- **1.9.23:** R17 (a bot check's page is never cached or read; a real copy from the last 7 days stands in; one in
  sixteen cached pages was a check, 7 seeds lost their homepage evidence); S4
  (an SEC-filed subsidiary whose SPF includes the organization's own: owned;
  13 review rows measured, all real subsidiaries); H2 (the organization's own
  DNS under a sibling domain named for its brand is not a shared service: six
  seeds had their own nameservers' lists dropped); P3 (a managed-DNS pool is recognized from 5% matches instead of 25%: the
  share swung between 0% and 44% from run to run for one seed, whose review
  list then filled with the provider's other customers; genuine portfolios with
  a provider-default contact sit under 2%).
- **1.9.24:** T3 (a crt.sh answer cut off at its row limit keeps what earlier
  runs saw), T6 (a name with "and" is searched with "&"), C3 (a copyright
  holder ends at its legal form), `--max-candidates` 5000, later 10,000 (the largest
  organization found 3,900 candidates; a fair share per source was tried and
  lost more). Docs checked by `tests/test_docs.py`.
- **1.9.25:** source lookups (RDAP, WHOIS, crt.sh's web API, SEC, Wikidata,
  GLEIF, HackerTarget, DNS) can go through a shared source cache
  (sourcecache, `source_proxy.py`), off unless its three settings are set.
  Websites, TLS checks, a domain's own nameservers and crt.sh's database stay
  direct. A run stops at the start if the cache does not answer.
- **1.9.26:** F2 (a credit union, staff or alumni body named after the
  company is not the company), N1c (the SEC name with its legal form is the
  label), N3 (`brand_network`: the brand on the organization's own network),
  and a Brazilian protection service as a privacy registrant.
- **1.9.27:** everything through the shared source cache (web pages,
  crt.sh's database searches, questions to nameservers, cache-only
  HackerTarget answers), so domainfinder can run without a cache of its own;
  a crt.sh search the cache cannot answer falls back to our own earlier
  answer, then the web API; `--max-candidates` 10,000.
- **1.9.28:** no cache of our own behind the shared cache, which is found
  by default (`/discover`); `--fresh`; SEC: names without Holdings/Group,
  former registrants by company search, a new holding company's
  predecessor; registrar RDAP: no 404s kept, base links completed, no local
  addresses, back-off reads the shared cache; crt.sh answers up to 200 MB;
  copyright notices in JSON.
- **1.9.29:** crt.sh name searches past the row limit asked again in expiry
  windows; past the candidate cap, certificate-only finds go last; a
  copyright holder that fits the seed's label joins the organization names;
  the registry's subset delegation compared with the zone's own set; own-DNS
  brand rule (`own_dns_brand`); copyright years cut from names; SEC company
  search as written first; `DOMAINFINDER_RATE_SHARE`; an RDAP server's HTML
  404 is a failed lookup; public bodies sharing a company's name are separate;
  names under school and library zones rejected (`public_body_zone`).
- **1.9.30:** affiliates and franchise rule (`independent_business`,
  dealer website services, `registrar_not_asked`); another SEC-listed company
  (`other_listed_company`) and the organization's group (SEC registrant,
  GLEIF parents, renamed listed companies, the seed page's copyright holder);
  SEC former names in CT (not for providers, flood guard); provider-customer
  rules (`provider_service_only`, `provider_customer_registered`, the
  provider's own nameservers only, its large network block not reused);
  `redirect_to_rejected`, `redirect_convergence`; registrant read before
  moving; second registrar look and registry retry; `ct-san`; reverse NS on
  own nameservers from both NS sides, three domains; reverse IP on four
  addresses; copyright notices on large pages and governing boards; DNS and
  TLS retries; `why:` notes in the CSV.

---

## 7. The validation run

### Method
1. Five companies per NAICS sector, one batch per sector, all 20 sectors.
   The companies are well-known, of mixed size and structure (many
   acquisitions, spin-offs and renames, conglomerates, rental brands,
   professional networks, universities, US federal agencies).
2. After each batch, audit every company against its **real, publicly known
   domain footprint**, researched from company sites, annual-report subsidiary
   lists, press releases and encyclopedias. Auditing means research, not just
   reading scores.
3. Fix errors and needed enhancements as general rules, with docs, CHANGELOG
   and tests.
4. Companies last run on an older minor line (1.8.x) were re-run; a company
   with any 1.9.x result is not re-run for a fix release.

### Status (2026-12-01): complete
- **All ~100 companies have a 1.9.x result** (1.9.13 or 1.9.15), and every
  one was audited against its researched footprint.
- **Fixes after the last results** (1.9.15, 1.9.16) were verified with targeted
  trials on the affected companies and unaffected controls; no full re-run.
- **Results are precise:** audited companies show no false positives among
  owned results beyond the accepted gaps below.
- **Remaining misses are mostly discovery limits:**
  - domains nothing public links to the organization;
  - free reverse-NS quota;
  - organizations that publish no name anywhere (below).
- **Maintainer's assessment:** the remaining weaknesses come from the task's
  adversarial nature and the lack of reliable intelligence on arbitrary
  companies. Further tuning would risk existing results or add complexity for
  diminishing gains.

### Known accepted gaps (general patterns)
- **A divested subsidiary's registrations still in the seller's former name**
  stay owned. The rule that would drop them cost other companies many genuine
  domains, so it was rejected.
- **A parent that shares IT with its subsidiary** can surface parent domains
  under the subsidiary.
- **Hotel and timeshare brands on a group's shared infrastructure** are owned
  under the shared-infrastructure policy. Debatable.
- **Run-to-run changes:** a DNS failure, a site that does not answer, an
  intermittent same-NS-set miss, quota-limited reverse NS, or crt.sh returning
  part of a large answer (much reduced by 1.9.24).
- **Joint ventures.** Policy: a non-consolidated joint venture is *not* owned.
  But a JV site still using a certificate in the parent brand's own name can
  come out owned: nothing visible on the domain tells a JV from a subsidiary,
  so there is no reliable rule. Accepted (maintainer decision).
- **Provider seeds' unnamed service domains.** A provider's service domain
  that neither carries its name nor appears in the seed's own NS, MX, SPF,
  CSP or certificate (a short product brand) is found only with
  `--candidate`. Its registry/NIC pages that only redirect and sit on its
  network are rejected like customers' sites.
- **Seeds that expose no organization name** (privacy WHOIS, a certificate
  without `O=`, CDN DNS and hosting, no mail, homepage blocked to automated
  requests) find nothing. The remedy is the user passing `--org`; even then
  such a seed gives little, because nothing links its other domains to it.
  Guessing names, scraping pages or website-to-company lookups were rejected
  as unreliable. Accepted (maintainer decision).

---

## 8. Open work

1.9.30 is released. The NAICS expansion (below) is complete.

### NAICS expansion (started 2026-12-04)
- **Method:** the maintainer asked for five more companies per NAICS sector,
  then (2026-12-07) ten more: 15 new companies per sector, about 400
  companies in all. Run sector by sector on the **released** version; each
  company is audited against independently researched ground truth, and the
  tool is improved along the way. Every proposed rule is first re-run over
  **all prior companies** (the first validation corpus plus every expansion
  company so far), diffed seed by seed against the previous re-run. Fixes are
  batched: one full re-run every two sectors (about 30 new companies) or once
  three or more fixes wait. A negative side effect is diagnosed, fixed, and
  the fix goes through the same full re-run. Cache size is reported at each
  sector and re-run end.
- **Quota:** HackerTarget's free tier allows about 40–50 queries a day
  (resetting around 01:00 UTC). The maintainer's expansion runner stops when a
  company hits the quota (its result is set aside and run again) and resumes
  the next day. Re-runs use cached HackerTarget answers only (1.9.20), so new
  companies get the quota. The runners resume by themselves after a crash or
  reboot (each result is renamed into place only when complete). From 1.9.25
  the maintainer's runs go through the shared source cache, which spreads
  HackerTarget and the other keyless sources over many addresses (with the
  sources' permission), so the daily pause rarely applies. Re-runs look HackerTarget up live once a
  stored answer is older than its 7 days (maintainer's rule, 2026-12-17).
- **Where it stands (2026-12-21):** all 20 sectors are complete and
  audited (one seed set aside: a public suffix). The re-run corpus has 398
  companies. In the 1.9.18 to 1.9.28
  re-runs every owned domain that dropped was traced to the domain itself, a
  source outage or a row or quota limit, none to a new rule. Owned on the 123
  companies of the 1.9.20 corpus: 19,326 (1.9.17) → 19,407 → 19,513 → 19,635 →
  21,659 (1.9.21) → 21,698 → 21,663 (1.9.23; sites and certificates changed).
  In the 1.9.24 re-run one loss came from a new rule (more certificate
  names pushed one organization past the candidate cap); the cap was raised
  before release. Owned on the 168 companies of the 1.9.23 re-run: 27,393 →
  27,776. On the 183 of the 1.9.24 re-run: 33,279 → 33,502 (1.9.26). On
  the 220 of the 1.9.26 re-run: 36,438 → 37,286 (1.9.27). On all 398:
  65,938 → 68,870 (1.9.28) → 70,470 (1.9.29) → 73,945 (1.9.30's full
  re-run, before its follow-up fixes).
- **Scored against labelled domains (from 1.9.29):** the per-company research
  notes were turned into a labelled list (owned / not owned / review is fine,
  with reasons), kept privately; rows checked by hand count, rows seeded from
  note prose are only leads. Each re-run is reported as changes right / wrong
  / unknown beside the totals. 1.9.29 against 1.9.28: 171 right, 21 wrong
  (13 of them one marketing-mail provider's customer domains, ruled
  not owned on 2026-12-24 and handled in 1.9.30; the other 8 on the list
  below), from a labelled set including 196 changes checked by hand at random.
- **Unseen set (from 1.9.30):** 40 companies never used for tuning, with
  domains labelled by independent research before any run and the label file
  frozen (its hash is recorded privately). Each release candidate runs beside
  the released version, company by company, back to back through the shared
  cache, the first side alternating; a side with a refused HackerTarget
  question or a lookup outage is repeated. Release rule: no more labelled
  not-owned domains called owned, no more clearly owned domains missed; weak
  misses are reported only. Errors found there are never tuned on. 1.9.30
  against 1.9.29: 2 against 2 not-owned called owned, 112 against 117 clearly
  owned missed, 41 against 36 owned found.
- **Control runs:** when a re-run loses domains and the cause is unclear, the
  released version is run on the same companies the same day. Only domains it
  still finds count against the new code.
- **Queued after 1.9.30, in order** (measured in a copy first by the
  shared-cache side, then built here and run over the whole corpus):
  - **ID2 / HOST2 (first):** a live certificate naming a different company
    than the domain's label, homepage and copyright (typically a recently
    sold company still serving its former parent's certificate) must not
    become the organization's own name: no CT search, GLEIF tree or
    certificate points from it, though its CT finds stay candidates that
    carry the seed's label. The former parent's certificate counts neither
    for nor against. And a certificate plus the same company's network say
    who runs a site, not who owns it: where that company runs sites for many
    others, those two alone reach review at most. A DMARC vendor address
    shared with a former parent does not score. Measured on one seed: owned
    1,001 → 435, none of them on the former parent's evidence.
  - **ATT1:** attested domains (maintainer, 2026-12-29): strong, but not
    ironclad. Doubt never demotes them (for sale, parked, another registrant
    or certificate: owned with a warning). Overruled only on overwhelming
    evidence: the registry says the name does not exist, confirmed later; or
    registrant, live site and mail all belong to one identified, unrelated
    company with nothing tying it to the organization. Shown with reasons,
    never dropped. A registrant name seen on only one attested domain does
    not by itself become an organization name.
  - **CORE1:** a one-word core name that is a common word or another
    company's brand must not match a longer, different legal name.
  - **SF2:** `--structure FILE` reads the corporate-structure tool's JSON:
    subsidiaries' websites as candidates, their proof mapped to this tool's
    own evidence kinds, separate companies as evidence against. Measured on
    38 companies: +33 owned, none lost; subsidiary names add about a dozen
    more once CORE1 is fixed.
  - **DNS1:** DNS ties (verification codes, mail tenant, DKIM, DMARC and
    TLS-RPT vendor addresses, nameserver sets shared by eight or more) also
    compared with other firmly owned domains, never in chains; with the
    registrant checks below, since sold businesses keep old records.
  - **RG1 / SD1 / RW1:** consult the registrar for every row about to be
    owned; sold businesses from the company's own filings; registries whose
    RDAP gives no registrant read through WHOIS.
  - **TLD1:** `--all-tlds` gained 70 owned country domains at one of three
    companies tried, none lost; measure on many more before a default.
  - **MEM1 / ENT1 / L1** (approved, monitored and revertible): memory between
    runs, Entra tenant per candidate, link evidence from owned pages.
- **Older candidates** (not built):
  - **G2:** when GLEIF has several entities of the seed's name, pick the one
    Wikidata or SEC ties to the seed's website; its former names feed the
    name searches.
  - **H6:** an organization's own DNS domain serving 500+ zones is not
    "shared infrastructure"; use its (capped) list.
  - **K2:** past the candidate cap, the second pass's finds (CSP, certificate
    SANs) still get verified.
  - **G2:** when GLEIF has several entities of the seed's name, pick the one
    Wikidata or SEC ties to the seed's website; its former names feed the
    name searches.
  - **C6:** certificate-SAN expansion also from owned domains' current CT
    certificates, not only the one a CDN edge serves today.
  - **D7:** the seed's account-specific nameserver pair inside a mixed
    delegation.
  - **O2, A2, A3, T2, W3:** certificate org named by an owned domain's
    certificate; acquisition names from CT when the live certificate has no
    O=; the www address for the netblock when the root has none; TLS retry;
    skip a retiring WHOIS server for the run.
  - **B3:** a Brazilian (.br) registrant that is a local subsidiary under
    another name is not another owner (now visible through the source cache).
  - **P2:** the brand's plural or singular as a .com.
  - **D2:** brand names from the 10-K text, checked as .com spellings
    (a home builder whose brands differ from its own name).
  - **Q1:** an owned domain redirects to a domain in review that already has
    strong control evidence and nothing against it: owned. Watch businesses
    that were sold.
  - **B2:** the corporate DNS of Com Laude and SafeNames, as BrandShelter's (B1).
  - **S3:** the second pass is one hop, so certificates served by domains it
    found are not read for names. Follow those issued to the organization and
    served by an owned domain once more (one rental company: about 45 country
    sites missing). Watch franchisees and licensees.
  - **N2:** a domain delegated only to another organization's own nameservers
    (a spun-off business, a client's portal the seed runs) should not be owned
    without registration evidence. The nameservers' domain must first be shown
    to be another organization's: many seeds run theirs under an unrelated name.
  - **L1:** follow the seed's own brand pages for links, not only the homepage.
  - **R13:** when the resolver returns the registry's NS set, the zone's own
    set (a brand-protection registrar's DNS) is not seen; read both where
    they can differ. It also drops reverse-NS finds at random (the registry
    lists only part of the seed's set): accept a subset there when the zone
    administrator is the organization's.
    The SOA primary gives it away: when it lies outside the NS set's domains,
    read the zone's own set. Cost 6 owned names in the 1.9.21 re-run.
  - **T4:** a test domain pointed at 1.1.1.1 serves Cloudflare's certificate, so
    cloudflare-dns.com "shares its key" (review). Use a served key as a link
    only when that certificate covers the owned domain.
  - **T5:** Pantheon gives all its customers' certificates one key, so strangers
    hosted there "share" an owned domain's key (2 false review rows over all
    saved results, no false owned). No key evidence between sites on it.
  - **O8:** `org-name` drops words like "International" before guessing, so a
    company called "<Brand> International" never gets brandinternational.com.
    Guess once with them too.
  - **R5b:** sibling nameserver hosts during a DNS migration, for reverse NS.
  - **R10:** a crt.sh query for expired certificates in the organization's
    name, where the web API's slice and the database's differ (crt.sh's
    database is often unreachable; the web API's 10,000-row slice then moves
    large seeds by a hundred domains either way).
  - **O6:** a certificate issued by a hosting platform (its own `O=`) that is
    valid for the domain should not count as another organization's.
- **Re-run outages to redo:** seeds whose HackerTarget quota or crt.sh query
  ran out in a re-run are listed by the maintainer's `redo_scan` tool, and are
  re-run when the quota allows.

### Backlog (design first, not built; low value, optional)
- **DMARC reporting mailbox:** a per-account DMARC `rua` mailbox as strong
  evidence.
- **Managed DNS pool plus the seed's zone administrator** as a stronger
  combined signal.
- **Certificates issued by a hosting or CMS provider** shouldn't count as
  "another organization". This must not hide that provider's own name when it
  is the seed.
- **The client-site rule** versus local-only ccTLD registrars, and versus
  companies using two brand-protection registrars.
- **A near-miss NS re-check** in same-NS-set.
- **The parent-shares-IT gap.**
- **Count the seed's SOA contact** toward the two-infrastructure override for
  different-organization registrants.
- **Provider seeds, next step ("fix C"):** find a provider's service domains
  that its own records don't name, from certificates in CT logs issued to its
  organization for names on its own networks, or from its homepage's product
  links, without pulling in customers. Measure on several provider seeds.
- **Tooling:** `.local-tools/watchdog.py` (outside git) watches ad-hoc trial
  runs: restarts a stalled run once, logs external-service failures
  (`adhoc/watchdog.log`, heartbeat in `adhoc/watchdog.status`; stop with
  `touch adhoc/watchdog.stop`).

---

## 9. Environment notes

- **Claude Code on Ubuntu:** install with the native installer
  (`curl -fsSL https://claude.ai/install.sh | bash`). Ubuntu's snap build of
  curl can't write to hidden folders and breaks it; use the apt package.
- **Driving a local session from the browser:** run
  `claude remote-control --name domainfinder` in the project folder with the
  venv active. Keep that terminal open and the machine on. Remote Control stops
  a session after about an hour without activity, background tasks included, so
  long runs belong in systemd user services, not in the session.
- **Cloud sessions:** use them for code work and research only, never for runs
  that depend on certificates or WHOIS (section 4).

## 10. Where things are

| | |
|---|---|
| Behavior, scoring, sources, cache, limitations | [README.md](README.md) |
| Every change, newest first | [CHANGELOG.md](CHANGELOG.md) |
| Provider lists | `src/domainfinder/data/*.txt` |
| Tests | `tests/test_*.py` (one file per version since 1.3) |
| Venv helper | `start-venv.sh` (`source` it) |
| Validation corpus, results, ground truth, local tooling | The maintainer's machine, outside git |

## 11. Lessons and pitfalls
- **A quiet log is not a hang.** Check the process and the cache's newest keys.
- **Every organization name drives discovery,** so a wrong one floods
  candidates and trips registrar rate limits. Guard every source of names:
  - a marketing platform's certificates on a company's subdomains;
  - placeholders;
  - proxies;
  - former names;
  - a government agency's parent department.
- **Registrar rate limits are per IP and can last a day.**
- **Fix rules, not companies.** Measure each rule across the whole corpus;
  several plausible fixes were reverted after costing other companies genuine
  domains.
- **Real-world changes can look like regressions** (a company moving its
  redirects to a traffic manager). Check the live data before "fixing" it.
- **Results that depend on lookup order are bugs,** even when they only show up
  intermittently.

## 12. Next steps
Work through the queue after 1.9.30 (section 8), the false-positive rules
first. Each batch: built in the dev worktree, run over all 398 companies,
scored against the labelled domains, then the unseen set before release. After that, optional, only if the
maintainer asks:
1. Keep growing the labelled domain lists (section 8): label every domain
   whose result changes between runs.
2. Backlog items above: design first, measured across the corpus.
3. A new full validation pass on a future minor line.
