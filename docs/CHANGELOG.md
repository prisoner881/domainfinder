# Changelog

All notable changes to domainfinder.

Versioning: bug fixes bump the last number (1.0.1, 1.0.2, …); significant new
features bump the middle number (1.1.0, 1.2.0, …) and reset the last.

## 1.9.30 — 2026-12-30

Full re-run of all 398 companies, then follow-up re-runs of 30, 5, 13 and 4
companies on the final code. Owned on the 398: 70,470 → 73,945 in the full
run, before the follow-up fixes. First release tested on a frozen set of 40
companies never used for tuning, with domains labelled by independent
research before either version ran. Compared with 1.9.29 there: the same two
labelled not-owned domains called owned, 112 clearly owned domains missed
instead of 117, and 41 owned domains found instead of 36. Both versions
missed most of that set's brand and country sites, which neither ever saw as
candidates.

This release carries the maintainer's ownership rules of 2026-12-24 to 12-29:
owned means owned and operated by the organization itself; independently
owned affiliates, practices, franchises, dealers and client properties are
not owned (review when firm evidence cannot be had); a service provider's
customers' domains are rejected once shown to be a customer's; member firms
of a professional-services network stay owned; and a false "owned" is worse
than a miss.

### Added
- **Affiliates and franchise rule (`independent_business`):** an owned
  domain whose own site's copyright notice names a different business with
  a local-business or dealer word (practice, clinic, dealership, franchise,
  licensee, "owned and operated by", …), or whose site runs on a website
  service for independent dealers (`data/dealer_platforms.txt`), goes to
  *needs review* when its registration has been read and names neither the
  organization nor a subsidiary. When the registrar was not asked or did not
  answer, it stays owned and says so (`registrar_not_asked`). Owned domains
  that redirect to such a site follow it into review, unless their own
  registrant ties them.
- **Another listed company (`other_listed_company`):** a live certificate,
  registrant or the domain's own copyright notice naming a different company
  listed with the SEC (not the organization's group, parents, subsidiaries or
  former names) takes the domain to *needs review* unless its registration
  names the organization. Names are compared by their core (generic words
  such as "group" and legal forms removed). A shared registrant releases it
  only when the organization's group is known and the registrant is in it.
- **The organization's group:** the SEC registrant, GLEIF's direct and
  ultimate parents, listed companies that were renamed out of the group's
  former names, and, when nothing else is known, a listed company the seed's
  own homepage names exactly in its copyright notice.
- **SEC former names** of the organization are searched in CT logs, with
  state suffixes stripped. Not for provider seeds, and a former name that
  adds over 1,000 domains and ten times what the current names found is taken
  for a customers' name and dropped (`FORMER_FLOOD_*`).
- **Service-provider customers:** at a provider seed, an owned domain whose
  every positive sign is a service customers get (certificates, mail and
  script services, hosting, a `www` CNAME to one of the provider's domains,
  or a redirect to a hosting target many candidates point to) goes to
  review (`provider_service_only`). A sending domain registered by the
  provider for a customer ("acme-email.com" style) is rejected, other
  provider-registered domains with only customer services review
  (`provider_customer_registered`). On a provider's customer DNS service,
  the service's default SOA contact is no longer the organization's
  evidence. At provider seeds the second-pass reverse NS asks only hosts
  under the seed's own domain, and a large block of the seed's own network
  is not reused for addresses outside it (customers' reassignments show).
- **Redirect to a rejected site (`redirect_to_rejected`):** an owned domain
  whose only current sign is a redirect ending at a site the run rejected
  (not a sign-in service) goes to review: possibly a business sold since.
- **Several owned domains redirecting to one rejected site
  (`redirect_convergence`, 4 or more):** that site moves to review.
- **Registrant read before moving:** owned rows about to follow a redirect
  or a shared registrant into review get their registrar lookup first, so a
  registration naming the organization keeps them owned.
- **A second look at registrars** for rows whose registrant was not read:
  up to 300 lookups a run, one each at registrars with a small shared daily
  quota, none at registrars that never publish registrants.
- **Failed registry lookups are retried** once at the end of the run, and
  the run notes say how many failed and how many answered the second time.
- **Current CT certificates of owned domains** whose live certificate names
  only themselves are read for sister names (`ct-san`, up to 20 domains).
- **Reverse NS on the organization's own nameservers** in the second pass
  also reads registry and zone nameserver sets (they can differ), samples up
  to 150 owned domains' zones, and asks up to three nameserver domains, the
  most used first, one host each (the next host only when one gave nothing
  usable). Domains wholly on the seed's own nameservers count as on its
  nameserver set (not at provider seeds).
- **Reverse IP** asks up to four of the owned domains' shared addresses,
  addresses in the organization's own network first (a round-robin pair of
  web servers can each hold half the sites).
- **An SEC registrant whose name or ticker fits the seed's label** ("ZYNTARA
  CORP" for `zyntaracorporation`) is used when no organization name matches.
- **Wikidata:** ended subsidiary relations still give candidates, but their
  names no longer count as the organization's.
- **`why:` notes in the CSV** for review and rejection reasons
  (independent business, other listed company, provider service only,
  redirect to rejected, registrar not asked, …).

### Fixed
- **Copyright notices on large pages:** scripts and styles are stripped over
  up to 4 MB before the last 400 KB of text is read (footers can sit a
  megabyte before the end); pages are read up to 3 MB. "Board of Regents
  of", "Trustees of" and similar governing-board forms name the body they
  govern.
- **SOA contact with an escaped dot** (`dns\.manager.example.com`) is split
  at the first unescaped dot.
- **Registry delegation to a subset of the zone's nameservers:** the fuller
  set is kept and the zone's own set is stored as the other side, so
  nameserver-set matches no longer drop.
- **A live certificate naming another organization is neutral** when a
  current CT certificate names the organization; it counts only when it
  covers the domain.
- **ccTLDs without an RDAP service** (`.de`, `.ch`, `.li`) count as read
  where the registry does not publish registrants.
- **An empty reverse-NS answer** no longer takes one of the usable places,
  and the note lists only the hosts asked.
- **DNS and TLS lookups that fail** (timeout, SERVFAIL, connection error)
  are asked once more after a pause. An organization's nameservers are
  asked directly for addresses they disagree on.
- **The acquired-company certificate search** drops names that belong to a
  different registrant.

## 1.9.29 — 2026-12-25

Full re-run of all 398 companies with two workers, then follow-up re-runs of
22 companies on the final code. Owned on the 398: 68,870 → 70,470. For the
first time each change was also scored against labelled domains (owned, not
owned, review is fine), including 196 changes checked by hand at random:
171 changes right, 21 wrong. 13 of the wrong ones are one marketing-mail
provider's customers' sending domains, which the maintainer ruled not owned
during the run (a rule for 1.9.30); the other 8 are known misses with
candidate rules. One insurer's reverse-IP finds still swing between runs
(two web servers each hold half its sites); the fix is measured and comes in
1.9.30.

### Added
- **crt.sh name searches past the row limit are asked again in expiry
  windows** (through the shared source cache's `not_after` window
  parameters): every partition-aligned window first, newest first, then
  windows still cut off are halved while the halves bring new domains, up to
  48 windows a search. Windowed searches never fall back to older answers.
  The run notes name windows that got no answer and windows left unasked.
- **Past the candidate cap, certificate-only finds go last**, newest
  expiry first, so domains found by other sources are verified first.
- **A homepage copyright holder that fits the seed's label** better than
  every organization name found (a subsidiary registered the seed, the
  certificate naming the company expired) joins the organization names.
- **`own_dns_brand`:** on nameservers under the seed's own domain (its own
  DNS, not a provider's), carrying its brand or linked from its homepage,
  with nothing against it but a redirect to another domain carrying the
  brand: owned. Not for a seed that hosts others.
- **`public_body_zone`:** a name under a zone only schools, libraries or
  community colleges hold (`sch.uk`, `k12.<state>.us`, `lib.<state>.us`,
  `cc.<state>.us`) is rejected for a seed that is not a government or
  education body, unless its registrant is the organization: a customer
  whose DNS the organization runs, or a public body sharing its place name.
- **`DOMAINFINDER_RATE_SHARE`:** when several runs share one machine and
  one set of registries, each takes this share of the registrar RDAP and
  WHOIS pace.

### Fixed
- **Registry delegation to a subset of the zone's own nameservers:** the
  zone's fuller set is kept, so nameserver-set matches no longer drop at
  random.
- **Copyright years after a holder's name** ("Example Corporation, 2026")
  are cut off.
- **SEC company search tries the name as written first**, then the search
  form (a name changed by the search form found the wrong registrant).
- **An RDAP server's HTML 404 page** is a failed lookup, not "not
  registered" (one ccTLD registry answered every name that way), so the
  WHOIS fallback runs.
- **Public bodies that share a company's name are separate bodies**: "school
  district", "public schools", "school board", "ISD", "county", "public
  library", "library district" and "township" after the organization's name,
  like "credit union" and "employees" before.

## 1.9.28 — 2026-12-23

Full re-run of all 398 companies, through the shared source cache and, from
company 143 on, with no cache of domainfinder's own; a follow-up re-run of 14
companies on the final code. Owned on the 398: 65,938 → 68,870. Every owned
domain that dropped was traced: crt.sh's row-limited answers to the largest
organizations, a seed's DNS moving to a provider that flattens CNAMEs, a
registry delegating to fewer nameservers than the zone lists, an expired
certificate that named the organization, businesses sold, and HackerTarget's
500-domain lists. Each has a candidate rule for the next batch where one
applies.

### Added
- **The shared source cache is found by default.** With no proxy setting,
  domainfinder asks sourcecache's discovery address
  (`http://127.0.0.1:8099/discover`) and uses its proxy, web port, DNS
  listener and CA; nothing there means direct, as before.
  `--no-source-cache` / `DOMAINFINDER_SOURCE_CACHE=off` opts out.
- **`--fresh`** (`DOMAINFINDER_FRESH=1`): the shared cache fetches again every
  answer it stored before the run started, once per run, for an
  organization that just changed.
- **No cache of our own behind the shared cache**: with
  `DOMAINFINDER_SOURCE_PROXY` and `DOMAINFINDER_WEB_PROXY` set, the cache
  file is off unless `DOMAINFINDER_CACHE=1`.
- **A company no longer in SEC's ticker list** (taken private, deregistered,
  or replaced by a new holding company that has filed no 10-K yet) is found
  by SEC's company search, and its last Exhibit 21 is used.

### Fixed
- **A copyright notice inside a page's JSON data** ends where the string
  does (one seed's organization name carried the JSON that followed it).
- **The SEC name without "Holdings"/"Group"**, or a label made of the SEC
  name plus a generic word ("reit"), names the organization, when nothing
  matches exactly.
- **A registrar's RDAP 404** for a domain its registry lists is never kept
  (one registrar's bad evening had been replayed for a day).
- **A registry that links the registrar's RDAP base** (.sg) gets
  `domain/<name>` appended: every .sg domain at one registrar had lacked
  registrar data.
- **A registrar RDAP server on a local address** (127.0.0.1, private ranges)
  is never asked.
- **During a registrar's back-off**, the shared cache's stored answer is read
  (only-if-cached), as our own cache's was.
- **crt.sh answers through the shared cache up to 200 MB** (50,000 rows ran
  past the 20 MB read limit for two organizations).

## 1.9.27 — 2026-12-21

Full re-run of all 398 companies through the shared cache: owned on the 220
of the previous re-run 36,438 → 37,286 (398 companies: 65,938). What dropped
was traced: crt.sh refusing or cancelling large searches (fixed below, and
in sourcecache), nameservers that changed, one cluster that swings between
owned and review.

### Changed
- **`--max-candidates` defaults to 10,000** (was 5,000): with crt.sh's full
  answers coming through the cache, one organization found 7,991 candidates.

### Fixed
- **A crt.sh search the shared cache could not answer** falls back to
  domainfinder's own earlier database answer, then the web API, as without
  the cache. 33 of 398 organizations had lost their certificate searches.
- **A database answer cut at the cache's lighter 10,000-row limit**
  (`X-Crtsh-Limit`, sent when crt.sh cancels the full search) is flagged as
  cut off and merged with earlier answers, not taken as complete.


### Added
- **Everything through the shared cache, so domainfinder needs no cache of its own.**
  `DOMAINFINDER_WEB_PROXY` sends the candidates' web pages through sourcecache's web port (0.12.0),
  which keeps them for 30 days and stands in with a copy up to 7 days old for a bot check or a site
  that does not answer; domainfinder then keeps no pages itself. With `DOMAINFINDER_SOURCE_PROXY`,
  crt.sh's database searches go through sourcecache too (its row-limit extension, 0.13.0), which
  merges earlier cut-off answers and stands in with an earlier answer when the database fails;
  certificate downloads come through it as well. sourcecache's error for a site it could not reach
  (`X-Source-Cache: ERROR`) counts as no answer, not as the site's own status. With all four
  settings, `--no-cache` loses nothing: sourcecache gives an expired answer when a fresh lookup fails.
- `DOMAINFINDER_NAMESERVER_PROXY`: the questions put to a domain's own nameservers (is the NS set
  authoritative?) and its registry's (the delegation) go through sourcecache's DNS listener (0.14.0),
  which asks the server itself and keeps its reply; a reply without sourcecache's echoed option is
  not taken.
- A re-run's cache-only sources (HackerTarget) are answered by the shared cache with
  `Cache-Control: only-if-cached` (sourcecache 0.15.0) when domainfinder's own cache has no answer
  (as with `--no-cache`): its stored answer, never a request that spends the quota.

## 1.9.26 — 2026-12-17

Full re-run of 220 companies (183 from the previous one): owned on those 183
33,279 → 33,502. Every owned domain that dropped was traced: the credit
union below (intended), nameservers and redirects that changed, crt.sh's
partial answers. The Brazilian fix was checked on the seven companies it
touches.

### Fixed
- **A credit union, staff or alumni body named after the company is not the
  company** (F2): "Zyntara Airlines Federal Credit Union" no longer matches
  "Zyntara Airlines" (words after the name: credit union, FCU, employees,
  employee, retirees, alumni). One company had 27 of its credit union's
  domains as owned.
- **The SEC name with its legal form is the label** (N1c): "ZYNTARA CORP"
  names zyntaracorp.com when nothing on the seed names its organization (ten
  seeds in the corpus, all correct).
- **"Domain Under Protection Serviços de Internet"** (a Brazilian protection
  service, seen since .br registrations answer through the source cache) is a
  privacy registrant, not another owner.

### Added
- **The brand on the organization's own network** (N3, `brand_network`): a
  domain carrying the brand (five letters or more, or the whole name), served
  from the organization's own registered network and with nothing against it,
  is owned. Not for a seed that hosts others. 95 domains in the corpus moved
  from review (one retailer's state sites, country sites of several others).

## 1.9.25 — 2026-12-16

Checked on four organizations run through the cache and directly at the same
time, each with an empty cache: one identical, the others differed only where
crt.sh's database (always asked directly) answered one run and not the other.
Earlier checks on three more: the same verdicts, except where the cache got
registration data that direct lookups lost to rate limits.

### Added
- **Source lookups through a shared cache** (sourcecache), off unless set:
  `DOMAINFINDER_SOURCE_PROXY`, `DOMAINFINDER_SOURCE_CA` and
  `DOMAINFINDER_DNS_SERVER`. HTTP source requests and WHOIS go to the cache;
  hosts it does not serve (keyed providers, some registrars' lookup pages) are
  asked directly. Websites, TLS checks, questions to a domain's own or its
  registry's nameservers, and the crt.sh database connection stay direct. A run
  stops at the start if the cache or resolver does not answer; one that fails
  later is a failed lookup like any other, never a reason to go around it.

### Fixed
- The tests no longer read a `.env` above the checkout (`load_dotenv` searches
  upward), which sent the command-line tests to a source cache.
- For a TLD without a WHOIS server, the next line of IANA's answer ("status:")
  was taken for the server's name, and asked.

## 1.9.24 — 2026-12-15

Full re-run of all 183 companies: owned on the 168 of the previous re-run
27,393 → 27,776. Every owned domain that dropped was traced: renamed or moved
nameservers, a homepage now blocked, crt.sh's partial answers and changed
certificates, none to a new rule. The largest organization went from 1,399 to
1,875 owned with the higher candidate cap.

### Documentation
- The README lists every setting with its default and option, describes the
  validation as it is done now, and no longer names an old version. Five
  settings were undocumented. The handoff covers every module and source and the
  current state of the work. `tests/test_docs.py` fails when a setting, option,
  source, data file, module or scoring weight is missing from the docs.

### Changed
- **`--max-candidates` defaults to 5000** (was 3000). The largest
  organization in the corpus found 3,343 candidates, and 571 more in the
  second pass: the cap cut its domains on the organization's own nameservers
  and the whole second pass. Taking a fair share from each source instead was
  tried and lost more (it cut brand sites other domains redirect to).

### Fixed
- **A cut-off crt.sh answer keeps what earlier runs saw** (T3). For the
  largest organizations crt.sh returns an arbitrary part of the certificates
  (50,000 from its database), another part each time, so domains came and went
  between runs. The latest earlier certificate per organization and common
  name is now added to a cut-off answer. No extra query. 20 of 168 companies
  in the corpus hit the limit.
- **An organization name with "and" is searched with "&"** (T6). crt.sh
  ignores "&" but not "and": the "&" form finds both spellings, the "and" form
  only its own, and one seed's main certificate search was lost that way. The
  name as written is searched too when the first answer is cut off.
- **A copyright holder ends at its legal form** (C3) when a sentence goes on:
  "© 2026 Zyntara Inc. is an equal opportunity employer" names Zyntara Inc.

## 1.9.23 — 2026-12-14

Found by the NAICS expansion (manufacturing and part of wholesale, audited
against researched footprints). Re-run over every prior company (168) before
release: owned 23,651 → 23,623 on the 163 companies of the 1.9.22 re-run. The
five companies behind most of the drop were also run on 1.9.22 the same day: it
loses the same domains (their sites, certificates or DNS changed), and these
rules lose none that it finds, except seven behind a reverse-IP answer a
cache-only re-run may not ask for. One of the five gains 205 owned domains.

### Added
- **A filed subsidiary sending mail through the organization's SPF is owned**
  (S4). A domain carrying the exact name of a subsidiary in the organization's
  SEC filing, whose SPF record includes the organization's own, now qualifies
  like one on the organization's mail tenant or DNS. Measured over every prior
  company: 13 domains move from review to owned, all real subsidiaries.
- **The organization's own DNS under a sibling domain counts as its own** (H2).
  A nameserver domain named for the seed's brand (`zdpdns.com` or `zdp.net`
  for `zdp.com`, `zynt.com` for `zyntara.com`) that serves hundreds of
  domains was taken for a shared DNS service, so its HackerTarget list was
  dropped; now its domains are candidates. Not for a seed that is itself a
  DNS, cloud or hosting provider, whose service domains carry its brand and
  serve its customers.

### Fixed
- **A managed-DNS pool is recognized more reliably** (P3). When a nameserver
  list is capped, the share of its domains carrying the seed's whole set and
  its provider's default zone contact decides whether they are the provider's
  other customers. That share varies from run to run (0% to 44% for one seed),
  so the cutoff is now 5% instead of 25%: below it, one seed's review list
  filled with dozens of unrelated domains. The measured portfolios of seeds
  with a provider-default contact stay under 2%.
- **A bot check's page no longer stands in for the site** (R17). A page that a
  bot-protection service serves instead of the site (Cloudflare's "Just a
  moment...", SiteGround's captcha, Imperva, DataDome, PerimeterX, a generic
  "request is being verified") is never cached and never read for evidence: a
  real copy of the page from the last 7 days is used where there is one, and
  the report says how many pages a bot check answered. One in sixteen cached
  pages was such a check; a seed homepage behind one lost its copyright name
  and its links. The tool never tries to get past a check.

## 1.9.22 — 2026-12-10

Found by the NAICS expansion (utilities and construction, audited against
researched footprints). Re-run over every prior company (163) before release:
owned 23,171 → 23,210 on the 149 companies of the 1.9.21 re-run, 19,635 →
21,698 on the original 123. Every owned domain lost was traced to the domain
itself (moved DNS, a certificate no longer listing it, a new DMARC record),
crt.sh returning a different slice of a large result, a bot check in front of
a homepage, or live DNS answering differently in the managed-DNS pool check;
none to these changes.

### Added
- **SecurityTrails and DomainTools sources** (previously stubs). Completely
  inert without their keys: no request is sent and results are identical.
  - **SecurityTrails** (`SECURITYTRAILS_API_KEY`): reverse WHOIS on the
    organization's names, associated domains, reverse NS on the seed's own
    nameservers, reverse MX on its own mail hosts. Its domains are plain
    candidates.
  - **DomainTools Iris Investigate** (`DOMAINTOOLS_API_KEY`, optionally
    `DOMAINTOOLS_API_USERNAME` for HMAC signing): reverse WHOIS kept only
    where the registrant organization is exactly the seed's (then `whois_org`,
    strong), WHOIS/SOA e-mail at the seed's domain, NS pivots.
  - Both: first page only, 7-day cache, keys never in URLs, the cache or
    notes; `ns_usage()` feeds the shared-NS threshold; a failure stops the
    source rather than repeating it.
- `Http.get(cache_params=...)` and `Http.post_json(headers=...)`, so signed or
  header-authenticated requests cache without their secrets.
- **The organization's name from SEC EDGAR when the seed names none** (N1).
  When no certificate, registration or homepage names the organization (a bot
  check in front of the homepage, a private registration), the SEC registrant
  whose name run together is the seed's label (`zyntaradataprocessing.com` →
  ZYNTARA DATA PROCESSING INC), or whose ticker is the label and whose name starts
  with it (`quil.com` → QUILLON WIDGETS CORP), names it. Exactly one
  registrant must match. Needs `DOMAINFINDER_SEC_USER_AGENT`.

### Fixed
- **One nameserver's HackerTarget error no longer ends reverse NS** (H1).
  An input HackerTarget refuses for one host (or, in a cache-only run, a host
  with no cached answer) stopped the lookup for the seed's other nameservers
  too; only a quota answer stops it now. The same for reverse IP and the
  reverse NS of owned domains. Intersections of managed-DNS pools still stop,
  since fewer lists would let the pool's other tenants through.

## 1.9.21 — 2026-12-09

Found by the NAICS expansion (agriculture, mining, education, healthcare, arts,
hotels and restaurants audited against researched footprints). Re-run twice over
every prior company before release, the second time on the final code: owned
19,635 → 21,659 on the 123 companies of the 1.9.20 corpus (143 companies in
all, 22,781 owned). Every owned domain lost was traced: crt.sh's 50,000-row
limit or database outages, nameserver answers that differ by side, registrars
that stopped publishing names, sites that changed, bot checks, and one business
that was sold; none was caused by these rules.

### Added
- **The organization's exact brand in a zone it administers is owned** (S1).
  `brand.<tld>` whose SOA contact is at the organization's own domain scored
  30–55 when nothing else was published. A squatter's zone names the squatter
  or a DNS service. Not with any contrary evidence, and not for a DNS
  provider's default contact.
- The same for `brand.<tld>` whose DMARC reports go to the organization's own
  account at a DMARC service (D1).
- **New source `org-name`** (O7): the organization's full names as .com
  domains, run together and hyphenated.
- **A valid certificate in the organization's name, at the seed's
  brand-protection registrar, is enough when seen only in CT logs** (K2);
  before, the site itself had to serve it. Not with contrary evidence, not for
  an expired certificate, not for provider seeds.
- **A filed subsidiary's name with a valid organization certificate is owned**
  (`subsidiary_cert`, K3): not with an expired one, which a sold subsidiary leaves behind.
- **The seed's whole nameserver set, or the organization's own nameservers, at its
  brand-protection registrar is owned**
  (`ns_registrar`, K5). Not with a certificate in another organization's name: a former
  parent can still share both.
- **Past certificates in the organization's name at the seed's brand-protection
  registrar need review** (`past_cert_registrar`, K4) instead of being rejected.
- **BrandShelter's nameservers count as a brand-protection registrar's corporate DNS** (B1):
  Key-Systems' corporate service, like MarkMonitor's and CSC's.

### Fixed
- **A wrong NXDOMAIN no longer makes a domain "unregistered"** (R12). When the
  system resolver denies a candidate that its registry delegates (a resolver
  that synthesizes NXDOMAIN from cached NSEC records of a faulty zone, or that
  filters), the domain is looked up over DNS-over-HTTPS.
- **Government-only names linked by certificates alone are rejected** (G1):
  a contractor's certificate for a host under .gov or .mil (or gov.xx) does not
  put the domain up for review. Government seeds are not affected.
- **Long reverse-IP lists are used on the organization's own network** (P1).
  An address with more than 50 domains was skipped as shared hosting even when
  its netblock is registered to the organization. Not for provider seeds.
- **A site that only works on www is read there** (W2): when the bare domain
  answers with an error or not at all, the www page supplies the links.
- **The names on the organization's own certificate are followed** (S2). A
  certificate naming more than three other domains, none of them known yet,
  was taken for a vendor's shared one even when an owned domain serves it and
  it was issued to the organization itself. Not for provider seeds.
- **The seed's exact Cloudflare nameserver pair counts as evidence** (C2):
  Cloudflare gives an account one pair. Never enough alone, and never one of
  the infrastructure ties that outweigh another registrant.
- **SEC subsidiary lists with numbers, descriptions or notes are read** (E1).
  "7. Example, Inc., a Delaware corporation", "Example LLC (South Carolina)" and
  "Example, Inc. (a)(b)" gave no name, or one no domain could match; a column
  of list numbers was taken for the names.
- **A registrar's privacy mailbox is no longer a shared contact** (K1). Two
  domains showing the address a registrar publishes for every customer
  (domain-contact.org, anonymous-registrant@...) counted as having the same
  registrant contact.
- **Twelve more privacy services are recognized** (V1); they counted as another
  organization's registration.
- **An older complete crt.sh answer beats a truncated one** (R15). When the
  database fails and the web API stops at 10,000 rows, the last database
  answer (up to 30 days old) is used, plus the web API's newer certificates.
- **A refused connection no longer erases a redirect seen days ago** (R14): with
  no connection at all, the page fetched within the last 7 days is used.
- **Matching names alone are no longer owned** (N3). A domain whose registrant and
  copyright notice carry the organization's name, with no other link (registrar,
  DNS, hosting, certificate, SEC filing, link from the seed), needs review: a
  namesake in another country looks the same (`name_only`).
- **A redirect counts even if its target answers too slowly** (R16). When dozens
  of brand domains redirect to one slow site, their 30 seconds ran out and the
  redirects already answered were lost. They are kept now; a site that answered
  nothing in time gets its page from the last 7 days.

## 1.9.20 — 2026-12-07

Found by the NAICS expansion's full re-runs. Re-run over every prior company
(123) before release: owned 19,513 → 19,635; every owned domain lost was
real-world drift, a source outage, or a reverse-NS lookup with no cached
answer (cache-only mode), each checked. None was caused by these changes.

### Added
- **`DOMAINFINDER_HACKERTARGET_CACHE_ONLY`**: HackerTarget is answered from
  the cache only (any age) and never asked; a lookup with no cached answer
  reports "cache only". For re-runs that must not spend the free tier's daily
  quota.

### Fixed
- **A lame zone's delegation is read from the registry** (R11). A domain
  delegated to the organization's nameservers that don't serve its zone gives
  no NS answer at random (the resolver answers from the cached referral, or
  asks the nameservers and gets nothing). When the resolver gave no NS, the
  registry's delegation is now read, as it already was for a differing NS
  set; "nameservers under the seed" then counts, noted as the registry's.

## 1.9.19 — 2026-12-07

Found by the NAICS expansion's full re-runs. Re-run over every prior company
(123) before release: no owned domain lost to these changes.

### Fixed
- **A name whose own nameservers never answer is still registered when the
  registry delegates it** (D2). The TLD sweeps retried DNS errors and then
  reported such names as unchecked; SEC subsidiary guesses dropped them on
  the first timeout. Both now ask the registry's servers directly, and a
  delegation there means the name exists. The SEC existence check uses the
  same retrying check as the TLD sweeps.
- **NXDOMAIN is not "unregistered"** (H1). A domain on hold, or whose
  delegation was removed, answers NXDOMAIN but is still registered to its
  holder. When DNS says the name does not exist, the registry's RDAP is
  asked; a registration found there makes the domain "registered, not in
  DNS", judged on its registration (`not_in_dns`): a registrant naming the
  organization makes it owned, another organization's name rejects it.
- **Constellix's default nameservers are shared** (`constellix.com`,
  `constellix.net`). Every customer gets the same six hosts; they no longer
  count as "same dedicated nameservers".

### Changed
- **A CT certificate that expired within the last 400 days says so** (W1).
  Such certificates count as current (renewals in progress), but the
  evidence read "current certificate … valid to" a past date; it now reads
  "recently expired certificate … expired" that date. Scores are unchanged.

## 1.9.18 — 2026-12-06

Found by the NAICS expansion: five new companies per sector, each audited
against independently researched ground truth. Every rule below was re-run
over the full validation corpus and every expansion company completed so far
before release.

### Added
- **The organization's in-house DNS counts, even when it serves hundreds of
  zones** (R6). A nameserver host that serves 200+ domains used to be taken
  for a DNS service: its domain list was dropped, and "nameservers under it"
  stopped counting. When that nameserver's domain is itself owned on
  evidence other than DNS, it is the organization's own DNS. Its delegation
  counts again, and the domains it serves (already fetched from reverse NS)
  become second-pass candidates, each verified as usual. This does not apply
  to provider seeds.
- **Second-tie guard for large in-house DNS.** A domain whose only control
  evidence is delegation to nameservers that R6 reinstated as the
  organization's own (they serve 200+ zones and were taken for a DNS
  service), needs one
  more independent tie (registration, certificate, mail, token, hosting, a
  redirect or analytics) before it is owned. Companies that host other
  parties' zones on their DNS would otherwise pass those parties off as
  their own. Such a domain is now in review (`inhouse_ns_only`).
- **Reverse NS on the organization's own nameservers** (R5). Nameserver
  hosts under an owned domain that owned domains use but the seed no longer
  does (the seed moved to a DNS provider) are asked which domains they serve:
  at most two hosts, the most used first, and a host serving 100+ domains is
  skipped. Source `hackertarget-ns`.
- **An SEC Exhibit 21 subsidiary name on the organization's infrastructure is
  owned** (R7). The domain carries the exact name of a subsidiary the seed
  lists in its own SEC filing, and it has strong infrastructure evidence (mail
  tenant, nameservers, MX, network, token or certificate key; a redirect alone
  is not enough) and names no other organization (`subsidiary_infra`).
- **A certificate issued to the organization at the seed's brand-protection
  registrar is owned** (R8). The site serves a live certificate whose O= is
  the organization (not the subsidiary-name variant), the domain sits at the
  seed's brand-protection registrar (same region, or none published), and no
  other organization is named (`cert_registrar`).
- **An old domain with a subsidiary name that redirects to the seed is owned**
  (R1). A redirect plus name evidence stays in review (`redirect_only`),
  except when the name is the exact name of a subsidiary in the seed's own SEC
  Exhibit 21 and the domain was registered at least two years ago: a
  squatter's redirect is recent, and an organization keeps its subsidiaries'
  names for years.
- More shared SPF include targets (investor-relations, marketing,
  security-awareness and status-page senders) in `data/shared_spf_includes.txt`.

- **A site that signs visitors in to the organization's own Microsoft Entra
  tenant is the organization's** (E1). The seed's tenant ID comes from its
  public OpenID configuration (one cached request). A domain whose site goes
  straight to a sign-in page of that tenant is an application registered by
  the tenant's administrators: control evidence in the token channel
  (`sso_tenant`), and the redirect to the sign-in host no longer counts as
  "redirects to an unrelated site".
- **A registrant naming the organization at the seed's brand-protection
  registrar is owned** (R9). Like R8 for certificates: the registry names the
  organization itself and the domain is held at the seed's corporate
  registrar, with no other organization named (`registrant_registrar`). A
  namesake's registration at a retail registrar stays in review.
- **A zone on the organization's DNS registered at a retail registrar needs a
  second tie** (G2). When a gTLD domain's only control evidence is delegation
  to the organization's nameservers (with or without its SOA contact), and it
  sits at a retail registrar while the seed uses a brand-protection
  registrar, it may be a zone the organization hosts for someone else (a
  carrier hosting a customer's DNS): needs review (`inhouse_ns_only`).
  ccTLDs are exempt: they are often held through the registry or a local
  agent of the corporate registrar. So is a domain at the same registrar as
  the owned domain its nameservers are under: an acquired business keeps its
  own registrar for its own domains and its DNS.
### Fixed
- **A managed-DNS pool set is no longer evidence** (F1). When HackerTarget
  shows hundreds of domains with the seed's whole NS set *and* its zone
  administrator is the DNS provider's default (a nameless seed on a managed-DNS
  pool), the set is the provider's, handed to every customer. Its domains are
  not candidates and a matching set is not evidence (`ns_shared`).
- **A domain parked at the seed's registrar but registered to another
  organization gets no "held at the seed's registrar" credit** (F2). The
  registrar's other corporate client is not the seed (`held_other`).
- **EDGAR registrant lookup ignores SEC title tags** (F3). Titles such as
  "… INC /MD/", "/DE/" or "/NEW/" now match the organization, so the seed's
  Exhibit 21 names load for those registrants.
- **Another organization's domain linked only by certificate history is
  rejected** (F5). When the registration and the live certificate both name
  another organization and the only strong evidence for the seed is a
  certificate in its name for some host under the domain (crt.sh), the seed
  ran a service there, and the domain is the other organization's
  (`other_org_domain`).
- **A redacted registrant's region is not compared** (F7). A seed or
  candidate whose registrant is a privacy proxy ("REDACTED FOR PRIVACY")
  still publishes a region, but that region says nothing about the owner. At
  a brand-protection registrar it now counts as "region not published", as
  for a registrant with no region at all, and the holding-page note no longer
  reads "region CA, US ≠ CA, US" for two identical regions.
- **An in-use SEC subsidiary name gets its registrar lookup** (F6). Lazy
  registrar lookups skipped a domain whose only evidence was its name; when
  that name is a subsidiary's in the seed's own SEC filing and the domain is
  in use, the registrant can make it owned, so it is looked up.
- **A carrier-reassigned network of the organization is used for reverse IP**
  (F8). A netblock named after a carrier (a reassignment out of its space)
  but registered to the organization itself was skipped when choosing owned
  domains' addresses to ask HackerTarget about; 1.9.15 already counted such
  networks as the organization's in scoring.
- **Nameservers that mostly host other organizations' zones need a second
  tie** (G3). Reverse NS on an owned domain's nameservers (R5) can land on a
  hosting business the organization owns: its nameservers serve customers'
  zones. When at least three of the zones found there that publish a
  registrant name other organizations, and they are the majority, those
  nameservers are a hosting service: a domain whose only control evidence is
  delegation there needs review (`inhouse_ns_only`).
- **A certificate that is not valid for the domain is not another
  organization's claim** (O7). The server at a domain's address can present a
  certificate for other names entirely: a recycled cloud address now used by
  someone else, a hosting platform's default, or a self-signed placeholder.
  That says who runs the server, not who owns the domain: it is noted
  (`cert_elsewhere`) and no longer counts against the domain or holds it back
  as "another organization's".
- **Managed-DNS pool detection no longer depends on how many lookups
  succeed** (F1a). On a capped HackerTarget list the check counts only the
  domains that answered: a large share of them carrying the seed's very NS
  set (and the provider's default zone administrator) is a pool, even when
  lookup failures keep the absolute count under 200.

## 1.9.17 — 2026-12-04

Found by a trial on a cloud provider's own seed.

### Fixed
- **A provider seed's customers are no longer counted as its own domains.**
  A seed is a *provider seed* when its organization's own name is on the
  shared-hosting list, or its domain is on the common third-party, shared
  DNS, managed DNS or shared mail list (decided once per run; the report
  says so). Every customer of such a provider sits in a network registered
  to it, and its managed DNS writes the provider's hostmaster address into
  every customer zone's SOA, which made unrelated customers owned (80 =
  netblock 50 + SOA contact 25 + bonus). Now those two signals are their own
  kinds, `netblock_provider` (strong, 50) and `soa_provider` (medium, 25, on
  a candidate whose nameservers are all shared or managed DNS). They count as
  before but are never control evidence, and a candidate with no positive
  evidence besides them, its brand in the name and the corroboration bonus is
  rejected (`provider_customer`), as is one whose only other positive
  evidence is weak (one trusted CSP source, a brand-protection registrar),
  except DMARC reports to the seed. Negative evidence decides the rest: a
  candidate linked only by the provider's services, with no control evidence,
  that is registered or certified to another organization or whose site
  redirects to an unrelated organization's is rejected too. With control
  evidence of its own (redirect, token, certificate, registration, mail) it
  is owned as before; with other positive evidence only, review at most. Seeds that are not providers are
  unaffected.
- **Pointing at a provider seed's customer-facing services is provider
  evidence too.** Once its own service domains are verified (its managed DNS,
  mail or CDN hostnames), every customer's nameservers, MX, www CNAME, SPF
  include or redirect pointing there would read as "under the seed". For a
  provider seed, such a match on a host on the shared DNS, managed DNS,
  shared mail or shared SPF list, or under a common third-party domain other
  than the seed, is `namespace_provider`, `mx_provider`, `www_provider`,
  `spf_provider` or `redirect_provider`: same weight, not control evidence.
- **DMARC reports to the seed + the brand in the name + the provider's
  service count together as control** for a provider seed
  (`provider_combo`): a customer of the service sends its DMARC reports to
  itself, not to its provider. Any two of the three do not.

### Added
- **A provider seed's own service domains are candidates.** The common
  third-party list no longer drops, for a provider seed, a domain whose label
  contains a provider keyword (the shared-hosting entry its name matched, or
  its own label) or that its own NS, MX, SPF, CSP or certificate names. Other
  listed domains stay dropped.
- **`provider-infra` source:** for a provider seed, the domains of its own NS,
  MX and SPF hosts that are on the provider lists (at most 20).

## 1.9.16 — 2026-12-01

Found by the research-based audit (a bank, sector 52; an industrial distributor, sector 42).

### Fixed
- **"Nameservers under the seed's domain" no longer depends on which NS set
  the resolver returned.** Some zones are delegated by their registry to the
  seed's own nameservers but list a CDN's nameservers inside the zone
  (a bank-style set of ccTLDs, `.brand` TLD sites). A recursive resolver
  returns either set depending on its cache, so the same domains came out
  owned or needs review on one run and rejected on the next. Candidates that
  are not owned and have some positive evidence now get one query to their
  registry's nameservers after the first scoring pass, and the namespace
  evidence counts if either the delegation or the zone's own set is under
  the seed's domain. The NS-set comparison is unchanged.
- **A registry that answers without a referral no longer counts towards
  turning direct DNS off.** Only silence from every server does.

## 1.9.15 — 2026-12-01

Found by the research-based audit of sector 42 (on 1.9.14).

### Fixed
- **A customer's network inside a carrier's block is no longer hidden by
  the block.** Address lookups reused any network already learned that
  contained the address. When a carrier's whole block (AT&T's
  12.0.0.0/8) had been learned first from an unrelated address, a
  distributor's addresses in its own reassigned /25 inside it were answered
  with the carrier's block, and its brand domains lost "IP in the
  organization's network" (owned 72 → 68, a dozen more to rejected),
  depending only on which address happened to be looked up first. Learned
  networks larger than a /16 are now reused only when a CDN, cloud or
  hosting provider runs them; otherwise the registry is asked, and the most
  specific learned network wins. Addresses still without a network after
  fingerprinting also get one more try.

## 1.9.14 — 2026-12-01

Found by the research-based audit of sectors 48–92 (on 1.9.13).

### Fixed
- **Self-hosted nameservers under a sibling domain are the seed's own.**
  A nameserver that HackerTarget lists with 200 or more domains is treated
  as shared DNS infrastructure unless it is under the seed's own domain.
  A railroad whose own DNS runs under a sibling domain (its seed `zr.com`,
  its nameservers under `zrrr.com`) had that domain called shared, and
  every "nameservers under" credit for it was dropped: two of its domains
  fell from owned to *needs review*. A nameserver whose address is in a
  netblock registered to the seed's organization (by name, or the owner of
  the seed's own non-shared netblock) is now the seed's own DNS. CDN,
  cloud and hosting networks never count. Across the corpus it changes
  three companies' own nameservers (a railroad, a consultancy and a cable
  company); every other "shared" nameserver is on a provider's network
  (Akamai, AT&T, CenturyLink, Cogent, Imperva, Dyn, IBM) and stays shared.
  Trials: the consultancy regains 13 owned domains, the cable company
  about 470 (400 of them registered to it; the rest on its corporate DNS
  with its own zone administrator).
- **A former legal name is neither the organization's nor another's.**
  Since 1.9.8, names GLEIF records as previous legal names are not the
  organization's (a renamed company's old name can pass to a spun-off
  company). But a registration or certificate under the organization's own
  old name then counted as *another* organization (−40 / −20): a real
  estate firm's country domains, still registered under its pre-rebrand
  name, fell from owned on the same mail tenant, certificates and contact
  email. Former names (of the entity and its GLEIF subsidiaries) are now
  neutral: no points, no penalty, noted in the evidence. Checked on the
  renamed-and-spun-off case that motivated 1.9.8: its results are
  unchanged and the old name's domains stay out.
- **A network registered under a former name is medium evidence.** A
  healthcare company's network is still registered under its pre-2016 name;
  its country domains, redirecting to it and hosted there, lost "IP in the
  organization's network" when 1.9.8 dropped former names, and fell from
  owned. Such a network now counts as medium hosting evidence
  (`netblock_former`, 25), never control on its own: a network can go with
  a business spun off under the old name (in the renamed-and-spun-off case,
  a spun-off company's domain on an old-name network stays rejected).
- **Organization names are deduplicated exactly.** Names from GLEIF and
  Exhibit 21 were skipped when they loosely matched one already listed, so
  a broad name was lost behind a narrower one ('Shred-it GmbH' behind
  'Shred-it Belgium'), and a registrant matching only the broad name
  ('Shred-It International ULC') counted as another organization (−40).
  Only exact (normalized) duplicates are skipped now. Trials across the
  subsidiary-heavy seeds: a waste company's shredding brand rises from
  rejected to *needs review*, a conglomerate's insulation maker's two
  domains become owned; nothing else changes class.
- **An organization name with an alternate name in parentheses is two
  names.** "Zyntara (ZynTara Inc)" from old certificates matched neither the
  company's GLEIF record nor its own domains' registrants, and the GLEIF
  lookup was skipped. Such names are split ("Zyntara", "ZynTara Inc"); a
  former name in parentheses ("(formerly …)") is dropped. One seed in the
  corpus has such a name; its owned domains go from 2 to 30.
- **GLEIF: a same-name company with another legal form is not the seed.**
  With legal forms stripped, the seed "zynta, inc" matched "ZYNTA
  LIMITED" (an unrelated UK company), which was taken as the seed's legal
  entity. A loose match is now rejected when its legal form contradicts the
  seed's (Inc against Limited), unless the registrant country confirms it.
  One seed in the corpus is affected.
- **Shared hosting is recognized by the network's name too.** Some
  registries return a network's maintainer as its organization
  ("EPMaintainer"), so 1.9.10's Episerver entry never matched and a
  lubricants company's sold international business still had "IP in the
  seed's netblock" from a shared Episerver host (one point short of owned).
  A netblock is now shared hosting when its organization or its name
  ("SE-EPISERVER-STOCKHOLM") names a shared-hosting provider. Across the
  corpus three networks are newly matched; the other two are carrier
  blocks assigned to a subsidiary, whose own name still matches first.
- **GLEIF: a same-name company in another country is not the seed.** A
  registrant country spelled out ("UNITED STATES") was ignored, so two
  federal agencies matched same-name companies abroad (a Danish and a
  Norwegian one). The country is now normalized to its ISO code, and a
  loose name match in another country is rejected. Replaying the lookup
  for every seed changes only those two.
- **A .gov agency's parent department is not its own name.** The .gov
  registry lists the department ("Department of Commerce") as registrant
  for every agency under it, so an agency's run owned its parent
  department's and sibling bureaus' domains (commerce.gov, doc.gov,
  trade.gov). On a .gov seed, a "Department of …" registrant that none of
  the agency's other names matches is now neutral, like a former name.
  Agencies registered under their own name are unaffected.
- **Government office names match only exactly.** "Department of
  Agriculture" (a federal department's registrant name) matched as the
  leading words of other governments' departments ("Department of
  Agriculture, Fisheries and Forestry", "Department of Agriculture and
  Rural Development"), so a federal department's run owned another
  country's agriculture-department domains; "Department of Health"
  (a state government) matched "Department of Health and Human Services".
  Names that are a government office ("Department / Ministry / Office /
  Bureau … of …") now match only exactly, a leading "U.S." ignored. No
  company seed's results change.
- **Another country's government-only suffix is never owned.** gov.au,
  gov.uk, gov.in, gob.mx, gc.ca, go.jp and the like admit only that
  country's government bodies, so a domain there is at most *needs review*
  for any seed not under the same suffix (the seed may operate it, not own
  it).

## 1.9.13 — 2026-11-30

Found by the research-based audit of sectors 21 and 31 (on 1.9.12).

### Fixed
- **Reverse-NS candidates are no longer dropped on a DNS error.** Each
  domain from a capped HackerTarget list is checked by DNS (NS set and zone
  administrator); a lookup error counted as "no match", so a transient
  failure silently dropped real domains (an oil major lost two country
  domains between runs). Errors are now retried, as in the TLD sweep
  (three attempts, two seconds apart); a definite answer is not.
- **One brand-protection provider's regional entities are one registrar.**
  The "site the organization runs for a client" rule (the seed's
  certificate on a domain registered by someone else) compared registrar
  names exactly, so a consumer-goods company's Canadian, Australian and
  Czech brand sites, registered through its provider's local entities
  ("Corporation Service Company (Aust) Pty Ltd" against "CSC Corporate
  Domains, Inc."), were held at *needs review*. A short provider list
  (`registrar_families.txt`) groups such entities. Across the corpus this
  lifts 12 domains, all that company's brand sites; the rule's other
  verdicts are unchanged.

## 1.9.12 — 2026-11-30

Found by the research-based audit of sector 23 (on 1.9.11).

### Fixed
- **A registrant named after the brand, with a suffix word in the label.**
  Normalizing drops words such as "Group" and "Holdings" as legal
  suffixes, so "ZYNTA Group, Inc." no longer spelled the brand label
  `zyntagroup` and counted as *another* organization (−40) once 1.9.11's
  WHOIS lookups started supplying it: a contractor's own `.biz` fell from
  owned to *needs review*. The organization's leading words as written now
  count too (brands of three or more letters, as before). Across the
  corpus this changes three domains, all registered to the seed itself.
- **The seed's registrar data arrives before its organization is named.**
  The seed's failed registrar lookup, or one that left the organization
  blank, now gets its retry and WHOIS right after the seed is fingerprinted,
  before the organization name (and the GLEIF lookup) is derived from it,
  instead of at the end with the candidates'.

## 1.9.11 — 2026-11-30

Found by the research-based audit of sectors 23–42 (on 1.9.10).

### Fixed
- **Staff registering for the organization.** Since 1.9.9 a registrant
  email at the seed's domain is control evidence only for a role mailbox;
  a person's mailbox is medium, because staff and students register
  domains of their own. A homebuilder's internal domains, registered by an
  employee but with the company's own registrant phone number and street
  address, dropped from owned to *needs review*. A person's mailbox now
  counts as the organization's registration when the same registration also
  repeats both the seed's registrant phone number and street address. With
  either missing it stays medium. Across the corpus the combination
  appears only on that company's domains; the university case that
  motivated 1.9.9 (a researcher's mailbox and an expired university
  certificate, but neither the phone nor the address) is unaffected.
- **Registrant organizations a registrar's RDAP leaves blank.** A
  brand-protection registrar now blanks the registrant organization in its
  RDAP answers while its WHOIS still publishes it, so an equipment maker's
  registrations lost "RDAP registrant <the company>" and about 45 of its
  domains fell from owned to *needs review* or below (earlier runs had
  used older cached RDAP answers). When a registrar's RDAP answers with the
  organization blank, its WHOIS is now asked too (with `--whois`, the
  default), filling only what is missing. A `-v` note counts them.
- **Registrar holding names are proxies.** "Domain Licenses Limited" (a
  registrar's proxy service holding domains for its clients) and
  "Registry Services, LLC" (a registrar's placeholder on .tv
  registrations) are not real owners; they no longer count as another
  organization. Checked against every registrant organization in the run's
  cached WHOIS answers: the other names on many domains are real companies
  or already-known proxies.
- **A `localhost.<seed>` MX placeholder is medium zone evidence.** 1.9.5
  stopped counting it as "MX under the seed" (it is not mail service).
  It still shows the zone was set up from the seed's DNS template, so it
  now counts as medium, *zone* channel evidence (`mx_placeholder`, 25),
  never control on its own: a spun-off business that kept the template
  is not owned on it. In the corpus only one company uses the pattern; its
  domains that also carry its current certificates or sit in its own
  netblock return to owned, the rest stay below.
- **Organization names that only repeat the subsidiary a domain was guessed
  from.** A domain guessed from an Exhibit 21 subsidiary name whose
  certificate or registrant names that same subsidiary says the name
  twice: a same-named unrelated business (a US online grocer for a
  distributor's UK subsidiary of the same name) looks identical. Such a
  match keeps its points but is no longer control evidence (`cert_org_sub`,
  `ct_org_sub`, `rdap_org_sub`), and the footer naming it no longer counts
  either. The seed's own name, and domains found any other way, are
  unaffected. Across the corpus it changes only that one domain; every
  other such match has independent infrastructure evidence.

## 1.9.10 — 2026-11-30

Found by the research-based audit of sectors 22 and 81 (on 1.9.9).

### Fixed
- **Role mailboxes with a run-together prefix.** 1.9.9 recognised a role
  mailbox only when the role word stood alone or after a separator, so a
  utility's `SoCoDNSAdmin@` registrations counted as a person's mailbox and
  eleven of its domains dropped from owned to *needs review*. Long,
  distinctive role words (`dnsadmin`, `hostmaster`, `webmaster`,
  `postmaster`, `domainadmin`, `trademarks`, …) now count with any prefix.
  The pattern was also too loose the other way: a role word followed by any
  letters matched, so personal mailboxes like `brian.webb@`, `tate.brandt@`
  or `nick@` read as roles. Run-together text after a role word now has to be
  more role-ish words (`ipadmin`, `domainops`, `networkmanagementsystems`);
  otherwise it needs a separator or digits (`it-ops`, `dns2`). Separated
  group addresses with several parts (`domain-contact_ww_grp@`), which
  1.9.9 missed, now count. Checked against all ~5,000 contact mailboxes in
  the run's cache: the only mailboxes that stop counting as roles are
  name-shaped ones and rare one-off compounds (mostly IP-network abuse
  contacts, which are never registrant evidence).
- **Nameserver sets read from different sides of a delegation.** A resolver
  may answer an NS query with the registry's delegation for one domain and
  with the zone's own NS records for another. When the seed's set was
  re-read from its own nameservers (and changed), a candidate whose resolver
  answer was the same delegation as the seed's shared no nameserver with the
  re-read set and was never re-read itself, so the "same nameserver set"
  evidence was lost from run to run. The seed's delegation is now read from
  its registry's nameservers as well, and a candidate is also re-read when
  its set overlaps that delegation (or the seed's set as the resolver first
  gave it). This only decides which domains get the authoritative re-read;
  the comparison itself is unchanged.
- **Episerver/Optimizely hosting is shared.** Its Stockholm hosting network
  (`SE-EPISERVER-STOCKHOLM`, "EPiServer Hosting SE") serves many unrelated
  customers' sites; an address there is no longer "in the seed's netblock".

## 1.9.9 — 2026-11-30

Found by the research-based audit of sector 61 (on 1.9.3).

### Fixed
- **A person's mailbox at the seed is not the organization's registration.**
  A registrant email at the seed's domain counted as control evidence
  whoever it belonged to. Staff and students register domains of their own
  with their work or school address: a university's former lab project, now
  run by an independent foundation and registered by a researcher, was owned
  on that alone. Only a role mailbox (`dnsadmin@`, `hostmaster@`,
  `domains@`, `trademarks@`, `it@`, …) is now control evidence
  (`whois_email`, strong, 50); a personal mailbox is medium
  (`whois_email_person`, 25) and can lift a domain to *needs review*, or to
  owned together with infrastructure evidence.

## 1.9.8 — 2026-11-30

Found by the research-based audit of sectors 53–56 (on 1.9.3).

### Fixed
- **Former legal names are not the organization's names.** GLEIF lists a
  company's previous legal names among its "other names", and those counted
  as the organization's. A defense contractor that renamed itself and spun
  off a new company under its old name had the spun-off company's main
  domain and project sites owned. Names GLEIF types `PREVIOUS_LEGAL_NAME`
  are now left out (trading names and transliterations still count).
- **Managed WordPress hosts are shared hosting** (Pressable, Automattic,
  WP Engine, Kinsta). A holding company's site on Pressable made nine of the
  host's unrelated customers owned through "IP in the seed's netblock" plus
  the host's shared certificate; the certificate alone now leaves them at
  *needs review* at most.
- **1.9.7's circular-footer rule was too broad.** It also dropped the footer
  on a domain guessed from a subsidiary name that shares the seed's mail
  tenant, and an acquired brand's main domain fell from owned to review. The
  footer is now ignored only when the domain has no control evidence of its
  own.

## 1.9.7 — 2026-11-30

Found by the per-company audit of the validation run (on 1.9.6).

### Fixed
- **DNS errors in the TLD sweep are retried, not counted as "unregistered".**
  A ccTLD/gTLD permutation whose NS and SOA lookups both failed was dropped
  silently, so owned domains (a utility's `.org`, a fruit company's `.ai`, an
  oil major's `.co.in`) appeared and disappeared from run to run. A failed
  check is retried twice, a pause apart, and the note reports any names that
  still could not be checked.
- **Circular footer evidence.** A domain guessed from an SEC subsidiary's
  name whose footer names that same subsidiary got copyright evidence (+40,
  since 1.9.5 counts Exhibit 21 names as the organization's): the name counted
  twice, and a same-named countertop business reached *needs review* for an
  aggregates producer. Footer evidence no longer counts on such a domain; it
  still counts on domains found any other way.
- **GoDaddy's service domains** (godaddy.com, secureserver.net and their dev-
  and test- variants) are never candidates; they arrived from a
  Content-Security-Policy header.

## 1.9.6 — 2026-11-30

Found by the research-based audit of sectors 23–52 (on 1.9.3).

### Fixed
- **Parking text on the organization's own infrastructure is not parking.**
  A railroad's museum site, on its own nameservers, IP block and
  certificate, matched the parking phrase "is available for purchase" and
  was held at review (−50). Page text alone no longer marks a domain parked
  when strong infrastructure evidence in two or more channels says the
  organization runs it; parking nameservers and redirects still do.
- **Shared networks:** DNS Made Easy (Tiggee) and Vercara/Neustar (UltraDNS,
  DDoS protection) are shared hosting: an address there gave a homebuilder's
  and an airline's domains "IP in the seed's netblock" credit.
- **Registry-run zones `bank.in` and `fin.in` are public suffixes**: a bank's
  India certificate for `<bank>.bank.in` made the registry's zone itself a
  candidate.
- **Imperva's own domains are never candidates** (they sit on every customer's
  account certificate).

## 1.9.5 — 2026-11-30

Found by the research-based audit of sector 31 (manufacturing, on 1.9.3).

### Fixed
- **The seed's own nameservers are never shared DNS.** A reverse-NS host
  serving 200+ domains is treated as a DNS provider's; a conglomerate's own
  `a.ns.<seed>` served 500+ of its own domains, was taken for a provider, and
  all of them were dropped as candidates. Its own domains also lost the
  "nameservers under the seed" evidence, because the seed's domain was then
  marked as pooled DNS. A host under the seed's own domain is now never
  treated that way.
- **HTML-escaped names are decoded.** A registry returned "The Procter &amp;
  Gamble Company"; it didn't match the organization and cost the domain 40
  points as another company's.
- **SEC Exhibit 21 subsidiaries are the organization's own names when
  scoring**, like GLEIF's consolidated subsidiaries. Registrations held by a
  listed subsidiary (an engine maker's turbine and locomotive units) counted
  as another company's.
- **A `localhost.<domain>` MX is a placeholder,** not mail run by that domain:
  a spun-off business's zone that still pointed MX at `localhost.<seller>`
  got "MX under the seller" evidence.

## 1.9.4 — 2026-11-30

Found by the triage and research-based audit of sectors 22–62 (on 1.9.3).

### Fixed
- **Pooled nameserver sets no longer flood review.** Since 1.8.3, capped
  reverse-NS lists are merged and each domain's NS set is compared with the
  seed's. Some managed-DNS pools hand one set to many unrelated customers: a
  construction company's run put 363 unrelated domains (numbered `.top`
  sites and the like) in *needs review*, and an engineering firm's 100 (a
  broadcaster's channel sites). A merged domain is now kept only when its
  zone also names the seed's administrator (SOA contact under the same
  domain); the seed's own domains do, other tenants of the pool don't.
- **GLEIF parent, current legal names first.** GLEIF lists a subsidiary's
  former names, and one can be the parent's own: a utility's operating
  company was formerly named like the holding company, tied with it, and
  kept the "belongs to a subsidiary" warning on the parent's domain. A parent
  whose current legal name fits the domain better than the subsidiary's is
  now adopted.
- **Two-letter labels fit exact initials** in that check ("Zyntara Rail"
  for up, "Waste Management" for wm); names fitted nothing below three
  letters, so a railroad's and a waste company's operating subsidiaries kept
  the warning.
- **"Public limited company" is a legal form**, like plc: an Irish plc
  parent didn't match its "LLP" subsidiary as the same name.
- **"© Copyright 2026 Name"** yields the name; the word "Copyright" became
  part of an investment firm's organization name.
- **The `.ai` registry's expiry auction counts as for sale** (`whois.ai`):
  a lapsed `.ai` domain still showing its old registrant was owned.

## 1.9.3 — 2026-11-29

Found by the per-company audit of the validation run (sector 22, on 1.9.2).

### Fixed
- **Hyphenated domain labels fit organization names.** Names are compared
  run together ("zyntaradata"), but the label kept its hyphen
  ("zyntara-data"), so nothing ever fitted a hyphenated seed. A utility whose
  certificates name an operating subsidiary got the loud "belongs to a
  subsidiary" warning for its own parent's domain, because the parent named
  like the domain was never adopted (1.7.4/1.7.6). The same comparison gates
  subdomain certificates in the organization's name, the copyright-notice
  fallback and registrants carrying the brand. Hyphens are now ignored when
  a label is compared with a name.

## 1.9.2 — 2026-11-29

Found by the per-company audit of the validation run (sector 21, on 1.9.1).

### Fixed
- **Held at the seed's own brand-protection registrar, without the brand.**
  1.8.3 recognized CSC's holding page, so a domain parked there counted as
  held rather than in use on CSC's client-only DNS. Held domains only earned
  registration credit with the brand in the name or a matching registrant
  region; an internal-looking name with an unpublished region got nothing,
  and an energy company's domain with a current certificate in its name fell
  from owned to review. It now gets the credit the registrar's live DNS gets
  (`registrar_dns`, medium, 25).

## 1.9.1 — 2026-11-29

Found by the per-company audit of the validation run (sector 11, on 1.9.0).

### Fixed
- **Reverse IP only on the organization's own network.** 1.9.0 skipped
  addresses in known CDN netblocks, but an address whose netblock was unknown
  passed: a timber company's owned domains shared rotating CDN addresses,
  and the lookup listed four unrelated sites (all rejected, but they cost
  quota and clutter the report). An address is now used only when its
  netblock is known and registered to an organization that is not a CDN,
  cloud or hosting provider.

## 1.9.0 — 2026-11-29

### Added
- **Reverse-IP candidates** (`hackertarget-ip` source). The research-based
  audit found real domains served from the seed's own web servers that no
  source surfaced: a timber company's town and real-estate sites, an
  aggregates producer's acquired brands that moved to another DNS provider
  but still redirect from its servers. HackerTarget's free reverse-IP lookup
  is now asked about up to two of the seed's own web addresses. Addresses on
  a CDN or web-protection network are skipped, and an address serving 50 or
  more domains is shared hosting and not used. Candidates found this way are
  scored like any other, so sharing an address never makes a domain owned by
  itself. Uses HackerTarget's quota and `--no-hackertarget`.
  The seed's own site is often behind a CDN while its owned sites share the
  company's own web server, so the second pass also asks about the (at most
  two) non-CDN addresses shared by at least two owned domains.

## 1.8.3 — 2026-11-29

Found by the research-based audit of the validation run (sector 21, on 1.8.2).

### Fixed
- **Truncated reverse-NS lists lost most of the seed's domains.** HackerTarget's
  free tier answers at most 500 domains per nameserver host, alphabetically.
  On a large managed-DNS pool every list is cut off, each at a different
  point in the alphabet, and intersecting them kept only the shortest list's
  stretch: an oil major's run found 16 of its domains, all sorting before
  "ap…", and missed dozens on the same nameserver set (its ticker domain, an
  acquired company's domain, regional sites). Capped lists are now merged,
  and each listed domain's own NS set is checked against the seed's (Jaccard
  0.5, the scorer's lowest bar), so other tenants of the pool drop out
  before verification. The report warns where each list stopped; domains
  later in the alphabet still aren't seen (the free tier's limit).
- **GoDaddy Corporate Domains' client DNS** (`gcd-dns.com`) counts as a
  brand-protection registrar's DNS, like MarkMonitor's and CSC's: a seed at
  that registrar now gets `registrar_dns` evidence for domains in use there
  (a mining company's ccTLDs redirecting to its site stayed in review).
- **CSC's holding page.** Defensive registrations CSC parks for its clients
  resolve to its holding-page addresses (165.160.13.20 and .15.20, CSC's own
  network) with mail to its catch-all. Only CSC's nameservers were known, so
  these looked like live sites with weak evidence and were rejected; they now
  count as held at the registrar, which with the brand name and the seed at
  the same registrar is worth a human look, as for MarkMonitor.
- **`.eu` and `.asia` are tried** in the TLD sweep. An energy company's `.eu`
  domain resolves into its own address block but was never a candidate.

## 1.8.2 — 2026-11-29

Found by the per-company audit of the validation run (sector 21, on 1.8.1).

### Fixed
- **"Privacy Customer" registrants are a privacy service.** A brand-protection
  registrar's privacy service names each customer "<Service> Privacy Customer
  NNNN" and gives every one of them the service's own PO box and phone
  number. The name wasn't recognized, so those shared contact details counted
  as the owner's: any two domains behind the service matched on "same WHOIS
  registrant phone number" and "street address" (+37), which in a mining
  company's run lifted two certificate-backed domains to owned and a divested
  business's domain to review. Such registrants are now a proxy: their name
  doesn't count, their region is ignored, and their contacts aren't compared.

## 1.8.1 — 2026-11-29

Found by the per-company audit of the validation run (sector 11, on 1.8.0).

### Fixed
- **Exhibit 21 documents without tables.** Some filing software lays the
  exhibit out as a fixed page, every cell in its own positioned `<div>`, with
  the whole body on one line. With no table, the parser fell back to reading
  lines: the body line was too long to be a name and was dropped, and the
  SEC's SGML wrapper lines were taken as names instead, so a food producer's
  14 subsidiaries became two guesses made from the exhibit's file name. The
  wrapper (`<DOCUMENT>` … `<TEXT>`) is now removed first, and a table-less
  exhibit is read block by block, keeping only text that ends in a legal
  form (jurisdictions, percentages and headings don't).

## 1.8.0 — 2026-11-29

### Added
- **The seed's organization from its homepage copyright notice.** Many
  companies use DV certificates and register behind a privacy proxy, so no
  certificate or registration names them, and the run went without an
  organization: no crt.sh organization search, no GLEIF, no registrant
  matching. Found by the validation run on a food producer with exactly that
  setup (5 candidates, nothing owned). When nothing else names one, the
  holder in the seed's own homepage footer ("© 2026, Zyntara Data
  Processing, Inc. All rights reserved.") is used, if it fits the seed's
  label or carries a legal form. Only visible text counts: scripts, styles
  (font licenses) and comments are skipped, and agency credits ("Website by
  …") are ignored. The report notes where the name came from.
- **Copyright evidence on candidates** (`copyright_org`, medium, 40, website
  channel): a candidate whose own homepage's copyright notice names the
  seed's organization. Enough for *needs review* on its own; it is not
  control evidence (anyone can type a name into a footer), so it never makes
  a domain owned by itself. A redirect target's footer doesn't count.

## 1.7.6 — 2026-11-29

Found by the per-company audit of the validation run (sector 21, on 1.7.5).

### Fixed
- **A parent with the subsidiary's own name is the seed's organization.**
  When the organization found was a subsidiary whose GLEIF parent has the
  same name with only the legal form differing ("Example Company", a
  subsidiary of "Example"), both fit the seed's label equally, and 1.7.4
  adopted the parent only when it fit strictly better. The report then
  warned that the seed belongs to a subsidiary and told the user to run the
  tool on the parent's domain: the same domain. The parent is now taken as
  the seed's organization, with its family. A parent with another name
  still needs a strictly better fit, and otherwise the warning stays.
- **Three more privacy/proxy registrants are recognized:** "Identity Protect
  Limited", "CSC Digital Brand Services SAS" and "Digital Privacy
  Corporation". As registrants they counted as another organization (−40
  for a redirecting ccTLD), and a CSC-registered domain's registrant was
  searched in CT as a possible acquisition.

## 1.7.5 — 2026-11-29

Found by the per-company audit of the validation run (sector 11, on 1.7.4).

### Fixed
- **A regional sibling of the seed's organization is no longer "a different
  organization".** 1.7.4 let a certificate's organization fit the seed's
  label with its words in another order ("Monte Fresh Produce N.A., Inc."
  for `freshmonte`), but a registrant or certificate name was only "the
  brand" when its first words spelled the label in order. The company's own
  Hong Kong subsidiary, registrant of its Asian ccTLDs ("Monte Fresh Produce
  (HK) Ltd"), therefore cost each of those domains 40 points. A name whose
  leading words, all of them and each once, spell the label in any order now
  carries the brand: weak evidence, neither a match nor a conflict.
  "Groupe ZDP" still does not, nor does a name with another word in between.
- **A privacy service named only in WHOIS's "Registrant Name" is a proxy.**
  When RDAP is unavailable (for example while a registrar rate-limits us),
  the WHOIS fallback read only "Registrant Organization". Network Solutions
  leaves that empty and writes "PERFECT PRIVACY, LLC" as the name, so the
  proxy went unrecognized: the seed header showed its Jacksonville address
  as the registrant region ("FL, US"), and two domains behind the same
  proxy counted as the same registrant region (the flag that keeps a parked
  look-alike in review). The proxy's name is now kept as the registrant
  organization, as RDAP does, and treated as a proxy everywhere.

## 1.7.4 — 2026-11-29

Found by the first batch of the multi-sector validation run.

### Fixed
- **A live domain on a brand-protection registrar's DNS is no longer
  "held".** MarkMonitor and CSC run live DNS for their clients' active
  domains on the same nameservers they use for parked ones. A domain counted
  as held whenever all its nameservers were the registrar's, so a seed on
  MarkMonitor DNS serving a real website was reported as "a registrar holding
  page" (with the wrong-root-domain warning), and its active sites were
  labeled held/inactive. A domain is now held only on a holding-page address,
  or on holding nameservers with nothing published (no website, no mail).
- **The seed's organization from certificates, second try.** 1.7.2 accepted
  only certificates for the seed's own site, which lost real names: many
  companies use DV certificates on their main site and OV certificates in
  their own name on internal subdomains. A subdomain's certificate now counts
  when its organization fits the seed's name (the domain label starts a word
  of the name, is its initials, or is made of its whole words); a service
  provider's certificate on a subdomain still doesn't.
- **Placeholder organization names are ignored.** "Unspecified",
  "Unknown", OpenSSL's "Internet Widgits Pty Ltd" and "Default Company Ltd",
  "SomeOrganization" and similar defaults in certificates and registrations
  no longer count as another organization (a certificate "issued to
  Unspecified" cost a domain 20 points).
- **A privacy proxy is named as such in the seed header.** The header showed
  the proxy's address as the registrant region (for example "FL, US" for
  Network Solutions' privacy service on every domain it covers); it now says
  "privacy proxy (name)". Scoring already ignored proxy regions.

### Added
- **DNS run by the seed's brand-protection registrar** (`registrar_dns`,
  medium, 25, registration channel): a domain in use on the managed DNS of
  the seed's own brand-protection registrar, which serves only its corporate
  clients. With a redirect to the seed, enough for owned; alone, not.
- **GLEIF: a domain named after the entity's parent belongs to the parent.**
  When the organization found for the seed is a subsidiary whose parent's
  name fits the seed's domain better than its own (certificates of
  freshexample.com name the operating subsidiary "Example Fresh Produce N.A.,
  Inc."; the parent is "Fresh Example Produce Inc."), the parent is taken as
  the seed's organization, its family is used, and no subsidiary warning is
  shown. A subsidiary whose own name fits the domain at least as well (zdp
  for "ZDP Ltd") keeps the warning.

## 1.7.3 — 2026-11-29

### Changed
- **DNS answers are cached for their own TTL.** The records' TTL, or for
  NXDOMAIN and empty answers the zone's negative-caching TTL (the smaller of
  the SOA record's TTL and its minimum field); 5 minutes when the resolver
  reports none. Before, every DNS answer was kept 6 hours. DNS answers cached
  by earlier versions carry no expiry and are looked up again.
- **Every other cached answer is reused for 30 days by default.** One
  lifetime (`DOMAINFINDER_CACHE_TTL_HOURS` / `--cache-ttl`, now 720 hours)
  applies to all non-DNS answers. Before, it covered only websites (24 hours)
  and each source had its own shorter lifetime (RDAP and crt.sh 3 days, most
  others 7 days). A source's own lifetime is now a minimum on top of the
  setting: quota-limited sources still keep answers at least 7 days if the
  lifetime is set shorter. Expired answers kept for failed lookups are never
  pruned before the lifetime ends. Reruns see the same data and are fast;
  recent changes to a domain aren't seen until its answers expire (use a
  shorter lifetime or `--no-cache` when that matters). Live TLS certificates
  are still fetched on every run.
- An existing `.env` copied from an older `.env.example` sets
  `DOMAINFINDER_CACHE_TTL_HOURS=24`, which overrides the new default; change
  it to 720 or remove the line.

## 1.7.2 — 2026-11-29

### Fixed
- **A service provider's certificate no longer becomes the seed's
  organization.** When neither the live certificate nor the registration
  names the seed's organization, it is taken from the `O=` of the seed's
  OV/EV certificates in CT logs. Any certificate under the seed counted,
  including subdomains that service providers (marketing, e-mail, help-desk
  platforms) operate under their own name. A seed with only DV certificates
  on its own site and a marketing platform's OV certificates on
  `click.<subdomain>.<seed>` was taken for the platform: the platform's name
  went to GLEIF and the certificate-organization search, thousands of the
  platform's unrelated customers became candidates, and the run took hours.
  Only certificates naming the seed itself or `www.<seed>` (wildcards
  included) now count; with none, the run continues without a certificate
  organization name, as for any DV-only seed.

## 1.7.1 — 2026-11-29

### Fixed
- **A malformed URL no longer wipes out a domain's fingerprint.** A link on a
  candidate's homepage with an unclosed `[` made Python's URL parser raise
  `ValueError: Invalid IPv6 URL`; the whole fingerprint was discarded, so the
  domain was scored with no evidence at all. URLs from pages, redirects and
  registry responses now go through `url_host()` / `join_url()`, which skip a
  malformed URL instead of raising; a malformed redirect `Location` ends the
  redirect chain at that hop.
- **One failing collector no longer discards the others.** The RDAP, IP
  RDAP, website and TLS parts of a fingerprint are independent; if one raises,
  its error is recorded in the fingerprint's errors (and logged as a warning)
  and the rest are kept.

## 1.7.0 — 2026-11-27

### Added
- **GLEIF corporate family.** The seed's legal entity is looked up in GLEIF
  (one exact legal-name match only, the registrant country breaking ties;
  otherwise not used). The legal and other names of the companies it
  consolidates count as the organization's names, so a domain registered to
  a subsidiary is a match, not a conflict. Names GLEIF confirms get full
  weight in the acquisition certificate search; GLEIF lags on acquisitions,
  so unlisted names are never penalized. `--no-gleif` / `DOMAINFINDER_GLEIF=0`.
- **Parent organization warning.** When GLEIF says the seed's organization
  is itself a subsidiary, a banner at the top and bottom of the table (and on
  stderr), `PARENT ORGANIZATION: …` in every CSV row's `root_warning` column
  plus a seed row, and `parent_warning` / `gleif` in JSON name the parent
  (and the direct parent when it differs). The family only goes down: the
  parent and its other subsidiaries are not treated as the seed's. When
  another of the seed's organization names is a subsidiary of the entity
  found (taskhive.com's certificate names Quillon Inc.; Taskhive LLC is a
  Quillon subsidiary), the GLEIF note says so.

## 1.6.0 — 2026-11-27

### Added
- **Attested domains** (`--attested FILE`, `--attested-domain`): domains the
  organization itself states it owns. Always owned (source `attested`),
  whatever the evidence says; contradictions (not registered, parked or for
  sale, another organization's registration or certificate) become
  `warning: …` notes instead of reclassification. Links to attested domains
  count from the first round like links to the seed, candidates are compared
  with their dedicated nameservers, mail tenant, tokens, network and
  analytics ID, and their registrant names count as the organization's.
  No discovery runs from them; above 200 they get light fingerprints.
- **WHOIS fallback for registrar data.** When a registrar's RDAP refuses, the
  registrar's WHOIS server (named in the registry's WHOIS) is asked for the
  registrant fields and contacts (`--no-whois` turns it off).

### Changed
- **Registrars that rate limit are left alone.** A 429 from a registrar's RDAP
  stops all lookups there until the time it names ("retry after 24 hours";
  Retry-After; one hour by default), for this run and later ones (kept in
  the cache); cached answers are used meanwhile, and there is no second try.
  In test runs one registrar blocked the user's address for a day after
  repeated large runs, and every further request risked extending it.
- **Registrar lookups only where they can change a result.** Not for domains
  already owned through two independent infrastructure matches, nor for
  domains with name evidence only; registry lookups are unchanged. This cuts
  registrar lookups substantially on large organizations.
- **Failures say why.** The `-v` note counts registrar lookups made and not
  needed, and gives the reason per registrar ("HTTP 429 (rate limited) ×1,
  backing off ×158") and the back-off end time.
- The registry's record is now parsed before the registrar's; registrar data
  fills what the registry lacks.

## 1.5.3 — 2026-11-27

### Fixed
- **Registrar evidence missing in run after run.** A few domains lost their
  registrant contact emails identically across runs. A registrar that is
  rate limiting can answer with HTTP 200 and a body that is valid JSON but
  not a domain record; such an answer passed the cache check, was stored
  for 3 days and replayed. RDAP answers are now cached only when they are
  real RDAP objects (a domain record, with entities for a registrar's
  answer; an IP network for IP lookups); anything else counts as a failed
  lookup and gets the slower second try. Cached answers are re-checked
  before use, so stubs stored by earlier versions are ignored.
- **A misleading review note.** A domain whose strong evidence is on its
  website (for example a Content-Security-Policy trusting the seed's
  domains) was labeled "registration similarity only". It now gets a
  `no_control` note naming the evidence ("only links, Content-Security-Policy
  or tags on its website"); `registration_only` is kept for registration
  similarity.

## 1.5.2 — 2026-11-27

### Fixed
- **Registrar RDAP rate limits lost registration evidence.** The registrar's
  RDAP carries the registrant organization and contact emails the registry
  lacks; in test runs it refused bursts (one registrar for 29 domains of one
  seed), so domains lost their registrant match or contact email and some
  dropped from the main list. Failed registrar lookups now get a slower
  second try before scoring (one request at a time per registrar, a second
  apart), and RDAP servers get gentler default pacing (3 at a time, 150 ms
  apart). A `-v` note reports how many failed and how many the retry
  recovered.
- **Why a domain was held back was invisible in the CSV and table.** The
  `operated_for_client`, `redirect_only` and `registration_only` notes carry
  no points, and only point-carrying evidence was printed. They now appear
  in the CSV (`review: …` at the end of the evidence) and lead the table's
  evidence column.

### Changed
- `--max-candidates` defaults to 3000 (was 1000). The tool runs on
  organizations of unknown size; a large one hit the old cap, and which
  candidates were verified then varied from run to run.

## 1.5.1 — 2026-11-27

### Fixed
- **Client sites the seed hosts were listed as the seed's own.** A
  financial-technology processor's run listed about 25 credit unions' and
  banks' main domains as owned: the processor hosts their websites (its
  certificate) and sends their mail (its servers in their SPF), but the
  credit unions registered the domains themselves at other registrars. When
  the seed's certificate is the only evidence of control, nothing ties the
  domain's DNS, network, inbound mail, verification tokens or registration
  to the seed, and the published registration is at a different registrar,
  the domain now stops at needs review with an `operated_for_client` note.
  Domains the seed registered itself stay owned; brand-named domains and
  domains without published registration data are not affected.

## 1.5.0 — 2026-11-27

### Changed
- **The cache moved to the run directory.** It is now
  `domainfinder-cache.sqlite` in the directory the tool runs from (it was
  `~/.cache/domainfinder/cache.sqlite`, which can be deleted).
  `DOMAINFINDER_CACHE_DIR` still chooses another directory.
- **Cached values are compressed** (stored web pages shrink about tenfold),
  and entries older than 30 days are deleted when the cache is opened.
- **Several runs can share the cache at once** (SQLite WAL mode, 30-second
  busy timeout). A write that still cannot get the file is skipped instead of
  ending the run with "database is locked".

### Added
- **Older answers when a fresh lookup fails.** Answers past their freshness
  are kept for up to 30 days (`DOMAINFINDER_CACHE_MAX_STALE_DAYS`). When crt.sh,
  an RDAP server, HackerTarget, Wikidata, SEC EDGAR, WhoisXML or WHOIS fails
  (timeout, rate limit, outage), the older answer is used and a `-v` note
  names the hosts. Websites and DNS never fall back.
- A `-v` note with the cache's path, size, answers supplied and stored.

### Fixed
- **Error answers sent with HTTP 200 were cached.** HackerTarget's quota
  message and WhoisXML error payloads could be cached for a week and replayed
  without asking again; crt.sh, Wikidata, RDAP and ViewDNS answers are now
  checked the same way before they are stored.
- **DNS-over-HTTPS answers never expired.** When the system resolver did not
  answer, DNS-over-HTTPS replies were cached with "lifetime 0", which the cache
  read as "never expires", so DNS answers on such networks never refreshed.
  They are no longer stored by the HTTP layer (the resolver keeps the parsed
  answer for 6 hours).

## 1.4.2 — 2026-11-27

Fixes from test runs on four more organizations (a hardware maker, a
financial-technology processor, a networking company and a European
subsidiary of a business-information company).

### Fixed
- **A redirect plus the name reached the main list.** A domain registered
  months ago at a consumer registrar behind a privacy service, redirecting
  to the seed and named after one of its SEC subsidiaries, scored 72 and was
  owned: redirect (60) plus name evidence. The brand in the name and an SEC
  subsidiary name are chosen by whoever registers the domain, so they no
  longer count as the independent link a redirect needs. Such domains stop
  at needs review with a `redirect_only` note.
- **Organization names whose first words spell the brand counted as another
  organization.** "Quillon D&B SA" for brand `quillondb` was a conflict
  (−20); it is now the brand-named entity (neutral, like "Example, Inc." for
  `example`). Whole leading words only.
- **Registrar RDAP failures were silent.** The registrar's RDAP, which often
  carries the registrant contacts the registry lacks, is now retried twice,
  and a `-v` note counts the domains per registrar it did not answer for.

### Added
- `registrar_brand` (weak, 5): the same brand-protection registrar as the
  seed when the registrant region is not published. Corporate registrars
  serve only their clients; with no region there is nothing to contradict
  it. It is the independent link that keeps the seed's own redirecting
  domains at its registrar on the main list.
- `redirect-target` second-pass source: the domain an owned domain redirects
  to becomes a candidate when not already known (in one run, an owned
  domain redirected to the organization's new platform brand, which no
  source had found).

## 1.4.1 — 2026-11-27

Fixes from test runs on five organizations of different shapes (a payroll
company, an e-signature company, a payments processor, a device-management
software company and a university).

### Fixed
- **Certificate hop pulled in a vendor's customers.** Two needs-review
  domains on one vendor certificate (a university's two athletics sites on
  an athletics vendor's shared certificate) vouched for each other, and
  the certificate's ~50 other college athletics domains were verified as
  candidates. Only the seed and owned domains now vouch for a certificate.
- **Certificates in an "acquired" company's name counted like the seed's.**
  The name learned for the `acq-ct` search can be a joint-venture partner:
  a payments processor's joint-venture domain carries its partner bank's
  name, and the bank's own domains scored +45 strong. Such certificates are now
  their own evidence: `ct_org_acquired` (medium, 25) and
  `ct_org_acquired_historic` (weak, 5), not evidence of control.
- **Held ccTLD domains redirecting to the seed stayed in needs review.**
  Registries such as .ae, .be, .ch and .co.nz publish no registration data,
  so the tool could not see the registrar. A domain parked on the holding
  infrastructure of the seed's own brand-protection registrar (MarkMonitor's
  nameservers or holding address) now counts as at that registrar: in one
  test run, 25 ccTLD domains redirecting to the seed became owned. Without a
  redirect such a domain still needs review.

## 1.4.0 — 2026-11-27

### Changed
- **Evidence is grouped into channels, so one fact is no longer counted
  several times.** Items from one underlying fact (one mail setup: tenant,
  MX, SPF, DMARC; one WHOIS record: organization, email, phone, street; one
  certificate: live link, organization, CT) share a channel. Within a
  channel the strongest item counts in full, the second at 50% and the rest
  at 25%. Channels (delegation, zone, mail, hosting, token, certificate,
  website, registration, name) add up in full. Example: a company served by
  the seed's small dedicated mail host, with the host's SPF include and the
  brand in its name, scored 70 (owned); it now scores 60 (needs review).
- **Agreement earns a bonus.** When two or more independent channels carry
  medium or strong evidence (and one item is strong), a `corroboration`
  item adds 5 points per agreeing channel beyond the first, up to 15.
- The points shown per evidence item are the counted points and still add
  up to the score; discounted items say so.
- "Nameservers / MX / www CNAME under the seed's domain" are now separate
  evidence items (`namespace`, `namespace_mx`, `namespace_www`) in their own
  channels.
- "Two independent infrastructure matches" (which excuse a different
  registrant name, and select acquisition names for the `acq-ct` search)
  now means matches in two different channels.
- Registration-only results in needs review carry the `registration_only`
  note at any score, not only at 70 and above.

### Check against an audited run
Replaying the evidence of an audited run for a large company: the 363 domains with control
evidence stay owned (only two score under 85), the 16 registration-only
domains stay in needs review (now 65–69), and nothing else moves.

## 1.3.0 — 2026-11-27

### Changed
- **"High confidence" now requires evidence that the organization operates
  the domain.** An audit of every result scoring 70 or more for a large company found no
  false positives among domains with control evidence (DNS on its own
  nameservers, mail tenant, netblock, certificate link, redirect, registrant
  match), but about 16–20 owned results rested on registration similarity
  alone: parked at MarkMonitor in the seed's registrant region, with the brand in the
  name or old certificates. Those are probably the company's but unproven, and a
  higher threshold would also have dropped certain ccTLD domains. Such
  results now stop at *needs review* (score capped at 69) with a
  `registration_only` evidence note. Control kinds are listed in
  `verify.py → CONTROL_KINDS`.

### Added
- **WHOIS/RDAP contact data points.** Contact emails, phone numbers and
  street addresses are read from RDAP vCards (registrant, administrative,
  technical, billing) and `.edu` WHOIS.
  - A contact email at the seed's (or a verified) domain: strong (50) and
    counts as control evidence; registrars verify registrant email, and an
    outsider cannot receive mail at the seed's domain.
  - The same email (off the seed's domain), phone or street address as the
    seed's registrant/admin contacts: medium (25 each), supporting only.
  - Registrar, abuse-desk, reseller and privacy-proxy contacts and
    redaction placeholders are ignored; technical contacts are not compared
    with the seed's. Evidence text names no email address or phone number.
  - Most gTLD contacts are redacted, so these fire mainly for ccTLDs, `.edu`
    and registrars that publish contacts.

## 1.2.4 — 2026-11-27

### Fixed
- **crt.sh database searches work again.** crt.sh's connection pooler runs
  in statement-pooling mode: it refuses transactions ("transaction blocks
  not allowed in statement pooling mode", every search failed in 1.2.3),
  and each statement can reach a different server connection. The tool now
  sends only the search itself: no transaction and no `SET`. (The `SET
  statement_timeout` of 1.2.1 could have landed on a server connection
  serving someone else.) The time limit (`DOMAINFINDER_CRTSH_DB_TIMEOUT`,
  300 s) is enforced by the tool, which cancels a query that runs too long
  and keeps the connection.

## 1.2.3 — 2026-11-27

### Fixed
- **Nameserver evidence no longer changes from run to run.** A resolver may
  answer an NS query with a registry's delegation, which for some ccTLDs
  lists only part of the set: several ccTLD domains matched the seed's ten
  nameservers on one run and five or six on the next, and dropped to needs review. When a domain's set (or the seed's)
  shares some but not all nameservers with the seed, the tool now asks one
  of the domain's own nameservers directly and uses its authoritative
  answer. The comparison itself is unchanged (a partial set still only
  "overlaps").
  - Only authoritative answers are accepted; any failure keeps the
    resolver's answer. After five failures in a row (port 53 blocked or
    intercepted), the check stops for the run.
  - A `-v` note: "dns: N nameserver set(s) only partly matching the seed's
    re-read from the domains' own nameservers; M changed".

## 1.2.2 — 2026-11-27

### Fixed
- **crt.sh's connection pooler.** The acquisitions search failed with
  "client_idle_timeout": crt.sh closes connections left idle while
  candidates are verified. A connection unused for 30 seconds is now
  replaced before the next query, and a query whose connection was closed
  under it is retried once on a new one without counting as a failure.
- **The time limit reaches the right connection.** Through a pooler, a
  `SET` and the query after it can land on different server connections;
  the limit is now `SET LOCAL` inside the query's own transaction.
- **Database searches get their own time limit**, 300 seconds by default
  (`DOMAINFINDER_CRTSH_DB_TIMEOUT`). A large company's full certificate history did
  not finish in the web API's 120 seconds.

## 1.2.1 — 2026-11-27

### Fixed
- **A passing database failure no longer turns the database off for the
  run.** After a slow query, reconnecting failed (the note showed an IPv6
  address and "Network is unreachable") and the database was treated like a
  blocked port. Now only a first connection that fails means "blocked";
  later failures count toward three in a row.
- **IPv4 first.** crt.sh's addresses are tried IPv4 first, then IPv6, so a
  network without working IPv6 still connects. Each address's error is kept.
- **Slow queries are stopped by crt.sh itself** (`SET statement_timeout`
  matching the tool's own timeout), so the connection stays usable and no
  abandoned query keeps running on crt.sh; a healthy connection is kept, a
  broken one replaced.
- **The note says what failed:** each failed search and its reason, not only
  the last error, cut off mid-sentence. "crt.sh's web" now reads "crt.sh's
  web API".

## 1.2.0 — 2026-11-27

### Added
- **crt.sh's public database first, its web API second.** Every crt.sh
  search (`crtsh-org`, `crtsh-san`, `acq-ct`, the seed's organization name
  and the certificates it is read from) first goes to crt.sh's read-only
  PostgreSQL database (`guest@crt.sh:5432/certwatch`), using the same SQL
  crt.sh's own search runs. Any failure sends that search to the web API as
  before.
  - Up to 50,000 rows per search instead of the web API's 10,000
    (`DOMAINFINDER_CRTSH_DB_LIMIT`), so large organizations are no longer
    truncated as often; the truncation note names the limit that applied.
  - A refused or blocked connection (port 5432 is often blocked) turns the
    database off for the rest of the run after one attempt; one failed query
    falls back for that query, two turn the database off.
  - One connection per run, one query at a time; results are cached like
    the web API's.
  - A `-v` note says how many searches the database answered, or why the
    web API was used.
  - `--no-crtsh-db` or `DOMAINFINDER_CRTSH_DB=0` for the web API only.
- New dependency: `psycopg[binary]` (without it, the web API is used).

## 1.1.3 — 2026-11-27

### Fixed
- Evidence wording: a domain named after the organization now reads "named
  after the organization" instead of "brand 'zyntaradataprocessing' in
  name". Scores are unchanged.

## 1.1.2 — 2026-11-27

### Fixed
- **A held domain named exactly after the organization counts like the
  brand.** A domain spelling out the organization's full name (held at the seed's
  brand-protection registrar, same registrant region) stayed in "needs
  review" because its name doesn't contain the short brand label. The organization's name run
  together now counts, as an exact match only, never a partial one.

## 1.1.1 — 2026-11-27

### Fixed
- **Vendor-hosted certificates no longer link unrelated domains.** When an
  owned domain is hosted by a vendor (a claims portal on its vendor's
  certificate), the vendor's other customers sharing that
  certificate's public key reached "needs review". A public key now links
  domains only when its certificate is not a shared one (mostly other
  organizations' names) and the key is not served for many domains that are
  mostly not ours (a host reusing one key across customers). The same guard
  applies to a key shared with the seed.
- **The certificate hop skips vendor certificates.** A certificate naming
  more than three other domains, none of them known to be ours, no longer
  feeds `cert-san` candidates (it added two dozen of a vendor's customer domains in one run).
- **EDGAR finds Exhibit 21 under any file name.** Names such as
  `exhibit21.htm` were missed ("latest 10-K has no Exhibit 21 file"); when
  no file name matches, the filing index is read for the document declared
  as type EX-21. An unreachable index is now reported as such.
- **Wikidata 403 explained.** The note now carries Wikimedia's reason, and
  the optional `DOMAINFINDER_CONTACT` setting adds contact details to the
  User-Agent for Wikidata queries only (Wikimedia's robot policy asks for
  them). Refusals are never cached.

## 1.1.0 — 2026-11-27

### Added
- **Certificate links from CT logs.** A current certificate in crt.sh that
  covers both a candidate and the seed is strong evidence: one party proved
  control of both to the CA. It works where the live check can't (holding
  pages without HTTPS, bot blocking, TLS interception), uses the same
  shared-certificate guard, and is not added when the live certificate
  already links the domain.
- **DMARC reporting addresses.** Strong when a domain's reports go to the
  seed (or a verified domain) *and* that domain's own DNS specifically
  authorizes them (RFC 7489 external-destination record, wildcards
  detected). Weak when merely addressed there, since anyone can write the
  address. Medium for the same customer-specific address at a DMARC vendor;
  generic vendor mailboxes don't count.
- **Sister domains from certificates.** Names on the publicly trusted TLS
  certificates of owned and needs-review domains join the second-pass
  candidates (`cert-san`).
- **Acquired companies' names, learned from evidence.** When an owned domain
  proven by two or more infrastructure matches carries another company's
  name on its certificate or registration, crt.sh is searched for that name
  too (`acq-ct`, up to five names, exact matches). Certificates in that name
  count like the seed's own CT evidence; everything found is still fully
  verified. `DOMAINFINDER_ACQUISITIONS=0` turns it off.
- **Wikidata subsidiaries.** The organization whose official website is
  exactly the seed is looked up on Wikidata; its subsidiaries' official
  websites become candidates (`wikidata`). `DOMAINFINDER_WIKIDATA=0` turns
  it off.

### Changed
- The second pass (CSP, certificate names, acquisition names) reports what
  it found in one `second pass:` note.

## 1.0.0 — 2026-11-27

First stable release.

### Fixed
- A redirect was counted more than once. The homepage collector follows
  redirects, so a domain redirecting to the seed picked up the seed's own
  analytics/tag ID and CSP header as if they were its own. The redirect (60)
  plus the inherited tag (25) and CSP (35) put a typosquat that redirects to
  the real site on the main list. Analytics IDs, CSP evidence and CSP
  discovery now only use a page that belongs to the candidate's own domain.
  A redirect alone reaches *needs review*; with one independent link
  (registrar and region, nameservers, mail tenant, certificate, registrant)
  it is owned. Some genuine domains whose only evidence is a redirect and
  the brand name (e.g. country domains without public registration data)
  move from owned to needs review.

## 0.9.10 — 2026-11-27

### Fixed
- The root-check banner was printed twice at the bottom of the table when
  writing a file (`-o`): once in the table and once on stderr. It now goes
  to stderr only when it isn't already on screen (JSON output, or the table
  redirected to a file or pipe).
- Shared DNS infrastructure is now detected from reverse-NS data instead of
  only from lists. A nameserver whose host serves 200+ domains is treated
  as shared:
  - its domains are not pulled in as candidates (one cloud provider's run
    had merged 500 unrelated Akamai DNS customers);
  - "nameservers under it" is no longer evidence;
  - it can only match as a whole set.
  The reverse lookup now queries one host per nameserver domain. This also
  covers a seed that sells DNS hosting itself.
- SEC EDGAR: subsidiary names are read only from each Exhibit 21 table's
  name column (the leftmost regularly filled column). Jurisdiction cells
  are no longer read as names, which turned jurisdictions such as
  Bermuda or Delaware into domain guesses.

## 0.9.9 — 2026-11-27

### Added
- `start-venv.sh`: `source start-venv.sh` activates the project's virtual
  environment, creating `.venv` and installing domainfinder (with test
  extras) on first use. Run directly instead of sourced, it says to source
  it, since activation in a child shell would not last.

## 0.9.8 — 2026-11-27

### Changed
- The start-of-run line is now a framed, coloured banner: the name and
  version, plus a line each on what the tool does and how. It is printed on
  stderr as before. When stderr isn't a terminal (logs, pipes, CI) it stays
  the plain `domainfinder <version>` line.

## 0.9.7 — 2026-11-27

### Added
- Root-domain check: before anything else, the tool checks that the supplied
  domain really is the organization's root.
  - **Looks wrong:** not registered; parked or for sale; a registrar holding
    page; the website redirects to another domain; or the homepage declares
    its canonical address on another domain.
  - **Advisory:** nameservers and mail run from another domain, or from a
    same-brand domain (a parent organization?); or no website and no mail.
  - **Suggested real root:** the redirect target, then the canonical
    address, then the parent domain, listed with what corroborates it (or a
    note that nothing does). It is also verified as a candidate.
  - The run is never interrupted. Flagged in a red banner at the top and
    bottom of the table, a top-level `root_check` object in JSON, a
    `root_warning` column plus a first `seed` row in CSV, a stderr banner when
    writing JSON or files, and exit code 3.
- The homepage's canonical address (`<link rel="canonical">` / `og:url`) is
  recorded for every domain.

### Changed
- CSV has a new last column, `root_warning`.
- Exit code 3 when the supplied root looks wrong (previously always 0 on
  success).

## 0.9.6 — 2026-11-27

### Added
- Live TLS certificate links as strong evidence (one item per domain, so a
  single certificate is never counted twice). The certificate served for a
  candidate also covers the seed or a verified domain; or the seed's
  certificate covers the candidate; or the candidate serves the identical
  certificate; or its certificate uses the same public key as the seed's or a
  verified domain's.
- Guards against false links:
  - Only certificates carrying Certificate Transparency timestamps count.
    Publicly trusted certificates do; certificates minted by TLS-intercepting
    proxies normally don't. When the seed's certificate has none, comparisons
    are skipped and the notes say so.
  - A certificate only counts if it covers the name it was served for. A
    server's default certificate, shown because someone else's DNS points at
    that server, proves nothing.
  - Shared hosting/CDN certificates (more than three other registrable
    domains, fewer than half of them the seed's or verified) are ignored.
- Certificate details recorded per domain: certificate and public-key
  fingerprints, and whether CT timestamps are present.

## 0.9.5 — 2026-11-27

### Added
- A candidate's own Content-Security-Policy is now evidence. A CSP that
  trusts two or more domains that are the seed or already verified is
  strong; trusting only the seed is medium on a brand-named domain and weak
  otherwise (customers sometimes whitelist a vendor's domains). Example: a
  company's cloud-service domain trusts its main and former domains.
- CSP discovery, one hop out: domains named in the CSP of owned and
  needs-review domains become candidates, are verified like any other, and
  scoring runs again. It counts toward `--max-candidates`; `--no-csp` (or
  `DOMAINFINDER_CSP=0`) turns it off. Example: a software company's seed
  without `--org` now finds its former domain (owned) and a brand ccTLD
  (needs review).

## 0.9.4 — 2026-11-27

### Added
- WhoisXML API reverse WHOIS (`whoisxml` source), active when
  `WHOISXML_API_KEY` is set (a free account includes 500 credits). It finds
  domains whose registrant organization is exactly one of the seed's
  organization names (plus punctuation variants), in current and historic
  WHOIS. A current match is strong evidence (like an RDAP registrant match);
  a historic-only match is weak. Credit-thrifty: a free preview first, a
  1-credit purchase only when the preview finds domains, a week-long cache,
  and one 10,000-domain page per search by default.
  `--whoisxml-search current|historic|both` and
  `DOMAINFINDER_WHOISXML_MAX_PAGES` control the searches.
- HTTP layer: cached JSON POST requests (the cache key excludes secrets).

## 0.9.3 — 2026-11-27

### Changed
- All documentation now lives in `docs/`: `README.md` and this changelog
  moved there, next to a sample run (since removed). `LICENSE` stays at the
  repository root, where GitHub and Python packaging look for it.

### Fixed
- Strong evidence of ownership plus another organization's name now always
  goes to *needs review* instead of being rejected when the conflict pulls
  the score below the review threshold. Example: an acquired company's domain
  has a current certificate in the parent's name, while its live
  certificate still names the acquired company.
- A redirect to the registrar's own website (MarkMonitor parking a client
  domain by redirecting to `markmonitor.com`) is no longer penalized as an
  "unrelated" redirect. It is recognized from the registrar's name, not a
  list; at a brand-protection registrar it marks the domain held/inactive.
- Redaction placeholders in the registrant region or country ("REDACTED FOR
  PRIVACY") are treated as unknown instead of being shown and compared as a
  region.

## 0.9.2 — 2026-11-26

### Added
- `gtld` source: the brand label is now also checked across common generic
  TLDs (`.net`, `.org`, `.info`, `.biz`, `.name`, `.pro`, `.mobi`, `.io`,
  `.ai`, `.me`, `.tv`, `.cc`, `.app`, `.dev`, `.cloud`, `.tech`, `.online`,
  and more; `data/gtlds.txt`), with the same NS/SOA existence check and full
  verification as the ccTLD sweep. `.com`, `.net` and `.org` moved here from
  the ccTLD list.
- `--all-tlds` (or `DOMAINFINDER_ALL_TLDS=1`) sweeps every TLD in IANA's list
  instead, fetched live and cached for a week, so the exhaustive check needs
  no list maintenance. Falls back to the common set if the list is
  unavailable.

## 0.9.1 — 2026-11-26

### Added
- `--import FILE` imports candidate domains found by other processes. Entries
  are separated by commas and/or newlines (CSV quoting understood); `#` starts
  a comment; `-` reads standard input; the option can be repeated. Each entry
  is reduced to its registrable domain (URLs and host names allowed),
  duplicates are merged, and entries that are not domain names are skipped and
  reported. Imported domains are verified exactly like discovered ones, are
  listed with the source `import`, and are never dropped by
  `--max-candidates`.
- `--candidate` accepts comma-separated lists.
- This changelog.

## 0.9 — 2026-11-26

First numbered version. Everything below shipped together as 0.9.

### Added
- Every run prints `domainfinder <version>` first (on stderr, so `--json`
  output stays clean); `--version` prints the same. The version lives in one
  place (`src/domainfinder/__init__.py`).
- WHOIS (port 43) fallback for TLDs without RDAP, used for `.edu` (EDUCAUSE),
  whose records name the institution as registrant. `--no-whois` turns it off.
- A domain linked from the seed's homepage that also carries the brand goes to
  *needs review* instead of being rejected.
- Internationalized domain names are written in readable form by default
  (`example.信息` rather than `example.xn--vuq861b`); `--idn punycode` switches back.
  CSV and JSON always carry both forms in `domain_unicode` / `domain_ascii`.
  CSV is written with a UTF-8 byte-order mark so Excel shows it correctly.

### Fixed
- A registrant named after the registrar, a brand-protection registrar or a
  privacy service (CSC writes "CSC Corporate Domains, Inc." into the registrant
  fields it manages) is treated as a proxy: never the owner's name, never an
  ownership match or conflict, and its region is ignored. Previously one
  test run credited CSC's own domains to the seed.
- Managed web hosts (Pantheon, Acquia, Kinsta, …) no longer count as
  organization-owned netblocks.
- crt.sh: when one URL form of a query fails (it intermittently answers large
  queries with 404), other forms are tried; failed answers are never cached.
- Silenced a cryptography deprecation warning for certificates with
  non-positive serial numbers.
- The User-Agent no longer links to an unrelated GitHub account.

### Initial release
- Fingerprinting of the seed and every candidate: RDAP (registry, then the
  registrar's server), NS set, MX mail tenant, IP netblock owner, TXT tokens,
  SPF, SOA, homepage redirect chain and tag IDs, TLS certificate O=.
- Free candidate sources: crt.sh by organization and by SANs, ccTLD sweep,
  seed links and CSP, SEC EDGAR Exhibit 21, HackerTarget and ViewDNS reverse
  NS. Paid stubs: SecurityTrails, WhoisXML API, DomainTools.
- Evidence-based scoring with owned / needs review / rejected classes; table,
  CSV and JSON output; on-disk cache; polite per-host rate limits.
