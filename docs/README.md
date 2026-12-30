# domainfinder

Give it one root domain (`example.com`). It returns a list of other domains run by the same company, each with a score and the evidence behind it.

```
domainfinder example.com
```

No public source lists everything a company owns, so the tool does not try to be complete. It aims for **precision**: a domain reaches the main list only when independent evidence ties it to the seed. A domain that only *looks* related goes to a separate **needs review** list (for example, a name match plus a parking page). It never reaches the main list.

Every release is described in [CHANGELOG.md](CHANGELOG.md); `domainfinder --version` prints the installed version. Every run starts with a small framed banner naming the tool and its version, printed on stderr so `--json` output stays clean. When stderr isn't a terminal (logs, pipes, CI), the banner is one plain line, the same as `--version` prints.

Free sources work out of the box, except SEC EDGAR, which asks every client to name a contact (`DOMAINFINDER_SEC_USER_AGENT`, see [Settings](#settings)). WhoisXML API's reverse WHOIS turns on with an API key (a free account includes 500 credits). SecurityTrails and DomainTools turn on with their API keys; without a key they send no request and change nothing.

## Validation

The scoring is checked against real organizations from all 20 NAICS sectors: so far 398, of very different shape (conglomerates built from acquisitions, spin-offs, franchisors, professional networks, universities, US federal agencies). For each one, the domains it really owns are researched first (company sites, annual reports, press, DNS, certificates and registrations) and compared with the result.

* **Precision:** the owned lists are read for false positives, the weakest evidence first, and what they show leads to general rules. The kinds that remain are under [Known limitations](#known-limitations).
* **Recall:** most misses are domains nothing public ties to the organization yet, such as a recent acquisition on its own systems.
* **Unseen set.** Since 1.9.30 each release is also run on 40 companies never used for tuning, with domains labelled by independent research before the runs: the new release may not call more labelled not-owned domains owned, nor miss more clearly owned ones, than the one before.
* **No tuning to one organization.** A rule is released only after a full re-run over every organization tested before. Each owned domain that drops is traced; when the cause is unclear, the previous release is run on the same organizations the same day for comparison.

## Install

Python 3.11+.

```bash
pip install -e .            # or: pip install -e '.[dev]' for the tests
cp .env.example .env        # optional: keys and settings
```

Or let `start-venv.sh` do it. It activates the project's virtual environment (`.venv`), creating it and installing domainfinder with the test extras the first time. Source it rather than running it, so the environment stays active in your shell. Run it as `./start-venv.sh` and it just tells you that.

```bash
source start-venv.sh        # from anywhere: source ~/domainfinder/start-venv.sh
deactivate                  # to leave the venv
```

## Usage

```
domainfinder example.com                         # table on stdout
domainfinder example.com -o results.csv          # also write CSV (add -v to include rejected rows)
domainfinder example.com -o results.json         # also write JSON (everything, with fingerprints)
domainfinder example.com --json                  # JSON on stdout
domainfinder example.com --min-score 80          # stricter main list
domainfinder example.com -v                      # also show rejected domains, sources and notes
domainfinder example.com --org "Example Corporation, Inc."   # set the legal name yourself
domainfinder example.com --candidate example-labs.com  # verify extra domains you already suspect
domainfinder example.com --import found.csv      # also verify domains found by other processes
domainfinder example.com --attested owned.txt     # domains the organization states it owns
domainfinder --list-sources                  # which sources are on, and why others are off
```

`domainfinder --help` describes every option; [Settings](#settings) lists them next to the environment variables.

### Root-domain check

Input lists are not always right, so before anything else the tool checks that the supplied domain really is the organization's root domain. The run always continues with the domain as supplied. If the check fails, the output says so loudly and names the suggested real root.

The supplied root **looks wrong** when:
* it isn't registered;
* it's parked or for sale;
* it's a registrar holding page (registered but unused);
* its website **redirects to another domain**;
* its homepage declares its canonical address (`<link rel="canonical">` or `og:url`) on another domain.

**Check the root** (an advisory, shown in yellow) appears when:
* its nameservers and mail servers are both run from another domain, or from another domain carrying the same brand (a parent organization?);
* it has no website and no mail at all.

The suggested real root is the redirect target first, then the canonical address, then that parent domain. Next to it, the tool lists what else corroborates it: the same brand in both names, the supplied domain's DNS, mail or `www` alias pointing at it, its TLS certificate or CSP covering it. When nothing corroborates the suggestion, it says so. A login portal that redirects to a third-party sign-in service shouldn't be presented as owned by that service.

The suggested root is also added as a candidate, so its verification shows up in the results. Where the flag appears:

* **Table:** a red banner at the top *and* the bottom.
* **JSON:** a top-level `root_check` object (`status`: `ok` / `wrong` / `advisory`, plus `suggested`, `reasons`, `advisories`, `corroboration` and `headline`).
* **CSV:** a `root_warning` column filled on every row, and a first row for the supplied root itself (classification `seed`), so the warning survives even when no other domain qualifies.
* **stderr:** a banner when writing JSON or a file.
* **Exit code:** `3` when the root looks wrong (the run still completes), instead of `0`.

A supplied host name (`www.example.com`) is reduced to its registrable domain and noted.

### Importing candidate domains

`--import FILE` adds domains that other processes found — an asset inventory, a
spreadsheet, another tool's output — as candidates. They are checked exactly like
the domains domainfinder discovers itself, so an imported domain reaches the main
list only on evidence.

* Entries are separated by commas and/or newlines, so a one-line list, one domain
  per line, or a simple CSV export all work. CSV quoting is understood and `#`
  starts a comment.
* URLs and host names are reduced to their registrable domain
  (`https://mail.example.co.uk/x` → `example.co.uk`); duplicates are merged;
  entries that are not domain names (a header line, an IP address) are skipped
  and reported.
* `--import` can be repeated, and `--import -` reads standard input. `--candidate`
  also takes comma-separated lists for a few domains on the command line.
* Imported domains carry the source `import` in the output and are never dropped
  by `--max-candidates`.

```
cat found.csv
# from the asset inventory
example-world.de, exampleproduct.com
https://www.acquired-example.com/about
domainfinder example.com --import found.csv
```

### Corporate family (GLEIF)

The seed's organization is looked up in [GLEIF](https://www.gleif.org/), the global register of legal entities (free, no key; `--no-gleif` or `DOMAINFINDER_GLEIF=0` turns it off). GLEIF lists no domains, so it never finds any; it supplies names:

* **The seed's legal entity**, accepted only on one exact legal-name match with the organization name the tool derived (certificate, registrant), legal-form suffixes aside ("Inc.", "LLC", but not "Group"); several entities with that name are separated by the seed's registrant country, and if that leaves more than one, GLEIF is not used.
* **Its consolidated subsidiaries** ("ultimate children"), whose legal and other names count as the organization's names (former legal names don't: a name given up may belong to someone else now): a domain registered to, or certified for, one of them is a match instead of a conflict. GLEIF's coverage of subsidiaries is partial (a large group may list ten), and it lags on acquisitions, so a name GLEIF does not list is never held against a domain; it just gets no help. Names confirmed by GLEIF also get full weight in the acquisition certificate search. The subsidiaries listed in the seed's SEC Exhibit 21 (when the `edgar` source runs) count the same way.
* **A domain named after the parent belongs to the parent.** When the entity found is a subsidiary and its parent's name fits the seed's domain better than its own (certificates of freshexample.com name the operating subsidiary "Example Fresh Produce N.A., Inc."; the parent is "Fresh Example Produce Inc."), the parent is taken as the seed's organization and its family is used, with a note saying so. The same holds when the parent bears the subsidiary's own name, only the legal form differing ("Example Company", a subsidiary of "Example"): the domain is as much the parent's, and the parent is the group. A subsidiary whose own name fits the domain at least as well under another name ("ZDP Ltd" for zdp.co.uk) stays the seed's organization, with the warning below.
* **The family only goes down.** If GLEIF says the seed's organization is itself a subsidiary, the report says so loudly: a banner at the top and bottom of the table (also on stderr when the output goes to a file or JSON), `PARENT ORGANIZATION: …` in every CSV row's `root_warning` column with a first row for the seed, and `parent_warning` plus the `gleif` record in JSON. The parent and its other subsidiaries are not treated as the seed's organization; to map the whole group, run the tool on the parent's root domain.

### Attested domains

`--attested FILE` (same format as `--import`; `-` reads standard input; repeatable) and `--attested-domain` (comma-separated lists allowed) take domains **the organization itself states it owns**. They are canonical:

* **Always owned**, with source `attested` and the evidence item "attested by the organization", whatever the technical evidence says, and never dropped by `--max-candidates`.
* **Contradictions become warnings, not reclassification.** Organization-supplied lists contain typos, lapsed registrations and domains sold long ago. An attested domain that is not registered, is parked or offered for sale, or whose registration or certificate names another organization stays owned, with a `warning: …` in the CSV evidence (an unregistered attested domain is worth knowing about: anyone could register it).
* **Reference points.** Links to attested domains count from the first round like links to the seed (a redirect to one, nameservers under one, a certificate covering one). Candidates are also compared with each attested domain's dedicated nameserver set, mail tenant, verification tokens, network and analytics ID, with the same shared-infrastructure guards; the evidence names the attested domain ("same mail tenant … as attested example-acquired.com"). Registrant organization names on attested domains count as the organization's names (taken from registrations only, never from certificates, which may be a vendor's).
* **No discovery from them.** Attested domains are not searched outward (no CSP, certificate or redirect hops, no acquisition-name searches), and domains found through them still need their own evidence: an organization may attest hundreds or thousands of domains. Above 200 attested domains they are fingerprinted without website and TLS checks and without registrar lookups.

```
domainfinder example.com --attested owned.txt --attested-domain example-acquired.com
```

### Internationalized domain names

Some domains use non-Latin scripts: `example.信息` is a domain under `.信息`, Chinese for "information". DNS itself only carries ASCII, so on the wire the name is written as Punycode: `example.xn--vuq861b`. Both strings are the same domain.

* By default the output shows the readable form in the `domain` field, the table, statuses and evidence text. `--idn punycode` (or `DOMAINFINDER_IDN=punycode`) writes the ASCII form instead, for tools that only accept ASCII host names.
* CSV and JSON always carry both forms in fixed columns, `domain_unicode` and `domain_ascii`, whatever `--idn` says. A downstream parser can rely on those instead of the `domain` field.
* CSV files are written as UTF-8 with a byte-order mark, so Excel displays `信息` correctly. The raw `fingerprint` objects in JSON keep the ASCII form, since they record DNS data as DNS returned it.
* Unicode input works too: `domainfinder example.信息` or `--candidate example.信息`.

Other options: `--all-tlds` (sweep every TLD, not just the common ones), `--brand` (extra brand labels for the ccTLD sweep), `--sources` / `--skip` (pick sources), `--max-candidates` (default 10000), `--concurrency`, `--dns auto|system|doh`, `--no-tls`, `--no-whois`, `--no-crtsh-db`, `--no-csp`, `--no-cache`, `--cache-ttl HOURS`, `--high-threshold`, `--review-threshold`, `--no-hackertarget`, `--debug`.

Output has three sections:

| Section | Rule |
|---|---|
| **High-confidence** | score ≥ 70 (`DOMAINFINDER_HIGH_THRESHOLD`) and at least one *strong* piece of evidence |
| **Needs review** | score ≥ 40, or a conflict a person should resolve (parked but registered like the seed; another company's name on infrastructure the seed uses) |
| **Rejected** (`-v`) | everything else, with the reason |

Each row also has a status: `active`, `redirects to …`, `held/inactive` (a registrar holding page: registered but unused), `parked`, `unregistered`, `registered, not in DNS` (DNS says the name doesn't exist but the registry still has it: on hold or its delegation removed; it is judged on its registration alone), `mail only`, and so on.

## How it works

```
seed ─► [1] fingerprint ─► [2] candidate sources ─► [3] fingerprint + score each candidate ─► [4] output
```

### 1. Fingerprint

The same collector runs on the seed and on every candidate. It uses only passive lookups:

* **RDAP**: registrar, registrant org/region/country, creation date. The registry is found through the IANA bootstrap files (rdap.org is the fallback). The tool then follows the registry's `related` link to the registrar's RDAP server, because that server often carries registrant fields the registry leaves out. vCards are parsed defensively. For TLDs with no RDAP service at all, the registry's WHOIS server is asked instead (port 43). Today that is `.edu` (EDUCAUSE), whose records name the institution as registrant.
* **DNS**: the full NS set, MX hosts, A/AAAA records, TXT and SOA. From these it derives:
  * the mail **tenant ID** (Proofpoint `mxa-0099aa01…` → `proofpoint:0099aa01`; Cisco IronPort and Barracuda too)
  * SPF includes
  * verification tokens (`google-site-verification=`, `MS=`, `atlassian-domain-verification=`, …)
  * the SOA contact address
* **IP → netblock** via RDAP (ARIN, RIPE, APNIC, LACNIC, AFRINIC): netblock name, handle, range and owner.
* **Homepage**: one fetch, following redirects hop by hop to record the chain. It reads analytics and tag IDs (GA4, UA, GTM, Adobe Launch, Facebook pixel, Hotjar, OneTrust), outbound links and the CSP header.
* **TLS certificate**: Subject `O=` and the SANs.
* **Organization name**: taken from `--org`, the live certificate's `O=`, the `O=` of the seed's recent OV/EV certificates in CT logs (downloaded from crt.sh; a certificate for the seed's own site, the seed itself or `www.`, always counts; one for another subdomain only when its organization fits the seed's name, because other subdomains are often run by service providers under their own name; a hyphenated label is compared without its hyphens), a registrant org that isn't a privacy proxy, or a netblock owner whose name fits the brand (for example, the initials of "Example Data Processing" spell `edp`). When none of these names one (DV certificates and a privacy-proxied registration are common), the holder in the seed homepage's copyright notice is used ("© 2026, Example Data Processing, Inc. All rights reserved."): only from the seed's own page (not a redirect target's), only from visible text (scripts, styles and comments are skipped, so a font license in CSS doesn't count), never from an agency credit ("Website by …"), and only when the name fits the seed's label or carries a legal form (Inc., LLC, GmbH, plc, …). A note in the report says so. When even that names none (a bot check in front of the homepage), and `DOMAINFINDER_SEC_USER_AGENT` is set, the SEC registrant whose name run together is the seed's label (`exampledataprocessing.com` → EXAMPLE DATA PROCESSING INC), or whose ticker is the label and whose name starts with it, is used; exactly one registrant must match.

DNS uses the system resolver. If the system resolver does not answer, it switches to DNS-over-HTTPS (dns.google, then Cloudflare). When it says a candidate does not exist but the registry delegates it, that domain is looked up over DNS-over-HTTPS too.

**Nameserver sets are double-checked when they only partly match the seed's.** A resolver sometimes answers an NS query with the registry's delegation, which for some ccTLDs lists only part of the set, so the same domain could match 10/10 on one run and 6/10 on the next. When a domain (or the seed itself) shares some but not all nameservers with the seed, or shares any with the seed's registry delegation (asked of the registry's own nameservers, since a zone may publish a different set from its delegation and a resolver returns either), the tool asks one of the domain's own nameservers directly and uses its authoritative answer. This never loosens the comparison; it only makes sure the full set is compared. If direct DNS queries (port 53) are blocked or intercepted on your network, the check gives up after five failures and the resolver's answer is used as before. A `-v` note says how many sets were re-read and how many changed.

**The registry's delegation counts as much as the zone's own NS set.** A zone can be served by the seed's own nameservers (the registry delegates to `ns3.example.com`) while listing a CDN's nameservers inside the zone, and a resolver returns either set depending on what it has cached, so the same domain could show "nameservers under the seed's domain" on one run and not the next. After the first scoring pass, every candidate that isn't owned yet, has some positive evidence (its name at least) and doesn't already show the seed's nameservers gets one query to its registry's nameservers (in parallel, up to 20 at a time). A candidate the resolver gave no NS answer at all (a lame zone: delegated to the organization's nameservers, which don't serve it, so the resolver answers from its cached referral one time and gets nothing the next) is asked too, as long as it is registered and in DNS. When the delegation differs from the set already held, it is kept and "nameservers under the seed's domain" counts if either set shows it. The NS-set comparison still uses the domain's own set. Only silence (no registry server answering at all) counts towards the five-failure limit for direct DNS; a refusal or a missing referral does not.

### crt.sh: database first, web API second

Every crt.sh search (`crtsh-org`, `crtsh-san`, `acq-ct`, and the seed's organization name) goes first to crt.sh's public, read-only PostgreSQL database (`guest@crt.sh:5432`, database `certwatch`), using the same SQL crt.sh's own search runs. If that fails for any reason, the same search goes to crt.sh's web API.

* **Why:** the web API stops every search at 10,000 rows and its front end is often overloaded (404/502/504). The database fetches only the columns needed and allows up to 50,000 rows per search; past that limit crt.sh returns an arbitrary part, so the latest earlier certificate per organization and name is added from the cache; a name with "and" is searched with "&", which finds both spellings (`DOMAINFINDER_CRTSH_DB_LIMIT`). Each database search may take up to 300 seconds (`DOMAINFINDER_CRTSH_DB_TIMEOUT`); a large organization's full certificate history needs minutes.
* **Falling back:** if the first connection is refused or blocked (many networks block outbound port 5432), the database is off for the rest of the run (about 10 seconds lost at most). After that, a failed query or reconnect falls back for that search only; three failures in a row turn the database off. crt.sh's pooler works statement by statement (no transactions, no session settings), so the time limit is enforced by the tool: a query that runs too long is cancelled and the connection kept. IPv4 addresses are tried before IPv6. crt.sh's connection pooler closes idle connections, so a connection unused for 30 seconds is replaced, and a query whose connection was closed under it is retried once on a new one. A missing `psycopg` driver also means web API only.
* **What you see:** with `-v`, a note says how many searches the database answered, lists the searches that failed and why, and says why the database was turned off, if it was. `crtsh-org`'s truncation note names the limit that applied.
* **Turning it off:** `--no-crtsh-db` or `DOMAINFINDER_CRTSH_DB=0`.
* It is the same data from the same operator: when crt.sh is down entirely, both routes fail.

### Shared source cache (optional)

With [sourcecache](https://github.com/prisoner881/sourcecache) running, put this in `.env`:

```
DOMAINFINDER_SOURCE_PROXY=http://127.0.0.1:3128
DOMAINFINDER_SOURCE_CA=/path/to/sourcecache-ca.pem
DOMAINFINDER_WEB_PROXY=http://127.0.0.1:3129
DOMAINFINDER_DNS_SERVER=127.0.0.2
DOMAINFINDER_NAMESERVER_PROXY=127.0.0.2
```

Lookups at public sources, WHOIS and DNS then go through it, and so do crt.sh's database searches: sourcecache runs them with domainfinder's row limit (`DOMAINFINDER_CRTSH_DB_LIMIT`) instead of a connection of domainfinder's own to port 5432. With `DOMAINFINDER_WEB_PROXY` (sourcecache's web port), the candidates' web pages go through it too: it keeps them for 30 days and stands in with a copy up to 7 days old for a bot check or a site that does not answer, so domainfinder keeps no pages of its own. With `DOMAINFINDER_NAMESERVER_PROXY` (its DNS listener, sourcecache 0.14.0), the questions put to a domain's own or its registry's nameservers go through it too: it asks the server itself, from its own addresses, and keeps the reply. TLS certificates stay direct. Don't set `HTTPS_PROXY` for this: it applies to everything. Without any of these set, domainfinder asks sourcecache's discovery address (`http://127.0.0.1:8099/discover`) at start-up and uses what it names; when nothing answers there it goes direct (`--no-source-cache` or `DOMAINFINDER_SOURCE_CACHE=off` skips the check). A company-name search (`O=`) that comes back at its row limit is asked again one expiry window at a time (one window per year from 2013, with open-ended windows before and after; a year still at the limit is split into half-years; sourcecache 0.18.0), so the largest organizations no longer lose a different slice of their certificates each run. With `DOMAINFINDER_SOURCE_PROXY` and `DOMAINFINDER_WEB_PROXY` set, domainfinder keeps no cache of its own (`DOMAINFINDER_CACHE=1` brings it back): sourcecache keeps every answer and gives an expired one when a fresh lookup fails. `--fresh` (or `DOMAINFINDER_FRESH=1`) asks it to fetch again everything it stored before the run started, for an organization that just changed; each answer is fetched again once per run. The run's notes say how many requests the source cache answered.

### 2. Candidate sources

| Source | Free | What it does |
|---|---|---|
| `crtsh-org` | ✓ | crt.sh certificates whose Subject `O=` is the seed's organization: current and expired, with recency recorded. The strongest free source. |
| `crtsh-san` | ✓ | Other registrable domains in the SANs of the seed's current certificates. |
| `cctld` | ✓ | The brand label on ~80 country-code suffixes (`data/cctlds.txt`). An NS/SOA lookup first; only registered names go on to verification. A lookup that fails with a DNS error is retried twice; a name whose own nameservers still don't answer is registered when the registry delegates it (asked directly), and names that still can't be checked are listed in the note, not taken as unregistered. |
| `gtld` | ✓ | The brand label on ~35 common generic TLDs (`data/gtlds.txt`: `.net`, `.org`, `.info`, `.biz`, `.io`, `.ai`, `.app`, `.dev`, …), checked the same way. `--all-tlds` uses IANA's list of every TLD instead (about 1,400, fetched live and cached for a week). |
| `org-name` | ✓ | The organization's full names as .com domains, run together and hyphenated (`exampledataprocessing.com`, `example-data-processing.com`), at most 20, checked the same way. |
| `seed-links` | ✓ | Domains linked from the seed's homepage, its CSP header and its live certificate. |
| `provider-infra` | ✓ | Only for a *provider seed* (its organization's name is on `shared_hosting_orgs.txt`, or its domain is on the common third-party, shared DNS, managed DNS or shared mail list): the domains of its own NS, MX and SPF hosts that are on those lists, at most 20. For such a seed the common third-party list also keeps, as candidates, listed domains named for it (its label or the hosting entry its name matched) or named by its own DNS, mail, CSP or certificate. |
| `csp` | ✓ | A second pass, one hop out: domains named in the Content-Security-Policy of owned and needs-review domains become candidates and are verified like any other. Turn it off with `--no-csp`. |
| `cert-san` | ✓ | Same second pass: domains on the (publicly trusted) TLS certificate of owned and needs-review domains. A certificate naming more than three other domains is skipped unless one of them is the seed or an owned domain, or an owned domain serves it and it was issued to the organization itself (not for provider seeds) (needs-review domains don't count: two of them on one vendor certificate prove nothing). |
| `redirect-target` | ✓ | Same second pass: where an owned domain redirects to, when that is not already known (often a newer brand of the same organization). |
| `acq-ct` | ✓ | Same second pass: when an owned domain proven by two or more infrastructure matches carries another company's name on its certificate or registration (an acquisition), crt.sh is searched for certificates in that name too. Up to five names. Such a certificate shows that the named company controls a domain, not that the seed does (the name may belong to a joint-venture partner or a client), so it is medium evidence and never enough for the main list by itself. Turn it off with `DOMAINFINDER_ACQUISITIONS=0`. |
| `edgar` | ✓ | SEC EDGAR Exhibit 21 subsidiaries → `<name>.com` guesses (from the exhibit's table, or, for fixed-layout exhibits without one, from each text block that ends in a legal form; list numbers, "a Delaware corporation" and footnote marks are removed from the names). Needs `DOMAINFINDER_SEC_USER_AGENT` (SEC policy). Only guesses that exist go on (the same check as the TLD sweeps). |
| `wikidata` | ✓ | Wikidata: finds the organization whose official website is exactly the seed, then its subsidiaries' official websites ("has subsidiary", "parent organization", "owned by"; one level). Turn it off with `DOMAINFINDER_WIKIDATA=0`. If Wikidata answers HTTP 403, set `DOMAINFINDER_CONTACT` (Wikimedia asks automated clients for contact details; sent to Wikidata only). |
| `hackertarget` | ✓ | Reverse NS (`findshareddns`). For managed-DNS pools it intersects several of the seed's NS hosts, which approximates "same NS set". The free tier returns at most 500 domains per host, alphabetically; when a list is cut off there, the lists are merged instead and each listed domain's own NS set is checked against the seed's, and its zone's administrator (SOA contact) must be under the same domain as the seed's, since some pools hand one set to many customers (two DNS queries each), and the report warns where each list stopped: domains later in the alphabet aren't seen. A capped list is taken for the provider's pool when its matches pass 200, or when at least 40 of its domains answered and one in twenty of those carry the seed's whole set (lookup failures don't lower the share). A nameserver host serving 200 or more domains is taken for a shared DNS service and its list not used, unless it is the seed's own: under the seed's domain, under a domain named for its brand (`zdpdns.com`, `zdp.net`; not for provider seeds), or in a network registered to it. A refusal for one host (or no cached answer in a cache-only run) skips that host only; a quota answer stops the source. Small daily quota; turn it off with `--no-hackertarget`. |
| `hackertarget-ns` | ✓ | Second pass: reverse NS on nameserver hosts under an owned domain that owned domains use but the seed no longer does (the seed moved to a DNS provider), or that owned domains on the seed's own servers use. Both the registry's and the zone's nameserver sets count, and up to 150 owned domains' zones are asked for their own set. At most three nameserver domains, the most used first, one host each: the next host of a domain is asked only when the one before gave nothing usable (an empty list does not count). A host serving 100+ domains is skipped. At a provider seed only hosts under the seed's own domain are asked (its other nameserver domains serve its customers). Shares HackerTarget's quota. |
| `hackertarget-ip` | ✓ | Reverse IP (`reverseiplookup`) on up to two of the seed's own web addresses: domains served from the same server become candidates (sites moved off the seed's DNS onto its hosting, acquired brands redirected from the seed's servers). Only addresses in a netblock registered to an organization of its own are used: not a CDN or web-protection network (Cloudflare, CloudFront, Akamai, Fastly, Sucuri, Imperva, …), not a cloud or hosting provider, and not an address whose netblock is unknown. An address serving 50 or more domains still counts as shared hosting and is not used, unless its netblock is registered to the seed's own organization (and the seed is not a provider). Candidates are scored like any other: a shared address alone never makes a domain owned. The second pass also asks about the (at most four) non-CDN addresses shared by at least two owned domains (a round-robin pair of web servers can each hold half the sites), since the seed itself is often behind a CDN while the company's own server hosts its other sites. Shares HackerTarget's quota and its `--no-hackertarget` switch. |
| `viewdns` | free key | Reverse NS and reverse MX. Needs `VIEWDNS_API_KEY`. |
| `securitytrails` | paid key | Reverse WHOIS on the organization's names, SecurityTrails' associated domains, reverse NS on the seed's own nameservers and reverse MX on its own mail hosts. Domains carry no evidence of their own: verification decides. See [SecurityTrails and DomainTools](#securitytrails-and-domaintools). |
| `whoisxml` | free key / paid | Reverse WHOIS: domains whose registrant organization is *exactly* the seed's (plus punctuation variants), in current and historic WHOIS. A current match is strong evidence; a historic-only match is weak. See [WhoisXML reverse WHOIS](#whoisxml-reverse-whois). |
| `domaintools` | paid key | Iris Investigate: reverse WHOIS (kept only where the registrant organization is exactly the seed's: strong evidence, like a current WhoisXML match), WHOIS/SOA e-mail at the seed's domain, and NS pivots on its own nameservers. |

### 3. Scoring

Each rule adds an evidence item with points (the weights are in `verify.py → WEIGHTS`). The table lists each item's full weight; how items combine is described under [Evidence channels](#evidence-channels).

| Evidence | Strength | Points |
|---|---|---|
| Redirect chain reaches the seed or an already-verified domain | strong | 60 |
| NS / MX / `www` CNAME hosted under the seed's (or a verified) domain | strong | 50 |
| Same **dedicated** NS set (Jaccard ≥ 0.5 on own hosts; ≥ 0.75 and ≥ 3 hosts on managed-DNS pools such as Akamai or NS1) | strong | 50 |
| Same mail tenant ID / same dedicated MX host | strong | 50 / 45 |
| IP in a netblock registered to the seed's organization (or the seed's own non-CDN netblock) | strong | 50 |
| The same, for a provider seed (a cloud, CDN, DNS or hosting provider) on a network it rents to customers (`netblock_provider`): counts, but is not control evidence | strong | 50 |
| Same TXT verification token | strong | 50 |
| The site goes straight to a sign-in page of the seed's own Microsoft Entra tenant (looked up from the seed's public OpenID configuration): an application only the tenant's administrators can register (`sso_tenant`, token channel) | strong | 50 |
| Live TLS certificate `O=` matches the seed's organization | strong | 50 |
| Live TLS certificate shared with the seed or a verified domain: it also covers one of them, the seed's certificate covers the candidate, it is the identical certificate, or it uses the same public key | strong | 55 |
| A current certificate in CT logs covers both the candidate and the seed (same shared-certificate guard; not added twice when the live certificate already links) | strong | 50 |
| DMARC reports go to the seed (or a verified domain) **and** that domain's DNS specifically authorizes them (`<domain>._report._dmarc.<host>`, not a wildcard) | strong | 50 |
| Same customer-specific DMARC reporting address at a vendor as the seed | medium | 25 |
| DMARC reports addressed to the seed without specific authorization (anyone can write the address) | weak | 10 |
| RDAP registrant org matches | strong | 60 |
| A WHOIS/RDAP contact email (registrant, admin, technical, billing) at the seed's or a verified domain, from a role mailbox (`dnsadmin@`, `hostmaster@`, `domains@`, `trademarks@`, `it@`, …; long role words also with a prefix, e.g. `acmednsadmin@`); a person's mailbox counts too when the registration also repeats the seed's registrant phone number and street address | strong | 50 |
| The same, from a person's own mailbox (staff and students register domains of their own with their work or school address); not control evidence | medium | 25 |
| Same contact email (off the seed's domain), phone or street address as the seed's registrant/admin contacts | medium | 25 each |
| CT: a current certificate with `O=` the seed's org (one that expired within the last 400 days counts too, for renewals in progress; the evidence says "recently expired") | strong | 45 |
| CT: only expired certificates with that `O=` (divested? e.g. a spun-off business unit's domain) | weak | 15 |
| CT: current / only expired certificates in an acquired company's name (`acq-ct`) | medium / weak | 25 / 5 |
| The candidate's own Content-Security-Policy (from its own page) trusts two or more domains that are the seed or already verified | strong | 50 |
| Its CSP trusts only the seed, and the name carries the brand / and it doesn't | medium / weak | 35 / 10 |
| Same analytics/tag ID (on the candidate's own page) | medium | 25 |
| SPF includes the seed's own include / a shared org-specific include | medium | 35 / 20 |
| SOA contact at the seed's domain | medium | 25 |
| The same, for a provider seed when the candidate is on shared or managed DNS (`soa_provider`): the service's default contact in every customer zone; counts, but is not control evidence | medium | 25 |
| For a provider seed, nameservers, MX, www CNAME, SPF include or redirect pointing at one of its customer-facing service hosts (on the shared DNS, managed DNS, shared mail or shared SPF list, or under a common third-party domain other than the seed): `namespace_provider`, `mx_provider`, `www_provider`, `spf_provider`, `redirect_provider`; same weight as the ordinary match, not control evidence | as ordinary | 50 / 35 / 60 |
| A provider seed's candidate with nothing positive but provider evidence, its brand, the corroboration bonus and weak hints other than DMARC reports to the seed (`provider_customer`): a customer of the service | rejected | — |
| A provider seed's candidate linked only by provider evidence, without control evidence, that names another organization (registrant or certificate) or redirects to an unrelated organization's site (`provider_customer`) | rejected | — |
| For a provider seed: DMARC reports to the seed, the brand in the name and provider evidence, all three (`provider_combo`): together control evidence (a customer sends its DMARC reports to itself) | info | 0 |
| Registrar holding page + same brand-protection registrar and registrant region + brand in name or past certificates in the seed's name | strong | 55 |
| Holding page + same brand-protection registrar and region (no brand, no past certificates) / + brand but another region | medium | 40 / 35 |
| Same registrar **and** registrant region (brand-protection registrars only) | weak | 10 |
| Same brand-protection registrar, registrant region not published on one side | weak | 5 |
| In use on the managed DNS of the seed's own brand-protection registrar (client-only service: MarkMonitor, CSC, GoDaddy Corporate Domains, Key-Systems' BrandShelter), or parked on its holding infrastructure without the brand in the name | medium | 25 |
| Registrant or certificate org starting with the brand ("Example, Inc.", "Example France"), or whose first words spell it in another order ("Monte Fresh Produce (HK) Ltd" for `freshmonte`): neither a match nor a conflict | weak | 10 |
| Linked from the seed's homepage *and* carries the brand (athletics, campaign sites) | medium | 35 |
| Its own homepage's copyright notice names the seed's organization (anyone can type a name into a footer, so this reaches *needs review* at most, never control) | medium | 40 |
| Brand label in the name; SEC subsidiary match; linked from the seed site | weak | 5–10 |
| The seed's exact Cloudflare nameserver pair (Cloudflare normally gives an account one pair; `ns_pair`). Never enough alone, and it does not outweigh another registrant | strong | 50 |
| Exactly the organization's brand under another TLD, with the zone's SOA contact at the organization's domain or DMARC reports to its own account at a DMARC service, and nothing against it (`brand_zone`) | strong | up to the threshold |
| The organization's brand (at least five letters, or the whole name) on a domain served from the organization's own registered network, not a provider's, and nothing against it; not for a seed that hosts others (`brand_network`) | strong | up to the threshold |
| On nameservers under the seed's own domain (its own DNS, not a provider's), carrying its brand or linked from its homepage, with nothing against it but a redirect to another domain carrying the brand; not for a seed that hosts others (`own_dns_brand`) | strong | up to the threshold |
| A still valid certificate in the organization's name (CT logs are enough), nothing against it, **and** the seed's brand-protection registrar (`cert_registrar`) or the exact name of a subsidiary in its SEC filing (`subsidiary_cert`); not for provider seeds | weak | up to the threshold |
| The seed's whole managed or dedicated nameserver set, or nameservers under the organization's own domains (unless they also serve many other zones), **and** its brand-protection registrar, nothing against it and no certificate in another organization's name (`ns_registrar`); not for provider seeds | weak | up to the threshold |
| Only past certificates in the organization's name, still at the seed's brand-protection registrar, nothing against it (`past_cert_registrar`); not for provider seeds | weak | up to *needs review* |
| The exact name of a subsidiary in the organization's SEC filing, **and** the organization's own infrastructure: a strong infrastructure match, or its SPF record including the organization's own (`subsidiary_infra`); nothing against it | weak | up to the threshold |
| Only names link it: registrant and copyright notice carry the organization's name, nothing else does (`name_only`); possibly a namesake | review at most | — |
| A government-only name (.gov, .mil, gov.xx) linked only by certificates, for a seed that is not a government body | rejected | — |
| Under a zone only schools, libraries or community colleges hold (sch.uk, k12.&lt;state&gt;.us, lib.&lt;state&gt;.us, cc.&lt;state&gt;.us), for a seed that is not a government or education body, unless its registrant is the organization (`public_body_zone`): a customer whose DNS the organization runs, or a body sharing its place name | rejected | — |
| Its own site's copyright notice names a different business with a local-business or dealer word (practice, clinic, dealership, franchise, licensee, "owned and operated by", …), or its site runs on a website service for independent dealers (`data/dealer_platforms.txt`), and its registration, once read, names neither the organization nor a subsidiary (`independent_business`): the affiliates and franchise rule. When the registrar was not asked or did not answer, it stays owned and says so (`registrar_not_asked`). Owned domains redirecting to such a site follow it, unless their own registrant ties them | review at most | — |
| A live certificate covering the domain, its registrant, or its own site's copyright notice names a different company listed with the SEC (compared by core name, generic words and legal forms removed), not the organization's group, parents, subsidiaries or former names, and its registration does not name the organization (`other_listed_company`) | review at most | — |
| At a provider seed, every positive sign is a service its customers get (certificates, mail and script services, hosting, a `www` CNAME to one of its domains, a redirect to a hosting target 20+ candidates point to) (`provider_service_only`) | review at most | — |
| At a provider seed, registered by the organization but linked only by its customer services and carrying none of its brands (`provider_customer_registered`); a sending-domain name for a customer ("zyntara-email.com") is rejected | review / rejected | — |
| An owned domain whose only current sign is a redirect ending at a site the run rejected (not a sign-in service) (`redirect_to_rejected`): possibly a business sold since | review at most | — |
| A rejected site that four or more owned domains redirect to (`redirect_convergence`) | lifted to review | — |
| Parking or for-sale service (NS, redirect or page text) | negative | −50 |
| RDAP registrant / certificate names a different organization | negative | −40 / −20 |
| Redirects to an unrelated domain (a redirect to the registrar's own site counts as "held" instead) | negative | −10 |

#### Evidence channels

Several evidence items often come from one underlying fact: one mail setup gives the mail tenant, the SPF include and the DMARC address, and one WHOIS record gives the registrant organization, contact email, phone and street. Simply adding their points would count one fact several times. So each item belongs to a channel (`verify.py → CHANNELS`):

| Channel | Evidence |
|---|---|
| delegation | nameservers under the seed's domain, same NS set |
| zone | SOA contact (the authoritative servers actually serve the zone), a `localhost.<seed>` MX placeholder (the zone came from the seed's DNS template; never control on its own) |
| mail | mail tenant, dedicated MX host, MX under the seed's domain, SPF, DMARC |
| hosting | netblock, `www` CNAME under the seed's domain |
| token | TXT verification token |
| certificate | live certificate link or organization, CT co-certificate, CT organization (an organization that only repeats the SEC subsidiary name a domain was guessed from scores but is not control evidence) |
| website | redirect, CSP, analytics ID, link from the seed's site |
| registration | registrant organization (RDAP, WhoisXML), WHOIS contacts, registrar and region, holding page, brand-named registrant |
| name | brand in the name, SEC subsidiary |

For a provider seed, each provider item (`*_provider`, see the scoring table) sits in the channel of the item it replaces: `namespace_provider` in delegation, `soa_provider` in zone, `mx_provider` and `spf_provider` in mail, `netblock_provider` and `www_provider` in hosting, `redirect_provider` in website.

Within a channel, the strongest item counts in full, the second at 50% and the rest at 25%. Channels are run by different people through different systems, so they add up in full. When two or more channels (not counting *name*) carry medium or strong evidence, and at least one item is strong, a `corroboration` item adds 5 points per agreeing channel beyond the first, up to 15. The points shown in the output are the counted points, so they still add up to the score; a discounted item says so ("more mail evidence: 50% counted").

Guards that keep false positives out:

* **Shared infrastructure never counts.** NS hosts at mass providers are listed in `data/shared_dns_providers.txt`: Cloudflare, GoDaddy `domaincontrol.com`, Route 53 `awsdns-*`, Azure, Google, Wix, Squarespace, registrar defaults and more. Managed-DNS pools (Akamai `akam.net`, NS1, UltraDNS, Dyn) are only compared as a *whole set*. Netblocks owned by clouds and CDNs are ignored (`data/shared_hosting_orgs.txt`). Shared MX and SPF targets only count when they carry a tenant ID. Nameservers that aren't on either list are checked with reverse-NS data. One whose host serves 200 or more domains is treated as shared DNS infrastructure (a DNS provider, or a cloud provider's public DNS service). Its domains aren't pulled in as candidates, "nameservers under it" doesn't count as evidence, and it can only match as a whole set. The exception is the organization's own DNS: when that nameserver's domain is owned on evidence other than DNS, its delegation counts and the domains it serves become second-pass candidates. If a paid reverse-NS source reports that an NS host serves more than `DOMAINFINDER_SHARED_NS_THRESHOLD` domains, NS matching is turned off.
* **Certificate links only count when they prove control.** A certificate counts only if it carries Certificate Transparency timestamps. Publicly trusted certificates do; certificates minted by a TLS-intercepting proxy normally don't. It must also cover the name it was served for, because a server's default certificate shown for a name that someone else's DNS points at it proves nothing. A certificate covering more than three other registrable domains counts only when at least half of them are the seed's or verified, which excludes CDN and hosting certificates shared by unrelated customers. The same goes against the seed: a certificate naming another organization that is not valid for the domain (a recycled cloud address, a hosting platform's default, a self-signed placeholder) is noted (`cert_elsewhere`) but not held against it.
* **Delegation alone is not enough where the organization hosts other people's zones.** A domain whose only control evidence is delegation to the organization's nameservers needs one more independent tie (registration, certificate, mail, token, hosting, a redirect or analytics) and otherwise stays in *needs review* (`inhouse_ns_only`) when those nameservers serve 200+ zones, when most of the zones found on them that publish a registrant belong to other organizations (a hosting business; at least three), or when it is a gTLD domain at a retail registrar while the seed uses a brand-protection registrar (ccTLDs, and domains at the registrar of the nameservers' own domain, are exempt).
* **A redirect is counted once.** Analytics IDs and the CSP header only count when they come from the candidate's own page. After a redirect to the seed, the page is the seed's, and counting its tags would score the redirect twice. A typosquat that redirects to the real site would otherwise inherit the real site's evidence. A redirect alone (60) reaches *needs review*; one independent link (registrar and region, nameservers, mail tenant, certificate, registrant) puts it on the main list. The name never counts as that link: the brand in the name or a match with an SEC subsidiary name is something anyone registering the domain can choose, so a redirect plus name evidence stays in *needs review* (`redirect_only`).
* **Weak evidence is never enough.** The main list needs at least one strong item.
* **Owned means operated, not just registered.** The main list also needs at least one item showing the organization *controls* the domain: its DNS, mail, network, a verification token, a certificate link or certificate in its name, a redirect into its sites, a registrant organization match, or a contact email at its domain (`verify.py → CONTROL_KINDS`). Registration similarity alone (same brand-protection registrar and region, holding page, brand in the name, past certificates, matching phone or street address) stops at *needs review* with a `registration_only` note, however high it adds up. In an audit of a large company's run, every owned domain with control evidence was confirmed; the parked, registration-only ones were probably the company's but could not be proven.
* **Contact data is used only where it is published.** Most gTLD contacts are redacted since 2018; placeholders ("REDACTED FOR PRIVACY", web-form URLs) are ignored. The registrar's, its abuse desk's and privacy-proxy contacts never count, technical contacts (often the registrar's or a DNS host's) are not compared with the seed's, and evidence text never prints an email address or phone number.
* **A name match is not ownership.** A registrant or certificate that names another organization blocks the main list, unless two independent infrastructure matches (in different channels) agree (acquisitions keep their old legal names). With any strong evidence for the seed, such a conflict goes to *needs review* rather than being rejected.
* **Parked domains** go to *needs review* when their registration matches the seed's (a possible defensive registration), and are rejected otherwise.
* **Holding pages.** Brand-protection registrars park unused client domains (MarkMonitor: `15.197.70.98`, `ns*.markmonitor.com`). The same registrars also run live DNS for their clients' active domains on those nameservers, so a domain counts as held only on a holding-page address, or on holding nameservers with nothing published (no website, no mail). A domain in use on the managed DNS of the seed's own brand-protection registrar gets medium evidence instead (25): that DNS serves only the registrar's corporate clients; with a redirect to the seed it is owned. Since 1.3.0 a held domain is owned only with control evidence (for example a contact email at the seed's domain or a current certificate in its name); when the registrar and registrant region match the seed's *and* the brand is in the name or CT logs show past certificates issued to the seed's organization, it scores just under the threshold (69) in *needs review*. A held domain with only the registrar and region in common goes to *needs review*, as does a brand-named one at the same registrar but in another region. Where the registry publishes no registration data (many ccTLDs), a domain parked on the holding infrastructure of the seed's own brand-protection registrar counts as at that registrar (`data/holding_pages.txt` names the registrar of each holding address and nameserver domain): with a redirect to the seed it is owned, without one it needs review.
* **Second pass.** After the first round, scoring repeats with the newly verified domains, so "redirects to acquired-example.com" counts once acquired-example.com itself is verified.

## Settings

Every setting is optional. Set it in the environment or in `.env` (copy `.env.example`); a command-line option wins over both.

| Variable | Default | Option | Meaning |
|---|---|---|---|
| `DOMAINFINDER_HIGH_THRESHOLD` | 70 | `--high-threshold` | Score needed for the main list |
| `DOMAINFINDER_REVIEW_THRESHOLD` | 40 | `--review-threshold` | Score needed for *needs review* |
| `DOMAINFINDER_CONCURRENCY` | 12 | `--concurrency` | Candidates fingerprinted in parallel |
| `DOMAINFINDER_DNS_MODE` | `auto` | `--dns` | `auto` (system resolver, DNS-over-HTTPS when it does not answer), `system` or `doh` |
| `DOMAINFINDER_IDN` | `unicode` | `--idn` | How internationalized names are written: `unicode` or `punycode` |
| `DOMAINFINDER_ALL_TLDS` | 0 | `--all-tlds` | Sweep the brand label over every TLD in IANA's list instead of the common ones |
| `DOMAINFINDER_CSP` | 1 | `--no-csp` | Second pass over domains named in the Content-Security-Policy of owned and review domains |
| `DOMAINFINDER_WHOIS` | 1 | `--no-whois` | WHOIS over port 43 (`.edu`, and where a registrar's RDAP refuses) |
| `DOMAINFINDER_GLEIF` | 1 | `--no-gleif` | The organization's legal entity, subsidiaries and parent from GLEIF |
| `DOMAINFINDER_WIKIDATA` | 1 | `--skip wikidata` | Subsidiaries' websites from Wikidata |
| `DOMAINFINDER_CONTACT` | none | | Contact details added to the User-Agent for Wikidata only |
| `DOMAINFINDER_ACQUISITIONS` | 1 | `--skip acq-ct` | Certificate search for acquired companies' names learned from owned domains |
| `DOMAINFINDER_SEC_USER_AGENT` | none | | Name and contact address SEC EDGAR asks for. Without it, the `edgar` source and the organization's name from SEC filings are off |
| `DOMAINFINDER_HACKERTARGET` | 1 | `--no-hackertarget` | HackerTarget's free reverse NS and reverse IP (small daily quota) |
| `DOMAINFINDER_HACKERTARGET_CACHE_ONLY` | 0 | | Answer HackerTarget lookups from the cache only, see [Cache](#cache) |
| `DOMAINFINDER_SHARED_NS_THRESHOLD` | 5000 | | With a paid reverse-NS source: a nameserver host serving more domains than this is shared |
| `DOMAINFINDER_CRTSH_DB` | 1 | `--no-crtsh-db` | Ask crt.sh's public database before its web API |
| `DOMAINFINDER_CRTSH_DB_LIMIT` | 50000 | | Rows per database search (at least 1,000) |
| `DOMAINFINDER_CRTSH_DB_TIMEOUT` | 300 | | Seconds per database search (at least 30) |
| `DOMAINFINDER_SOURCE_PROXY` | (none) | | A shared cache for source lookups (sourcecache), e.g. `http://127.0.0.1:3128`; with it set, crt.sh's database searches go through it too |
| `DOMAINFINDER_SOURCE_CA` | (none) | | The shared cache's CA certificate |
| `DOMAINFINDER_WEB_PROXY` | (none) | | The shared cache's web port for the candidates' web pages, e.g. `http://127.0.0.1:3129` |
| `DOMAINFINDER_DNS_SERVER` | (none) | | Resolver to ask instead of the system's (IP or IP:port), e.g. the shared cache's DNS listener |
| `DOMAINFINDER_NAMESERVER_PROXY` | (none) | | The shared cache's DNS listener (IP or IP:port) for the questions put to a domain's own and its registry's nameservers |
| `DOMAINFINDER_SOURCE_CACHE` | on | `--no-source-cache` | `off`: do not look for a shared source cache on this machine (sourcecache's discovery address, 127.0.0.1:8099) |
| `DOMAINFINDER_RATE_SHARE` | 1 | | How many runs share this machine's addresses: each run takes that share of the pace for registrars' RDAP and WHOIS servers |
| `DOMAINFINDER_FRESH` | 0 | `--no-source-cache` | Do not use a shared source cache found on this machine; go direct |
| `--fresh` | Through the shared source cache: fetch again every answer stored before this run |
| `DOMAINFINDER_CACHE` | 1, or 0 when `DOMAINFINDER_SOURCE_PROXY` and `DOMAINFINDER_WEB_PROXY` are set | `--no-cache` | Keep a cache file of our own; behind the shared source cache, which keeps every answer, it is off unless set to 1 |
| `DOMAINFINDER_CACHE_DIR` | current directory | | Where the cache file is kept |
| `DOMAINFINDER_CACHE_TTL_HOURS` | 720 | `--cache-ttl` | How long cached answers are reused, in hours |
| `DOMAINFINDER_CACHE_MAX_STALE_DAYS` | 30 | | How long expired answers are kept for when a fresh lookup fails |
| `VIEWDNS_API_KEY` | none | | ViewDNS reverse NS and reverse MX (free key) |
| `WHOISXML_API_KEY` | none | | WhoisXML reverse WHOIS |
| `DOMAINFINDER_WHOISXML_SEARCH` | `both` | `--whoisxml-search` | `current`, `historic` or `both` |
| `DOMAINFINDER_WHOISXML_MAX_PAGES` | 1 | | Pages of 10,000 domains a search may buy (1 credit each) |
| `SECURITYTRAILS_API_KEY` | none | | SecurityTrails |
| `DOMAINTOOLS_API_KEY`, `DOMAINTOOLS_API_USERNAME` | none | | DomainTools; with the user name, requests are signed |

Options without a variable:

| Option | Meaning |
|---|---|
| `-o`, `--output FILE` | Also write the results to a `.csv` or `.json` file |
| `--json` | JSON on stdout instead of a table |
| `--min-score N` | List only owned domains at or above this score |
| `--no-review`, `--include-review` | Hide or show the *needs review* section (shown by default) |
| `-v`, `--verbose` | Also show rejected domains, sources and notes |
| `--org NAME`, `--brand LABEL` | The organization's legal name; an extra brand label for the TLD sweeps (both repeatable) |
| `--candidate DOMAIN`, `--import FILE` | Verify these domains too ([Importing candidate domains](#importing-candidate-domains)) |
| `--attested FILE`, `--attested-domain DOMAIN` | Domains the organization states it owns ([Attested domains](#attested-domains)) |
| `--sources LIST`, `--skip LIST`, `--list-sources` | Use only these sources, leave these out, or list them |
| `--max-candidates N` | Verify at most this many candidates (default 10000) |
| `--no-tls` | Skip live certificate checks |
| `--no-cache` | Neither read nor write the cache |
| `--fresh` | Through the shared source cache: fetch again every answer it stored before this run (once per run); for an organization that just changed (bought, sold, a new registrar) |
| `--debug`, `--version`, `--help` | Debug logging; the version; all options |

## Adding paid keys

Put the keys in `.env` (or the environment):

```
SECURITYTRAILS_API_KEY=...
WHOISXML_API_KEY=...
DOMAINTOOLS_API_USERNAME=...
DOMAINTOOLS_API_KEY=...
```

`domainfinder --list-sources` shows which providers are on. A source whose key is not set is off: it sends no request, and the run's output is exactly what it would be without it. Domains a source returns go through the same verification as every other candidate, so a paid source cannot add unverified domains. Keys are never logged, and `Settings` hides them from its `repr`. Follow each provider's terms on storing and redistributing data.

To add any other source, subclass `sources.base.Source` and list it in `sources/__init__.py`.

### SecurityTrails and DomainTools

Both live in `src/domainfinder/sources/paid.py` and turn on only with a key: `SECURITYTRAILS_API_KEY`, and `DOMAINTOOLS_API_KEY` (with `DOMAINTOOLS_API_USERNAME` as well, requests are HMAC-SHA256 signed and the key itself is never sent; without it the key goes in the `X-Api-Key` header). Keys travel in headers or signatures, never in a URL, the cache or a note.

* **Searches:** reverse WHOIS on the first two organization names; SecurityTrails' associated domains; reverse NS on the seed's own nameservers (a whole managed-DNS set is intersected, as with HackerTarget; a host serving 200+ domains is shared DNS and its domains are not used); SecurityTrails reverse MX on the seed's own mail hosts; DomainTools WHOIS/SOA e-mail at the seed's domain.
* **Credit use:** only the first page of each search is fetched (SecurityTrails: 100 domains, DomainTools: 500), and answers are cached for 7 days, so re-running a seed spends nothing. A bad key or an exhausted plan stops the source after the first failure.
* **Evidence:** DomainTools matches registrant organizations by substring, so a result is kept only when its registrant organization is exactly one of the seed's names after normalization; it then carries `whois_org` (strong, 60). Everything else is a plain candidate, verified like any other.
* **Shared NS:** both implement `ns_usage()`, so an NS host serving more than `DOMAINFINDER_SHARED_NS_THRESHOLD` domains turns NS-set matching off, as described under Scoring.

### WhoisXML reverse WHOIS

Sign up at whoisxmlapi.com (a free account includes 500 credits) and set `WHOISXML_API_KEY` in `.env`. The source then searches WHOIS for domains whose **registrant organization is exactly** one of the seed's organization names, plus small punctuation variants (`Inc.` / `Inc`, with or without the comma). Loose matches are not used: a generic name like "Global Services" would pull in unrelated companies.

* **Current WHOIS match**: strong evidence, the same as an RDAP registrant match. On its own it can put a domain on the main list. That matters for held domains whose only other link is the registrar, such as domains parked on MarkMonitor holding pages.
* **Historic-only match**: weak evidence. The domain was registered to the seed once, but may have been sold since (domains a spun-off business unit took with it).
* **Credits**: every search first runs a free *preview* (a count). The 1-credit *purchase* of the list (up to 10,000 domains) happens only when the count is above zero. Answers are cached for a week, so rerunning a seed costs nothing. The `-v` notes report what each search found and how many credits the run spent. By default, current and historic WHOIS are both searched, for up to two organization names × four variants. `--whoisxml-search current|historic` (or `DOMAINFINDER_WHOISXML_SEARCH`) limits that, and `DOMAINFINDER_WHOISXML_MAX_PAGES` (default 1) sets how many 10,000-domain pages a search may buy.
* **Failures**: the key travels only in the request body; it is never put in a URL, the cache or a log, and is scrubbed from error messages. On an error (bad key, no credits left) the source stops and says why in the notes; the rest of the run carries on.

## Data files

`src/domainfinder/data/`:

* `cctlds.txt` and `gtlds.txt`
* `shared_dns_providers.txt` and `selectable_dns_providers.txt`
* `shared_mail_providers.txt`
* `shared_spf_includes.txt`
* `shared_hosting_orgs.txt`
* `parking_providers.txt` and `parking_markers.txt`
* `dealer_platforms.txt` (website services for independent dealers: a site running on one is a dealer's own, under the affiliates and franchise rule)
* `holding_pages.txt`
* `brand_protection_registrars.txt`
* `privacy_proxies.txt`
* `common_third_party.txt` (domains never offered as candidates)

Each file has one entry per line, and `#` starts a comment.

## Caching, etiquette and safety

* Passive lookups only: DNS, RDAP, CT logs, one homepage fetch and one TLS handshake per domain. No port scanning.
* crt.sh's database is used with one connection per run, one query at a time, as its read-only `guest` account intends.
* The User-Agent identifies the tool. Each host gets its own concurrency limit and request spacing (crt.sh: 2 at a time, 1 s apart). On 429/5xx the tool backs off exponentially and honours `Retry-After` (capped at 60 s).
* Answers from external sources are cached in one SQLite file, `domainfinder-cache.sqlite`, in the directory you run the tool from. See [Cache](#cache).

### Registrar lookups and rate limits

RDAP is asked twice per domain: the registry (who the registrar is) and the registrar (registrant organization, region, contacts). Registrars rate limit, some for a day at a time (one answered "Too many requests! Please retry after 24 hours!" after repeated large runs). So:

* **Registrar lookups are made only where they can change a result.** Not for a domain already owned through two independent infrastructure matches, and not for a domain whose only evidence is its name (a registrant match could lift it to *needs review* at most). Held domains and everything in between still get them. Rejected name-only domains therefore show less registration detail.
* **A registrar that answers 429 is left alone** until the time it names (Retry-After, or "retry after N hours"; one hour if neither), for the rest of the run and for later runs (the time is kept in the cache). Its cached answers are used meanwhile.
* **Failed lookups get a slower second try**, then the registrar's **WHOIS** (port 43): the registry's WHOIS names the registrar's WHOIS server, whose answer carries the same fields (`--no-whois` turns this off). The WHOIS is also asked when the registrar's RDAP answers but leaves the registrant organization blank (some registrars redact it in RDAP only); it fills only what is missing.
* The `-v` notes count lookups made and skipped, and say why the failed ones failed and until when the tool is backing off.

### Cache

**DNS answers are cached for as long as the DNS says**: the records' own TTL, or for "no such name" and "no such record" the zone's negative-caching TTL from its SOA record (RFC 2308); 5 minutes when a resolver reports no TTL. DNS changes are therefore seen as soon as they could be.

**Every other cached answer is reused for 30 days** by default (`DOMAINFINDER_CACHE_TTL_HOURS`, `--cache-ttl HOURS`; 720 hours). Reruns of the same seeds are fast and see the same registration, certificate-log and website data, which makes results comparable across versions. The price is that a change made in the last 30 days (a new registrant, a new certificate in the logs, a changed homepage) isn't seen until the answer expires. Lower the lifetime, or use `--no-cache` for one run, when current state matters more than speed.

If you set a shorter lifetime, a few sources still keep their answers longer, because they are slow or quota-limited:

| Source | Kept at least | Why |
|---|---|---|
| crt.sh certificates (downloaded by ID), IANA's WHOIS-server list | 30 days | Never change |
| RDAP bootstrap files, WHOIS (port 43), HackerTarget, ViewDNS, Wikidata, SEC EDGAR, WhoisXML, SecurityTrails, DomainTools, GLEIF, IANA TLD list | 7 days | Small quotas, paid credits, robot policies, or slow |
| RDAP domain answers, crt.sh searches | 3 days (IP networks 6) | Rate limits on bulk lookups |

Live TLS certificates are fetched on every run; they aren't cached.

* **Location.** `domainfinder-cache.sqlite` in the current directory, so it sits next to your results; set `DOMAINFINDER_CACHE_DIR` to keep it elsewhere. While a run is going, SQLite keeps two side files next to it (`-wal`, `-shm`). Delete the file to start fresh, or use `--no-cache` to ignore it for one run. Before 1.5.0 the cache lived in `~/.cache/domainfinder/`; that directory can be deleted.
* **HackerTarget from the cache only.** `DOMAINFINDER_HACKERTARGET_CACHE_ONLY=1` answers every HackerTarget lookup (reverse NS, reverse IP) from the cache, whatever its age, and never asks HackerTarget; a lookup with no cached answer reports "cache only" in the `-v` notes and finds nothing. Meant for re-running many seeds to compare versions without spending the free tier's daily quota. Lookups the earlier runs never made (a different nameserver picked because more is owned now) find nothing, so a few domains found only that way can drop out.
* **Error answers are never cached.** Some APIs report problems with HTTP 200 (HackerTarget's "API count exceeded", WhoisXML's "insufficient credits", an HTML error page from crt.sh); those answers are checked and not stored, so the next run asks again.
* **Older answers when a lookup fails.** An answer past its lifetime is kept until it is 30 days old (`DOMAINFINDER_CACHE_MAX_STALE_DAYS`; never less than the lifetime itself). If a fresh lookup then fails (timeout, rate limit, outage), the older answer is used instead and the `-v` notes say for which hosts. The same when crt.sh's database fails and its web API cuts its answer off at 10,000 rows: the last database answer is used, with the web API's newer certificates added. DNS never falls back: its current state is the evidence. A website does only when no connection can be made at all or it does not answer in time, and then only to a page fetched within the last 7 days (an outage, or a server refusing this machine, should not erase a redirect seen days ago). A redirect that was answered counts even if its target does not answer in time. A page that a bot-protection service serves instead of the site (Cloudflare's "Just a moment...", a captcha) is never cached or read for evidence; a real copy fetched within the last 7 days is used instead where there is one, and the tool never tries to get past the check.
* **Size.** Values are compressed, and entries older than the 30-day limit are deleted when the cache is opened. The `-v` notes give the cache's path, size and how many answers it supplied.
* **Several runs at once** can share the file (SQLite WAL mode). A write that still finds the file busy after 30 seconds is skipped, never fatal.

## Known limitations

These two are deliberate. The main list is consumed automatically, so it uses only high-confidence technical evidence of control, never corporate records alone:

* **Newly acquired companies appear only once their infrastructure links them.** A company the seed has just acquired usually keeps its own DNS, mail, certificates and registration for months or years. Until something technical connects it to the seed, its domains aren't found or don't qualify. Example: a payments processor completed a large acquisition in January 2026, and a November 2026 run lists none of the acquired company's domains. Acquisition filings (SEC 8-K, Exhibit 21, press releases) name legal entities, not domains. Mapping a name to a domain means guessing, and similarly named companies make that unreliable, so the tool doesn't try. As an acquired company moves onto the seed's infrastructure, its domains qualify through the normal evidence.
* **Domains of divested businesses stay on the list while the seller still controls them.** After a sale, the seller often keeps a business's domains registered, served and certified in its own name, typically while it runs systems for the buyer during a transition. The tool reports who controls a domain, not who owns the business, so these domains stay owned until the registration, DNS and certificates move to the buyer. Example: a payments processor still controls domains of three businesses it sold; one of them is registered to the seller and on its DNS, but already redirects to the buyer's new brand.

* **Many acquisition domains are only reachable with reverse WHOIS, reverse NS or reverse MX**, which in practice means the paid sources. Expect the free version to miss some.
* **ccTLD RDAP is patchy.** Many ccTLDs have no public RDAP, or answer 403/404 (seen: .de, .es, .it, .co.jp, .ie, .be, .ch, .com.au). For those the tool relies on DNS, IP, certificate and redirect evidence alone. WHOIS over port 43 is used for `.edu`, which has no RDAP, and as the fallback when a registrar's RDAP refuses (below); some networks block port 43, in which case those registrations are invisible too.
* **Registrant data is usually redacted** to a region ("CA, US"). `DNStination Inc.` is MarkMonitor's privacy proxy, not the owner. CSC goes further and writes its own name and Delaware address into the registrant fields of domains it manages. A registrant named after the registrar, a brand-protection registrar or a privacy service is therefore treated as a proxy: its name never counts as the owner's, and its region is ignored. In the WHOIS fallback a privacy service may appear only as the "Registrant Name" (Network Solutions writes "PERFECT PRIVACY, LLC" there and leaves the organization empty); it is recognized there too.
* **crt.sh is slow and flaky.** Its web API answers large queries with 502s and caps a result set at 10,000 rows. The tool queries crt.sh's public database first (50,000 rows per search) and falls back to the web API; web queries are retried, everything is cached, and failures show up under `-v` notes. Networks that block outbound port 5432 get the web API only.
* **Live TLS evidence needs a direct connection.** Behind a TLS-intercepting proxy, the certificate the tool sees is the proxy's. The tool notices (no CT timestamps) and skips live-certificate comparisons, saying so in the notes. The CT-log evidence (`crtsh-org`) still works.
* **Provider seeds (clouds, CDNs, DNS and mail services).** Their own service domains are found when the seed's own records name them (its NS, MX, SPF, CSP or certificate) or when they carry the provider's name; a service domain named by neither (a short product brand, say) is found only with `--candidate`. A provider's registry or NIC page whose only links to the seed are the provider's network and a redirect is rejected, like a customer's site. Reverse NS and reverse IP stay off on the provider's shared infrastructure, because they would return its customers.
* **Bot protection.** Some sites answer the homepage fetch with a bot check. The tool never tries to get past it: it uses its own copy of the page from the last 7 days if it has one, and otherwise goes without the page (its links, copyright notice and tags). The redirect chain up to that point still counts, and the `-v` notes say how many pages a bot check answered.
* **Organizations that publish no name.** With a private registration, a certificate that names nobody and a homepage the tool cannot read, the organization's name is unknown, and most sources search by it. SEC EDGAR names a US-listed company whose name (with or without its legal form, as in `zyntaracorp.com`) or ticker is the domain's label; otherwise pass `--org`.
* **Sites behind shared hosting and bot protection.** University athletics and campaign sites often run on shared hosts behind a bot-blocking firewall, with privacy-protected registrations. The tool then sees no shared infrastructure; when the seed's homepage links to such a domain and the name carries the brand, it lands in *needs review*.
* **Affiliates, practices, franchises and clients' properties are not the organization's.** domainfinder lists what the organization itself owns and operates. A business it runs DNS, mail, hosting or certificates for (an affiliate network's practices, franchisees, buildings it manages for clients, a telecom's or provider's customers) is independently owned: such a domain belongs in *needs review* when firm evidence is missing, and is rejected once shown to be someone else's. A domain moves only on a positive sign that it is another's, never on a hidden registrant or a missing notice alone. Names under zones only schools, libraries and community colleges hold are rejected (`public_body_zone`); since 1.9.30 a site whose own notice names another business with a local-business or dealer word, or that runs on a dealer website service, goes to review once its registration is read (`independent_business`), and so does a site naming another SEC-listed company (`other_listed_company`). Member firms of a professional-services network stay owned (maintainer's decision). Affiliates that publish neither notice nor registration stay where their infrastructure puts them.
* **"Operated by" is not "owned by."** A current certificate with the seed's `O=` can mean a site the seed hosts for a client (a payroll company running benefits portals for its customers, a banking processor hosting credit unions' websites). When the seed's certificate is the only evidence of control, nothing ties the domain's DNS, network, inbound mail, verification tokens or registration to the seed, and the published registration is at a different registrar (one brand-protection provider's regional entities, such as CSC's Australian and Canadian companies, count as one registrar: `registrar_families.txt`), the domain stops at *needs review* (`operated_for_client`). A domain the seed registered itself (registrant, contact email or registrar and region match) stays on the main list: the seed controls it. Brand-named domains are exempt.

* **A hosting provider's network and nameservers taken for the organization's own.** When the seed's website and DNS are run by a regional hosting or telecom provider on the provider's own address block and its own nameserver domain, the tool can count that block as "the seed's netblock" and those nameservers as "the same dedicated nameservers". The provider's other customers (unrelated local businesses, credit unions, law firms, schools) then come out owned, and so do a hosting company's own customers when the seed is a hosting company. A fix is measured for the next release: an address block counts only when it is registered to the organization or a subsidiary, and a third party holding both the block and the nameservers is the seed's provider, whose infrastructure gives no ownership points. Until then, check a seed hosted by a small provider: owned domains whose only evidence is the network and nameservers may be the provider's customers.

* **A certificate in a former parent's name.** A company sold by its parent can keep serving the parent's certificate for months. The tool then takes the parent's name for the organization's own and can list sites the parent hosts for others (each with the parent's certificate and network, two signs that both say who runs the site, not who owns it). A fix is measured for the next release; until then check a seed whose certificate names a different company than its homepage.

## Development

```bash
pip install -e '.[dev]'
pytest
```

The tests use recorded RDAP fixtures and mocked HTTP (`respx`). A guard in `tests/conftest.py` makes any real network connection fail.

Picking up development? Start with [HANDOFF.md](HANDOFF.md): project rules, architecture, workflow, the validation run and open work.

## License

MIT
