"""Command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from . import BANNER, TAGLINE
from .config import Settings
from .domains import registrable


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="domainfinder",
        description=f"{BANNER}: {TAGLINE}",
    )
    p.add_argument("domain", nargs="?", help="seed root domain, e.g. example.com")
    p.add_argument("-o", "--output", type=Path, help="also write results to this file (.csv or .json)")
    p.add_argument("--json", action="store_true", help="print JSON instead of a table")
    p.add_argument("--min-score", type=int, default=None, help="only list owned domains at or above this score")
    p.add_argument("--high-threshold", type=int, help="score needed for the main list (default 70)")
    p.add_argument("--review-threshold", type=int, help="score needed for needs-review (default 40)")
    p.add_argument("--include-review", action="store_true", default=True,
                   help="show the needs-review section (default on)")
    p.add_argument("--no-review", dest="include_review", action="store_false", help="hide the needs-review section")
    p.add_argument("-v", "--verbose", action="store_true", help="also show rejected domains, sources and notes")
    p.add_argument("--org", action="append", default=[],
                   help="the seed's legal organization name (repeatable); otherwise derived from TLS/CT/RDAP")
    p.add_argument("--brand", action="append", default=[], help="extra brand label for ccTLD permutations (repeatable)")
    p.add_argument("--all-tlds", action="store_true",
                   help="sweep the brand label across every TLD in IANA's list, not just the common ones "
                        "(about 1,400 lookups per brand label)")
    p.add_argument("--whoisxml-search", choices=["current", "historic", "both"],
                   help="WhoisXML reverse WHOIS: search current WHOIS, historic WHOIS, or both (default)")
    p.add_argument("--candidate", action="append", default=[],
                   help="also verify this domain; comma-separated lists allowed (repeatable)")
    p.add_argument("--import", dest="import_files", action="append", default=[], metavar="FILE",
                   help="import candidate domains found by other processes: comma- and/or newline-separated, "
                        "'#' comments allowed, '-' for stdin; each is verified like any discovered domain "
                        "(repeatable)")
    p.add_argument("--attested", dest="attested_files", action="append", default=[], metavar="FILE",
                   help="domains the organization itself states it owns (same format as --import, '-' for stdin): "
                        "always listed as owned, and links to them count like links to the seed (repeatable)")
    p.add_argument("--attested-domain", action="append", default=[], metavar="DOMAIN",
                   help="a domain the organization states it owns; comma-separated lists allowed (repeatable)")
    p.add_argument("--sources", help="comma-separated list of sources to use (see --list-sources)")
    p.add_argument("--skip", default="", help="comma-separated list of sources to skip")
    p.add_argument("--no-hackertarget", action="store_true", help="do not use HackerTarget's free quota")
    p.add_argument("--max-candidates", type=int, default=10000, help="verify at most this many candidates")
    p.add_argument("--concurrency", type=int, help="candidates fingerprinted in parallel")
    p.add_argument("--dns", choices=["auto", "system", "doh"], help="DNS mode (default auto)")
    p.add_argument("--no-tls", action="store_true", help="skip live TLS certificate checks")
    p.add_argument("--no-csp", action="store_true",
                   help="do not turn domains named in the CSP of owned/review domains into candidates")
    p.add_argument("--no-whois", action="store_true",
                   help="skip port-43 WHOIS (.edu, and the fallback when a registrar's RDAP refuses)")
    p.add_argument("--no-gleif", action="store_true",
                   help="do not look up the organization's legal entity, subsidiaries and parent in GLEIF")
    p.add_argument("--no-crtsh-db", action="store_true",
                   help="query crt.sh through its web API only (default: its public database first, port 5432)")
    p.add_argument("--no-cache", action="store_true", help="ignore and do not write the on-disk cache")
    p.add_argument("--no-source-cache", action="store_true",
                   help="do not use a shared source cache found on this machine (sourcecache); go direct")
    p.add_argument("--fresh", action="store_true",
                   help="through the shared source cache: fetch again every answer stored before this run")
    p.add_argument("--cache-ttl", type=int, help="how long cached answers are reused, in hours (default 720 = 30 days)")
    p.add_argument("--idn", choices=["unicode", "punycode"],
                   help="write internationalized domains readably (unicode, default) or in ASCII/Punycode; "
                        "CSV and JSON always carry both in domain_unicode / domain_ascii")
    p.add_argument("--list-sources", action="store_true", help="list candidate sources and whether they are on")
    p.add_argument("--debug", action="store_true", help="debug logging to stderr")
    p.add_argument("--version", action="version", version=BANNER)
    return p


def banner_to_stderr(json_output: bool, stdout_is_terminal: bool) -> bool:
    """Copy the root-check banner to stderr only when the user can't already
    see it: JSON output (no banner in it), or a table going to a file/pipe."""
    return json_output or not stdout_is_terminal


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Announce name and version on every run (stderr keeps --json output clean).
    from .banner import show as show_banner

    show_banner()
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    # httpx logs every request URL at INFO; keep it quiet (URLs can carry keys).
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    if args.no_source_cache:
        import os

        os.environ["DOMAINFINDER_SOURCE_CACHE"] = "off"
    settings = Settings.from_env()
    if args.high_threshold is not None:
        settings.high_threshold = args.high_threshold
    if args.review_threshold is not None:
        settings.review_threshold = args.review_threshold
    if args.no_hackertarget:
        settings.hackertarget = False
    if args.concurrency:
        settings.concurrency = args.concurrency
    if args.dns:
        settings.dns_mode = args.dns
    if args.no_tls:
        settings.tls_check = False
    if args.no_gleif:
        settings.gleif = False
    if args.no_whois:
        settings.whois = False
    if args.no_crtsh_db:
        settings.crtsh_db = False
    if args.no_csp:
        settings.csp_discovery = False
    if args.all_tlds:
        settings.all_tlds = True
    if args.whoisxml_search:
        settings.whoisxml_search = args.whoisxml_search
    if args.no_cache:
        settings.use_cache = False
    if args.fresh:
        settings.fresh = True
    if args.cache_ttl is not None:
        settings.cache_ttl_hours = args.cache_ttl
    if args.idn:
        settings.idn = args.idn

    from rich.console import Console

    out = Console(soft_wrap=False)
    if not out.is_terminal:
        out = Console(soft_wrap=False, width=180)  # files and pipes: room for evidence
    err = Console(stderr=True)

    if args.list_sources:
        from .sources import ALL_SOURCES

        for cls in ALL_SOURCES:
            s = cls(settings)
            state = "on" if s.enabled() else f"off ({s.disabled_reason()})"
            print(f"{s.name:15} {'paid' if s.paid else 'free':5} {s.description}\n{'':21} {state}")
        return 0

    if not args.domain:
        build_parser().print_usage(sys.stderr)
        return 2
    seed = registrable(args.domain)
    supplied = args.domain.strip()
    if not seed:
        err.print(f"[red]Not a registrable domain: {args.domain}[/red]")
        return 2

    from .pipeline import run
    from .report import print_table, to_csv, to_json

    if settings.source_proxy or settings.dns_server or settings.web_proxy or settings.nameserver_proxy:
        from .source_proxy import problem

        why = asyncio.run(problem(settings))
        if why:
            err.print(f"[red]{why}[/red]")
            return 2

    from .candidates_io import parse_domain_list, read_domain_file

    manual: list[str] = []
    for value in args.candidate:
        res = parse_domain_list(value, "--candidate")
        manual += res.domains
        for bad in res.invalid:
            err.print(f"[yellow]--candidate: skipping '{bad}' (not a domain name)[/yellow]")
    imported: list[tuple[str, str]] = []
    import_notes: list[str] = []
    for path in args.import_files:
        try:
            res = read_domain_file(path)
        except OSError as e:
            err.print(f"[red]--import: cannot read {path}: {e.strerror or e}[/red]")
            return 2
        imported += [(d, res.source) for d in res.domains]
        import_notes.append(res.summary())
        err.print(res.summary())

    attested: list[tuple[str, str]] = []
    for value in args.attested_domain:
        res = parse_domain_list(value, "--attested-domain", "attested")
        attested += [(d, "--attested-domain") for d in res.domains]
        for bad in res.invalid:
            err.print(f"[yellow]--attested-domain: skipping '{bad}' (not a domain name)[/yellow]")
    for path in args.attested_files:
        try:
            res = read_domain_file(path, "attested")
        except OSError as e:
            err.print(f"[red]--attested: cannot read {path}: {e.strerror or e}[/red]")
            return 2
        attested += [(d, res.source) for d in res.domains]
        import_notes.append(res.summary())
        err.print(res.summary())

    only = [s.strip() for s in args.sources.split(",")] if args.sources else None
    skip = [s.strip() for s in args.skip.split(",") if s.strip()]

    status = err.status(f"fingerprinting {seed}…") if err.is_terminal else None

    def progress(stage: str, done: int, total: int):
        msg = f"{stage} {done}/{total}" if total else stage
        if status:
            status.update(msg)
        elif args.debug:
            err.print(msg)

    try:
        if status:
            status.start()
        rep = asyncio.run(run(
            supplied, settings, user_orgs=args.org, extra_brands=args.brand, only_sources=only,
            skip_sources=skip, extra_candidates=manual, imported_candidates=imported,
            import_notes=import_notes, max_candidates=args.max_candidates,
            progress=progress, attested=attested,
        ))
    except KeyboardInterrupt:
        err.print("[red]interrupted[/red]")
        return 130
    finally:
        if status:
            status.stop()

    if args.min_score is not None:
        from .models import Classification

        rep.results = [r for r in rep.results
                       if r.classification is not Classification.OWNED or r.score >= args.min_score]

    if args.json:
        sys.stdout.write(to_json(rep, include_rejected=args.verbose, idn=settings.idn) + "\n")
    else:
        print_table(rep, out, include_review=args.include_review, verbose=args.verbose, idn=settings.idn)

    from .report import parent_panel, root_panel

    for banner in (root_panel(rep, settings.idn), parent_panel(rep, settings.idn)):
        if banner is not None and banner_to_stderr(args.json, out.is_terminal):
            err.print(banner)

    if args.output:
        suffix = args.output.suffix.lower()
        if suffix == ".json":
            args.output.write_text(to_json(rep, include_rejected=True, include_fingerprints=True, idn=settings.idn),
                                   encoding="utf-8")
        else:
            # UTF-8 with a byte-order mark, so Excel shows 信息 instead of mojibake.
            args.output.write_text(to_csv(rep, include_rejected=args.verbose, idn=settings.idn), encoding="utf-8-sig")
        err.print(f"wrote {args.output}")
    # Exit code 3: the run finished, but the supplied root looks wrong.
    return 3 if rep.root_check and rep.root_check.status == "wrong" else 0
