#!/usr/bin/env python3
"""Decompress DMARC aggregate reports (.zip, .xml.gz) and check them against RFC 7489.

Usage:
    python3 analyze_dmarc.py [RECEIVED_DIR] [-o OUTPUT_DIR]

Defaults:
    RECEIVED_DIR  ./received        (next to this script)
    OUTPUT_DIR    ./dmarc-analysis  (next to this script)

Outputs:
    OUTPUT_DIR/xml/         decompressed XML reports
    OUTPUT_DIR/analysis.md  per-report findings and summary table

Exit status: 1 if any ERROR-level finding exists, 0 otherwise.

Limitation: organizational domains are approximated with a short list of
multi-label public suffixes instead of the full Public Suffix List.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
MAX_XML_BYTES = 50 * 1024 * 1024
# reporter!domain!begin!end.ext  (RFC 7489 section 7.2.1.1 naming suggestion)
FILENAME_RE = re.compile(r"^(?P<reporter>[^!]+)!(?P<domain>[^!]+)!(?P<begin>\d+)!(?P<end>\d+)\.")

POLICIES = {"none", "quarantine", "reject"}
DISPOSITIONS = {"none", "quarantine", "reject"}
ALIGNMENT = {"r", "s"}
DKIM_RESULTS = {"none", "pass", "fail", "policyerror", "neutral", "temperror", "permerror"}
SPF_RESULTS = {"none", "neutral", "pass", "fail", "softfail", "temperror", "permerror"}
SPF_SCOPES = {"helo", "mfrom"}
EVAL_RESULTS = {"pass", "fail"}
FO_VALUES = {"0", "1", "d", "s"}
MULTI_LABEL_SUFFIXES = {
    "co.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp",
    "com.br", "co.nz", "co.za", "com.cn",
}


@dataclass
class Finding:
    level: str  # "ERROR" or "WARN"
    message: str


@dataclass
class ReportResult:
    name: str
    xml_path: Path | None = None
    findings: list[Finding] = field(default_factory=list)
    org: str | None = None
    domain: str | None = None
    messages: int = 0
    dmarc_failed: int = 0

    def error(self, msg: str) -> None:
        self.findings.append(Finding("ERROR", msg))

    def warn(self, msg: str) -> None:
        self.findings.append(Finding("WARN", msg))

    @property
    def error_count(self) -> int:
        return sum(f.level == "ERROR" for f in self.findings)

    @property
    def warn_count(self) -> int:
        return sum(f.level == "WARN" for f in self.findings)


# ---------------------------------------------------------------- helpers

def org_domain(domain: str) -> str:
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def aligned(auth_domain: str, header_from: str, mode: str) -> bool:
    """RFC 7489 section 3.1: strict = exact match, relaxed = same organizational domain."""
    a = auth_domain.lower().strip(".")
    h = header_from.lower().strip(".")
    return a == h if mode == "s" else org_domain(a) == org_domain(h)


def text(el: ET.Element | None, path: str) -> str | None:
    if el is None:
        return None
    node = el.find(path)
    if node is None or node.text is None or not node.text.strip():
        return None
    return node.text.strip()


def stem_of(path: Path) -> str:
    for ext in (".xml.gz", ".zip", ".gz", ".xml"):
        if path.name.endswith(ext):
            return path.name[: -len(ext)]
    return path.name


def _read_limited(fobj) -> bytes:
    with fobj:
        data = fobj.read(MAX_XML_BYTES + 1)
    if len(data) > MAX_XML_BYTES:
        raise ValueError(f"decompressed document exceeds {MAX_XML_BYTES} bytes")
    return data


# ---------------------------------------------------------------- decompression

def decompress(archive: Path, out_dir: Path) -> list[Path]:
    """Write every document inside archive to out_dir. Returns the written paths.

    Output names are built from our own stem, never from archive member names,
    so a hostile member path cannot escape out_dir.
    """
    stem = stem_of(archive)
    out_dir.mkdir(parents=True, exist_ok=True)

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            paths = []
            for i, member in enumerate(members):
                data = _read_limited(zf.open(member))
                name = f"{stem}.xml" if len(members) == 1 else f"{stem}.{i}.xml"
                target = out_dir / name
                target.write_bytes(data)
                paths.append(target)
            return paths

    if archive.name.endswith(".gz"):
        with gzip.open(archive, "rb") as f:
            data = _read_limited(f)
        target = out_dir / f"{stem}.xml"
        target.write_bytes(data)
        return [target]

    raise ValueError("unsupported archive type (expected .zip or .gz)")


def load_xml(path: Path) -> ET.Element:
    data = path.read_bytes()
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("document declares a DTD or entities; refusing to parse")
    root = ET.fromstring(data)
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


# ---------------------------------------------------------------- checks

def check_metadata(root: ET.Element, name: str, res: ReportResult, seen_ids: dict[str, str]) -> None:
    meta = root.find("report_metadata")
    if meta is None:
        res.error("<report_metadata> missing")
        return

    res.org = text(meta, "org_name")
    for tag in ("org_name", "email", "report_id"):
        if text(meta, tag) is None:
            res.error(f"report_metadata/{tag} missing or empty")

    rid = text(meta, "report_id")
    if rid is not None:
        if rid in seen_ids:
            res.warn(f"report_id {rid} already appeared in {seen_ids[rid]}")
        else:
            seen_ids[rid] = name

    begin = text(meta, "date_range/begin")
    end = text(meta, "date_range/end")
    if begin is None or end is None:
        res.error("report_metadata/date_range begin or end missing")
    elif not (begin.isdigit() and end.isdigit()):
        res.error(f"date_range begin/end are not integers ({begin!r}, {end!r})")
    elif int(begin) > int(end):
        res.error(f"date_range begin ({begin}) is after end ({end})")

    m = FILENAME_RE.match(name)
    if not m:
        res.warn("file name does not follow reporter!domain!begin!end.ext")
    elif begin is not None and end is not None and (m["begin"], m["end"]) != (begin, end):
        res.warn(f"date_range {begin}-{end} differs from file name {m['begin']}-{m['end']}")


def check_policy(root: ET.Element, name: str, res: ReportResult) -> dict | None:
    pol = root.find("policy_published")
    if pol is None:
        res.error("<policy_published> missing")
        return None

    domain = text(pol, "domain")
    if domain is None:
        res.error("policy_published/domain missing")
    res.domain = domain

    p = text(pol, "p")
    if p is None:
        res.error("policy_published/p missing (required)")
    elif p not in POLICIES:
        res.error(f"policy_published/p = {p!r}, must be none|quarantine|reject")

    sp = text(pol, "sp")
    if sp is not None and sp not in POLICIES:
        res.error(f"policy_published/sp = {sp!r}, must be none|quarantine|reject")

    np_ = text(pol, "np")
    if np_ is not None and np_ not in POLICIES:
        res.error(f"policy_published/np = {np_!r}, must be none|quarantine|reject")

    adkim = text(pol, "adkim") or "r"
    aspf = text(pol, "aspf") or "r"
    for tag, val in (("adkim", adkim), ("aspf", aspf)):
        if val not in ALIGNMENT:
            res.error(f"policy_published/{tag} = {val!r}, must be r|s")

    pct = 100
    pct_raw = text(pol, "pct")
    if pct_raw is not None:
        if pct_raw.isdigit() and int(pct_raw) <= 100:
            pct = int(pct_raw)
        else:
            res.error(f"policy_published/pct = {pct_raw!r}, must be an integer 0-100")

    fo = text(pol, "fo")
    if fo is not None and any(v not in FO_VALUES for v in fo.split(":")):
        res.error(f"policy_published/fo = {fo!r}, values must be 0|1|d|s separated by ':'")

    fm = FILENAME_RE.match(name)
    if fm and domain is not None and fm["domain"].lower() != domain.lower():
        res.warn(f"policy domain {domain} differs from file name domain {fm['domain']}")

    if domain is None or p not in POLICIES:
        return None
    return {
        "domain": domain,
        "p": p,
        "sp": sp or p,          # RFC 7489: sp defaults to p
        "adkim": adkim,
        "aspf": aspf,
        "pct": pct,
    }


def check_record(rec: ET.Element, where: str, policy: dict | None, res: ReportResult) -> None:
    row = rec.find("row")
    if row is None:
        res.error(f"{where}: <row> missing")
        return

    ip = text(row, "source_ip")
    if ip is None:
        res.error(f"{where}: source_ip missing")
    else:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            res.error(f"{where}: source_ip {ip!r} is not a valid IP address")

    count_raw = text(row, "count")
    if count_raw is None or not count_raw.isdigit():
        res.error(f"{where}: count missing or not a non-negative integer")
        count = 0
    else:
        count = int(count_raw)
        if count == 0:
            res.warn(f"{where}: count is 0")
    res.messages += count

    pe = row.find("policy_evaluated")
    disp = eval_dkim = eval_spf = None
    has_reason = False
    if pe is None:
        res.error(f"{where}: policy_evaluated missing")
    else:
        disp = text(pe, "disposition")
        eval_dkim = text(pe, "dkim")
        eval_spf = text(pe, "spf")
        has_reason = pe.find("reason") is not None
        if disp not in DISPOSITIONS:
            res.error(f"{where}: policy_evaluated/disposition = {disp!r}, must be none|quarantine|reject")
        for label, val in (("dkim", eval_dkim), ("spf", eval_spf)):
            if val not in EVAL_RESULTS:
                res.error(f"{where}: policy_evaluated/{label} = {val!r}, must be pass|fail")

    ids = rec.find("identifiers")
    header_from = text(ids, "header_from")
    if header_from is None:
        res.error(f"{where}: identifiers/header_from missing (required)")

    auth = rec.find("auth_results")
    if auth is None:
        res.error(f"{where}: auth_results missing")
        return

    dkim_auth = []
    dkim_els = auth.findall("dkim")
    if not dkim_els:
        res.error(f"{where}: auth_results has no dkim element (at least one required)")
    for d in dkim_els:
        dom, result = text(d, "domain"), text(d, "result")
        if dom is None:
            res.error(f"{where}: auth_results/dkim/domain missing")
        if result not in DKIM_RESULTS:
            res.error(f"{where}: auth_results/dkim/result = {result!r} is not a valid DKIM result")
        dkim_auth.append((dom, result))

    spf_auth = []
    spf_els = auth.findall("spf")
    if not spf_els:
        res.error(f"{where}: auth_results has no spf element (at least one required)")
    for s in spf_els:
        dom, result, scope = text(s, "domain"), text(s, "result"), text(s, "scope")
        if dom is None:
            res.error(f"{where}: auth_results/spf/domain missing")
        if result not in SPF_RESULTS:
            res.error(f"{where}: auth_results/spf/result = {result!r} is not a valid SPF result")
        if scope is not None and scope not in SPF_SCOPES:
            res.error(f"{where}: auth_results/spf/scope = {scope!r}, must be helo|mfrom")
        spf_auth.append((dom, result))

    # Alignment-dependent checks need a usable policy and header_from.
    if policy is None or header_from is None:
        return

    dkim_pass = any(
        result == "pass" and dom is not None and aligned(dom, header_from, policy["adkim"])
        for dom, result in dkim_auth
    )
    spf_pass = any(
        result == "pass" and dom is not None and aligned(dom, header_from, policy["aspf"])
        for dom, result in spf_auth
    )
    dmarc_pass = dkim_pass or spf_pass

    if eval_dkim in EVAL_RESULTS:
        expected = "pass" if dkim_pass else "fail"
        if eval_dkim != expected:
            res.error(
                f"{where}: policy_evaluated/dkim = {eval_dkim} but DKIM auth results give "
                f"{expected} after alignment (header_from {header_from}, adkim={policy['adkim']})"
            )
    if eval_spf in EVAL_RESULTS:
        expected = "pass" if spf_pass else "fail"
        if eval_spf != expected:
            res.error(
                f"{where}: policy_evaluated/spf = {eval_spf} but SPF auth results give "
                f"{expected} after alignment (header_from {header_from}, aspf={policy['aspf']})"
            )

    if org_domain(header_from) != org_domain(policy["domain"]):
        res.warn(f"{where}: header_from {header_from} is outside published domain {policy['domain']}")

    if not dmarc_pass:
        res.dmarc_failed += count

    if disp in DISPOSITIONS:
        is_subdomain = header_from.lower() != policy["domain"].lower()
        applicable = policy["sp"] if is_subdomain else policy["p"]
        expected_disp = "none" if dmarc_pass else applicable
        sampled_out = disp == "none" and policy["pct"] < 100
        if disp != expected_disp and not has_reason and not sampled_out:
            res.error(
                f"{where}: disposition = {disp} but DMARC {'passed' if dmarc_pass else 'failed'} "
                f"and policy is {applicable} (expected {expected_disp}); no <reason> given"
            )


def check_report(name: str, xml_path: Path, seen_ids: dict[str, str]) -> ReportResult:
    res = ReportResult(name=name, xml_path=xml_path)
    try:
        root = load_xml(xml_path)
    except (ET.ParseError, ValueError) as exc:
        res.error(f"XML does not parse: {exc}")
        return res

    if root.tag != "feedback":
        res.error(f"root element is <{root.tag}>, expected <feedback>")
        return res

    version = text(root, "version")
    if version is None:
        res.warn("<version> missing")
    elif version != "1.0":
        res.warn(f"<version> is {version!r}; RFC 7489 defines 1.0")

    check_metadata(root, name, res, seen_ids)
    policy = check_policy(root, name, res)

    records = root.findall("record")
    if not records:
        res.warn("report contains no <record> elements")
    for i, rec in enumerate(records, 1):
        check_record(rec, f"record {i}", policy, res)

    return res


# ---------------------------------------------------------------- output

def write_markdown(results: list[ReportResult], out_path: Path) -> None:
    lines = ["# DMARC report analysis", ""]
    lines += [
        "| File | Reporter | Messages | DMARC-failed | Errors | Warnings |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| {r.name} | {r.org or '?'} | {r.messages} | {r.dmarc_failed} | "
            f"{r.error_count} | {r.warn_count} |"
        )
    lines.append("")

    for r in results:
        lines.append(f"## {r.name}")
        if not r.findings:
            lines.append("No violations found.")
        for f in r.findings:
            lines.append(f"- **{f.level}** {f.message}")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Decompress and validate DMARC aggregate reports.")
    ap.add_argument("received", nargs="?", type=Path, default=SCRIPT_DIR / "received")
    ap.add_argument("-o", "--output", type=Path, default=SCRIPT_DIR / "dmarc-analysis")
    args = ap.parse_args(argv)

    archives = sorted(
        p for p in args.received.iterdir()
        if p.is_file() and p.name.endswith((".zip", ".gz"))
    )
    if not archives:
        print(f"No .zip or .gz reports found in {args.received}", file=sys.stderr)
        return 2

    xml_dir = args.output / "xml"
    seen_ids: dict[str, str] = {}
    results: list[ReportResult] = []

    for archive in archives:
        try:
            xml_paths = decompress(archive, xml_dir)
        except (OSError, zipfile.BadZipFile, ValueError, EOFError) as exc:
            failed = ReportResult(name=archive.name)
            failed.error(f"could not decompress: {exc}")
            results.append(failed)
            continue
        for xml_path in xml_paths:
            results.append(check_report(archive.name, xml_path, seen_ids))

    args.output.mkdir(parents=True, exist_ok=True)
    out_md = args.output / "analysis.md"
    write_markdown(results, out_md)

    total_errors = 0
    for r in results:
        total_errors += r.error_count
        status = "OK" if not r.findings else f"{r.error_count} error(s), {r.warn_count} warning(s)"
        print(f"{r.name}: {status}")
        for f in r.findings:
            print(f"    {f.level}: {f.message}")

    print(f"\nWrote {out_md}")
    print(f"Decompressed XML in {xml_dir}")
    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())
