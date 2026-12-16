"""dns-spf-dmarc-inspector: grade the SPF, DKIM and DMARC TXT records of a domain, offline from a zone-style or JSON file."""
from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import re
import shutil
import subprocess
import sys

__version__ = "0.1.0"

SEVERITY_ORDER = {"error": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
FAILING = {"error", "high", "medium"}
GRADES = "ABCDF"
LOOKUP_MECHS = {"include", "a", "mx", "ptr", "exists"}
SPF_MECHS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9_%{}+=.-]+)$")
ZONE_LINE = re.compile(r"^(\S+)\s+(?:(\d+)\s+)?(?:(IN|CH|HS)\s+)?(?:(\d+)\s+)?TXT\s+(.*)$", re.I)
CHUNK = re.compile(r'"((?:[^"\\]|\\.)*)"')
MAILTO = re.compile(r"^mailto:([^@\s!,]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?:!\d+[kmgt]?)?$", re.I)
DMARC_TAGS = {"v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "np", "psd", "t"}


class InputError(ValueError):
    pass


# ---------------------------------------------------------------- loading

def _unescape(chunk: str) -> str:
    return re.sub(r"\\(\d{3}|.)", lambda m: chr(int(m.group(1))) if m.group(1).isdigit() else m.group(1), chunk)


def parse_zone(text: str) -> dict[str, list[dict]]:
    """Parse `<name> [ttl] [IN] TXT "chunk" "chunk"` lines into {name: [{"value", "chunks", "line"}]}."""
    records: dict[str, list[dict]] = {}
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        m = ZONE_LINE.match(line)
        if not m:
            raise InputError(f"line {no}: expected '<name> TXT \"<value>\"'")
        chunks = [_unescape(c) for c in CHUNK.findall(m.group(5))]
        if not chunks:
            raise InputError(f"line {no}: TXT value must be in double quotes")
        name = m.group(1).rstrip(".").lower()
        records.setdefault(name, []).append({"value": "".join(chunks), "chunks": chunks, "line": no})
    return records


def parse_json(text: str) -> dict[str, list[dict]]:
    """Accept {"domain": "...", "spf": "...", "dmarc": "...", "dkim": {"selector": "..."}}."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise InputError("JSON input must be an object")
    domain = str(data.get("domain", "example.com")).rstrip(".").lower()
    records: dict[str, list[dict]] = {}

    def put(name: str, value) -> None:
        for v in value if isinstance(value, list) else [value]:
            records.setdefault(name, []).append({"value": str(v), "chunks": [str(v)], "line": 0})

    if data.get("spf") is not None:
        put(domain, data["spf"])
    if data.get("dmarc") is not None:
        put(f"_dmarc.{domain}", data["dmarc"])
    dkim = data.get("dkim") or {}
    if not isinstance(dkim, dict):
        raise InputError('"dkim" must map selector names to record values')
    for sel, value in dkim.items():
        put(f"{sel}._domainkey.{domain}", value)
    for name, value in (data.get("extra") or {}).items():
        put(name.rstrip(".").lower(), value)
    return records


def load(text: str) -> dict[str, list[dict]]:
    return parse_json(text) if text.lstrip().startswith("{") else parse_zone(text)


def live_lookup(domain: str, selectors: list[str]) -> dict[str, list[dict]]:
    """Query TXT records with the system's dig or nslookup. Only use it on domains you own."""
    names = [domain, f"_dmarc.{domain}"] + [f"{s}._domainkey.{domain}" for s in selectors]
    dig, nslookup = shutil.which("dig"), shutil.which("nslookup")
    if not dig and not nslookup:
        raise InputError("--live needs `dig` or `nslookup` on PATH")
    records: dict[str, list[dict]] = {}
    for name in names:
        cmd = [dig, "+short", "TXT", name] if dig else [nslookup, "-type=TXT", name]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise InputError(f"lookup of {name} failed: {exc}") from None
        for line in out.splitlines():
            if not dig:
                if "text =" not in line:
                    continue
                line = line.split("text =", 1)[1]
            chunks = [_unescape(c) for c in CHUNK.findall(line)]
            if chunks:
                records.setdefault(name, []).append({"value": "".join(chunks), "chunks": chunks, "line": 0})
    return records


def domains_in(records: dict[str, list[dict]]) -> list[str]:
    found: list[str] = []
    for name, recs in records.items():
        if name.startswith("_dmarc."):
            d = name[len("_dmarc."):]
        elif "._domainkey." in name:
            d = name.split("._domainkey.", 1)[1]
        elif "._report._dmarc." in name:
            continue
        elif any(r["value"].lower().startswith("v=spf1") for r in recs):
            d = name
        else:
            continue
        if d not in found:
            found.append(d)
    # an SPF record that is only pulled in by another domain's include is not a domain to grade
    included = set()
    for d in found:
        for r in records.get(d, []):
            included.update(t.split(":", 1)[1].lower() for t in r["value"].split()
                            if t.lower().lstrip("+-~?").startswith("include:"))
    return [d for d in found if d not in included or f"_dmarc.{d}" in records] or found


# ---------------------------------------------------------------- SPF

def _valid_domain(d: str) -> bool:
    return bool(d) and bool(DOMAIN_RE.match(d)) and ".." not in d


def _cidr(spec: str, v6: bool) -> str | None:
    """Validate a//cidr4//cidr6 suffixes on a and mx; returns an error or None."""
    for part, limit in zip(spec.split("//"), (128,) if v6 else (32, 128)):
        if part and (not part.isdigit() or int(part) > limit):
            return f"CIDR length /{part} is invalid"
    return None


def spf_lookups(value: str, records: dict[str, list[dict]], seen: set[str] | None = None) -> tuple[int, int, int]:
    """Count DNS-querying terms, following includes and redirects that exist in the input.
    Returns (lookups, includes resolved from input, includes not in input)."""
    seen = set() if seen is None else seen
    total = resolved = missing = 0
    for term in value.split()[1:]:
        m = re.match(r"^([a-z0-9]+)([:=/]?)([^/]*)", term.lower().lstrip("+-~?"))
        if not m:
            continue
        name, sep, arg = m.groups()
        if name in LOOKUP_MECHS or (name == "redirect" and sep == "="):
            total += 1
        if name in ("include", "redirect") and arg:
            target = arg.rstrip(".")
            sub = [r["value"] for r in records.get(target, []) if r["value"].lower().startswith("v=spf1")]
            if sub and target not in seen:
                seen.add(target)
                n, r2, m2 = spf_lookups(sub[0], records, seen)
                total, resolved, missing = total + n, resolved + 1 + r2, missing + m2
            elif not sub:
                missing += 1
    return total, resolved, missing


def check_spf(domain: str, records: dict[str, list[dict]]) -> dict:
    findings: list[dict] = []

    def add(sev: str, code: str, msg: str) -> None:
        findings.append({"severity": sev, "code": code, "message": msg})

    spf = [r for r in records.get(domain, []) if r["value"].lower().startswith("v=spf1")]
    near = [r for r in records.get(domain, []) if r["value"].lower().startswith("spf") or "v=spf" in r["value"].lower()]
    result = {"record": None, "lookups": None, "findings": findings}
    if not spf:
        if near:
            add("error", "bad-version", f"'{near[0]['value'][:40]}' is not a valid SPF record; it must start with v=spf1")
        else:
            add("high", "no-spf", "no SPF record; anyone can claim to send mail as this domain")
        return result
    if len(spf) > 1:
        add("error", "multiple-spf", f"{len(spf)} SPF records; receivers return permerror, publish exactly one")
    rec = spf[0]
    value = rec["value"]
    result["record"] = value
    for c in rec["chunks"]:
        if len(c.encode()) > 255:
            add("error", "chunk-too-long", "a TXT string is over 255 bytes; split it into quoted chunks")
    if len(value.encode()) > 450:
        add("low", "long-record", f"record is {len(value.encode())} bytes; large answers can fall back to TCP")
    terms = value.split()
    if terms[0].lower() != "v=spf1":
        add("error", "bad-version", f"version tag {terms[0]!r} must be v=spf1 followed by a space")
    elif terms[0] != "v=spf1":
        add("low", "version-case", "write the version as lowercase v=spf1")
    all_term, all_index, redirect, broad = None, None, None, []
    for i, term in enumerate(terms[1:], 1):
        if "=" in term and not re.match(r"^[+\-~?]?[a-z0-9]+[:/]", term, re.I):
            key, _, arg = term.partition("=")
            key = key.lower()
            if key in ("redirect", "exp"):
                if not _valid_domain(arg):
                    add("error", "bad-domain", f"{key}= needs a domain, got {arg!r}")
                if key == "redirect":
                    redirect = arg
            elif not re.match(r"^[a-z][a-z0-9_.-]*$", key):
                add("error", "bad-term", f"{term!r} is not a valid SPF term")
            else:
                add("info", "unknown-modifier", f"modifier {key}= is not standard and is ignored")
            continue
        qual = term[0] if term[0] in "+-~?" else "+"
        body = term[1:] if term[0] in "+-~?" else term
        mech, sep, arg = body.partition(":")
        mech_l = mech.lower()
        if "/" in mech_l and mech_l.split("/", 1)[0] in ("a", "mx"):
            mech_l, cidr = mech_l.split("/", 1)
            if (err := _cidr(cidr, False)):
                add("error", "bad-cidr", f"{term}: {err}")
        if mech_l not in SPF_MECHS:
            add("error", "unknown-mechanism", f"{term!r} is not an SPF mechanism (typo?); receivers return permerror")
            continue
        if all_index is not None:
            add("medium", "after-all", f"{term!r} comes after 'all' and is never evaluated")
        if mech_l == "all":
            all_term, all_index = term, i
            if sep:
                add("error", "bad-term", "'all' takes no argument")
        elif mech_l in ("include", "exists"):
            if not arg or not _valid_domain(arg):
                add("error", "bad-domain", f"{mech_l}: needs a domain, got {arg!r}")
        elif mech_l in ("a", "mx") and sep:
            dom, _, cidr = arg.partition("/")
            if not _valid_domain(dom):
                add("error", "bad-domain", f"{term}: {dom!r} is not a domain")
            if cidr and (err := _cidr(cidr, False)):
                add("error", "bad-cidr", f"{term}: {err}")
        elif mech_l == "ptr":
            add("medium", "ptr-deprecated", "ptr is deprecated (RFC 7208 5.5) and slow; list the sending IPs instead")
        elif mech_l in ("ip4", "ip6"):
            try:
                net = (ipaddress.IPv4Network if mech_l == "ip4" else ipaddress.IPv6Network)(arg, strict=False)
            except ValueError:
                add("error", "bad-ip", f"{term}: {arg!r} is not a valid {mech_l} address or range")
                continue
            if qual == "+" and net.prefixlen < (16 if mech_l == "ip4" else 32):
                broad.append(term)
        if qual == "+" and mech_l == "all":
            add("error", "plus-all", f"'{term}' authorises every server on the internet to send as {domain}")
        elif qual == "?" and mech_l == "all":
            add("high", "neutral-all", "'?all' is neutral: unlisted senders are not rejected or marked, so SPF protects nothing")
        elif qual == "~" and mech_l == "all":
            add("low", "softfail-all", "'~all' only marks unlisted senders; switch to -all once every sender is listed")
    for term in broad:
        add("high", "broad-range", f"{term} allows a huge address range; anyone in it can pass SPF")
    if all_term is None and redirect is None:
        add("medium", "no-all", "no 'all' or redirect=; unlisted senders get neutral, so end the record with -all")
    if all_term is not None and redirect is not None:
        add("low", "redirect-ignored", "redirect= is ignored when the record has an 'all' mechanism")
    lookups, resolved, missing = spf_lookups(value, records)
    result["lookups"] = {"count": lookups, "resolved_includes": resolved, "unresolved_includes": missing}
    if lookups > 10:
        add("error", "too-many-lookups", f"{lookups} DNS lookups, the limit is 10; receivers return permerror and SPF fails")
    elif missing and lookups >= 8:
        add("medium", "lookups-near-limit", f"{lookups} lookups before counting {missing} include(s) not in the input; "
                                            "you are probably over the limit of 10")
    if missing:
        add("info", "offline-limits", f"{missing} include target(s) not in the input; their lookups and void "
                                      "lookups (max 2) can't be counted offline")
    return result


# ---------------------------------------------------------------- DMARC

def _tags(value: str) -> list[tuple[str, str]]:
    out = []
    for part in value.split(";"):
        part = part.strip()
        if part:
            k, _, v = part.partition("=")
            out.append((k.strip().lower(), v.strip()))
    return out


def check_dmarc(domain: str, records: dict[str, list[dict]]) -> dict:
    findings: list[dict] = []

    def add(sev: str, code: str, msg: str) -> None:
        findings.append({"severity": sev, "code": code, "message": msg})

    name = f"_dmarc.{domain}"
    recs = [r for r in records.get(name, []) if "v=dmarc1" in r["value"].lower().replace(" ", "")]
    others = [r for r in records.get(name, []) if r not in recs]
    result = {"name": name, "record": None, "policy": None, "findings": findings}
    misplaced = [r for r in records.get(domain, []) if r["value"].lower().replace(" ", "").startswith("v=dmarc1")]
    if not recs:
        if others:
            add("error", "bad-version", f"record at {name} must start with v=DMARC1;")
        elif misplaced:
            add("error", "wrong-name", f"DMARC record is published at {domain}; it must live at {name}")
        else:
            add("high", "no-dmarc", f"no DMARC record at {name}; spoofed mail is not rejected and you get no reports")
        return result
    if len(recs) > 1:
        add("error", "multiple-dmarc", f"{len(recs)} DMARC records; receivers ignore all of them, publish exactly one")
    value = recs[0]["value"]
    result["record"] = value
    tags = _tags(value)
    if not tags or tags[0] != ("v", "DMARC1"):
        add("error", "bad-version", "v=DMARC1 must be the first tag, spelled exactly")
    seen: dict[str, str] = {}
    for k, v in tags:
        if k in seen:
            add("error", "duplicate-tag", f"tag {k}= appears more than once")
        seen[k] = v
        if k not in DMARC_TAGS:
            add("low", "unknown-tag", f"tag {k}= is not part of DMARC and is ignored")
    p = seen.get("p")
    if p is None:
        add("error", "no-policy", "p= is required (none, quarantine or reject); without it the record is invalid")
    elif p.lower() not in ("none", "quarantine", "reject"):
        add("error", "bad-policy", f"p={p} must be none, quarantine or reject")
    else:
        result["policy"] = p.lower()
        if p.lower() == "none":
            add("medium", "monitor-only", "p=none only monitors; spoofed mail is still delivered. Move to quarantine, then reject")
        elif p.lower() == "quarantine":
            add("low", "quarantine", "p=quarantine sends spoofs to spam; p=reject is the end goal")
    sp = seen.get("sp")
    if sp is not None:
        if sp.lower() not in ("none", "quarantine", "reject"):
            add("error", "bad-policy", f"sp={sp} must be none, quarantine or reject")
        elif sp.lower() == "none" and p and p.lower() in ("quarantine", "reject"):
            add("medium", "weak-subdomains", "sp=none leaves subdomains open to spoofing even though p= is enforcing")
    if "pct" in seen:
        pct = seen["pct"]
        if not pct.isdigit() or int(pct) > 100:
            add("error", "bad-pct", f"pct={pct} must be a whole number from 0 to 100")
        elif int(pct) < 100 and p and p.lower() != "none":
            add("medium", "partial-pct", f"pct={pct} applies the policy to only {pct}% of failing mail")
    for key in ("rua", "ruf"):
        if key in seen:
            for uri in [u.strip() for u in seen[key].split(",") if u.strip()]:
                m = MAILTO.match(uri)
                if not m:
                    add("error", "bad-uri", f"{key}= entry {uri!r} must be mailto:user@domain")
                elif not (m.group(2).lower() == domain or m.group(2).lower().endswith("." + domain)):
                    auth = f"{domain}._report._dmarc.{m.group(2).lower()}"
                    if records and auth not in records:
                        add("info", "external-reports", f"{key} goes to {m.group(2)}, which must publish {auth} "
                                                        "(not in the input)")
    if "rua" not in seen:
        add("medium", "no-rua", "no rua= address, so you never see who is sending as your domain")
    if "ruf" in seen:
        add("info", "ruf-set", "ruf= failure reports can contain message content; few receivers send them")
    for key in ("adkim", "aspf"):
        if key in seen and seen[key].lower() not in ("r", "s"):
            add("error", "bad-alignment", f"{key}={seen[key]} must be r (relaxed) or s (strict)")
    if "fo" in seen and not all(x.strip() in ("0", "1", "d", "s") for x in seen["fo"].split(":")):
        add("error", "bad-fo", f"fo={seen['fo']} must be a colon list of 0, 1, d, s")
    if "ri" in seen and not seen["ri"].isdigit():
        add("error", "bad-ri", f"ri={seen['ri']} must be a number of seconds")
    return result


# ---------------------------------------------------------------- DKIM

def _der_len(buf: bytes, i: int) -> tuple[int, int]:
    n = buf[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    return int.from_bytes(buf[i + 1:i + 1 + k], "big"), i + 1 + k


def rsa_bits(der: bytes) -> tuple[int, bool]:
    """Return (modulus bits, exact). Parses SubjectPublicKeyInfo or bare RSAPublicKey; estimates on failure."""
    try:
        i = 0
        stack = 0
        while stack < 4:
            tag = der[i]
            length, i = _der_len(der, i + 1)
            if tag == 0x30:  # SEQUENCE: step inside
                stack += 1
                if der[i] == 0x30 and der[_der_len(der, i + 1)[1]] == 0x06:  # AlgorithmIdentifier: skip it
                    alg_len, j = _der_len(der, i + 1)
                    i = j + alg_len
                continue
            if tag == 0x03:  # BIT STRING: skip the unused-bits byte
                i += 1
                continue
            if tag == 0x02:  # INTEGER: the modulus
                modulus = der[i:i + length].lstrip(b"\x00")
                return modulus[0].bit_length() + 8 * (len(modulus) - 1), True
            break
    except IndexError:
        pass
    return int(len(der) * 8 * 0.86) // 256 * 256, False


def check_dkim(name: str, rec: dict) -> dict:
    findings: list[dict] = []

    def add(sev: str, code: str, msg: str) -> None:
        findings.append({"severity": sev, "code": code, "message": msg})

    value = rec["value"]
    tags = _tags(value)
    seen = {k: v for k, v in tags}
    result = {"name": name, "selector": name.split("._domainkey.", 1)[0], "key_type": None, "key_bits": None,
              "findings": findings}
    if "v" in seen and (tags[0][0] != "v" or seen["v"] != "DKIM1"):
        add("error", "bad-version", "v=DKIM1 must be the first tag when present")
    elif "v" not in seen:
        add("low", "no-version", "no v=DKIM1 tag; it is optional but some validators expect it")
    k = seen.get("k", "rsa").lower()
    result["key_type"] = k
    if k not in ("rsa", "ed25519"):
        add("error", "bad-key-type", f"k={k} must be rsa or ed25519")
    if "p" not in seen:
        add("error", "no-key", "p= public key is missing; this is not a usable DKIM record")
        return result
    p = re.sub(r"\s+", "", seen["p"])
    if not p:
        add("info", "revoked", "p= is empty: this selector is revoked, so mail signed with it fails DKIM")
        result["key_type"] = "revoked"
        return result
    try:
        der = base64.b64decode(p, validate=True)
    except (binascii.Error, ValueError):
        add("error", "bad-base64", "p= is not valid base64")
        return result
    if k == "ed25519":
        result["key_bits"] = 256
        if len(der) != 32:
            add("error", "bad-key", f"an ed25519 key is 32 bytes, this one is {len(der)}")
    elif k == "rsa":
        bits, exact = rsa_bits(der)
        result["key_bits"] = bits
        approx = "" if exact else "about "
        if bits < 1024:
            add("error", "weak-key", f"RSA key is {approx}{bits} bits; most receivers reject keys under 1024 bits")
        elif bits < 2048:
            add("high", "short-key", f"RSA key is {approx}{bits} bits; rotate to a 2048-bit key (RFC 8301)")
    if seen.get("t") and "y" in [f.strip().lower() for f in seen["t"].split(":")]:
        add("medium", "testing-mode", "t=y marks the key as testing; receivers may ignore DKIM failures")
    if "h" in seen and [h.strip().lower() for h in seen["h"].split(":")] == ["sha1"]:
        add("high", "sha1-only", "h=sha1 only; SHA-1 signatures are no longer accepted (RFC 8301)")
    return result


# ---------------------------------------------------------------- grading

def grade(findings: list[dict], present: bool = True) -> str:
    sevs = {f["severity"] for f in findings}
    if not present or "error" in sevs:
        return "F"
    if "high" in sevs:
        return "D"
    if "medium" in sevs:
        return "C"
    if "low" in sevs:
        return "B"
    return "A"


def inspect_domain(domain: str, records: dict[str, list[dict]], selectors: list[str] | None = None) -> dict:
    spf = check_spf(domain, records)
    spf["grade"] = grade(spf["findings"], spf["record"] is not None)
    dmarc = check_dmarc(domain, records)
    dmarc["grade"] = grade(dmarc["findings"], dmarc["record"] is not None)
    suffix = f"._domainkey.{domain}"
    dkim = []
    for name in sorted(n for n in records if n.endswith(suffix)):
        for rec in records[name]:
            d = check_dkim(name, rec)
            d["grade"] = grade(d["findings"])
            dkim.append(d)
    notes = []
    for sel in selectors or []:
        if f"{sel}{suffix}" not in records:
            dkim.append({"name": f"{sel}{suffix}", "selector": sel, "key_type": None, "key_bits": None, "grade": "F",
                         "findings": [{"severity": "high", "code": "no-dkim",
                                       "message": f"no DKIM record at {sel}{suffix}"}]})
    if not dkim:
        notes.append("no DKIM selectors in the input; selectors cannot be discovered from DNS, add them with "
                     "<selector>._domainkey lines or --selector")
    live = [d for d in dkim if d["key_type"] != "revoked"]
    dkim_grade = max((d["grade"] for d in live), key=GRADES.index) if live else ("F" if dkim else None)
    if dkim and not live:
        notes.append("every DKIM selector in the input is revoked")
    parts = [spf["grade"], dmarc["grade"]] + ([dkim_grade] if dkim_grade else [])
    overall = max(parts, key=GRADES.index)
    return {"domain": domain, "overall": overall, "spf": spf, "dmarc": dmarc, "dkim": dkim, "dkim_grade": dkim_grade,
            "notes": notes}


def inspect(records: dict[str, list[dict]], domain: str | None = None, selectors: list[str] | None = None) -> list[dict]:
    domains = [domain.rstrip(".").lower()] if domain else domains_in(records)
    if not domains:
        raise InputError("no SPF, DMARC or DKIM records found; pass --domain to say which domain to check")
    return [inspect_domain(d, records, selectors) for d in domains]


def has_failures(reports: list[dict]) -> bool:
    for rep in reports:
        for part in [rep["spf"], rep["dmarc"], *rep["dkim"]]:
            if any(f["severity"] in FAILING for f in part["findings"]):
                return True
    return False


# ---------------------------------------------------------------- output

def _short(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def render(reports: list[dict]) -> str:
    out: list[str] = []

    def block(label: str, grade_: str, headline: str, extra: list[str], findings: list[dict]) -> None:
        out.append(f"  {label:<14} {grade_}  {headline}")
        for line in extra:
            out.append(f"  {'':<14}    {line}")
        for f in sorted(findings, key=lambda f: SEVERITY_ORDER[f["severity"]]):
            out.append(f"  {'':<14}    {f['severity']:<6} {f['code']:<18} {f['message']}")

    for n, rep in enumerate(reports):
        if n:
            out.append("")
        out.append(f"{rep['domain']}  overall grade {rep['overall']}")
        out.append("")
        spf = rep["spf"]
        extra = []
        if spf["lookups"]:
            lk = spf["lookups"]
            line = f"DNS lookups: {lk['count']}/10"
            if lk["resolved_includes"]:
                line += f", {lk['resolved_includes']} include(s) followed in the file"
            if lk["unresolved_includes"]:
                line += f", +{lk['unresolved_includes']} include(s) not in the file"
            extra.append(line)
        block("SPF", spf["grade"], _short(spf["record"] or "(missing)", 96), extra, spf["findings"])
        dm = rep["dmarc"]
        block("DMARC", dm["grade"], _short(dm["record"] or "(missing)", 96), [], dm["findings"])
        for d in rep["dkim"]:
            if d["key_type"] == "revoked":
                head = "revoked (empty p=)"
            elif d["key_type"] in ("rsa", "ed25519") and d["key_bits"]:
                head = f"{d['key_type']} {d['key_bits']}-bit key"
            else:
                head = f"{d['key_type']} key" if d["key_type"] else "(missing)"
            block(f"DKIM {d['selector']}", "-" if d["key_type"] == "revoked" else d["grade"], head, [], d["findings"])
        for note in rep["notes"]:
            out.append(f"  note: {note}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dns-spf-dmarc-inspector", description=__doc__)
    p.add_argument("records", nargs="?", help="zone-style TXT file or JSON file, or - for stdin")
    p.add_argument("--domain", help="domain to grade (default: every domain found in the file)")
    p.add_argument("--selector", action="append", default=[], metavar="NAME",
                   help="DKIM selector that must exist (repeatable)")
    p.add_argument("--live", metavar="DOMAIN",
                   help="look the records up with dig/nslookup instead of a file (only for domains you own)")
    p.add_argument("--json", action="store_true", help="print a JSON report")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        if a.live:
            records = live_lookup(a.live.rstrip(".").lower(), a.selector)
            domain = a.live
        elif a.records:
            if a.records == "-":
                text = sys.stdin.read()
            else:
                with open(a.records, encoding="utf-8") as fh:
                    text = fh.read()
            records, domain = load(text), a.domain
        else:
            raise InputError("give a records file, - for stdin, or --live DOMAIN")
        reports = inspect(records, domain, a.selector)
    except (OSError, InputError, UnicodeDecodeError) as exc:
        print(f"dns-spf-dmarc-inspector: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(reports, indent=2))
    else:
        print(render(reports))
    return 1 if has_failures(reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())
