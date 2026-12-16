# dns-spf-dmarc-inspector

[![CI](https://github.com/iamumarmushtaq/dns-spf-dmarc-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/dns-spf-dmarc-inspector/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/dns-spf-dmarc-inspector/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/dns-spf-dmarc-inspector) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Grade a domain's SPF, DKIM and DMARC records offline, from a zone-style or JSON file.**

Reads the TXT records for your mail domains from a file (zone-file lines or a small JSON object) and checks them the way a receiving mail server would. It counts SPF DNS lookups against the limit of 10, following includes that are in the same file, flags `+all`, `?all` and `ptr`, validates every DMARC tag, and measures DKIM RSA keys by parsing the public key itself. Each record gets a grade from A to F, and the domain gets the worst of them.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 dns_spf_dmarc_inspector.py examples/zone.txt
```

More ways to use it:

```bash
python3 dns_spf_dmarc_inspector.py my-zone.txt                       # every domain found in the file
python3 dns_spf_dmarc_inspector.py records.json --selector s1        # require a DKIM selector
python3 dns_spf_dmarc_inspector.py my-zone.txt --domain example.org  # one domain only
python3 dns_spf_dmarc_inspector.py --live example.com --selector s1  # dig/nslookup, your own domain only
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/dns-spf-dmarc-inspector` and run `dns-spf-dmarc-inspector`.

## Sample output

```console
$ python3 dns_spf_dmarc_inspector.py examples/zone.txt
example.com  overall grade D

  SPF            C  v=spf1 a mx ptr ip4:198.51.100.0/24 include:_spf.example.net include:spf.mailer.example ~all
                    DNS lookups: 6/10, 2 include(s) followed in the file, +1 include(s) not in the file
                    medium ptr-deprecated     ptr is deprecated (RFC 7208 5.5) and slow; list the sending IPs instead
                    low    softfail-all       '~all' only marks unlisted senders; switch to -all once every sender is listed
                    info   offline-limits     1 include target(s) not in the input; their lookups and void lookups (max 2) can't be counted offline
  DMARC          C  v=DMARC1; p=none; rua=mailto:dmarc@example.com; ruf=mailto:forensics@reports.example.net; fo=1
                    medium monitor-only       p=none only monitors; spoofed mail is still delivered. Move to quarantine, then reject
                    info   external-reports   ruf goes to reports.example.net, which must publish example.com._report._dmarc.reports.example.net (not in the input)
                    info   ruf-set            ruf= failure reports can contain message content; few receivers send them
  DKIM legacy    D  rsa 1024-bit key
                    high   short-key          RSA key is 1024 bits; rotate to a 2048-bit key (RFC 8301)
                    medium testing-mode       t=y marks the key as testing; receivers may ignore DKIM failures
  DKIM old2019   -  revoked (empty p=)
                    info   revoked            p= is empty: this selector is revoked, so mail signed with it fails DKIM
  DKIM s2025     A  rsa 2048-bit key

example.org  overall grade A

  SPF            A  v=spf1 ip4:203.0.113.10 include:_spf.example.net -all
                    DNS lookups: 2/10, 2 include(s) followed in the file
  DMARC          A  v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc-agg@example.org
  DKIM mail      A  ed25519 256-bit key
  DKIM rsa       A  rsa 2048-bit key
```

```console
$ python3 dns_spf_dmarc_inspector.py examples/records.json
example.net  overall grade F

  SPF            F  v=spf1 include:_spf.example.com ip4:10.0.0.0/8 mx:mail.example.net/24 ptr exists:%{i}.bl.exam...
                    DNS lookups: 4/10, +1 include(s) not in the file
                    error  multiple-spf       2 SPF records; receivers return permerror, publish exactly one
                    error  plus-all           '+all' authorises every server on the internet to send as example.net
                    high   broad-range        ip4:10.0.0.0/8 allows a huge address range; anyone in it can pass SPF
                    medium ptr-deprecated     ptr is deprecated (RFC 7208 5.5) and slow; list the sending IPs instead
                    info   offline-limits     1 include target(s) not in the input; their lookups and void lookups (max 2) can't be counted offline
  DMARC          F  p=quarantine; v=DMARC1; pct=25; rua=dmarc@example.net; adkim=x
                    error  bad-version        v=DMARC1 must be the first tag, spelled exactly
                    error  bad-uri            rua= entry 'dmarc@example.net' must be mailto:user@domain
                    error  bad-alignment      adkim=x must be r (relaxed) or s (strict)
                    medium partial-pct        pct=25 applies the policy to only 25% of failing mail
                    low    quarantine         p=quarantine sends spoofs to spam; p=reject is the end goal
  DKIM broken    F  dsa key
                    error  bad-key-type       k=dsa must be rsa or ed25519
                    error  bad-base64         p= is not valid base64
  DKIM default   D  rsa 1024-bit key
                    high   short-key          RSA key is 1024 bits; rotate to a 2048-bit key (RFC 8301)
                    high   sha1-only          h=sha1 only; SHA-1 signatures are no longer accepted (RFC 8301)
```

## What it checks

- SPF: exactly one record starting `v=spf1`, valid mechanisms, IPs, CIDRs and domains, `+all` (`error`) and `?all` (`high`), very broad `ip4`/`ip6` ranges (`high`), `ptr` (`medium`), terms after `all`, no `all`, and `~all` vs `-all`
- SPF DNS lookups (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) counted against the limit of 10, recursing into includes found in the same file; void lookups need live DNS and are reported as unchecked
- DMARC at `_dmarc.<domain>`: `v=DMARC1` first, `p=` present and valid, `p=none` (`medium`), weak `sp=`, `pct` under 100, `rua`/`ruf` `mailto:` syntax and outside report domains, `adkim`/`aspf`, `fo`, `ri`
- DKIM at `<selector>._domainkey.<domain>`: `v=DKIM1`, `k=rsa` or `ed25519`, empty `p=` (revoked), invalid base64, RSA key size read from the DER key (`high` under 2048 bits), `t=y` testing mode, SHA-1 only
- Grades: A clean, B low only, C medium, D high, F error or missing record

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Only low or info findings |
| `1` | At least one error, high or medium finding |
| `2` | The file could not be read or parsed |

## Scope

Works offline on records you export or paste. `--live` runs your system's `dig` or `nslookup` for the TXT records of one domain; use it only on domains you own or manage. The examples use RFC 2606 names and RFC 5737 IPs, and their DKIM keys were generated just for the samples.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
