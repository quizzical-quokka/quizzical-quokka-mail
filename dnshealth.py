"""DNS checks for one hosted domain. Only the isolated worker performs network I/O."""

import json
import re
import sys
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
from time import monotonic

import dns.exception
import dns.resolver

DMARC = "v=DMARC1; p=reject; aspf=s; adkim=s"
MISSING = "No record found"
UNAVAILABLE = "Lookup unavailable"
UNKNOWN = "Set the public server IPs first."
LEVELS = ("green", "orange", "red")


def resolver():
    """Use the host's recursive resolver, a fresh per-click cache and one time budget."""
    deadline = monotonic() + 18
    try:
        client = dns.resolver.Resolver()
    except (dns.exception.DNSException, OSError):
        client = None

    @lru_cache(maxsize=128)
    def query(name, kind):
        time_left = deadline - monotonic()
        if not client or time_left <= 0 or query.cache_info().misses > 96:
            return None
        try:
            answer = client.resolve(name + ".", kind, lifetime=min(2.5, time_left), search=False)
            if kind == "TXT":
                return tuple(b"".join(rr.strings).decode("utf-8", "replace") for rr in answer)
            return tuple(rr.to_text() for rr in answer)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return ()
        except (dns.exception.DNSException, OSError, ValueError, UnicodeError):
            return None

    def lookup(name, kind):
        result = query(name.rstrip(".").lower(), kind.upper())
        if result is None:
            raise TimeoutError("DNS query unavailable")
        return result

    return lookup


def result(status, current, recommended, detail):
    return {"status": status, "current": current, "recommended": recommended, "detail": detail}


def policy_tags(value, wanted):
    """Ignore optional tags. Repeated required tags cannot silently override one another."""
    tags = {}
    for part in value.split(";"):
        name, sep, val = part.partition("=")
        name = name.lower().strip()
        if sep and name in wanted:
            tags[name] = val.strip() if name not in tags else None
    return tags


def check_dmarc(records):
    policies = [v for v in records if re.match(r"^\s*v\s*=\s*DMARC1\s*(?:;|$)", v, re.IGNORECASE)]
    if not policies:
        return result(
            "red", "\n".join(records) or MISSING, DMARC, "Publish a DMARC TXT record here."
        )
    expected = {"p": "reject", "aspf": "s", "adkim": "s"}
    # Each domain can keep its own reporting, percentage and subdomain policy.
    current = "\n".join(policies)
    if len(policies) > 1:
        return result(
            "red",
            current,
            DMARC,
            "Multiple DMARC policies prevent policy discovery. Publish one record.",
        )
    tags = policy_tags(policies[0].lower(), expected)
    # Copying a fix must preserve domain-specific settings, including reporting addresses.
    extras = [
        part.strip()
        for part in policies[0].split(";")[1:]
        if part.strip() and part.partition("=")[0].strip().lower() not in expected
    ]
    suggested = "; ".join([DMARC, *extras])
    wrong = [f"{k}={v}" for k, v in expected.items() if tags.get(k) != v]
    if wrong:
        return result(
            "red",
            current,
            suggested,
            "Set " + ", ".join(wrong) + ". Keep the other domain settings.",
        )
    return result("green", current, current, "Reject policy and both strict alignment tags match.")


def dkim_matches(records, key):
    if len(records) != 1:
        return False
    tags = policy_tags(records[0], ("v", "k", "p"))
    return (
        tags.get("v", "DKIM1") == "DKIM1"
        and tags.get("k", "rsa") == "rsa"
        and "".join((tags.get("p") or "").split()) == key["public"]
    )


def check_dkim(records, key):
    match = dkim_matches(records, key)
    return result(
        "green" if match else "red",
        "\n".join(records) or MISSING,
        "v=DKIM1; k=rsa; p=" + key["public"],
        "The active signing key matches."
        if match
        else "Publish exactly one TXT record with the active public key for this selector.",
    )


def check_mx(records, host):
    wanted = f"10 {host}."
    entries = sorted((int(r.split()[0]), r.split()[1].lower().rstrip(".")) for r in records)
    current = "\n".join(f"{pref} {server}." for pref, server in entries) or MISSING
    if not any(server == host for _, server in entries):
        return result("red", current, wanted, "This domain does not route mail to the server.")
    primary = [server for pref, server in entries if pref == entries[0][0]]
    if host not in primary:
        return result("red", current, wanted, "A different server has higher delivery priority.")
    if set(primary) != {host}:
        return result(
            "orange", current, wanted, "Another server shares the first delivery priority."
        )
    if entries[0][0] != 10:
        return result(
            "orange", current, wanted, "This server is preferred, but its priority differs from 10."
        )
    return result("green", current, wanted, "Mail routes to the expected primary server.")


def check_address(records, ips, version):
    expected = {ip_address(ip) for ip in ips if ip_address(ip).version == version}
    published = {ip_address(ip) for ip in records}
    current = "\n".join(map(str, sorted(published))) or MISSING
    if not ips:
        return result(
            "orange", current, UNKNOWN, "No public address could be detected independently."
        )
    wanted = "\n".join(map(str, sorted(expected))) or "No record needed"
    if expected == published:
        detail = (
            f"IPv{version} addresses match." if expected else f"IPv{version} is not configured."
        )
        return result("green", current, wanted, detail)
    return result(
        "red", current, wanted, "Published addresses differ from the configured server IPs."
    )


def check_ptr(ips, host, lookup):
    if not ips:
        return result("orange", "Unknown server IP", host + ".", UNKNOWN)
    values, levels = [], []
    for ip in ips:
        try:
            ptrs = {v.lower().rstrip(".") for v in lookup(ip_address(ip).reverse_pointer, "PTR")}
            values.append(f"{ip} → " + (", ".join(sorted(ptrs)) or MISSING))
            levels.append(2 if host not in ptrs else int(len(ptrs) > 1))
        except TimeoutError:
            values.append(f"{ip} → {UNAVAILABLE}")
            levels.append(1)
    messages = (
        "All addresses point back to the mail server.",
        "Check ambiguous or unavailable reverse DNS results.",
        "Ask your IP provider to point each address back to the mail hostname.",
    )
    return result(LEVELS[max(levels)], "\n".join(values), host + ".", messages[max(levels)])


def checks(domain, host, key, ips, lookup=None):
    """Return comparable results. With no resolver, provide a preview without doing any I/O."""
    selector = f"{key['selector']}._domainkey.{domain}"
    specs = [
        ("MX", domain, f"10 {host}.", lambda: check_mx(lookup(domain, "MX"), host)),
        ("SPF", domain, "v=spf1 mx -all", lambda: check_spf(domain, host, ips, lookup)),
        (
            "DKIM",
            selector,
            "v=DKIM1; k=rsa; p=" + key["public"],
            lambda: check_dkim(lookup(selector, "TXT"), key),
        ),
        (
            "DMARC",
            "_dmarc." + domain,
            DMARC,
            lambda: check_dmarc(lookup("_dmarc." + domain, "TXT")),
        ),
    ]
    for kind, version in (("A", 4), ("AAAA", 6)):
        specs.append(
            (
                kind,
                host,
                check_address([], ips, version)["recommended"],
                lambda k=kind, v=version: check_address(lookup(host, k), ips, v),
            )
        )
    specs.append(("PTR", "Reverse DNS", host + ".", lambda: check_ptr(ips, host, lookup)))
    if lookup is not None:
        from spfcheck import check_spf

    rows = []
    for name, owner, recommended, check in specs:
        if lookup is None:
            row = result("grey", "Not checked yet", recommended, "")
        else:
            try:
                row = check()
            except (TimeoutError, ValueError, IndexError, OverflowError, UnicodeError):
                row = result(
                    "orange", UNAVAILABLE, recommended, "Unable to confirm this result. Try again."
                )
        for field in ("current", "detail", "recommended"):
            # DNS is untrusted. Cap persisted values even when many TXT records are published.
            value = "".join(c if c == "\n" or c.isprintable() else "�" for c in row[field][:4096])
            row[field] = value + ("…" if len(row[field]) > 4096 else "")
        rows.append(dict(row, name=name, owner=owner))
    return rows


if __name__ == "__main__":
    # Under -I the only local dependencies are in the root-owned installation directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    print(json.dumps(checks(**json.load(sys.stdin), lookup=resolver())))
