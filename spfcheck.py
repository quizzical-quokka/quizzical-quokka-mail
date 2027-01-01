"""Evaluate SPF for each server IP without sending mail or changing pyspf globals."""

import re

import spf


class _Probe(spf.query):
    """Route pyspf through the same resolver, cache and deadline as the other checks."""

    def __init__(self, domain, host, ip, lookup):
        # pyspf needs an address family even for syntax-only checks. Never query
        # DNS on behalf of the placeholder or report its authorization result.
        super().__init__(i=ip or "192.0.2.1", s="postmaster@" + domain, h=host, strict=True)
        self.lookup = lookup if ip else None

    def expand_domain(self, arg):
        name = super().expand_domain(arg)
        if len(name) > 253 or any(not 1 <= len(label) <= 63 for label in name.split(".")):
            raise spf.PermError("Invalid DNS name in SPF policy")
        return name

    def dns(self, name, qtype, cnames=None, ignore_void=False):
        name = str(name).rstrip(".").lower()
        if self.lookup is None:
            raise spf.TempError("No server IP available")
        try:
            answers = self.lookup(name, qtype)
        except TimeoutError as error:
            raise spf.TempError("DNS lookup incomplete") from error
        # The overridden pyspf DNS method normally enforces the RFC 7208 void limit.
        if not answers and not ignore_void:
            self.void_lookups += 1
            if self.void_lookups > spf.MAX_VOID_LOOKUPS:
                raise spf.PermError("Too many empty DNS replies")
        if qtype == "TXT":
            return [(value.encode("utf-8"),) for value in answers]
        if qtype == "MX":
            result = []
            for answer in answers:
                priority, exchange = answer.split()
                result.append((int(priority), exchange.rstrip(".")))
            return result
        return [value.rstrip(".") for value in answers]

    def get_explanation(self, spec):
        # An exp= target only provides text for rejected messages.
        return None

    def check0(self, policy, recursion):
        if policy:
            # Reject inputs outside our evaluation budget before expanding macros.
            if len(policy) > 4096 or policy.count("%") > 100:
                raise spf.TempError("Policy exceeds the check budget")
            if not policy.isascii() or not policy.isprintable():
                raise spf.PermError("Expected printable ASCII and spaces")
            # pyspf 2.0.14 compares the names of modifiers case-sensitively.
            policy = re.sub(
                r"(?i)\b(redirect|exp)=",
                lambda m: m.group().lower(),
                policy,
            )
            for term in policy.lower().split(" "):
                if term in ("all", "+all") or re.fullmatch(r"\+?ip[46]:[^/]+/0", term):
                    raise spf.PermError("Overly broad sender authorization", term)
        return super().check0(policy, recursion)


def check_spf(domain, host, ips, lookup):
    """Check the actual MAIL FROM policy for postmaster@domain on each sending address."""
    current = "No SPF record"

    def result(status, detail):
        return {
            "status": status,
            "current": current,
            "recommended": current if status == "green" else "v=spf1 mx -all",
            "detail": detail,
        }

    try:
        records = [
            value for value in lookup(domain, "TXT") if re.match(r"(?i)^v=spf1(?: |$)", value)
        ]
    except TimeoutError:
        current = "DNS lookup unavailable"
        return result("orange", "Could not read the SPF policy. Try again.")
    if not records:
        return result("red", "Publish one SPF policy in a TXT record at the domain.")
    current = "\n".join(records)
    if len(records) > 1:
        return result(
            "red", "Multiple SPF records found. Merge all legitimate senders into one policy."
        )
    errors, pending = [], []
    for ip in ips or [None]:
        try:
            query = _Probe(domain, host, ip, lookup)
            outcome, _, message = query.check(current)
        except (ValueError, TypeError, IndexError, OverflowError, spf.PermError):
            return result("red", "Malformed SPF policy or dependent DNS response.")
        if outcome == "permerror":
            return result("red", message[:240])
        if not ip:
            return result(
                "orange", "Set the server's public IP addresses to verify sender authorization."
            )
        if outcome in ("temperror", "ambiguous"):
            pending.append(ip)
        elif outcome != "pass":
            errors.append(f"{ip} ({outcome})")
    if errors:
        return result("red", "SPF does not authorize " + ", ".join(errors) + ".")
    if pending:
        return result("orange", "Could not finish SPF evaluation for " + ", ".join(pending) + ".")
    return result("green", "SPF authorizes " + ", ".join(ips) + ".")
