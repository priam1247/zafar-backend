"""
Canonical Gmail identities.

Gmail delivers `first.last@gmail.com`, `firstlast@gmail.com`,
`first.last+anything@gmail.com`, `FIRSTLAST@googlemail.com` and plain
`firstlast@gmail.com` to **one** mailbox. Registration and Google sign-in both
accept all of them and store the address as typed, so each spelling became a
separate `users` row with a full, independent daily quota.

Measured before this existed: three spellings of one inbox produced three rows,
three quotas, and the download limit was bypassed by adding dots (or a `+tag`)
to an email address. For a product whose one rule is "N files per student per
day", that made the rule unenforceable by anyone who noticed.

The fix is to key accounts on the canonical form. Two rules:

  * gmail.com and googlemail.com are the same domain,
  * in the local part, dots are ignored and anything from `+` onwards is a tag.

Only Gmail domains are collapsed. A dot is meaningful in most other domains
(`john.smith@school.mw` and `johnsmith@school.mw` are different people), which
is why this is not a general-purpose normaliser — and why the app stays
Gmail-only rather than pretending to support arbitrary providers.
"""
from __future__ import annotations

GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})
# Every canonical account key is written with the gmail.com spelling so the two
# domains cannot produce two accounts for one inbox.
_CANONICAL_DOMAIN = "gmail.com"


def split_email(email: str) -> tuple[str, str]:
    """Return (local_part, domain), both lowercased and stripped."""
    value = (email or "").strip().lower()
    if "@" not in value:
        return value, ""
    local, _, domain = value.rpartition("@")
    return local, domain


def is_gmail_address(email: str) -> bool:
    """True for a gmail.com or googlemail.com address (case-insensitive)."""
    _local, domain = split_email(email)
    return domain in GMAIL_DOMAINS


def canonical_email(email: str) -> str:
    """The identity an address is stored and looked up under.

    Gmail addresses collapse to `localpart-without-dots@gmail.com`; anything else
    is only lowercased and stripped, because no other domain's dot rules are
    known to be safe to ignore.
    """
    local, domain = split_email(email)
    if domain not in GMAIL_DOMAINS:
        return f"{local}@{domain}" if domain else local
    if "+" in local:
        local = local.split("+", 1)[0]
    local = local.replace(".", "")
    return f"{local}@{_CANONICAL_DOMAIN}"
