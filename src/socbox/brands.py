"""Which brands SOC Box knows, how they write their names, and which hosts are theirs."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection
from typing import Any

import tldextract

# Letters of other alphabets that look like Latin ones, and the Latin ones
_LOOKALIKES = str.maketrans(
    # Cyrillic
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u051d\u04cf"
    "\u043a\u043c\u0442\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425"
    "\u0406\u0408\u0405\u051a\u051c\u04c0"
    # Greek
    "\u03b1\u03bf\u03bd\u03c1\u03b9\u03ba\u03c5\u03c4\u03b5\u03c7\u03b3\u03f2\u03f3"
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"
    # Armenian, and rare Latin letters
    "\u0585\u057d\u0570\u0578\u0581\u0131\u0261\u0251"
    # Latin letters with a hook
    "\u0181\u0253\u0187\u0188\u018a\u0257\u0193\u0260\u0198\u0199\u01a4\u01a5\u01ac\u01ad\u01b3\u01b4",
    "aeopcyxijshdqwl" "kmtABEKMHOPCTYX" "IJSQWl"
    "aovpikutexycj" "ABEZHIKMNOPTYX"
    "ouhngiga"
    "BbCcDdGgKkPpTtYy",
)
_BLANKS = "\u034f\u115f\u1160\u3164\uffa0"  # letters and marks that nobody can see
_WORD = re.compile(r"\w+")


def unmix(text: str, known: Collection[str] = ()) -> str:
    """Write a text the way it looks: without invisible characters and lookalike letters.

    A word in Cyrillic or Greek stays as it is. Only a word that mixes alphabets, or one
    that looks like one of the *known* words, was made to look like a Latin one.
    """
    if text.isascii():
        return text
    letters = set(text)
    text = text.translate({
        ord(c): "" if c in _BLANKS or unicodedata.category(c) == "Cf"
        else unicodedata.normalize("NFKC", c)
        for c in letters if c in _BLANKS or unicodedata.category(c) == "Cf"
        or "\U0001d400" <= c <= "\U0001d7ff" or "\uff01" <= c <= "\uff5e"  # styled letters
    })
    if not any(ord(c) in _LOOKALIKES for c in letters):
        return text

    def latin(match: re.Match[str]) -> str:
        word = match[0]
        if word.isascii():
            return word
        seen = word.translate(_LOOKALIKES)
        return seen if re.search("[A-Za-z]", word) or seen.lower() in known else word

    return _WORD.sub(latin, text)


def plain(text: str, known: Collection[str] = ()) -> str:
    """Lowercase, without accents and disguises: "K\u00daC\u00d4IN" reads as "kucoin"."""
    if text.isascii():
        return text.lower()
    decomposed = unicodedata.normalize("NFKD", text.replace("\u2122", " "))
    return unmix("".join(c for c in decomposed if not unicodedata.combining(c)), known).lower()


def unmask(name: str) -> str:
    """Map characters that look alike to one form, so that "robiox" equals "roblox"."""
    name = plain(name).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return name.translate(str.maketrans("i1|05", "lllos"))


def brand_names(brand_fqdn: str, config: dict[str, Any]) -> tuple[str, list[str]]:
    """Return the brand's domain name and how it is written, main name first."""
    key = tldextract.extract(brand_fqdn).domain.lower()
    names = (config.get("brand_names", {}) or {}).get(key, key.capitalize())
    return key, [names] if isinstance(names, str) else list(names)


def brand_words(config: dict[str, Any]) -> frozenset[str]:
    """Return every word that a brand's name has."""
    return frozenset(
        word for brand in config.get("brands", [])
        for name in brand_names(brand, config)[1] for word in plain(name).split()
    )


# What fake addresses add to a brand's name, such as paypal-login.com or securechase.com
_SERVICE = re.compile(
    r"log-?[io]n|sign-?in|secur|support|help|verif|account|update|billing|payment|wallet|service"
    r"|online|bank|gift|reward|claim|mail|office|cloud|auth|sso|portal|access|client|customer"
    r"|alert|protect|confirm|recover|unlock|refund|deliver|track|parcel|package|communit|free"
    r"|skins?|robux|token|airdrop|promo|invest|trad(?:e|ing)|exchange|install|download|server"
    r"|desk|hilfe|kunden|sicher|konto|soporte|cuenta|compte|^\W*(?:web|app|id|my|pay|\d+)\W*$",
)


def names_a_service(text: str) -> bool:
    """Is there a word such as "login" or "support" in this part of an address?"""
    return _SERVICE.search(text) is not None


def _written_names(brand: str, config: dict[str, Any]) -> list[str]:
    """Return the forms of *brand* (its main name) that an address can have, without spaces."""
    for brand_fqdn in config.get("brands", []):
        key, names = brand_names(brand_fqdn, config)
        if names[0] == brand:
            return list(dict.fromkeys(re.sub(r"[\W_]", "", plain(n)) for n in [key, *names]))
    return []


def uses_name(hostname: str, brand: str, config: dict[str, Any]) -> bool:
    """Does an address use the name of *brand* as a word of its own?

    paypal-login.com and paypallogin.com do, steamcleaning.co.uk has nothing to do with Steam.
    """
    # Every page on github.io has "github" in its address. Only the rest counts.
    for host in config.get("free_hosts", []) or []:
        hostname = hostname.removesuffix("." + host)
    names = _written_names(brand, config)
    parts = re.split(r"[.-]", hostname.lower())[:12]
    joined = {"".join(parts[i:j]) for i in range(len(parts)) for j in range(i + 1, len(parts) + 1)}
    if {unmask(name) for name in names} & {unmask(word) for word in joined}:
        return True
    for part in parts:
        for name in names:
            if len(name) >= 5 and name in part:
                if names_a_service(part.replace(name, "", 1)):
                    return True
            elif len(name) >= 5 and unmask(name) in unmask(part) and names_a_service(part):
                return True
    return False


def without_own_name(text: str, hostname: str, brand: str, config: dict[str, Any]) -> str:
    """Remove the site's own name from a plain *text*, if it only happens to hold the brand's.

    On krakenrum.com, "Kraken Rum" isn't the crypto exchange.
    """
    domain = plain(tldextract.extract(hostname).domain).replace("-", "")
    for name in _written_names(brand, config):
        before, found, after = domain.partition(name)
        rest = after or before
        if not found or len(rest) < 3 or names_a_service(rest):
            continue
        word = re.escape(name)
        if after:
            text = re.sub(rf"(?<![a-z0-9]){word}\W{{0,3}}{re.escape(after[:3])}[a-z]*", " ", text)
        else:
            text = re.sub(rf"{re.escape(before[-3:])}\W{{0,3}}{word}(?![a-z])", " ", text)
    return text


def owned_by_brand(hostname: str, config: dict[str, Any]) -> bool:
    """Does a known brand own this host? The name alone is no proof (paypal.com.pt)."""
    if hostname in (config.get("brand_hosts") or []):
        return True
    site = tldextract.extract(hostname)
    domain = site.registered_domain.lower()
    if not domain or on_free_host(hostname, config):
        return False
    for brand_fqdn in config.get("brands", []):
        key = tldextract.extract(brand_fqdn).domain.lower()
        if domain == brand_fqdn.lower() or domain in (
            (config.get("brand_domains", {}) or {}).get(key, [])
        ):
            return True
        if site.domain.lower() == key and key in (config.get("brands_worldwide", []) or []):
            return True
    return False


def on_free_host(hostname: str, config: dict[str, Any]) -> bool:
    """Can anybody publish under this name within minutes?"""
    return any(hostname.endswith("." + host) for host in config.get("free_hosts", []) or [])
