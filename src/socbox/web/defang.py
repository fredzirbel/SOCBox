"""IOC defanging utilities for SOC Box.

Converts live URLs/domains/IPs into analyst-safe representations
that will not be accidentally clicked or auto-linked by ticketing
systems, email clients, or chat tools.
"""

from __future__ import annotations

import re


def defang(url: str) -> str:
    """Convert a live URL into a defanged IOC representation.

    Transforms protocol schemes and dots in the domain portion
    to prevent accidental hyperlinking in ticketing systems,
    email clients, and chat tools.

    Examples:
        https://evil.com       -> hxxps://evil[.]com
        http://sub.evil.com/p  -> hxxp://sub[.]evil[.]com/p
        ftp://files.bad.org    -> fxp://files[.]bad[.]org
        192.168.1.1            -> 192[.]168[.]1[.]1

    Args:
        url: The original URL, domain, or IP string.

    Returns:
        The defanged string safe for copy-paste into tickets.
    """
    result = url

    # Defang protocol schemes
    result = re.sub(r"^https://", "hxxps://", result, count=1, flags=re.IGNORECASE)
    result = re.sub(r"^http://", "hxxp://", result, count=1, flags=re.IGNORECASE)
    result = re.sub(r"^ftp://", "fxp://", result, count=1, flags=re.IGNORECASE)

    # Only the dots of the host, and only those that aren't defanged yet
    scheme, separator, rest = result.partition("://") if "://" in result[:10] else ("", "", result)
    host = re.match(r"[^/?#]*", rest)[0]
    return scheme + separator + re.sub(r"(?<!\[)\.(?!\])", "[.]", host) + rest[len(host):]
