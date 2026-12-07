import logging
import os
from collections.abc import Iterable, Iterator
from typing import Any

logger = logging.getLogger("ndr_sensor.ioc_lookup")

DEFAULT_IOC_PATH = "/var/lib/pi4-ndr/ioc_blocklist.txt"


class IOCBlocklist:
    """In-memory set of known-bad IPs and domains loaded from a text file."""

    def __init__(self, path: str = DEFAULT_IOC_PATH):
        self.path = path
        self._entries: set[str] = set()
        self._mtime: float = 0.0
        self.reload()

    def reload(self) -> None:
        """Reload the blocklist from disk if the file has been modified."""
        if not os.path.isfile(self.path):
            return
        try:
            current_mtime = os.path.getmtime(self.path)
            if current_mtime == self._mtime:
                return
            with open(self.path, encoding="utf-8") as f:
                entries = set()
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        entries.add(line.lower())
            self._entries = entries
            self._mtime = current_mtime
            logger.info("Loaded %d IOC entries from %s", len(self._entries), self.path)
        except Exception as e:
            logger.warning("Failed to load IOC blocklist: %s", e)

    def check(self, value: str | None) -> bool:
        """Check if a value (IP or domain) is in the blocklist."""
        if not value:
            return False
        return value.strip().lower() in self._entries

    def check_domain(self, name: str | None) -> str | None:
        """Return the blocklisted entry matching a hostname or any parent of it,
        so a listed evil.example also catches a1b2.c2.evil.example."""
        if not name:
            return None
        labels = name.strip().strip(".").lower().split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in self._entries:
                return candidate
        return None

    def first_domain_match(self, names: Iterable[str]) -> str | None:
        for name in names:
            hit = self.check_domain(name)
            if hit:
                return hit
        return None


def domains_in_record(raw: dict[str, Any]) -> Iterator[str]:
    """Hostnames in a raw Zeek or Suricata record: DNS queries and answers,
    TLS SNI and HTTP Host."""
    def strings(value: Any) -> Iterator[str]:
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            for v in value:
                if isinstance(v, str):
                    yield v

    # Zeek dns.log, ssl.log, http.log
    for key in ("query", "server_name", "host"):
        yield from strings(raw.get(key))
    # Suricata eve.json
    dns = raw.get("dns")
    if isinstance(dns, dict):
        yield from strings(dns.get("rrname"))
        for q in dns.get("queries") or []:
            if isinstance(q, dict):
                yield from strings(q.get("rrname"))
        for a in dns.get("answers") or []:
            if isinstance(a, dict):
                yield from strings(a.get("rrname"))
    for section, key in (("tls", "sni"), ("http", "hostname")):
        block = raw.get(section)
        if isinstance(block, dict):
            yield from strings(block.get(key))
