# Finding: an MCP server is reached over plain HTTP on a remote host. The server URL is read with
# the audit's own reader (embedded above): httpUrl, url or serverUrl, else the remote a local
# proxy names. Passes once that URL is not plain http:// to a remote host, or the server is gone.
import unittest
from urllib.parse import urlsplit

from _mcp import command_line, server_entry
from _mcp_reading import LOCAL_HOSTS, REFERENCE, bare_host, server_url
from _proof_prelude import FACTS


def plain_http(entry: dict) -> bool:
    _, args, _ = command_line(entry)
    url, proxied = server_url(entry, args)
    try:
        parts = urlsplit(url or proxied or "")
        host = parts.hostname
    except ValueError:
        return False
    host = bare_host(host) if host else host
    if not host or REFERENCE.search(host):
        return False
    return parts.scheme.lower() == "http" and host.lower() not in LOCAL_HOSTS


class ServerUsesTls(unittest.TestCase):
    def test_server_url_is_not_plain_http(self) -> None:
        entry = server_entry()
        self.assertFalse(
            entry is not None and plain_http(entry),
            f"MCP server {FACTS['server']!r} in {FACTS['file']} still uses plain http:// "
            f"(it was http://{FACTS['host']})",
        )


if __name__ == "__main__":
    unittest.main()
