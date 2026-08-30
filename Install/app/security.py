from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost")


class UnsafeUrlError(ValueError):
    pass


def max_response_bytes() -> int:
    raw = os.getenv("SIEM_MAX_RESPONSE_BYTES", str(DEFAULT_MAX_RESPONSE_BYTES))
    try:
        return min(max(int(raw), 64 * 1024), 20 * 1024 * 1024)
    except ValueError:
        return DEFAULT_MAX_RESPONSE_BYTES


def validate_public_addresses(hostname: str, addresses: list[str]) -> None:
    normalized = hostname.rstrip(".").lower()
    if normalized == "localhost" or normalized.endswith(BLOCKED_HOST_SUFFIXES):
        raise UnsafeUrlError("Vietiniai ir vidiniai adresai neleidžiami")
    if not addresses:
        raise UnsafeUrlError("Nepavyko nustatyti šaltinio IP adreso")
    for raw in addresses:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise UnsafeUrlError("Neteisingas šaltinio IP adresas") from exc
        if not address.is_global:
            raise UnsafeUrlError("Privatūs, rezervuoti ir vietiniai IP adresai neleidžiami")


def validate_url_syntax(url: str) -> tuple[str, int]:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UnsafeUrlError("Leidžiami tik vieši HTTP arba HTTPS adresai")
    if parsed.username or parsed.password:
        raise UnsafeUrlError("URL su prisijungimo duomenimis neleidžiamas")
    if parsed.port and parsed.port not in {80, 443}:
        raise UnsafeUrlError("Leidžiami tik standartiniai HTTP/HTTPS prievadai")
    try:
        direct_ip = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        direct_ip = None
    if direct_ip is not None:
        validate_public_addresses(parsed.hostname, [str(direct_ip)])
    return parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)


async def ensure_public_url(url: str) -> None:
    hostname, port = validate_url_syntax(url)
    loop = asyncio.get_running_loop()
    try:
        records = await loop.run_in_executor(
            None,
            lambda: socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM),
        )
    except socket.gaierror as exc:
        raise UnsafeUrlError("Nepavyko išspręsti šaltinio DNS adreso") from exc
    addresses = sorted({str(record[4][0]) for record in records})
    validate_public_addresses(hostname, addresses)


async def safe_get_bytes(
    client: httpx.AsyncClient,
    url: str,
    *,
    limit: int | None = None,
    max_redirects: int = 3,
) -> tuple[bytes, str, str]:
    current = url
    size_limit = limit or max_response_bytes()
    for _ in range(max_redirects + 1):
        await ensure_public_url(current)
        async with client.stream("GET", current, follow_redirects=False) as response:
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    raise httpx.HTTPStatusError("Peradresavimas be Location", request=response.request, response=response)
                current = urljoin(current, location)
                continue
            response.raise_for_status()
            declared = response.headers.get("content-length")
            if declared and int(declared) > size_limit:
                raise ValueError("Šaltinio atsakymas viršija leistiną dydį")
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > size_limit:
                    raise ValueError("Šaltinio atsakymas viršija leistiną dydį")
                chunks.append(chunk)
            return b"".join(chunks), str(response.url), response.headers.get("content-type", "")
    raise ValueError("Per daug šaltinio peradresavimų")


def redact_details(details: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in details.items() if "key" not in key.lower() and "token" not in key.lower()}
