#!/usr/bin/env python3
"""
F5 Distributed Cloud feed parser.

Descarga el archivo público de F5 con IPs y dominios, lo sanitiza y produce
ficheros limpios listos para consumir como External Dynamic List (Palo Alto)
o External Threat Feed (FortiGate).

Uso:
    python3 scripts/parse.py

Salida en docs/:
    f5_ipv4.txt              # IPs + CIDRs IPv4 combinados (uso típico EDL)
    f5_fqdns.txt             # FQDNs + wildcards combinados
    f5_ipv4_hosts.txt        # solo /32
    f5_ipv4_cidrs.txt        # solo redes con prefijo < 32
    f5_fqdns_only.txt        # solo FQDNs sin wildcard
    f5_wildcards.txt         # solo wildcards (*.dominio.tld)
    f5_ipv4_re.txt           # solo la sección Regional Edges de la fuente
    f5_ipv4_cdn.txt          # solo la sección CDN de la fuente
    meta.json                # timestamp y conteos del último sync
"""
from __future__ import annotations

import ipaddress
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

URL = "https://docs.f5.com/distributed-cloud/reference/network-cloud-ref/ips-domains.txt"
OUT = pathlib.Path("docs")
USER_AGENT = "f5-feed-sync/1.0"
TIMEOUT = 30
RETRIES = 3
RETRY_BACKOFF = 5

# Umbrales de sanidad: si el feed cae por debajo, abortamos
# y conservamos la versión publicada anterior.
MIN_BYTES = 2000
MIN_IPV4_ENTRIES = 50
MIN_FQDN_ENTRIES = 20

# Ficheros por sección de la fuente oficial. Si una sección no aparece o su
# contenido no cuadra, se aborta sin escribir nada.
SECTIONS = {
    "f5_ipv4_re.txt": {
        "key": "ipv4_re",
        "heading": "Public IPv4 subnet ranges for F5 regional edges",
        "subsections": ("REs in the Americas", "REs in Europe", "REs in Asia"),
        "min": 20,
        "max": 100,
    },
    "f5_ipv4_cdn.txt": {
        "key": "ipv4_cdn",
        "heading": "Public IPv4 subnet ranges for F5 content distribution network services",
        "subsections": (),
        "min": 1,
        "max": 50,
    },
}
MIN_SECTION_PREFIXLEN = 16

HEADING_RE = re.compile(r"^(#+)\s*(.*)$")

# Validador de hostname conforme a RFC 1035 (etiquetas de hasta 63 chars).
DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def fetch(url: str) -> str:
    """Descarga el feed con reintentos exponenciales."""
    last_err: Exception | None = None
    for attempt in range(1, RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status}")
                return resp.read().decode("utf-8", errors="ignore")
        except (urllib.error.URLError, urllib.error.HTTPError, RuntimeError) as e:
            last_err = e
            if attempt < RETRIES:
                time.sleep(RETRY_BACKOFF * attempt)
    raise RuntimeError(f"Fetch falló tras {RETRIES} intentos: {last_err}")


def parse(text: str) -> dict[str, set[str]]:
    """Clasifica cada token del feed en hosts, CIDRs, FQDNs o wildcards."""
    ipv4_hosts: set[str] = set()
    ipv4_cidrs: set[str] = set()
    ipv6_hosts: set[str] = set()
    ipv6_cidrs: set[str] = set()
    fqdns: set[str] = set()
    wildcards: set[str] = set()

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for token in line.split():
            try:
                net = ipaddress.ip_network(token, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    if net.prefixlen == 32:
                        ipv4_hosts.add(str(net.network_address))
                    else:
                        ipv4_cidrs.add(str(net))
                else:
                    if net.prefixlen == 128:
                        ipv6_hosts.add(str(net.network_address))
                    else:
                        ipv6_cidrs.add(str(net))
                continue
            except ValueError:
                pass
            if token.startswith("*."):
                if DOMAIN_RE.match(token[2:]):
                    wildcards.add(token)
                continue
            if DOMAIN_RE.match(token):
                fqdns.add(token)

    return {
        "ipv4_hosts": ipv4_hosts,
        "ipv4_cidrs": ipv4_cidrs,
        "ipv6_hosts": ipv6_hosts,
        "ipv6_cidrs": ipv6_cidrs,
        "fqdns": fqdns,
        "wildcards": wildcards,
    }


def parse_section(
    text: str, heading: str, subsections: tuple[str, ...] = ()
) -> set[str]:
    """
    Devuelve las redes IPv4 de una sección, incluidas sus subsecciones.

    La sección termina en el siguiente título de nivel igual o superior.
    Lanza ValueError si el formato no es el esperado.
    """
    found = 0
    level = 0  # nivel del título de la sección mientras estamos dentro
    current = ""
    nets: set[str] = set()
    filled: set[str] = set()

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = HEADING_RE.match(line)
        if match:
            depth, title = len(match.group(1)), match.group(2).strip()
            if title == heading:
                found += 1
                level, current = depth, ""
            elif level and depth <= level:
                level = 0
            elif level:
                current = title
            continue
        if not level:
            continue
        net = ipaddress.ip_network(line)  # ValueError si no es una red limpia
        if net.version != 4 or not net.is_global or net.prefixlen < MIN_SECTION_PREFIXLEN:
            raise ValueError(f"red no admitida en '{heading}': {line}")
        nets.add(str(net))
        filled.add(current)

    if found != 1:
        raise ValueError(f"sección '{heading}' encontrada {found} veces, se esperaba 1")
    missing = [name for name in subsections if name not in filled]
    if missing:
        raise ValueError(f"'{heading}': faltan subsecciones {missing}")
    return nets


def count_addresses(items: set[str]) -> int:
    """Número de direcciones distintas cubiertas por un conjunto de redes."""
    nets = [ipaddress.ip_network(item) for item in items]
    return sum(net.num_addresses for net in ipaddress.collapse_addresses(nets))


def write_lines(path: pathlib.Path, items: set[str]) -> None:
    """Escribe un set ordenado, una entrada por línea, con LF final."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(sorted(items))
    if content:
        content += "\n"
    path.write_text(content, encoding="utf-8")


def main() -> int:
    text = fetch(URL)

    if len(text) < MIN_BYTES:
        print(f"ERROR: feed sospechosamente pequeño ({len(text)} B)", file=sys.stderr)
        return 2

    parsed = parse(text)
    ipv4_all = parsed["ipv4_hosts"] | parsed["ipv4_cidrs"]
    fqdn_all = parsed["fqdns"] | parsed["wildcards"]

    if len(ipv4_all) < MIN_IPV4_ENTRIES:
        print(
            f"ERROR: solo {len(ipv4_all)} entradas IPv4, esperadas ≥{MIN_IPV4_ENTRIES}",
            file=sys.stderr,
        )
        return 2
    if len(fqdn_all) < MIN_FQDN_ENTRIES:
        print(
            f"ERROR: solo {len(fqdn_all)} entradas FQDN, esperadas ≥{MIN_FQDN_ENTRIES}",
            file=sys.stderr,
        )
        return 2

    sections: dict[str, set[str]] = {}
    for name, spec in SECTIONS.items():
        try:
            nets = parse_section(text, spec["heading"], spec["subsections"])
        except ValueError as e:
            print(f"ERROR: {name}: {e}", file=sys.stderr)
            return 2
        if not spec["min"] <= len(nets) <= spec["max"]:
            print(
                f"ERROR: {name}: {len(nets)} entradas, "
                f"esperadas entre {spec['min']} y {spec['max']}",
                file=sys.stderr,
            )
            return 2
        sections[name] = nets

    write_lines(OUT / "f5_ipv4_hosts.txt", parsed["ipv4_hosts"])
    write_lines(OUT / "f5_ipv4_cidrs.txt", parsed["ipv4_cidrs"])
    write_lines(OUT / "f5_fqdns_only.txt", parsed["fqdns"])
    write_lines(OUT / "f5_wildcards.txt", parsed["wildcards"])
    write_lines(OUT / "f5_ipv4.txt", ipv4_all)
    write_lines(OUT / "f5_fqdns.txt", fqdn_all)

    if parsed["ipv6_hosts"] or parsed["ipv6_cidrs"]:
        write_lines(OUT / "f5_ipv6.txt", parsed["ipv6_hosts"] | parsed["ipv6_cidrs"])

    for name, nets in sections.items():
        write_lines(OUT / name, nets)

    meta = {
        "source": URL,
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "counts": {
            "ipv4_hosts": len(parsed["ipv4_hosts"]),
            "ipv4_cidrs": len(parsed["ipv4_cidrs"]),
            "ipv4_total": len(ipv4_all),
            "ipv6_hosts": len(parsed["ipv6_hosts"]),
            "ipv6_cidrs": len(parsed["ipv6_cidrs"]),
            "fqdns": len(parsed["fqdns"]),
            "wildcards": len(parsed["wildcards"]),
            "fqdn_total": len(fqdn_all),
            **{SECTIONS[n]["key"]: len(nets) for n, nets in sections.items()},
        },
        "sections": {
            name: {
                "section": SECTIONS[name]["heading"],
                "entries": len(nets),
                "addresses": count_addresses(nets),
            }
            for name, nets in sections.items()
        },
    }
    (OUT / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(f"OK ipv4:{len(ipv4_all)} fqdn:{len(fqdn_all)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
