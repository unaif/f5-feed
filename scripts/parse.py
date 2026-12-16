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
    meta.json                # conteos y fecha del último cambio publicado

Códigos de salida:
    0  todo publicado
    2  no se publica nada (fuente rota o red demasiado ancha)
    3  publicados los ficheros principales, pero no RE y/o CDN (se conservan
       los últimos válidos)

Variable de entorno ACCEPT_CHANGES=true: salta, solo en RE/CDN, la guarda de
entradas desaparecidas. Para usar a mano tras comprobar la fuente de F5.
"""
from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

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
# contenido no cuadra, ese fichero no se toca; los principales sí se publican.
SECTIONS = {
    "f5_ipv4_re.txt": {
        "key": "ipv4_re",
        "heading": "Public IPv4 subnet ranges for F5 regional edges",
        "subsections": ("REs in the Americas", "REs in Europe", "REs in Asia"),
        "min": 30,
        "max": 100,
        "max_addresses": 20_000,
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

# Ninguna entrada IPv4 publicada puede ser más ancha que /8 (excluye 0.0.0.0/0).
MIN_PUBLIC_PREFIXLEN = 8

# Fracción máxima de entradas ya publicadas que puede desaparecer en RE/CDN.
MAX_REMOVED_RATIO = 0.10

# Sin commits durante 60 días GitHub desactiva el cron de un repo público.
KEEPALIVE_DAYS = 30

EXIT_PARTIAL = 3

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


def read_lines(path: pathlib.Path) -> set[str]:
    """Entradas ya publicadas en un fichero (vacío si no existe)."""
    if not path.exists():
        return set()
    return {line for line in path.read_text(encoding="utf-8").splitlines() if line}


def write_lines(path: pathlib.Path, items: set[str]) -> bool:
    """Escribe un set ordenado, una entrada por línea, con LF final.

    Devuelve True si el contenido ha cambiado.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(sorted(items))
    if content:
        content += "\n"
    data = content.encode("utf-8")
    if path.exists() and path.read_bytes() == data:
        return False
    path.write_bytes(data)
    return True


def check_section(
    text: str, name: str, accept_changes: bool
) -> tuple[set[str], bool]:
    """
    Valida una sección contra sus límites y contra lo ya publicado.

    Devuelve las redes y si se ha usado la aceptación manual. Lanza ValueError
    si el fichero no debe actualizarse.
    """
    spec = SECTIONS[name]
    nets = parse_section(text, spec["heading"], spec["subsections"])
    if not spec["min"] <= len(nets) <= spec["max"]:
        raise ValueError(
            f"{len(nets)} entradas, esperadas entre {spec['min']} y {spec['max']}"
        )
    limit = spec.get("max_addresses")
    if limit and count_addresses(nets) > limit:
        raise ValueError(f"{count_addresses(nets)} direcciones, máximo {limit}")

    published = read_lines(OUT / name)
    removed = published - nets
    if len(removed) <= MAX_REMOVED_RATIO * len(published):
        return nets, False
    if accept_changes:
        return nets, True
    raise ValueError(
        f"desaparecen {len(removed)} de {len(published)} entradas publicadas "
        f"({', '.join(sorted(removed)[:5])}...). Si F5 lo ha cambiado de verdad, "
        "lanzar el workflow a mano con accept_changes"
    )


def load_meta() -> dict:
    try:
        meta = json.loads((OUT / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return meta if isinstance(meta, dict) else {}


def needs_meta_update(old: dict, new: dict, now: datetime) -> bool:
    """True si cambia algo aparte de la fecha, o toca el commit de vida."""
    strip = lambda meta: {k: v for k, v in meta.items() if k != "fetched_at"}
    if strip(old) != strip(new):
        return True
    try:
        last = datetime.fromisoformat(old["fetched_at"])
        return now - last >= timedelta(days=KEEPALIVE_DAYS)
    except (KeyError, TypeError, ValueError):
        return True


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
    too_wide = sorted(
        net
        for net in ipv4_all
        if ipaddress.ip_network(net).prefixlen < MIN_PUBLIC_PREFIXLEN
    )
    if too_wide:
        print(
            f"ERROR: redes más anchas que /{MIN_PUBLIC_PREFIXLEN}: {too_wide}; "
            "no se publica nada",
            file=sys.stderr,
        )
        return 2

    accept_changes = os.environ.get("ACCEPT_CHANGES") == "true"
    sections: dict[str, set[str]] = {}
    failed: list[str] = []
    accepted: list[str] = []
    for name in SECTIONS:
        try:
            nets, used_accept = check_section(text, name, accept_changes)
        except Exception as e:  # nada de RE/CDN puede frenar los principales
            print(f"ERROR: {name}: {e}", file=sys.stderr)
            failed.append(name)
            continue
        sections[name] = nets
        if used_accept:
            accepted.append(name)

    changed = False
    for name, items in (
        ("f5_ipv4_hosts.txt", parsed["ipv4_hosts"]),
        ("f5_ipv4_cidrs.txt", parsed["ipv4_cidrs"]),
        ("f5_fqdns_only.txt", parsed["fqdns"]),
        ("f5_wildcards.txt", parsed["wildcards"]),
        ("f5_ipv4.txt", ipv4_all),
        ("f5_fqdns.txt", fqdn_all),
    ):
        changed |= write_lines(OUT / name, items)

    if parsed["ipv6_hosts"] or parsed["ipv6_cidrs"]:
        changed |= write_lines(
            OUT / "f5_ipv6.txt", parsed["ipv6_hosts"] | parsed["ipv6_cidrs"]
        )

    for name, nets in sections.items():
        changed |= write_lines(OUT / name, nets)

    # meta.json describe lo publicado: si una sección falla, el fichero retenido.
    published = {
        name: sections.get(name, read_lines(OUT / name))
        for name in SECTIONS
        if name in sections or (OUT / name).exists()
    }
    now = datetime.now(timezone.utc)
    old = load_meta()
    meta = {
        "source": URL,
        "fetched_at": now.isoformat(timespec="seconds"),
        "counts": {
            "ipv4_hosts": len(parsed["ipv4_hosts"]),
            "ipv4_cidrs": len(parsed["ipv4_cidrs"]),
            "ipv4_total": len(ipv4_all),
            "ipv6_hosts": len(parsed["ipv6_hosts"]),
            "ipv6_cidrs": len(parsed["ipv6_cidrs"]),
            "fqdns": len(parsed["fqdns"]),
            "wildcards": len(parsed["wildcards"]),
            "fqdn_total": len(fqdn_all),
            **{SECTIONS[n]["key"]: len(nets) for n, nets in published.items()},
        },
        "sections": {
            name: {
                "section": SECTIONS[name]["heading"],
                "entries": len(nets),
                "addresses": count_addresses(nets),
                **({"stale": True} if name in failed else {}),
            }
            for name, nets in published.items()
        },
    }
    if accepted:
        meta["last_accepted_changes"] = {
            "at": now.isoformat(timespec="seconds"),
            "files": accepted,
        }
    elif "last_accepted_changes" in old:
        meta["last_accepted_changes"] = old["last_accepted_changes"]

    if changed or needs_meta_update(old, meta, now):
        (OUT / "meta.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )

    print(f"OK ipv4:{len(ipv4_all)} fqdn:{len(fqdn_all)}")
    if failed:
        print(f"ERROR: no actualizados: {', '.join(failed)}", file=sys.stderr)
        return EXIT_PARTIAL
    return 0


if __name__ == "__main__":
    sys.exit(main())
