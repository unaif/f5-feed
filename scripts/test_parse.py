#!/usr/bin/env python3
"""
Tests básicos del parser. Ejecutar con:
    python3 scripts/test_parse.py

No requiere red ni dependencias externas.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import parse as feed  # noqa: E402
from parse import parse, parse_section  # noqa: E402


SAMPLE = """\
## F5 Distributed Cloud SaaS Services

### Public IPv4 Subnet Ranges
5.182.215.0/25
1.2.3.4
84.54.61.0/25

## Bot Defense
ibd-webus.fastcache.net
*.volterra.io

## Línea con varios tokens
*.gcr.io gcr.io storage.googleapis.com

# Comentario con almohadilla
54.173.72.228

### Caso inválido
foo_bar_invalid

### IPv6 hipotético
2001:db8::/32
2001:db8::1
"""


SECTIONED = """\
## Servicios

### Seccion A

#### Uno

5.182.215.0/25

#### Dos

159.60.190.0/24

### Seccion B

159.60.254.0/24
"""


def rejects(text: str, heading: str, subsections: tuple[str, ...] = ()) -> bool:
    try:
        parse_section(text, heading, subsections)
    except ValueError:
        return True
    return False


def run_sections() -> None:
    assert parse_section(SECTIONED, "Seccion A", ("Uno", "Dos")) == {
        "5.182.215.0/25",
        "159.60.190.0/24",
    }
    assert parse_section(SECTIONED, "Seccion B") == {"159.60.254.0/24"}
    assert rejects(SECTIONED, "No existe"), "seccion ausente aceptada"
    truncated = SECTIONED.replace("#### Dos", "### Dos")
    assert rejects(truncated, "Seccion A", ("Uno", "Dos")), "seccion truncada aceptada"
    for bad in ("texto suelto", "0.0.0.0/0", "10.0.0.0/24", "2001:db8::/32"):
        assert rejects(SECTIONED.replace("159.60.254.0/24", bad), "Seccion B"), bad


def run() -> None:
    r = parse(SAMPLE)

    # IPv4
    assert "1.2.3.4" in r["ipv4_hosts"], "IPv4 plano no detectado"
    assert "54.173.72.228" in r["ipv4_hosts"], "espacios al final no manejados"
    assert "5.182.215.0/25" in r["ipv4_cidrs"], "CIDR no detectado"
    assert "84.54.61.0/25" in r["ipv4_cidrs"], "CIDR repetido no detectado"

    # IPv6
    assert "2001:db8::1" in r["ipv6_hosts"], "IPv6 host no detectado"
    assert "2001:db8::/32" in r["ipv6_cidrs"], "IPv6 CIDR no detectado"

    # Wildcards
    assert "*.volterra.io" in r["wildcards"]
    assert "*.gcr.io" in r["wildcards"], "wildcard en línea multi-token"

    # FQDNs
    assert "ibd-webus.fastcache.net" in r["fqdns"]
    assert "gcr.io" in r["fqdns"], "FQDN en línea multi-token"
    assert "storage.googleapis.com" in r["fqdns"], "FQDN en línea multi-token"

    # Inválidos
    assert "foo_bar_invalid" not in r["fqdns"], "underscore aceptado por error"

    print(
        f"OK | ipv4_hosts:{len(r['ipv4_hosts'])} "
        f"ipv4_cidrs:{len(r['ipv4_cidrs'])} "
        f"ipv6_hosts:{len(r['ipv6_hosts'])} "
        f"ipv6_cidrs:{len(r['ipv6_cidrs'])} "
        f"fqdns:{len(r['fqdns'])} "
        f"wildcards:{len(r['wildcards'])}"
    )


RE_NAME, CDN_NAME = "f5_ipv4_re.txt", "f5_ipv4_cdn.txt"
RE_NETS = [f"159.60.{i}.0/24" for i in range(42)]
CDN_NETS = [f"159.61.{i}.0/24" for i in range(8)]


def make_source(re_nets=RE_NETS, cdn_nets=CDN_NETS, extra="") -> str:
    """Fuente sintética con el mismo formato de títulos que la de F5."""
    heading = feed.SECTIONS[RE_NAME]["heading"]
    lines = ["## SaaS", f"### {heading}"]
    for index, sub_name in enumerate(feed.SECTIONS[RE_NAME]["subsections"]):
        lines += [f"#### {sub_name}", *re_nets[index::3]]
    lines += [f"### {feed.SECTIONS[CDN_NAME]['heading']}", *cdn_nets]
    lines += ["## Hosts", *[f"8.8.{i}.1" for i in range(60)]]
    lines += ["## Domains", *[f"host{i}.example.com" for i in range(60)], extra]
    lines += ["# relleno para superar MIN_BYTES"] * 60
    return "\n".join(lines) + "\n"


def run_main(source: str, accept: bool = False) -> int:
    feed.fetch = lambda url: source
    os.environ["ACCEPT_CHANGES"] = "true" if accept else "false"
    # Los ERROR simulados no deben confundirse con fallos reales en el log.
    log = io.StringIO()
    with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        return feed.main()


def snapshot() -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in feed.OUT.iterdir()}


def meta() -> dict:
    return json.loads((feed.OUT / "meta.json").read_text(encoding="utf-8"))


def run_guards() -> None:
    real_fetch, real_out = feed.fetch, feed.OUT
    previous_env = os.environ.get("ACCEPT_CHANGES")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            feed.OUT = pathlib.Path(tmp)
            check_guards()
    finally:
        feed.fetch, feed.OUT = real_fetch, real_out
        if previous_env is None:
            os.environ.pop("ACCEPT_CHANGES", None)
        else:
            os.environ["ACCEPT_CHANGES"] = previous_env


def check_guards() -> None:
    assert run_main(make_source()) == 0
    base = snapshot()
    assert run_main(make_source()) == 0
    assert snapshot() == base, "sin cambios en la fuente no debe cambiar nada"

    def partial(source: str, stale: set[str], label: str, accept: bool = False):
        """Los principales se publican; los ficheros en 'stale' no se tocan."""
        for name, data in base.items():
            (feed.OUT / name).write_bytes(data)
        source += "9.9.9.9\n"  # cambio en la fuente que debe publicarse
        assert run_main(source, accept) == feed.EXIT_PARTIAL, label
        now = snapshot()
        assert b"9.9.9.9\n" in now["f5_ipv4.txt"], label
        for name in stale:
            assert now[name] == base[name], f"{label}: {name} modificado"
            assert meta()["sections"][name]["stale"], label

    heading = feed.SECTIONS[RE_NAME]["heading"]
    partial(make_source(re_nets=[]), {RE_NAME}, "RE vacía")
    partial(make_source(re_nets=RE_NETS[:32]), {RE_NAME}, "RE cortada")
    partial(make_source(re_nets=RE_NETS[:29]), {RE_NAME}, "RE < 30", accept=True)
    host_bits = ["159.60.0.1/24", *RE_NETS[1:]]
    partial(make_source(re_nets=host_bits), {RE_NAME}, "host bits")
    wide = [f"159.{100 + i}.0.0/16" for i in range(42)]
    partial(make_source(re_nets=wide), {RE_NAME}, "RE > 20000", accept=True)
    renamed = make_source().replace(heading, "Regional Edges")
    partial(renamed, {RE_NAME}, "sección renombrada")
    partial(make_source(cdn_nets=CDN_NETS[:6]), {CDN_NAME}, "CDN cortada")

    for name, data in base.items():
        (feed.OUT / name).write_bytes(data)
    for bad in ("0.0.0.0/0", "1.2.3.4/0", "128.0.0.0/7"):
        assert run_main(make_source(extra=f"9.9.9.9 {bad}")) == 2, bad
        assert snapshot() == base, f"{bad}: se ha publicado algo"
    assert run_main(make_source(extra="11.0.0.0/8")) == 0, "/8 es admisible"

    for name, data in base.items():
        (feed.OUT / name).write_bytes(data)
    assert run_main(make_source(re_nets=RE_NETS[:38])) == 0, "4 de 42 (<10 %)"
    assert "last_accepted_changes" not in meta()
    for name, data in base.items():
        (feed.OUT / name).write_bytes(data)
    assert run_main(make_source(re_nets=RE_NETS[:32]), accept=True) == 0
    assert meta()["counts"]["ipv4_re"] == 32
    assert meta()["last_accepted_changes"]["files"] == [RE_NAME]
    accepted = snapshot()
    assert run_main(make_source(re_nets=RE_NETS[:32])) == 0
    assert snapshot() == accepted, "el registro de aceptación debe persistir"

    # Commit de vida: solo refresca la fecha pasados KEEPALIVE_DAYS.
    old = meta() | {"fetched_at": "2000-01-01T00:00:00+00:00"}
    (feed.OUT / "meta.json").write_text(json.dumps(old), encoding="utf-8")
    assert run_main(make_source(re_nets=RE_NETS[:32])) == 0
    assert meta()["fetched_at"] > "2026", "keepalive no aplicado"


if __name__ == "__main__":
    run_sections()
    run()
    run_guards()
    print("OK guardas")
