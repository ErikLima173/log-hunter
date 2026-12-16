"""Leitura de logs de autenticação do Linux (auth.log / secure).

Aceita os dois formatos de data mais comuns do rsyslog:
- tradicional:  "Dec 16 02:14:07 servidor sshd[1234]: ..."
- ISO 8601:     "2026-12-16T02:14:07.123456-03:00 servidor sshd[1234]: ..."
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

MESES = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

RE_TRADICIONAL = re.compile(
    r"^(?P<mes>[A-Z][a-z]{2})\s+(?P<dia>\d{1,2})\s+(?P<hora>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<processo>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
RE_ISO = re.compile(
    r"^(?P<data>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+(?P<processo>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

RE_FALHA = re.compile(
    r"Failed (?:password|publickey) for (?:(?P<invalido>invalid user) )?(?P<usuario>\S*) "
    r"from (?P<ip>[\d.a-fA-F:]+) port \d+"
)
RE_SUCESSO = re.compile(
    r"Accepted (?P<metodo>password|publickey|keyboard-interactive/pam) for (?P<usuario>\S+) "
    r"from (?P<ip>[\d.a-fA-F:]+) port \d+"
)
RE_USUARIO_INVALIDO = re.compile(r"Invalid user (?P<usuario>\S*) from (?P<ip>[\d.a-fA-F:]+)")
RE_SUDO = re.compile(
    r"^\s*(?P<usuario>\S+) : .*?USER=(?P<alvo>\S+) ; COMMAND=(?P<comando>.+)$"
)


@dataclass(frozen=True)
class Evento:
    """Um evento de autenticação já interpretado."""

    quando: datetime
    host: str
    tipo: str  # falha | sucesso | usuario_invalido | sudo
    usuario: str
    ip: Optional[str] = None
    detalhe: str = ""
    linha: int = 0


def _data(m: re.Match, ano: int) -> datetime:
    if "data" in m.groupdict() and m.group("data"):
        return datetime.fromisoformat(m.group("data"))
    h, mi, s = (int(x) for x in m.group("hora").split(":"))
    return datetime(ano, MESES[m.group("mes")], int(m.group("dia")), h, mi, s)


def interpretar_linha(texto: str, ano: int, numero: int = 0) -> Optional[Evento]:
    """Transforma uma linha do log em Evento, ou devolve None se ela não interessa."""
    m = RE_TRADICIONAL.match(texto) or RE_ISO.match(texto)
    if not m:
        return None
    try:
        quando = _data(m, ano)
    except (KeyError, ValueError):
        return None
    host, processo, msg = m.group("host"), m.group("processo"), m.group("msg")

    if processo == "sudo":
        s = RE_SUDO.match(msg)
        if s:
            return Evento(quando, host, "sudo", s.group("usuario"), None,
                          f'{s.group("alvo")}: {s.group("comando").strip()}', numero)
        return None
    if not processo.startswith("sshd"):
        return None

    if f := RE_FALHA.search(msg):
        detalhe = "usuário inexistente" if f.group("invalido") else ""
        return Evento(quando, host, "falha", f.group("usuario"), f.group("ip"), detalhe, numero)
    if s := RE_SUCESSO.search(msg):
        return Evento(quando, host, "sucesso", s.group("usuario"), s.group("ip"), s.group("metodo"), numero)
    if i := RE_USUARIO_INVALIDO.search(msg):
        return Evento(quando, host, "usuario_invalido", i.group("usuario"), i.group("ip"), "", numero)
    return None


def ler_eventos(linhas: Iterable[str], ano: int) -> Iterator[Evento]:
    """Lê as linhas de um log e devolve só os eventos reconhecidos, na ordem do arquivo."""
    for n, linha in enumerate(linhas, start=1):
        ev = interpretar_linha(linha.rstrip("\n"), ano, n)
        if ev:
            yield ev
