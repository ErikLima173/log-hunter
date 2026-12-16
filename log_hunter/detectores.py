"""Regras de detecção sobre os eventos de autenticação.

Cada regra é uma função simples que recebe a lista de eventos e devolve alertas.
As técnicas citadas são do MITRE ATT&CK (https://attack.mitre.org).
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List

from .parser import Evento

ORDEM_SEVERIDADE = {"CRÍTICO": 0, "ALTO": 1, "MÉDIO": 2, "BAIXO": 3}


@dataclass
class Config:
    limiar_falhas: int = 5          # falhas do mesmo IP para considerar força bruta
    janela: timedelta = timedelta(seconds=60)
    limiar_usuarios: int = 4        # usuários diferentes do mesmo IP para considerar password spraying
    janela_sucesso: timedelta = timedelta(hours=1)


@dataclass
class Alerta:
    severidade: str
    titulo: str
    mitre: List[str]
    ip: str = "-"
    usuario: str = "-"
    detalhe: str = ""
    primeiro: datetime | None = None
    ultimo: datetime | None = None
    ocorrencias: int = 1
    linhas: List[int] = field(default_factory=list)

    def como_dict(self) -> dict:
        d = self.__dict__.copy()
        d["primeiro"] = self.primeiro.isoformat() if self.primeiro else None
        d["ultimo"] = self.ultimo.isoformat() if self.ultimo else None
        return d


def _por_ip(eventos: List[Evento], tipo: str) -> Dict[str, List[Evento]]:
    grupos: Dict[str, List[Evento]] = defaultdict(list)
    for ev in eventos:
        if ev.tipo == tipo and ev.ip:
            grupos[ev.ip].append(ev)
    return grupos


def forca_bruta(eventos: List[Evento], cfg: Config) -> List[Alerta]:
    """Muitas falhas de login do mesmo IP dentro de uma janela curta (T1110.001)."""
    alertas = []
    for ip, falhas in _por_ip(eventos, "falha").items():
        falhas.sort(key=lambda e: e.quando)
        inicio, pico = 0, 0
        for fim in range(len(falhas)):
            while falhas[fim].quando - falhas[inicio].quando > cfg.janela:
                inicio += 1
            pico = max(pico, fim - inicio + 1)
        if pico >= cfg.limiar_falhas:
            usuarios = sorted({f.usuario for f in falhas})
            alertas.append(Alerta(
                "ALTO", "Força bruta em SSH", ["T1110.001"], ip,
                ", ".join(usuarios[:3]) + ("…" if len(usuarios) > 3 else ""),
                f"{len(falhas)} falhas, pico de {pico} em {int(cfg.janela.total_seconds())}s",
                falhas[0].quando, falhas[-1].quando, len(falhas), [f.linha for f in falhas],
            ))
    return alertas


def password_spraying(eventos: List[Evento], cfg: Config) -> List[Alerta]:
    """O mesmo IP tentando muitos usuários diferentes (T1110.003)."""
    alertas = []
    tentativas = defaultdict(list)
    for ev in eventos:
        if ev.tipo in ("falha", "usuario_invalido") and ev.ip:
            tentativas[ev.ip].append(ev)
    for ip, evs in tentativas.items():
        usuarios = sorted({e.usuario for e in evs if e.usuario})
        if len(usuarios) >= cfg.limiar_usuarios:
            alertas.append(Alerta(
                "ALTO", "Password spraying / enumeração de usuários", ["T1110.003"], ip,
                ", ".join(usuarios[:4]) + ("…" if len(usuarios) > 4 else ""),
                f"{len(usuarios)} usuários diferentes testados",
                min(e.quando for e in evs), max(e.quando for e in evs), len(evs), [e.linha for e in evs],
            ))
    return alertas


def sucesso_apos_falhas(eventos: List[Evento], cfg: Config) -> List[Alerta]:
    """Login aceito vindo de um IP que acabou de errar a senha várias vezes (T1110 + T1078)."""
    alertas = []
    falhas = _por_ip(eventos, "falha")
    for ev in eventos:
        if ev.tipo != "sucesso" or ev.ip not in falhas:
            continue
        antes = [f for f in falhas[ev.ip] if ev.quando - cfg.janela_sucesso <= f.quando <= ev.quando]
        if len(antes) >= cfg.limiar_falhas:
            alertas.append(Alerta(
                "CRÍTICO", "Login aceito depois de várias falhas", ["T1110", "T1078"], ev.ip, ev.usuario,
                f"{len(antes)} falhas antes do sucesso ({ev.detalhe})",
                antes[0].quando, ev.quando, len(antes) + 1, [f.linha for f in antes] + [ev.linha],
            ))
    return alertas


REGRAS_SUDO = [
    (re.compile(r"/etc/shadow"), "ALTO", "Leitura de hashes de senha via sudo", "T1003.008"),
    (re.compile(r"visudo|/etc/sudoers"), "ALTO", "Alteração das permissões de sudo", "T1548.003"),
    (re.compile(r"\b(useradd|adduser)\b"), "MÉDIO", "Criação de conta local via sudo", "T1136.001"),
    (re.compile(r"\b(usermod|chpasswd|passwd)\b"), "MÉDIO", "Alteração de conta via sudo", "T1098"),
]


def sudo_sensivel(eventos: List[Evento], cfg: Config) -> List[Alerta]:
    """Comandos com sudo que mexem em credenciais, contas ou no próprio sudo."""
    alertas = []
    for ev in eventos:
        if ev.tipo != "sudo":
            continue
        for padrao, sev, titulo, tecnica in REGRAS_SUDO:
            if padrao.search(ev.detalhe):
                alertas.append(Alerta(sev, titulo, [tecnica], "-", ev.usuario, ev.detalhe,
                                      ev.quando, ev.quando, 1, [ev.linha]))
                break
    return alertas


REGRAS = [sucesso_apos_falhas, forca_bruta, password_spraying, sudo_sensivel]


def analisar(eventos: List[Evento], cfg: Config | None = None) -> List[Alerta]:
    """Roda todas as regras e devolve os alertas do mais grave para o menos grave."""
    cfg = cfg or Config()
    alertas = [a for regra in REGRAS for a in regra(eventos, cfg)]
    return sorted(alertas, key=lambda a: (ORDEM_SEVERIDADE[a.severidade], a.primeiro or datetime.min))
