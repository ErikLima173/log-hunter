"""Linha de comando: python -m log_hunter <arquivo> [opções]"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta

from . import __version__
from .detectores import Config, analisar
from .parser import ler_eventos

CORES = {"CRÍTICO": "\033[1;97;41m", "ALTO": "\033[1;31m", "MÉDIO": "\033[33m", "BAIXO": "\033[36m"}
CINZA, NEGRITO, FIM = "\033[90m", "\033[1m", "\033[0m"

BANNER = r"""
  _                    _                 _
 | | ___   __ _       | |__  _   _ _ __ | |_ ___ _ __
 | |/ _ \ / _` |_____ | '_ \| | | | '_ \| __/ _ \ '__|
 | | (_) | (_| |_____|| | | | |_| | | | | ||  __/ |
 |_|\___/ \__, |      |_| |_|\__,_|_| |_|\__\___|_|
          |___/
"""


def _cor(texto: str, cor: str, usar: bool) -> str:
    return f"{cor}{texto}{FIM}" if usar else texto


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="log-hunter",
        description="Procura sinais de ataque em logs de autenticação do Linux (auth.log / secure).",
    )
    p.add_argument("arquivo", help="caminho do log, ou - para ler da entrada padrão")
    p.add_argument("--json", action="store_true", help="saída em JSON (para usar em outras ferramentas)")
    p.add_argument("--ano", type=int, default=datetime.now().year,
                   help="ano dos eventos, para logs sem ano na data (padrão: ano atual)")
    p.add_argument("--limiar", type=int, default=5, help="falhas do mesmo IP para alertar (padrão: 5)")
    p.add_argument("--janela", type=int, default=60, help="janela de tempo da força bruta, em segundos (padrão: 60)")
    p.add_argument("--sem-cor", action="store_true", help="desliga as cores do terminal")
    p.add_argument("--falhar-com-alertas", action="store_true",
                   help="sai com código 1 se houver alerta (útil em scripts e CI)")
    p.add_argument("--version", action="version", version=f"log-hunter {__version__}")
    a = p.parse_args(argv)

    if a.arquivo == "-":
        linhas = sys.stdin.readlines()
    else:
        with open(a.arquivo, encoding="utf-8", errors="replace") as f:
            linhas = f.readlines()

    eventos = list(ler_eventos(linhas, a.ano))
    cfg = Config(limiar_falhas=a.limiar, janela=timedelta(seconds=a.janela))
    alertas = analisar(eventos, cfg)

    if a.json:
        json.dump({
            "linhas": len(linhas),
            "eventos": len(eventos),
            "alertas": [al.como_dict() for al in alertas],
        }, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return 1 if (a.falhar_com_alertas and alertas) else 0

    cor = not a.sem_cor and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    print(_cor(BANNER, "\033[31m", cor))
    tipos = Counter(e.tipo for e in eventos)
    ips_falha = Counter(e.ip for e in eventos if e.tipo in ("falha", "usuario_invalido"))
    print(f"{NEGRITO if cor else ''}resumo{FIM if cor else ''}  "
          f"{len(linhas)} linhas · {len(eventos)} eventos · "
          f"{tipos['falha']} falhas · {tipos['sucesso']} logins aceitos · {tipos['sudo']} usos de sudo")
    if ips_falha:
        top = ", ".join(f"{ip} ({n})" for ip, n in ips_falha.most_common(3))
        print(_cor(f"        IPs com mais falhas: {top}", CINZA, cor))
    print()

    if not alertas:
        print("nenhum alerta. 🐾 tudo tranquilo por aqui.")
        return 0

    print(f"{len(alertas)} alerta(s):\n")
    for al in alertas:
        sev = _cor(f" {al.severidade:<7} ", CORES[al.severidade], cor)
        quando = al.primeiro.strftime("%d/%m %H:%M:%S") if al.primeiro else "-"
        print(f"{sev} {al.titulo}  {_cor('[' + ', '.join(al.mitre) + ']', CINZA, cor)}")
        print(f"          {quando} · ip {al.ip} · usuário {al.usuario}")
        print(_cor(f"          {al.detalhe} · linhas {', '.join(map(str, al.linhas[:6]))}"
                   f"{'…' if len(al.linhas) > 6 else ''}", CINZA, cor))
        print()
    return 1 if a.falhar_com_alertas else 0


if __name__ == "__main__":
    sys.exit(main())
