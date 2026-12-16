<h1 align="center">🐾 log-hunter</h1>

<p align="center">
  Procura sinais de ataque em logs de autenticação do Linux (<code>auth.log</code> / <code>secure</code>)<br />
  e aponta a técnica correspondente do <a href="https://attack.mitre.org">MITRE ATT&CK</a>.
</p>

<p align="center">
  <a href="https://github.com/ErikLima173/log-hunter/actions/workflows/testes.yml"><img src="https://github.com/ErikLima173/log-hunter/actions/workflows/testes.yml/badge.svg" alt="testes" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-0D0D0D?logo=python&logoColor=E63946" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/depend%C3%AAncias-nenhuma-0D0D0D" alt="sem dependências" />
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-0D0D0D" alt="MIT" />
</p>

<p align="center">
  <img width="100%" src="docs/demo.svg" alt="Saída do log-hunter no log de exemplo" />
</p>

## O que ele detecta

| severidade | detecção | como decide | MITRE ATT&CK |
| --- | --- | --- | --- |
| 🔴 crítico | login aceito depois de várias falhas | um IP erra a senha N vezes e depois entra (na última hora) | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| 🟠 alto | força bruta em SSH | N falhas do mesmo IP dentro da janela (padrão: 5 em 60s) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| 🟠 alto | password spraying / enumeração | o mesmo IP testa 4 ou mais usuários diferentes | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| 🟠 alto | leitura de hashes de senha | `sudo` envolvendo `/etc/shadow` | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| 🟠 alto | mudança nas permissões de sudo | `visudo` ou `/etc/sudoers` | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| 🟡 médio | criação de conta local | `useradd` / `adduser` via sudo | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| 🟡 médio | alteração de conta | `usermod`, `passwd`, `chpasswd` via sudo | [T1098](https://attack.mitre.org/techniques/T1098/) |

## Como usar

Só precisa de Python 3.11 ou mais novo. Não tem dependências.

```bash
git clone https://github.com/ErikLima173/log-hunter.git
cd log-hunter

# testar com o log de exemplo
python -m log_hunter amostras/auth.log

# num servidor Linux (ler o auth.log costuma exigir sudo)
sudo python -m log_hunter /var/log/auth.log

# saída em JSON, para jogar em outra ferramenta
python -m log_hunter amostras/auth.log --json

# ajustar a sensibilidade: 10 falhas em 2 minutos
python -m log_hunter /var/log/auth.log --limiar 10 --janela 120
```

| opção | o que faz |
| --- | --- |
| `--json` | saída em JSON |
| `--limiar N` | falhas do mesmo IP para alertar (padrão: 5) |
| `--janela S` | janela da força bruta, em segundos (padrão: 60) |
| `--ano AAAA` | ano dos eventos, para logs que não trazem o ano na data |
| `--sem-cor` | desliga as cores |
| `--falhar-com-alertas` | sai com código 1 se houver alerta (útil em scripts e CI) |

Aceita os dois formatos de data do rsyslog: o tradicional (`Dec 16 02:14:07`) e o ISO 8601 (`2026-12-16T02:14:07-03:00`).

## Como funciona

```
log_hunter/
├── parser.py       lê cada linha e vira um Evento (falha, sucesso, usuário inválido, sudo)
├── detectores.py   regras de detecção, uma função por regra
└── cli.py          linha de comando, resumo colorido e saída em JSON
```

Para criar uma regra nova, escreva uma função que recebe a lista de eventos e devolve alertas, e coloque-a em `REGRAS` no fim de `detectores.py`.

## Testes

```bash
python -m unittest discover -s tests -t .
```

Os testes rodam a cada push pelo GitHub Actions.

## Sobre o log de exemplo

O arquivo [`amostras/auth.log`](amostras/auth.log) é **sintético**: foi escrito para exercitar as regras e usa apenas IPs reservados para documentação ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)).

## Limitações

- Olha só para SSH e sudo. Não substitui um SIEM nem um fail2ban.
- As regras são heurísticas simples: um usuário legítimo que erra muito a senha também gera alerta.
- Use apenas em logs que você tem autorização para analisar.

## Licença

[MIT](LICENSE)
