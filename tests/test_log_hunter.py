import io
import json
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path

from log_hunter.cli import main
from log_hunter.detectores import Config, analisar
from log_hunter.parser import interpretar_linha, ler_eventos

AMOSTRA = Path(__file__).resolve().parent.parent / "amostras" / "auth.log"


def eventos_de(texto):
    return list(ler_eventos(texto.strip().splitlines(), 2026))


class TestParser(unittest.TestCase):
    def test_falha_com_usuario_inexistente(self):
        ev = interpretar_linha(
            "Dec 16 02:20:31 web01 sshd[1210]: Failed password for invalid user admin "
            "from 198.51.100.7 port 40001 ssh2", 2026)
        self.assertEqual((ev.tipo, ev.usuario, ev.ip, ev.detalhe),
                         ("falha", "admin", "198.51.100.7", "usuário inexistente"))
        self.assertEqual((ev.quando.month, ev.quando.day, ev.quando.hour), (12, 16, 2))

    def test_formato_iso(self):
        ev = interpretar_linha(
            "2026-12-16T03:03:58.123456-03:00 web01 sshd[1301]: Accepted password for deploy "
            "from 192.0.2.66 port 33005 ssh2", 2000)
        self.assertEqual((ev.tipo, ev.usuario, ev.quando.year), ("sucesso", "deploy", 2026))

    def test_sudo(self):
        ev = interpretar_linha(
            "Dec 16 03:05:12 web01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; "
            "COMMAND=/usr/bin/cat /etc/shadow", 2026)
        self.assertEqual((ev.tipo, ev.usuario), ("sudo", "deploy"))
        self.assertIn("/etc/shadow", ev.detalhe)

    def test_ignora_linhas_irrelevantes(self):
        self.assertIsNone(interpretar_linha("Dec 16 02:10:01 web01 CRON[901]: session opened", 2026))
        self.assertIsNone(interpretar_linha("lixo qualquer", 2026))


class TestDetectores(unittest.TestCase):
    def test_forca_bruta_respeita_janela(self):
        rapidas = "\n".join(
            f"Dec 16 02:14:{s:02d} h sshd[1]: Failed password for root from 203.0.113.42 port 1 ssh2"
            for s in range(0, 25, 5))
        self.assertIn("Força bruta em SSH", [a.titulo for a in analisar(eventos_de(rapidas))])
        lentas = "\n".join(
            f"Dec 16 02:{m:02d}:00 h sshd[1]: Failed password for root from 203.0.113.42 port 1 ssh2"
            for m in range(0, 25, 5))
        self.assertNotIn("Força bruta em SSH", [a.titulo for a in analisar(eventos_de(lentas))])

    def test_sucesso_apos_falhas_e_critico(self):
        log = "\n".join(
            [f"Dec 16 03:0{i}:00 h sshd[1]: Failed password for deploy from 192.0.2.66 port 1 ssh2" for i in range(5)]
            + ["Dec 16 03:06:00 h sshd[1]: Accepted password for deploy from 192.0.2.66 port 1 ssh2"])
        alertas = analisar(eventos_de(log), Config(janela=timedelta(minutes=10)))
        self.assertEqual(alertas[0].severidade, "CRÍTICO")
        self.assertEqual(alertas[0].mitre, ["T1110", "T1078"])

    def test_spraying(self):
        log = "\n".join(
            f"Dec 16 02:20:{i:02d} h sshd[1]: Failed password for invalid user {u} from 198.51.100.7 port 1 ssh2"
            for i, u in enumerate(["admin", "test", "oracle", "ubuntu"]))
        self.assertIn("T1110.003", [t for a in analisar(eventos_de(log)) for t in a.mitre])

    def test_login_normal_nao_gera_alerta(self):
        log = "Dec 16 09:16:44 h sshd[1]: Accepted publickey for erik from 192.0.2.10 port 1 ssh2"
        self.assertEqual(analisar(eventos_de(log)), [])


class TestAmostra(unittest.TestCase):
    def test_amostra_completa(self):
        saida = io.StringIO()
        with redirect_stdout(saida):
            codigo = main([str(AMOSTRA), "--json", "--ano", "2026", "--falhar-com-alertas"])
        dados = json.loads(saida.getvalue())
        tecnicas = {t for a in dados["alertas"] for t in a["mitre"]}
        self.assertEqual(codigo, 1)
        self.assertEqual(dados["alertas"][0]["severidade"], "CRÍTICO")
        self.assertTrue({"T1110.001", "T1110.003", "T1078", "T1003.008", "T1136.001"} <= tecnicas)


if __name__ == "__main__":
    unittest.main()
