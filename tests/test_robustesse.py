import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from log_generation.log_generator import create_context, write_log_files
from security_log_engine.analysis import Analyseloger
from security_log_engine.ingestion import LecteurLog
from security_log_engine.rules import apply_security_rules, regle_blacklist
from security_log_engine.transformation import transform_logs


RACINE = Path(__file__).resolve().parents[1]


def creer_log(payload: dict) -> dict:
    return {
        "timestamp": "2026-12-06T09:00:00",
        "level": "WARNING",
        "ip": "192.0.2.10",
        "user": "alice",
        "payload": payload,
    }


class AnalyseRobustesseTests(unittest.TestCase):
    def test_resultats_incomplets_ne_changent_pas_la_serie(self) -> None:
        payloads = [
            {"event": "login_failed"},
            {"event": "login"},
            {"event": "login", "result": "pending"},
            {"event": "login", "result": "failure"},
            {"event": "login_failed"},
            {"event": "login_success"},
        ]
        analyser = Analyseloger([], 2).analyser_flux
        *resultats, bilan = analyser(creer_log(p) for p in payloads)
        echecs = [r["nb_echecs"] for r in resultats]
        alertes = [i for i, r in enumerate(resultats) if r["alerte"]]
        self.assertEqual(echecs, [1, 1, 1, 2, 3, 0])
        self.assertEqual(alertes, [3])
        self.assertEqual(bilan["total_logs"], 6)

    def test_log_incomplet_ne_bloque_pas_le_flux(self) -> None:
        incomplet = {"level": "ERROR"}
        complet = creer_log({"event": "login_failed"})
        sans_payload = complet.copy()
        del sans_payload["payload"]
        logs = transform_logs([incomplet, sans_payload, complet], parsed=True)
        resultat, bilan = Analyseloger([], 1).analyser_flux(logs)
        self.assertEqual(resultat["alerte"]["source_ip"], complet["ip"])
        self.assertEqual(bilan["total_logs"], 1)


class IngestionRobustesseTests(unittest.TestCase):
    def test_liste_noire_avec_commentaires_et_entree_invalide(self) -> None:
        with tempfile.TemporaryDirectory() as dossier:
            fichier = Path(dossier) / "blacklist.txt"
            fichier.write_text("# Liste\n\n 192.0.2.10 \n", encoding="utf-8")
            lecteur = LecteurLog()
            self.assertEqual(
                lecteur.charger_blacklist(fichier), {"192.0.2.10"}
            )
            self.assertEqual(lecteur.fichiers_ouverts, 0)
            with fichier.open("a", encoding="utf-8") as flux:
                flux.write("pas-une-ip\n")
            with self.assertRaisesRegex(ValueError, "ligne 4.*pas-une-ip"):
                lecteur.charger_blacklist(fichier)

    def test_regeneration_ne_melange_pas_les_fichiers(self) -> None:
        with tempfile.TemporaryDirectory() as dossier:
            chemin = Path(dossier)
            fichiers = write_log_files(create_context(), 9, chemin, "app", 3)
            contenu = [fichier.read_bytes() for fichier in fichiers]
            with self.assertRaisesRegex(ValueError, "app-003.log"):
                write_log_files(create_context(), 4, chemin, "app", 2)
            self.assertEqual(contenu, [f.read_bytes() for f in fichiers])
            nouveaux = write_log_files(
                create_context(), 4, chemin / "nouveau", "app", 2
            )
            self.assertEqual(
                [len(f.read_bytes().splitlines()) for f in nouveaux],
                [2, 2],
            )


class ReglesRobustesseTests(unittest.TestCase):
    def test_regles_avec_et_sans_option_cohabitent(self) -> None:
        def simple(niveaux_blacklist: dict) -> dict:
            return {"type": "simple"}

        resultat = {
            "type": "log",
            "log": creer_log({"event": "login_failed"}),
            "ip_blacklistee": True,
        }
        options = {"flux": [resultat], "niveaux_blacklist": ["WARNING"]}
        (sortie,) = apply_security_rules(simple, regle_blacklist, **options)
        self.assertEqual(
            [alerte["type"] for alerte in sortie["alertes_regles"]],
            ["simple", "ip_blacklistee"],
        )

    def test_retour_de_regle_invalide_est_signale(self) -> None:
        def invalide(resultat: dict) -> bool:
            return True

        with self.assertRaisesRegex(TypeError, "invalide.*dict ou None"):
            list(apply_security_rules(invalide, flux=[{"type": "log"}]))


class CLIRobustesseTests(unittest.TestCase):
    def lancer(
        self, *arguments: str | Path
    ) -> subprocess.CompletedProcess[str]:
        commande = [sys.executable, "-X", "utf8", "-B", "main.py"]
        return subprocess.run(
            [*commande, *map(str, arguments)],
            cwd=RACINE, capture_output=True, encoding="utf-8", timeout=20,
        )

    def test_sources_absente_et_vide_sont_distinctes(self) -> None:
        with tempfile.TemporaryDirectory() as dossier:
            absent = Path(dossier) / "absent.log"
            vide = Path(dossier) / "vide.log"
            vide.touch()
            commande = self.lancer(absent)
            self.assertNotEqual(commande.returncode, 0)
            self.assertIn("Aucun fichier de logs", commande.stderr)
            commande = self.lancer(absent, vide)
            self.assertEqual(commande.returncode, 0, commande.stderr)
            self.assertIn("Fichier ignoré", commande.stdout)
            self.assertIn("Logs analysés : 0", commande.stdout)

    def test_ordre_des_niveaux_et_des_sources(self) -> None:
        filtre = ("--niveaux-blacklist", "ERROR", "CRITICAL")
        for arguments in (
            (*filtre, "data/sample.log"), ("data/sample.log", *filtre)
        ):
            with self.subTest(arguments=arguments):
                commande = self.lancer(*arguments)
                self.assertEqual(commande.returncode, 0, commande.stderr)
                self.assertIn("Alertes émises : 5", commande.stdout)
        commande = self.lancer("--niveaux-blacklist", "ERROR", "DEBUG")
        self.assertNotEqual(commande.returncode, 0)
        self.assertIn("DEBUG", commande.stderr)


if __name__ == "__main__":
    unittest.main()
