"""Lance le pipeline de traitement des logs."""

import argparse
from pathlib import Path

from security_log_engine.analysis import Analyseloger
from security_log_engine.audit import exporter_audit
from security_log_engine.ingestion import LecteurLog
from security_log_engine.rules import apply_security_rules, regle_blacklist, regle_force_brute
from security_log_engine.transformation import transform_logs


def main() -> None:
    projet = Path(__file__).resolve().parent
    parseur = argparse.ArgumentParser(description="Analyse des fichiers de logs.")
    parseur.add_argument("sources", nargs="*", type=Path, help="fichiers ou dossiers de logs")
    parseur.add_argument("--blacklist", type=Path, default=projet / "data" / "blacklist.txt")
    parseur.add_argument("--seuil", type=int, default=3, help="nombre d'échecs avant une alerte")
    parseur.add_argument(
        "--niveaux-blacklist", nargs="+", choices=("INFO", "WARNING", "ERROR", "CRITICAL"),
        help="niveaux à retenir pour les alertes de liste noire",
    )
    parseur.add_argument("--audit", type=Path, help="chemin du nouveau rapport JSON")
    options = parseur.parse_args()
    if options.seuil <= 0:
        parseur.error("Le seuil doit être supérieur à zéro.")

    # On prend les données d'exemple si aucun fichier n'a été donné.
    sources = options.sources or [projet / "data" / "sample.log"]
    lecteur = LecteurLog()
    try:
        blacklist = lecteur.charger_blacklist(options.blacklist)
    except OSError as erreur:
        parseur.error(str(erreur))

    # Chaque module transmet son flux au suivant sans charger tous les logs.
    logs = lecteur.entrees(*sources)
    logs_normalises = transform_logs(logs, parsed=True)
    analyseur = Analyseloger(blacklist, options.seuil)
    resultats = apply_security_rules(
        regle_force_brute, regle_blacklist,
        flux=analyseur.analyser_flux(logs_normalises),
        niveaux_blacklist=options.niveaux_blacklist,
    )

    nb_alertes = 0
    for resultat in resultats:
        if resultat["type"] == "bilan":
            print(f"Logs analysés : {resultat['total_logs']}")
            print(f"Logs par niveau : {resultat['compteurs_par_niveau']}")
            print(f"Alertes émises : {nb_alertes}")
            continue

        for alerte in resultat["alertes_regles"]:
            nb_alertes += 1
            print(f"{alerte['timestamp']} | {alerte['type']} | "
                  f"ip={alerte['source_ip']} | user={alerte['user_id']}")

    # On récupère les deux portées au moment où le traitement se termine.
    if options.audit is not None:
        try:
            exporter_audit(options.audit, globals(), locals())
        except OSError as erreur:
            parseur.error(str(erreur))
        print(f"Audit exporté : {options.audit}")


if __name__ == "__main__":
    main()
