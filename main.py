"""Lance le pipeline de traitement des logs."""

import argparse
import sys
from pathlib import Path

from security_log_engine.analysis import Analyseloger
from security_log_engine.audit import exporter_audit
from security_log_engine.ingestion import LecteurLog
from security_log_engine.rules import (
    apply_security_rules,
    regle_blacklist,
    regle_force_brute,
)
from security_log_engine.transformation import transform_logs


NIVEAUX = ("INFO", "WARNING", "ERROR", "CRITICAL")
OPTION_NIVEAUX = "--niveaux-blacklist"


def _arguments_cli(
    arguments: list[str], parseur: argparse.ArgumentParser
) -> list[str]:
    resultat = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument == "--":
            resultat.extend(arguments[index:])
            break
        resultat.append(argument)
        index += 1
        option, egal, _ = argument.partition("=")
        if option != OPTION_NIVEAUX:
            continue
        if not egal:
            if index == len(arguments) or arguments[index].startswith("-"):
                continue
            resultat.append(arguments[index])
            index += 1
        while index < len(arguments) and arguments[index] in NIVEAUX:
            resultat.append(f"{OPTION_NIVEAUX}={arguments[index]}")
            index += 1
        if index < len(arguments) and not arguments[index].startswith("-"):
            valeur = arguments[index]
            chemin = Path(valeur)
            if not (
                chemin.suffix
                or chemin.exists()
                or "/" in valeur
                or "\\" in valeur
            ):
                parseur.error(f"Niveau de liste noire inconnu : {valeur!r}.")
    return resultat


def main(argv: list[str] | None = None) -> None:
    projet = Path(__file__).resolve().parent
    parseur = argparse.ArgumentParser(
        description="Analyse des fichiers de logs.", allow_abbrev=False
    )
    parseur.add_argument(
        "sources", nargs="*", type=Path, help="fichiers ou dossiers de logs"
    )
    parseur.add_argument(
        "--blacklist", type=Path, default=projet / "data" / "blacklist.txt"
    )
    parseur.add_argument(
        "--seuil", type=int, default=3, help="nombre d'échecs avant une alerte"
    )
    parseur.add_argument(
        OPTION_NIVEAUX, action="append", choices=NIVEAUX,
        help="niveaux à retenir pour les alertes de liste noire",
    )
    parseur.add_argument(
        "--audit", type=Path, help="chemin du nouveau rapport JSON"
    )
    arguments = sys.argv[1:] if argv is None else argv
    options = parseur.parse_intermixed_args(_arguments_cli(arguments, parseur))
    if options.seuil <= 0:
        parseur.error("Le seuil doit être supérieur à zéro.")

    # On prend les données d'exemple si aucun fichier n'a été donné.
    sources = options.sources or [projet / "data" / "sample.log"]
    lecteur = LecteurLog()
    try:
        blacklist = lecteur.charger_blacklist(options.blacklist)
    except (OSError, ValueError) as erreur:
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
            if lecteur.fichiers_ouverts == 0:
                parseur.error("Aucun fichier de logs n'a pu être ouvert.")
            print(f"Logs analysés : {resultat['total_logs']}")
            print(f"Logs par niveau : {resultat['compteurs_par_niveau']}")
            print(f"Alertes émises : {nb_alertes}")
            continue

        for alerte in resultat["alertes_regles"]:
            nb_alertes += 1
            log = resultat["log"]
            date = alerte.get("timestamp", log["timestamp"])
            type_alerte = alerte.get("type", "alerte")
            ip = alerte.get("source_ip", log["ip"])
            user = alerte.get("user_id", log["user"])
            print(f"{date} | {type_alerte} | ip={ip} | user={user}")

    # On récupère les deux portées au moment où le traitement se termine.
    if options.audit is not None:
        try:
            exporter_audit(options.audit, globals(), locals())
        except OSError as erreur:
            parseur.error(str(erreur))
        print(f"Audit exporté : {options.audit}")


if __name__ == "__main__":
    main()
