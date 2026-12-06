"""Module 4 : rapport sur les variables présentes pendant l'exécution."""

import json
from pathlib import Path


def exporter_audit(
    chemin: str | Path, variables_globales: dict, variables_locales: dict
) -> None:
    """Exporte le nom et le type des variables des deux portées."""

    # On garde le nom et le type de chaque variable sans copier sa valeur.
    rapport = {}
    for portee, variables in (
        ("globales", variables_globales), ("locales", variables_locales)
    ):
        rapport[portee] = {
            nom: type(valeur).__name__
            for nom, valeur in variables.items()
            if not nom.startswith("__")
        }

    with Path(chemin).open("x", encoding="utf-8") as fichier:
        json.dump(rapport, fichier, ensure_ascii=False, indent=4)
