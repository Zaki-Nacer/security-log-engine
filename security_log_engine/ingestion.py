# Module 1
from collections.abc import Iterable, Iterator
from ipaddress import ip_address
from pathlib import Path

from security_log_engine.parser import ParseurLog


#Lit un ou plusieurs fichiers de logs
class LecteurLog:
    #initialisation
    def __init__(self, encodage: str = "utf-8") -> None:
        self.encodage = encodage
        self.parseur = ParseurLog()
        self.fichiers_ouverts = 0

    #renvoie les lignes et remplace les caractères illisibles
    def lire_fichier(
        self, chemin: str | Path, *, source_log: bool = False
    ) -> Iterator[str]:
        with open(chemin, encoding=self.encodage, errors="replace") as fichier:
            if source_log:
                self.fichiers_ouverts += 1
            for ligne in fichier:
                yield ligne.rstrip("\r\n")  # supprime le retour à la ligne

    #Enchaîne les fichiers comme un, si fichier illisible/absent, alors ignoré
    def lire_fichiers(self, chemins: Iterable[str | Path]) -> Iterator[str]:
        self.fichiers_ouverts = 0
        for chemin in chemins:
            try:
                yield from self.lire_fichier(chemin, source_log=True)
            except OSError as erreur:
                print(f"Fichier ignoré ({chemin}) : {erreur}")

    # Produit pour chaque ligne : dict si valide, str si mal formée ou None si vide
    def entrees(self, *cibles: str | Path) -> Iterator[dict | str | None]:
        for ligne in self.lire_fichiers(self._trouver_fichiers(cibles)):
            yield self.parseur.traiter_ligne(ligne)

    #retourn les IP balcklistées
    def charger_blacklist(self, chemin: str | Path) -> frozenset[str]:
        adresses = set()
        for numero, ligne in enumerate(self.lire_fichier(chemin), 1):
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            try:
                adresses.add(str(ip_address(ligne)))
            except ValueError as erreur:
                raise ValueError(
                    f"{chemin}, ligne {numero} : "
                    f"adresse IP invalide {ligne!r}."
                ) from erreur
        return frozenset(adresses)

    # remplace les dossiers par des fichiers .log
    def _trouver_fichiers(
        self, cibles: Iterable[str | Path]
    ) -> Iterator[Path]:
        for cible in cibles:
            chemin = Path(cible)
            if chemin.is_dir():
                yield from sorted(chemin.glob("*.log"))
            else:
                yield chemin
