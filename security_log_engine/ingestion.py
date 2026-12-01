# Module 1
from pathlib import Path
from security_log_engine.parser import ParseurLog

#Lit un ou plusieurs fichiers de logs  
class LecteurLog:

    #initialisation
    def __init__(self, encodage: str = "utf-8"):
        self.encodage = encodage
        self.parseur = ParseurLog()

    #renvoie les lignes et remplace les caractères illisibles 
    def lire_fichier(self, chemin: str | Path):
        with open(chemin, encoding=self.encodage, errors="replace") as fichier:
            for ligne in fichier:
                yield ligne.rstrip("\r\n")  # supprime le retour à la ligne

    #Enchaîne les fichiers comme un, si fichier illisible/absent, alors ignoré
    def lire_fichiers(self, chemins):
        for chemin in chemins:
            try:
                yield from self.lire_fichier(chemin)
            except OSError as erreur:
                print(f"Fichier ignoré ({chemin}) : {erreur}")

    # Produit pour chaque ligne : dict si valide, str si mal formée ou None si vide
    def entrees(self, *cibles: str | Path):
        for ligne in self.lire_fichiers(self._trouver_fichiers(cibles)):
            yield self.parseur.traiter_ligne(ligne)

    #retourn les IP balcklistées 
    def charger_blacklist(self, chemin: str | Path):
        lignes = (ligne.strip() for ligne in self.lire_fichier(chemin))
        return frozenset(ligne for ligne in lignes if ligne and not ligne.startswith("#"))

    # remplace les dossiers par des fichiers .log
    def _trouver_fichiers(self, cibles):
        for cible in cibles:
            chemin = Path(cible)
            if chemin.is_dir():
                yield from sorted(chemin.glob("*.log"))
            else:
                yield chemin
