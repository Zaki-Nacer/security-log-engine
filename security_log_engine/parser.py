# Module 1 - Parsing : transforme une ligne de log (texte) en dictionnaire.

import ipaddress
import json
import re
from datetime import datetime

# Constantes
FIELD_SEPARATOR = " | "
USER_PREFIX = "user="
NO_USER = "-"


#Transforme une ligne de log en dictionnaire Python.
class ParseurLog:

    NIVEAUX = frozenset({"INFO", "WARNING", "ERROR", "CRITICAL"})
    PROTOCOLES = frozenset({"TCP", "UDP", "ICMP"})
    # Découpe "IP:PORT/PROTO" en trois morceaux nommés : ip, port et proto.
    REGEX_CONNEXION = re.compile(
        r"(?P<ip>[^:\s]+):(?P<port>\d{1,5})/(?P<proto>[A-Za-z]+)"
    )

    #formate les lignes
    def traiter_ligne(self, ligne: str) -> dict | str | None:
        ligne = ligne.strip()
        if not ligne:
            return None
        try:
            return self.convertir_ligne(ligne)
        except ValueError:
            return ligne

    #lève les ValueError et découpe les lignes en 4
    def convertir_ligne(self, ligne: str) -> dict:
        champs = ligne.strip().split(FIELD_SEPARATOR, maxsplit=4)
        if len(champs) != 5:
            raise ValueError(f"5 champs attendus : {ligne!r}")
        horodatage, niveau, connexion, utilisateur, payload = champs
        connexion = self._connexion(connexion)
        return {
            # fromisoformat lève elle-même ValueError si la date est fausse
            "timestamp": datetime.fromisoformat(horodatage),
            "level": self._niveau(niveau),
            "connection": connexion,        # tuple (ip, port, protocole)
            "ip": connexion[0],
            "user": self._utilisateur(utilisateur),
            "payload": self._payload(payload),
            "raw": ligne.strip(),  #pour le débogage
        }

    # pour éviter les différences entre majuscule et minuscule 
    def _niveau(self, champ: str) -> str:
        niveau = champ.strip().upper()
        if niveau not in self.NIVEAUX:
            raise ValueError(f"Niveau inconnu : {champ!r}")
        return niveau

    #parseme la lignes et renvoie un tuple immuable
    def _connexion(self, champ: str) -> tuple[str, int, str]:
        morceaux = self.REGEX_CONNEXION.fullmatch(champ.strip())
        if morceaux is None:
            raise ValueError(f"Connexion invalide : {champ!r}")
        ip = str(ipaddress.IPv4Address(morceaux["ip"]))  #lève l'erreur
        protocole = morceaux["proto"].upper()
        if protocole not in self.PROTOCOLES:
            raise ValueError(f"Protocole inconnu : {protocole!r}")
        port = int(morceaux["port"])
        port_min = 0 if protocole == "ICMP" else 1
        if not port_min <= port <= 65535:
            raise ValueError(f"Port invalide pour {protocole} : {port}")

        return (ip, port, protocole)

    # recupère le nom de l'utilisateur, si il est vide alors retourne None
    def _utilisateur(self, champ: str) -> str | None:
        champ = champ.strip()
        if not champ.startswith(USER_PREFIX):
            raise ValueError(f"Champ utilisateur invalide : {champ!r}")
        utilisateur = champ.removeprefix(USER_PREFIX).strip()
        return None if utilisateur in ("", NO_USER) else utilisateur

    def _payload(self, champ: str) -> dict | str:
        texte = champ.strip()
        if texte.startswith("{"):
            try:
                contenu = json.loads(texte)
            except json.JSONDecodeError:
                return texte
            if isinstance(contenu, dict):
                return contenu
        return texte
