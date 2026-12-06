"""Module 3 : statistiques sur les logs et détection de force brute."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime


CHAMPS_ANALYSE = frozenset({"level", "ip", "user", "timestamp", "payload"})


def _log_exploitable(log: object) -> bool:
    if not isinstance(log, dict) or not CHAMPS_ANALYSE.issubset(log):
        return False
    return (
        isinstance(log["level"], str)
        and isinstance(log["ip"], str)
        and (log["user"] is None or isinstance(log["user"], str))
        and isinstance(log["timestamp"], (datetime, str))
    )


class Analyseloger:
    """Conserve l'état d'une analyse. Créer un objet par flux indépendant."""

    def __init__(self, blacklist: Iterable[str], threshold: int) -> None:
        # Vérifier les paramètres avant de créer l'état de l'analyse.
        if isinstance(threshold, bool) or not isinstance(threshold, int):
            raise TypeError("Le seuil doit être un entier.")
        if threshold <= 0:
            raise ValueError("Le seuil doit être supérieur à zéro.")
        if isinstance(blacklist, (str, bytes)):
            raise TypeError("La blacklist doit être une collection d'IP.")

        self.blacklist = frozenset(blacklist)
        for ip in self.blacklist:
            if not isinstance(ip, str) or not ip.strip():
                raise ValueError(
                    "Chaque IP de la blacklist doit être un texte non vide."
                )

        # Initialiser les compteurs et les ensembles pour ce flux.
        self.threshold = threshold
        self.total_logs = 0
        self.compteurs_par_niveau = defaultdict(int)
        self.ip_actives = set()
        self.ip_erreur = set()
        self.echecs_par_couple = defaultdict(int)

    def analyser_flux(self, logs: Iterable[dict]) -> Iterator[dict]:
        """Produit un résultat par log, puis un bilan à la fin du flux."""

        # On crée un itérateur pour parcourir les logs un par un, sans créer une liste qui chargerait tout le flux en RAM.
        flux = iter(logs)

        while True:
            for log in flux:
                if not _log_exploitable(log):
                    continue
                self.mettre_à_jour(log)
                nb_echecs, alerte = self.detecter_force_brut(log)
                yield self.preparer_resultat(log, nb_echecs, alerte)

                if alerte is None:
                    continue

                # Une alerte termine la boucle for, le While va reprendre le flux au log suivant pour finir de parcourir toutes les logs qui y figurent.
                break
            else:
                # La boucle for s'est fini -> on a étudié toutes les logs du flux.
                # On prépare donc le bilan et on termine la méthode.
                comparaison = self.comparer_ip()
                yield self.construire_bilan(comparaison)
                return

    def mettre_à_jour(self, log: dict) -> None:
        """Actualise les compteurs et les IP, quel que soit l'événement."""

        # On incrémente simplement les compteurs en fonction de ce que cette log unique nous donne comme information
        self.total_logs += 1
        self.compteurs_par_niveau[log["level"]] += 1
        #On rajoute l'ip dans les ip_actives si elle était pas déjà dedans (étant un set, il n'y aura pas de doublon)
        self.ip_actives.add(log["ip"])

        # Si du coup l'information que la log nous donne est soit une erreur soit critical alors on rajoute juste cette ip dans le set d'ip_erreur
        # pour retenir quelle ip génère des erreurs
        if log["level"] in ("ERROR", "CRITICAL"):
            self.ip_erreur.add(log["ip"])

    def detecter_force_brut(self, log: dict) -> tuple[int, dict | None]:
        """Suit les échecs par IP-utilisateur et alerte une fois par série."""
        # Identification du couple et on récupère son compteur d'échecs, ou on l'instancie a 0 si ce couple n'a pas encore été rencontré.
        couple = (log["ip"], log["user"])
        nb_echecs = self.echecs_par_couple.get(couple, 0)
        payload = log["payload"]

        if isinstance(payload, dict) and payload.get("event") in (
            "login_failed", "login_success"
        ):
            resultat = (
                "success" if payload["event"] == "login_success" else "failure"
            )
            payload = {
                **payload,
                "event": "login",
                "result": resultat,
            }

        # Un événement système/réseau n'interrompt pas une série de logins.
        if not isinstance(payload, dict) or payload.get("event") != "login":
            return nb_echecs, None

        resultat = payload.get("result")
        if resultat == "success":
            self.echecs_par_couple[couple] = 0
            return 0, None

        if resultat not in ("failure", "failed"):
            return nb_echecs, None

        #Si c'est pas l'un des 2 cas du dessus alors c'est forcement une erreur donc on incrémente +1
        self.echecs_par_couple[couple] += 1
        nb_echecs = self.echecs_par_couple[couple]

        # L'égalité évite une nouvelle alerte à chaque échec après le seuil.
        if nb_echecs != self.threshold:
            return nb_echecs, None

        #On mets tout ce qu'on peut dans un dictionnaire alerte qui sera utilisé dans la fonction préparé resultat et on le renvoie
        alerte = {
            "type": "force_brute",
            "timestamp": log["timestamp"],
            "source_ip": log["ip"],
            "user_id": log["user"],
            "nb_echecs": nb_echecs,
        }
        return nb_echecs, alerte

    def preparer_resultat(
        self, log: dict, nb_echecs: int, alerte: dict | None
    ) -> dict:
        """Prépare le message du log courant, exploitable par le module 4."""
        #on rassemble le log et son analyse dans un même dictionnaire pour le module 4
        return {
            "type": "log",
            "log": log,
            "ip_blacklistee": log["ip"] in self.blacklist,
            "nb_echecs": nb_echecs,
            "alerte": alerte,
        }

    def comparer_ip(self) -> dict:
        """Compare les IP observées à la blacklist, sans modifier celle-ci."""

        # Comparer les IP rencontrées avec la blacklist et renvoyer les quatre ensembles obtenus.
        return {
            "union": self.ip_actives | self.blacklist,
            "intersection": self.ip_actives & self.blacklist,
            "difference": self.ip_actives - self.blacklist,
            "difference_symetrique": self.ip_actives ^ self.blacklist,
        }

    def construire_bilan(self, comparaison: dict) -> dict:
        """Rassemble les résultats finaux du module 3 dans un dictionnaire."""

        # Dictionnaire destiné au module 4.
        return {
            "type": "bilan",
            "total_logs": self.total_logs,
            "compteurs_par_niveau": dict(self.compteurs_par_niveau),
            "ip_actives": set(self.ip_actives),
            "ip_erreur": set(self.ip_erreur),
            "comparaisons": comparaison,
        }
