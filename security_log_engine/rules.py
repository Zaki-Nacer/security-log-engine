"""Module 4 : application des règles de sécurité aux résultats de l'analyse."""

from collections.abc import Iterator


def apply_security_rules(*args, **kwargs) -> Iterator[dict]:
    """Reçoit les règles en arguments et le flux d'analyse avec le mot clé flux."""

    # On sépare le flux des options qu'on transmet à chaque règle.
    flux = kwargs.pop("flux", None)
    if flux is None:
        raise TypeError("Le flux d'analyse doit être fourni.")
    for regle in args:
        if not callable(regle):
            raise TypeError("Chaque règle doit être une fonction.")

    for resultat in flux:
        # Le bilan est déjà complet, les règles s'appliquent seulement aux logs.
        if resultat["type"] != "log":
            yield resultat
            continue

        alertes = []
        for regle in args:
            alerte = regle(resultat, **kwargs)
            if alerte is not None:
                alertes.append(alerte)
        yield {**resultat, "alertes_regles": alertes}


def regle_force_brute(resultat: dict, **options) -> dict | None:
    """Récupère l'alerte de force brute déjà calculée par le module 3."""
    return resultat["alerte"]


def regle_blacklist(resultat: dict, niveaux_blacklist=None, **options) -> dict | None:
    """Signale une IP blacklistée selon les niveaux choisis."""
    if not resultat["ip_blacklistee"]:
        return None

    # Si on a donné une liste de niveaux, on vérifie celui du log courant.
    log = resultat["log"]
    if niveaux_blacklist is not None and log["level"] not in niveaux_blacklist:
        return None

    return {
        "type": "ip_blacklistee",
        "timestamp": log["timestamp"],
        "source_ip": log["ip"],
        "user_id": log["user"],
    }
