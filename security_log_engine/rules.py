"""Module 4 : application des règles de sécurité aux résultats de l'analyse."""

from collections.abc import Callable, Collection, Iterator
from inspect import Parameter, signature
from typing import Any


def _options_regle(
    regle: Callable[..., dict | None], nom: str, options: dict[str, Any]
) -> dict[str, Any]:
    try:
        parametres = signature(regle)
    except (TypeError, ValueError):
        return options

    premier = next(iter(parametres.parameters.values()), None)
    if premier is not None and premier.kind == Parameter.POSITIONAL_OR_KEYWORD:
        options = options.copy()
        options.pop(premier.name, None)
    if not any(
        p.kind == Parameter.VAR_KEYWORD for p in parametres.parameters.values()
    ):
        options = {
            cle: valeur
            for cle, valeur in options.items()
            if cle in parametres.parameters
            and parametres.parameters[cle].kind
            in (Parameter.POSITIONAL_OR_KEYWORD, Parameter.KEYWORD_ONLY)
        }
    try:
        parametres.bind(None, **options)
    except TypeError as erreur:
        raise TypeError(
            f"Paramètres invalides pour {nom} : {erreur}"
        ) from erreur
    return options


def apply_security_rules(
    *args: Callable[..., dict | None], **kwargs: Any
) -> Iterator[dict]:
    """Reçoit les règles et le flux d'analyse via le mot-clé flux."""

    # On sépare le flux des options qu'on transmet à chaque règle.
    flux = kwargs.pop("flux", None)
    if flux is None:
        raise TypeError("Le flux d'analyse doit être fourni.")
    regles = []
    for regle in args:
        if not callable(regle):
            raise TypeError("Chaque règle doit être une fonction.")
        nom = getattr(regle, "__name__", type(regle).__name__)
        regles.append((regle, nom, _options_regle(regle, nom, kwargs)))

    for resultat in flux:
        # Le bilan est déjà complet, les règles s'appliquent seulement aux logs.
        if resultat["type"] != "log":
            yield resultat
            continue

        alertes = []
        for regle, nom, options in regles:
            alerte = regle(resultat, **options)
            if alerte is None:
                continue
            if not isinstance(alerte, dict):
                raise TypeError(
                    f"La règle {nom} doit renvoyer un dict ou None."
                )
            alertes.append(alerte)
        yield {**resultat, "alertes_regles": alertes}


def regle_force_brute(resultat: dict, **options: object) -> dict | None:
    """Récupère l'alerte de force brute déjà calculée par le module 3."""
    return resultat["alerte"]


def regle_blacklist(
    resultat: dict,
    niveaux_blacklist: Collection[str] | None = None,
    **options: object,
) -> dict | None:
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
