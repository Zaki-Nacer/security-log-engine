#Génération d'un jeu de données de logs synthétiques (Module 1)
#
#Le générateur produit des lignes au format attendu par parser.py et y
#injecte volontairement des cas que le reste du pipeline doit traiter :
# - lignes vides et lignes mal formées (filtrage, Module 2) ;
# - payloads JSON et chaînes brutes (routage par match-case, Module 2) ;
# - rafales d'échecs de connexion (détection de force brute, Module 3) ;
# - IP blacklistées dont une partie seulement apparaît dans les logs
#   (opérations d'ensembles, Module 3).
#
#Les lignes sont produites une par une puis écrites immédiatement : même un
#fichier de plusieurs millions de lignes est généré sans saturer la RAM.
#Une graine fixe garantit un jeu de données identique à chaque exécution.
#
#Exemples :
#   Petit échantillon de démonstration -> data/sample.log
#   python -m log_generation.log_generator --lines 500 --name sample
#
#   Gros volume découpé en 5 fichiers -> data/generated/app-00X.log
#   python -m log_generation.log_generator --lines 1000000 --files 5 --output-dir data/generated

from __future__ import annotations

import argparse
import json
import math
import random
import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from itertools import islice
from pathlib import Path
from typing import Any, Final

from security_log_engine.parser import FIELD_SEPARATOR, NO_USER, USER_PREFIX

USERS: Final[tuple[str, ...]] = (
    "alice", "bob", "charlie", "david", "emma", "farid",
    "gabriel", "hugo", "ines", "jules", "admin", "root",
)
# Comptes privilégiés, cibles favorites des attaques par force brute.
PRIVILEGED_USERS: Final[tuple[str, ...]] = ("admin", "root")

# (port, protocole) des services exposés.
WEB_SERVICES: Final[tuple[tuple[int, str], ...]] = (
    (80, "TCP"), (443, "TCP"), (8080, "TCP"),
)
LOGIN_SERVICES: Final[tuple[tuple[int, str], ...]] = (
    (22, "TCP"), (3389, "TCP"),
)
SYSTEM_SERVICES: Final[tuple[tuple[int, str], ...]] = (
    (22, "TCP"), (53, "UDP"), (123, "UDP"), (0, "ICMP"),
)

HTTP_METHODS: Final[tuple[str, ...]] = ("GET", "GET", "GET", "POST", "PUT")
HTTP_PATHS: Final[tuple[str, ...]] = (
    "/", "/login", "/api/users", "/api/orders", "/admin", "/static/app.js",
)
HTTP_CODES: Final[tuple[int, ...]] = (200, 201, 301, 403, 404, 500, 503)
HTTP_CODE_WEIGHTS: Final[tuple[int, ...]] = (70, 5, 5, 4, 9, 5, 2)

LEVELS: Final[tuple[str, ...]] = ("INFO", "WARNING", "ERROR", "CRITICAL")
RAW_LEVEL_WEIGHTS: Final[tuple[int, ...]] = (50, 30, 15, 5)
RAW_MESSAGES: Final[dict[str, tuple[str, ...]]] = {
    "INFO": (
        "Scheduled backup completed successfully",
        "Cron job cleanup_tmp finished in {sec}s",
        "Configuration reloaded",
    ),
    "WARNING": (
        "Disk usage at {pct}% on /var",
        "High memory usage detected: {pct}%",
        "SSL certificate expires in {sec} days",
    ),
    "ERROR": (
        "Database connection timeout after {sec}s",
        "Failed to write to /var/log/app: permission denied",
    ),
    "CRITICAL": (
        "Service sshd crashed unexpectedly",
        "Kernel panic - not syncing: fatal exception",
        "Possible data exfiltration detected: {pct} MB sent",
    ),
}

# Lignes volontairement invalides ({ts} est remplacé par un horodatage).
MALFORMED_TEMPLATES: Final[tuple[str, ...]] = (
    "### corrupted entry ###",
    "2026-13-45T99:99:99 | INFO | 10.0.0.1:22/TCP | user=alice | bad date",
    "{ts} | DEBUGX | 10.0.0.1:22/TCP | user=alice | unknown level",
    "{ts} | INFO | 999.300.1.1:22/TCP | user=bob | invalid ip",
    "{ts} | WARNING | 10.0.0.7:99999/TCP | user=bob | invalid port",
    "{ts} | ERROR | 10.0.0.1:22/TCP",
    "{ts} INFO 10.0.0.1 user=alice missing separators",
)

# Plages réservées à la documentation (RFC 5737) : aucune IP réelle.
EXTERNAL_NETWORKS: Final[tuple[str, ...]] = (
    "192.0.2", "198.51.100", "203.0.113",
)

# Paramètres de génération.
DEFAULT_LINES: Final[int] = 100_000
DEFAULT_SEED: Final[int] = 42
DEFAULT_ATTACK_RATE: Final[float] = 0.005
START_DATE: Final[datetime] = datetime(2026, 11, 1)
BLANK_RATE: Final[float] = 0.01
MALFORMED_RATE: Final[float] = 0.01
MIN_BURST: Final[int] = 5
MAX_BURST: Final[int] = 15
COMPROMISE_RATE: Final[float] = 0.3
LOCK_THRESHOLD: Final[int] = 10
INTERNAL_CLIENTS: Final[int] = 150
EXTERNAL_CLIENTS: Final[int] = 100
ATTACKERS: Final[int] = 25
BLACKLIST_SIZE: Final[int] = 30


#Tire `size` adresses IPv4 distinctes dans les réseaux /24 donnés
#Renvoie un tuple d'IP (str)
def ip_pool(
    rng: random.Random, networks: tuple[str, ...], size: int
) -> tuple[str, ...]:
    candidates = [
        f"{network}.{host}"
        for network in networks
        for host in range(1, 255)
    ]
    return tuple(rng.sample(candidates, min(size, len(candidates))))


#Prépare l'état partagé par toutes les fonctions de génération
#Renvoie un dict : générateur aléatoire, horloge simulée, pools d'IP,
#blacklist et taux d'attaque
def create_context(
    seed: int = DEFAULT_SEED, attack_rate: float = DEFAULT_ATTACK_RATE
) -> dict[str, Any]:
    rng = random.Random(seed)

    # Les pools sont tirés en premier : pour une même graine, la
    # blacklist est identique quel que soit le nombre de lignes.
    internal_ips = ip_pool(rng, ("192.168.1", "192.168.2"), INTERNAL_CLIENTS)
    external_ips = ip_pool(rng, EXTERNAL_NETWORKS, EXTERNAL_CLIENTS)
    attacker_pool = ip_pool(
        rng, EXTERNAL_NETWORKS, EXTERNAL_CLIENTS + ATTACKERS
    )
    attacker_ips = tuple(
        ip for ip in attacker_pool if ip not in external_ips
    )[:ATTACKERS]
    server_ips = ip_pool(rng, ("10.0.0",), 10)

    # Moitié de la blacklist : attaquants connus (présents dans les logs) ;
    # autre moitié : IP qui n'apparaîtront jamais.
    known = rng.sample(
        attacker_ips, min(BLACKLIST_SIZE // 2, len(attacker_ips))
    )
    unseen = (
        set(ip_pool(rng, EXTERNAL_NETWORKS, BLACKLIST_SIZE * 2))
        - set(attacker_pool)
        - set(external_ips)
    )
    blacklist = frozenset(known) | frozenset(
        sorted(unseen)[:BLACKLIST_SIZE - len(known)]
    )

    return {
        "rng": rng,
        "clock": START_DATE,
        "attack_rate": attack_rate,
        "internal_ips": internal_ips,
        "external_ips": external_ips,
        "attacker_ips": attacker_ips,
        "server_ips": server_ips,
        "blacklist": blacklist,
    }


#Avance l'horloge simulée, renvoie l'horodatage ISO courant (str)
def tick(ctx: dict, max_ms: int = 3000) -> str:
    ctx["clock"] += timedelta(milliseconds=ctx["rng"].randint(10, max_ms))
    return ctx["clock"].isoformat(timespec="seconds")


#Assemble une ligne au format attendu par le parseur, renvoie un str
def format_line(
    timestamp: str,
    level: str,
    connection: tuple[str, int, str],
    user: str | None,
    payload: dict[str, Any] | str,
) -> str:
    ip, port, protocol = connection
    body = json.dumps(payload) if isinstance(payload, dict) else payload
    return FIELD_SEPARATOR.join((
        timestamp,
        level,
        f"{ip}:{port}/{protocol}",
        f"{USER_PREFIX}{user or NO_USER}",
        body,
    ))


#IP d'un client : interne, externe ou parfois attaquant connu
def client_ip(ctx: dict) -> str:
    rng = ctx["rng"]
    roll = rng.random()
    if roll < 0.6:
        return rng.choice(ctx["internal_ips"])
    if roll < 0.95:
        return rng.choice(ctx["external_ips"])
    return rng.choice(ctx["attacker_ips"])


#Requête HTTP : le niveau dépend du code de réponse
def http_request(ctx: dict) -> str:
    rng = ctx["rng"]
    code = rng.choices(HTTP_CODES, HTTP_CODE_WEIGHTS)[0]
    if code >= 500:
        level = "ERROR"
    elif code >= 400:
        level = "WARNING"
    else:
        level = "INFO"
    port, protocol = rng.choice(WEB_SERVICES)
    user = rng.choice(USERS) if rng.random() < 0.6 else None
    payload = {
        "event": "http_request",
        "method": rng.choice(HTTP_METHODS),
        "path": rng.choice(HTTP_PATHS),
        "code": code,
        "latency_ms": rng.randint(2, 1500),
    }
    return format_line(tick(ctx), level, (client_ip(ctx), port, protocol),
                       user, payload)


#Connexion isolée, réussie ou échouée
def login(ctx: dict, success: bool) -> str:
    rng = ctx["rng"]
    port, protocol = rng.choice(LOGIN_SERVICES)
    if success:
        payload = {"event": "login_success", "code": 200}
    else:
        payload = {"event": "login_failed", "code": 401,
                   "reason": "invalid_password"}
    return format_line(tick(ctx), "INFO" if success else "WARNING",
                       (client_ip(ctx), port, protocol),
                       rng.choice(USERS), payload)


#Message système en chaîne brute (pas de JSON)
def system_message(ctx: dict) -> str:
    rng = ctx["rng"]
    level = rng.choices(LEVELS, RAW_LEVEL_WEIGHTS)[0]
    message = rng.choice(RAW_MESSAGES[level]).format(
        pct=rng.randint(80, 99), sec=rng.randint(1, 60)
    )
    port, protocol = rng.choice(SYSTEM_SERVICES)
    user = "root" if rng.random() < 0.3 else None
    return format_line(tick(ctx), level,
                       (rng.choice(ctx["server_ips"]), port, protocol),
                       user, message)


#Événement « ordinaire » (bruit de fond du trafic)
def normal_event(ctx: dict) -> str:
    roll = ctx["rng"].random()
    if roll < 0.55:
        return http_request(ctx)
    if roll < 0.70:
        return login(ctx, success=True)
    if roll < 0.77:
        return login(ctx, success=False)
    return system_message(ctx)


#Rafale d'échecs de connexion consécutifs depuis une même IP
#Générateur : produit les lignes de l'attaque une par une
def brute_force_burst(ctx: dict) -> Iterator[str]:
    rng = ctx["rng"]
    ip = rng.choice(ctx["attacker_ips"])
    if rng.random() < 0.7:
        user = rng.choice(PRIVILEGED_USERS)
    else:
        user = rng.choice(USERS)
    connection = (ip, *rng.choice(LOGIN_SERVICES))
    attempts = rng.randint(MIN_BURST, MAX_BURST)

    for attempt in range(1, attempts + 1):
        yield format_line(tick(ctx, max_ms=800), "WARNING", connection, user,
                          {"event": "login_failed", "code": 401,
                           "reason": "invalid_password", "attempt": attempt})

    # Fin de l'attaque : compte compromis, compte verrouillé ou abandon.
    if rng.random() < COMPROMISE_RATE:
        yield format_line(tick(ctx, max_ms=800), "INFO", connection, user,
                          {"event": "login_success", "code": 200})
    elif attempts >= LOCK_THRESHOLD:
        yield format_line(tick(ctx, max_ms=800), "ERROR", connection, user,
                          {"event": "account_locked", "code": 423,
                           "failed_attempts": attempts})


#Ligne volontairement invalide
def malformed(ctx: dict) -> str:
    return ctx["rng"].choice(MALFORMED_TEMPLATES).format(ts=tick(ctx))


#Flux infini d'événements : trafic normal mêlé d'anomalies
#Générateur : utilise yield from pour insérer les rafales d'attaque
def events(ctx: dict) -> Iterator[str]:
    blank_limit = BLANK_RATE
    malformed_limit = blank_limit + MALFORMED_RATE
    attack_limit = malformed_limit + ctx["attack_rate"]
    while True:
        roll = ctx["rng"].random()
        if roll < blank_limit:
            yield ""
        elif roll < malformed_limit:
            yield malformed(ctx)
        elif roll < attack_limit:
            yield from brute_force_burst(ctx)
        else:
            yield normal_event(ctx)


#Produit exactement `nb_lines` lignes, à la demande
def generate_lines(ctx: dict, nb_lines: int) -> Iterator[str]:
    yield from islice(events(ctx), nb_lines)


#Écrit le flux dans `files` fichiers successifs (rotation de logs)
#name-001.log contient les lignes les plus anciennes ; avec files=1 le
#fichier s'appelle simplement name.log
#Renvoie la liste des chemins écrits
def write_log_files(
    ctx: dict, nb_lines: int, output_dir: Path, name: str, files: int = 1
) -> list[Path]:
    if files < 1:
        raise ValueError("Le nombre de fichiers doit être >= 1")

    output_dir.mkdir(parents=True, exist_ok=True)
    noms = [
        f"{name}.log" if files == 1 else f"{name}-{index:03d}.log"
        for index in range(1, files + 1)
    ]
    noms_attendus = set(noms)
    ancien_nom = re.compile(rf"{re.escape(name)}(?:-\d{{3,}})?\.log")
    for chemin in output_dir.iterdir():
        if (
            ancien_nom.fullmatch(chemin.name)
            and chemin.name not in noms_attendus
        ):
            raise ValueError(
                f"Ancien fichier détecté : {chemin}. Choisir un autre dossier."
            )

    lines = generate_lines(ctx, nb_lines)
    per_file = math.ceil(nb_lines / files)
    written = []

    for filename in noms:
        path = output_dir / filename
        with path.open("w", encoding="utf-8", newline="\n") as file:
            for line in islice(lines, per_file):
                file.write(f"{line}\n")
        written.append(path)
    return written


#Écrit la blacklist (une IP par ligne, triée), renvoie le chemin écrit
def write_blacklist(blacklist: frozenset[str], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        file.write("# IP blacklistées - générées par log_generator.py\n")
        for ip in sorted(blacklist):
            file.write(f"{ip}\n")
    return path


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Génère un jeu de données de logs synthétiques."
    )
    parser.add_argument("--lines", type=int, default=DEFAULT_LINES,
                        help=f"nombre total de lignes ({DEFAULT_LINES})")
    parser.add_argument("--files", type=int, default=1,
                        help="nombre de fichiers à produire (1)")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED,
                        help=f"graine aléatoire ({DEFAULT_SEED})")
    parser.add_argument("--attack-rate", type=float,
                        default=DEFAULT_ATTACK_RATE,
                        help="probabilité de déclencher une rafale de "
                             "force brute à chaque événement "
                             f"({DEFAULT_ATTACK_RATE})")
    parser.add_argument("--output-dir", type=Path, default=Path("data"),
                        help="dossier de sortie (data)")
    parser.add_argument("--name", default="app",
                        help="préfixe des fichiers générés (app)")
    parser.add_argument("--blacklist", type=Path, default=None,
                        help="fichier blacklist (<output-dir>/blacklist.txt)")
    return parser


#Point d'entrée en ligne de commande
def main(argv: list[str] | None = None) -> None:
    args = _build_arg_parser().parse_args(argv)
    if args.lines < 1:
        raise SystemExit("--lines doit être >= 1")
    if not 0.0 <= args.attack_rate <= 1.0:
        raise SystemExit("--attack-rate doit être compris entre 0 et 1")

    ctx = create_context(seed=args.seed, attack_rate=args.attack_rate)
    try:
        paths = write_log_files(ctx, args.lines, args.output_dir, args.name,
                                args.files)
        blacklist_path = write_blacklist(
            ctx["blacklist"],
            args.blacklist or args.output_dir / "blacklist.txt",
        )
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Échec de la génération : {exc}") from exc

    for path in paths:
        print(f"Écrit : {path}")
    print(f"Blacklist ({len(ctx['blacklist'])} IP) : {blacklist_path}")


if __name__ == "__main__":
    main()
