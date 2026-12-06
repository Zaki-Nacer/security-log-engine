# security-log-engine

Projet Python : un moteur en ligne de commande pour
lire, filtrer et analyser des fichiers de logs système et réseau.
Il produit des statistiques et des alertes de force brute ou d'adresses IP
présentes dans une liste noire.

Les logs sont traités progressivement avec des générateurs et des itérateurs,
sans charger tous les fichiers en mémoire. L'analyse conserve les compteurs
et les ensembles nécessaires au bilan.

## Organisation du projet

| Partie | Fichiers | Rôle |
| Module 1 | `ingestion.py`, `parser.py` | Lecture avec `yield` et `yield from`, parsing en dictionnaires |
| Module 2 | `transformation.py` | Filtrage avec `filter()` et `lambda`, normalisation avec `map()`, reconnaissance avec `match-case` |
| Module 3 | `analysis.py` | Statistiques, opérations sur les ensembles et détection de force brute |
| Module 4 | `rules.py`, `audit.py` | Règles de sécurité et export des noms et types des variables |

Les modules se trouvent dans `security_log_engine/`. Le fichier `main.py`
coordonne le pipeline. `data/` contient les données de démonstration et la
liste noire, `log_generation/` le générateur de données, et `tests/` les tests.

## Installation

Python **3.10 ou supérieur** et Git sont nécessaires pour les commandes
ci-dessous. Le programme utilise uniquement la bibliothèque standard de Python.
Le fichier `requirements.txt` est donc vide : aucun paquet externe à installer.

Cloner le dépôt, puis se placer dans son dossier :

```shell
git clone https://github.com/Zaki-Nacer/security-log-engine.git
cd security-log-engine
```

Le dépôt étant privé, son accès nécessite une autorisation GitHub.
Si le projet est déjà cloné, utiliser simplement son dossier existant.

### Windows avec PowerShell

Créer un environnement virtuel et installer les dépendances déclarées :

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Les exemples suivants utilisent directement le Python de cet environnement :
il n'est pas nécessaire de l'activer. Chaque membre crée son propre `.venv` ;
ce dossier est exclu de Git.

### Linux et macOS

```shell
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Pour les commandes suivantes, remplacer `.\.venv\Scripts\python.exe` par
`.venv/bin/python` sur Linux et macOS. Exécuter les commandes depuis la racine
du projet.

## Lancer la démonstration

```powershell
.\.venv\Scripts\python.exe main.py
```

Sans arguments, le programme utilise `data/sample.log`, `data/blacklist.txt`
et un seuil de trois échecs de connexion. Il affiche les alertes, puis un bilan.
Sur l'échantillon fourni, le résultat vérifié est :

```text
Logs analysés : 490
Logs par niveau : {'INFO': 339, 'WARNING': 122, 'ERROR': 24, 'CRITICAL': 5}
Alertes émises : 41
```

Les 500 lignes contiennent 490 logs valides, 6 lignes mal formées et 4 lignes
vides. Les 41 alertes comprennent 3 alertes de force brute et 38 alertes de
liste noire ; un même log peut déclencher plusieurs règles.

### Choisir les sources et les options

```powershell
.\.venv\Scripts\python.exe main.py data/sample.log --blacklist data/blacklist.txt --seuil 3
```

On peut fournir plusieurs chemins de fichiers ou un dossier. Pour un dossier,
les fichiers `.log` sont parcourus dans l'ordre de leurs noms, sans recherche
dans les sous-dossiers.

| Option | Utilisation |
| --- | --- |
| `--blacklist CHEMIN` | Fichier contenant une IP par ligne ; lignes vides et commentaires commençant par `#` ignorés |
| `--seuil N` | Nombre d'échecs déclenchant une alerte, entier strictement positif ; défaut : 3 |
| `--niveaux-blacklist NIVEAUX` | Limite les alertes de liste noire aux niveaux choisis |
| `--audit CHEMIN` | Crée un nouveau rapport JSON d'audit |
| `--help` | Affiche l'aide |

Exemple : ne signaler les IP blacklistées que pour les niveaux ERROR et CRITICAL :

```powershell
.\.venv\Scripts\python.exe main.py data/sample.log --niveaux-blacklist ERROR CRITICAL
```

Ce filtre ne concerne pas les alertes de force brute. Sur l'échantillon,
il reste 5 alertes : 2 de liste noire et 3 de force brute.

### Exporter l'audit

```powershell
.\.venv\Scripts\python.exe main.py --audit audit.json
```

Le fichier JSON contient les noms et les types des variables récupérées avec
`globals()` et `locals()`, pas leurs valeurs. Le dossier de destination doit
exister et le fichier choisi ne doit pas déjà exister. Pour un nouvel essai,
choisir un autre nom, par exemple `audit-2.json`.

## Format des logs et échanges entre modules

Une ligne contient cinq champs séparés par ` | ` :

```text
2026-11-01T12:00:00 | WARNING | 192.0.2.10:22/TCP | user=alice | {"event": "login_failed", "code": 401}
```

Le parseur produit un dictionnaire avec `timestamp` (objet `datetime`), `level`,
`connection` (tuple IP, port, protocole), `ip`, `user`, `payload` et `raw`.
`user=-` représente un utilisateur absent (`None`). Le payload peut être un
dictionnaire JSON ou une chaîne. Le format de connexion du parseur utilise IPv4.

Le module 1 renvoie `None` pour une ligne vide et une chaîne pour une ligne
mal formée. Le pipeline appelle donc `transform_logs(logs, parsed=True)` pour
ne transmettre que les dictionnaires valides à l'analyse. Le mode autonome
du module 2 accepte aussi les chaînes et les tuples de connexion.

La détection de force brute compte les échecs par couple IP/utilisateur.
Une réussite remet le compteur à zéro. Une alerte est émise à l'atteinte du
seuil, une seule fois par série. Il n'y a pas de fenêtre temporelle : les
événements sans rapport avec une connexion ne remettent pas le compteur à zéro.

## Générer un jeu de données plus volumineux

Exemple avec 200 000 lignes réparties sur trois fichiers :

```powershell
.\.venv\Scripts\python.exe -m log_generation.log_generator --lines 200000 --files 3 --output-dir data/demo-200k --name app --seed 42
.\.venv\Scripts\python.exe main.py data/demo-200k --blacklist data/demo-200k/blacklist.txt --seuil 3
```

Utiliser un dossier de sortie neuf pour chaque jeu de données à conserver :
le générateur écrit les fichiers de logs et la blacklist dans ce dossier.
Il refuse certains mélanges avec d'anciens fichiers de même préfixe, mais
peut écraser les fichiers portant exactement les noms attendus.

## Exécuter les tests

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

La suite comprend **21 tests** :

- 13 tests du module de transformation : formats, filtrage, normalisation,
  conservation des données et traitement à la demande.
- 8 tests de robustesse : logs incomplets, sources absentes, validation de la
  blacklist, génération des fichiers, règles de sécurité et options de la CLI.

Pour lancer uniquement les tests du module 2 :

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_transformation.py -v
```

Un fichier source inaccessible est signalé puis ignoré si d'autres sources
sont disponibles. Si aucun fichier de logs ne peut être ouvert, la commande
termine en erreur. Un fichier vide accessible reste une source valide.
