# Registre — audit Sentinel

Audit des listes en dur, des flux `externaldata` et des watchlists dans des règles KQL Microsoft Sentinel.

Python parle au parseur Microsoft `Kusto.Language` 12.4.1, qui est en .NET 8. L'écran web n'est pas dans cette archive.

.NET 8 n'est plus la version soutenue par Microsoft sur Debian. Le paquet `dotnet-sdk-8.0` est encore publié pour Debian 12 et 13, et c'est celui qu'il faut : le projet cible `net8.0`.

## Debian, depuis git

Dépose ce dossier dans un dépôt, puis :

```sh
sudo apt-get update
sudo apt-get install -y git ca-certificates
git clone https://github.com/celuiquelonappelletheo/KQL-Refinery.git
cd KQL-Refinery
chmod +x install.sh
./install.sh
```

Sans dépôt distant, décompresse l'archive et lance `./install.sh` au même endroit. `install.sh` ne reclône pas. En root, dans Docker par exemple, il se passe de `sudo`.

## Lancer un audit

```sh
. ./.env
PYTHONPATH=. python3 -m sentinel_audit rules.json watchlists.json -o rapport.csv
```

`DOTNET_ROOT` vient de `.env`. Sans ce fichier chargé, Python cherche `dotnet` dans `/opt/dotnet` et s'arrête.

`rules.json` est l'export des règles d'analyse. `watchlists.json` est l'export des watchlists. Un exemple est dans `examples/`.

## Vérifier

```sh
. ./.env
PYTHONPATH=. python3 -m unittest tests.test_audit tests.test_graph
```

## Docker

Même install, dans une image Debian 12. La construction lance les tests. Sans argument, le conteneur audite l'exemple et écrit le CSV sur la sortie standard.

```sh
docker build -t registre .
docker run --rm registre
docker run --rm -v "$PWD:/data" -u "$(id -u):$(id -g)" registre /data/rules.json /data/watchlists.json -o /data/rapport.csv
```

Le dernier écrit `rapport.csv` à côté de tes exports.
