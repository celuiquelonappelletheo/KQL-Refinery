# KQL Refinery

Audit de règles Microsoft Sentinel. Il lit deux exports JSON et écrit un CSV : chaque ligne est une valeur citée dans une règle, rangée dans un composant.

Il ne se connecte pas à Sentinel, n'exécute pas les requêtes, et n'écoute sur aucun port.

Le classement ne regarde pas le nom de la colonne. Il ne connaît pas le schéma des tables du client. Seules comptent la forme de la valeur et la place du filtre dans la requête.

Vérifié le 27 novembre 2026 sur Debian 12 : `dotnet-sdk-8.0` `8.0.428`, `python3` `3.11.2`, 28 tests, et l'exemple du dépôt.

## Lancer avec Docker

La construction fait l'installation Debian, compile le parseur et lance les tests. Si un test échoue, l'image n'est pas produite.

```sh
git clone https://github.com/celuiquelonappelletheo/KQL-Refinery.git
cd KQL-Refinery
docker build -t registre .
docker run --rm registre
```

Sans argument, le conteneur audite `examples/` et écrit le CSV sur la sortie standard.

Pour des exports à soi, depuis le dossier qui contient `rules.json` et `watchlists.json` :

```sh
docker run --rm \
  -v "$PWD:/data" \
  -u "$(id -u):$(id -g)" \
  registre \
  /data/rules.json /data/watchlists.json -o /data/rapport.csv
```

`-u` sert à ce que `rapport.csv` appartienne à l'utilisateur qui lance Docker. Les chemins après le nom de l'image sont ceux du conteneur, pas ceux de la machine.

## Lancer sans Docker

Debian 12 ou 13, en root ou avec `sudo`. L'installation a été exécutée sur Debian 12. Le script refuse une autre version.

```sh
git clone https://github.com/celuiquelonappelletheo/KQL-Refinery.git
cd KQL-Refinery
chmod +x install.sh
./install.sh
. ./.env
PYTHONPATH=. python3 -m sentinel_audit examples/rules.json examples/watchlists.json -o rapport.csv
```

`install.sh` ajoute le dépôt de paquets Microsoft, installe `dotnet-sdk-8.0` et Python 3, compile le parseur, lance les tests, et écrit `.env`. Ce fichier fixe `DOTNET_ROOT`. Sans le charger, Python cherche `dotnet` dans `/opt/dotnet` et s'arrête.

Le projet cible `net8.0`. C'est le SDK installé par le script, pas une version plus récente.

Vérifier après coup :

```sh
. ./.env
PYTHONPATH=. python3 -m unittest tests.test_audit tests.test_graph
```

## Entrées

Deux arguments, dans cet ordre. Les deux acceptent la réponse brute de l'API (`{"value":[...]}`) ou une liste JSON.

### Règles

Chaque élément est un objet API :

```json
{
  "kind": "Scheduled",
  "properties": {
    "displayName": "Nom affiché",
    "enabled": true,
    "query": "SigninLogs | where DestinationIP in ('1.2.3.4')"
  }
}
```

ou un objet déjà aplati, avec `displayName`, `enabled` et `query` au premier niveau.

Conservées : `kind` absent, `Scheduled`, `NRT`. Ignorées : tout autre `kind` (`Fusion` dans l'exemple), et une requête vide ou faite d'espaces. Le nom vient de `displayName`, sinon de `name`, sinon `(sans nom)`. `enabled` absent vaut règle active.

### Watchlists

Chaque élément est une chaîne, ou un objet avec `properties.watchlistAlias`, sinon `properties.displayName`, sinon `name`, `alias` ou `watchlist`.

La comparaison des noms est insensible à la casse. Le texte écrit dans le CSV est celui de la requête, pas celui de l'export.

## Sortie

CSV UTF-8, virgule, en-tête fixe :

```text
regle,active,composant,detail,extrait
```

| Colonne | Contenu |
|---|---|
| `regle` | `displayName` de la règle, ou `(parc)` pour un constat sur les watchlists |
| `active` | `oui` ou `non` |
| `composant` | Le rangement, voir plus bas |
| `detail` | La valeur, le nom de watchlist, l'URL, ou le message d'erreur |
| `extrait` | Le bout de KQL d'où vient la ligne |

Une règle donne zéro, une ou plusieurs lignes. Une même paire `(composant, detail)` n'est écrite qu'une fois par règle. L'ordre est : d'abord les lignes `(parc)`, puis le nom de règle, le composant, le détail.

L'exemple du dépôt, tel que produit par la commande ci-dessus :

```text
4 règles, 3 watchlists, 8 lignes
regle,active,composant,detail,extrait
(parc),oui,watchlist_orpheline,ListeOubliee,aucune règle ne la cite
Client VPN hors socle,oui,connu_bon,ClientsVPN,InitiatingProcessFileName !in (_GetWatchlist('ClientsVPN') | project SearchKey)
Commentaire piege,oui,exclusion_logique,ada@contoso.com,UserPrincipalName != 'ada@contoso.com'
Echecs VPN,oui,exclusion_logique,ExceptionsVPN,IPAddress !in (Allow)
Echecs VPN,oui,whitelist_resultat,svc_backup@contoso.com,"UserPrincipalName !in ('svc_backup@contoso.com', 'svc_monitor@contoso.com')"
Echecs VPN,oui,whitelist_resultat,svc_monitor@contoso.com,"UserPrincipalName !in ('svc_backup@contoso.com', 'svc_monitor@contoso.com')"
VPN vers indicateur,non,blacklist,1.2.3.4,"DestinationIP in ('8.8.8.8', '1.2.3.4')"
VPN vers indicateur,non,blacklist,8.8.8.8,"DestinationIP in ('8.8.8.8', '1.2.3.4')"
```

Le premier nombre de la ligne de bilan est le nombre de règles gardées (4, la Fusion est écartée), pas le nombre d'objets dans le fichier (5).

## Ce qui est lu dans le KQL

Le texte est parsé par `Microsoft.Azure.Kusto.Language` 12.4.1. Un commentaire `//` n'est pas lu. Un `let` qui nomme une fonction est ouvert, et son corps est lu. Un `let` qui nomme une valeur (`let Allow = _GetWatchlist('ExceptionsVPN')`) est suivi quand un filtre l'utilise.

Opérateurs pris comme liste positive (`in`) : `in`, `in~`, `has_any`, `==`, `=~`.

Opérateurs pris comme liste négative (`not_in`) : `!in`, `!in~`, `!=`, `!~`, `!has`, `!has_cs`, `!contains`, `!contains_cs`, `!startswith`, `!startswith_cs`.

Aussi :

- `join kind=leftanti` est une liste négative ;
- un `datatable` est une liste positive, y compris s'il ne sert qu'à un `leftanti` ;
- `externaldata` dont l'URI commence par `http://` ou `https://` est une source externe ;
- un `join` dont le nom de table contient `ThreatIntel` est une source externe.

Ne sont pas des fonctions manquantes : un symbole connu du parseur, un `let` du même fichier, `_GetWatchlist`, `FileProfile`, et tout nom qui commence par `_Im_`.

Une fonction appelée, inconnue, et sans corps dans la requête, donne `fonction_absente`.

## Comment une ligne est rangée

D'abord la forme de chaque valeur. Ensuite, pour un filtre négatif, sa place.

### Forme d'une valeur

| Forme | Reconnu comme | Exemple |
|---|---|---|
| Indicateur | hash MD5, SHA1 ou SHA256, avec ou sans préfixe `MD5:`, `SHA1:`, `SHA256:` ; IPv4 ou IPv6 publique ; domaine public ; l'hôte d'une URL `http` ou `https` | `1.2.3.4`, `evil.com`, `https://Evil.COM/payload` devient `evil.com` |
| Périmètre | IPv4 privée ou loopback (`10.0.0.0/8`, `127.0.0.0/8`, `0.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) ; IPv6 `::1`, `fe80::/10`, `fc00::/7` ; domaine en `.local`, `.lan`, `.internal`, `.corp`, `.localdomain` | `10.0.0.1`, `srv01.corp.local` |
| Compte | adresse avec `@` et un point dans le domaine, sans espace ni `://` ; SID qui n'est pas un SID intégré | `ada@contoso.com`, `S-1-5-21-1-2-3-1001` |

Ignorées, donc absentes du CSV : `0.0.0.0` ; un fichier en `.exe`, `.dll`, `.ps1`, `.bat`, `.cmd`, `.js`, `.vbs`, `.scr`, `.sys`, `.msi`, `.lnk` ; un e-mail en `@email.com` ou `@domain.com` ; un SID intégré (`S-1-5-32-*`, `S-1-5-18`, `S-1-5-19`, `S-1-5-20`, `S-1-1-0`, `S-1-5-7`, `S-1-5-11`) ; un mot, un code, un nom d'hôte sans point (`vpn-1`).

Un CIDR IPv4 est classé selon l'adresse, et le masque reste dans `detail` (`8.8.8.8/32`).

### Composant

| `composant` | Condition |
|---|---|
| `blacklist` | Liste positive dont toutes les valeurs gardées sont des indicateurs |
| `perimetre` | Liste positive dont toutes les valeurs gardées sont du périmètre |
| `indetermine` | Liste positive qui mélange les formes, ou qui ne contient qu'un compte, ou un `_GetWatchlist` sans valeur littérale |
| `connu_bon` | Liste négative, avant tout `summarize`, et aucun autre filtre de détection avant ce `summarize` |
| `exclusion_logique` | Liste négative, avant `summarize`, mais la requête a déjà un autre filtre (`==`, `has`, `contains`, un appel de fonction, une comparaison numérique) |
| `whitelist_resultat` | Liste négative sur un filtre placé après un `summarize` dans le même pipe |
| `source_externe` | `externaldata` http(s), ou jointure vers une table dont le nom contient `ThreatIntel` |
| `fonction_absente` | Appel d'une fonction sans corps dans la requête |
| `non_parse` | Requête que le parseur refuse, ou fragment qu'il n'a pas pu relire |
| `watchlist_orpheline` | Nom présent dans l'export, cité par aucune règle gardée. `regle` vaut `(parc)` |
| `watchlist_absente` | Nom cité par une règle, absent de l'export. `regle` vaut `(parc)` |
| `watchlist_partagee` | Nom cité par au moins deux règles gardées. `regle` vaut `(parc)`, `extrait` liste ces règles |

`where TimeGenerated > ago(1d) | where X !in ('10.1.1.8')` reste un `connu_bon`. Les seules comparaisons qui ne comptent pas comme un autre filtre sont `TimeGenerated`, `TimeReceived`, `Timestamp` ou `EventTime`, comparées à `ago()`. Une autre colonne de date compte comme un filtre, et le `!in` devient une `exclusion_logique`.

`where ResultType == 0 | where IP !in ('10.1.1.8')` est une `exclusion_logique`.

`summarize` puis `where User !in ('ada@contoso.com')` est un `whitelist_resultat`.

`where IP in ('8.8.8.8', '10.0.0.1')` est `indetermine` pour les deux adresses : les formes diffèrent, le filtre n'est ni une blacklist ni un périmètre.

`where FileName has_any ('powershell.exe', 'cmd.exe')` ne produit rien : les deux valeurs sont des noms de fichier, elles sont écartées.

## Ce que l'exemple montre

`examples/rules.json` contient cinq objets. `Fusion ignoree` est écartée. Le commentaire qui cite `9.9.9.9` n'est pas lu. `vpn-1` et `vpn-2` ne sont pas des domaines, ils n'apparaissent pas. `ListeOubliee` est dans l'export et dans aucune requête.

`ClientsVPN` est un `connu_bon` : la règle ne fait que l'exclure, à part le filtre de temps. `ExceptionsVPN` est une `exclusion_logique` : la même requête filtre déjà `ResultType == 0`. Les deux comptes de service sont un `whitelist_resultat` : le `!in` est après le `summarize`.

## Limites connues

- Pas de connexion à Azure. Les deux JSON sont à fournir.
- Le nom de colonne n'est jamais un critère. `DeviceName in ('srv01.corp.local')` et `Whatever in ('srv01.corp.local')` donnent la même ligne.
- Un `datatable` est toujours une liste positive. `join kind=leftanti (datatable(ip:string)['1.2.3.4']) on IP` produit à la fois `connu_bon` et `blacklist` pour `1.2.3.4`.
- Une fonction enregistrée dans l'espace de travail, sans son corps dans la requête, est `fonction_absente`. Son KQL n'est pas audité.
- Les requêtes collées l'une sous l'autre sans `;` sont relues par fragments. Celles séparées par `;` aussi.
- Rien n'est écrit pour un score, un enrichissement, ou une jointure qui n'est ni `leftanti` ni une table `ThreatIntel`.

## Dépôt

```text
sentinel_audit/     audit, classement, lecture des JSON, CSV
kusto-parser/       parseur .NET, une requête JSON par ligne sur stdin
examples/           les deux JSON de l'exemple
tests/              28 tests
Dockerfile          Debian 12, lance install.sh pendant la construction
install.sh          paquets, compilation, tests
entrypoint.sh       charge .env et lance l'audit dans le conteneur
```
