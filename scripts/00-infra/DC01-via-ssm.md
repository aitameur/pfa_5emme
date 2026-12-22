# Connexion RDP a DC01 via le tunnel SSM

Fichier associe : `DC01-via-ssm.rdp`

## Pourquoi un tunnel

DC01 porte l'adresse privee `10.10.10.10` et n'a **aucune adresse publique**, ce
qui est voulu : aucun port du lab n'est joignable depuis Internet. L'acces passe
par AWS Systems Manager Session Manager, qui ouvre un canal sortant depuis
KALI01 (seule machine portant le profil d'instance `LabInstanceProfile`) et
redirige un port local du poste de l'etudiant vers le port 3389 de DC01.

Consequence : aucune regle de pare-feu entrante n'est necessaire. C'est ce qui
permettra de passer `enable_ssh_ingress` a `false` et de laisser le lab sans le
moindre port ouvert sur l'exterieur.

## Mode d'emploi

### 1. Ouvrir le tunnel (terminal 1, a laisser ouvert)

```powershell
aws ssm start-session --region us-east-1 --target i-0055b161b4dcc7115 --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters '{\"host\":[\"10.10.10.10\"],\"portNumber\":[\"3389\"],\"localPortNumber\":[\"13389\"]}'
```

Attendre `Waiting for connections...`

### 2. Se connecter

```powershell
mstsc "<chemin du depot>\scripts\00-infra\DC01-via-ssm.rdp"
```

Identifiants : `PFA\Administrator` (pre-rempli) et le mot de passe defini dans
`infra/aws/terraform.tfvars` (`domain_admin_password`).

## Avertissements attendus a la connexion

| Message | Cause | Action |
|---|---|---|
| L'editeur de cette connexion ne peut pas etre identifie | Fichier `.rdp` non signe numeriquement | Connexion |
| Impossible de verifier l'identite de l'ordinateur distant | Le certificat de DC01 porte `DC01.pfa.local`, on se connecte a `127.0.0.1` | Oui |

La verification de certificat **reste active** : elle est acceptee manuellement
une fois, elle n'est pas desactivee dans le fichier.

## Reglages retenus et raison

| Cle | Valeur | Raison |
|---|---|---|
| `drivestoredirect` | `*` | Expose le disque du poste sous `\\tsclient\C` sur DC01, pour executer les scripts du depot sans les recopier |
| `redirectclipboard` | `1` | Copier-coller des sorties de commandes vers le rapport |
| `desktopwidth/height` | `1600x900` | Taille fixe et lisible pour les captures d'ecran du rapport |
| `redirectprinters`, `redirectsmartcards`, `redirectcomports` | `0` | Rien a y gagner, surface de redirection reduite |
| `enablecredsspsupport` | `1` | Authentification au niveau reseau conservee |

## Pieges de format

Un fichier `.rdp` est plus strict qu'il n'y parait :

- **aucun commentaire n'est autorise** : toute ligne doit etre `cle:type:valeur`,
  une ligne commencant par `;` ou `#` fait echouer le chargement avec
  *An error occurred while loading from file* ;
- fins de ligne **CRLF** ;
- encodage **UTF-16 LE avec BOM**, celui que mstsc produit lui-meme.

D'ou ce fichier `.md` separe : la documentation ne peut pas vivre dans le `.rdp`.

## Acces aux autres machines

Changer `localPortNumber` et `host` dans la commande du tunnel, puis dupliquer
le `.rdp` en adaptant `full address` :

| Machine | IP privee | Port local suggere |
|---|---|---|
| DC01 | 10.10.10.10 | 13389 |
| WS01 | 10.10.10.20 | 13390 |
| WS02 | 10.10.10.21 | 13391 |

KALI01 s'atteint directement en SSH par SSM, sans redirection de port :

```powershell
aws ssm start-session --region us-east-1 --target i-0055b161b4dcc7115
```
