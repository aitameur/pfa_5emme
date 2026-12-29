# Notes de preuves — comparaison avant / apres

Une ligne par piece. Sans cette tracabilite, une preuve n'est pas reproductible.

Les deux CSV sont produits par **la meme version** de `Test-Durcissement.ps1`.
C'est la condition pour que le diff ligne a ligne ait un sens : une mesure prise
avec une regle et comparee a une mesure prise avec une autre ne prouve rien.
La premiere mesure a d'ailleurs du etre refaite pour cette raison, apres
correction de deux defauts du verificateur (commits `ea44b81` et `2e560c6`).

| Fichier | Commande exacte / vue | Etat de depart | Machine | Date et heure |
|---|---|---|---|---|
| `avant.csv` | `Test-Durcissement.ps1 -CsvPath C:\lab\logs\avant.csv` — 20 controles, `0 sur 20` conformes | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-28 23:52 |
| `apres.csv` | `Test-Durcissement.ps1 -CsvPath C:\lab\logs\apres.csv` — 20 controles, `18 sur 20` conformes | 30-corrige | DC01 | 2026-12-29 00:17 |
| `01-campagne-rejouee.png` | `MODE_DEMO=1 ./campagne-complete.sh` — bilan des 8 phases, cascade ROMPUE | 30-corrige | KALI01 | *a produire* |
| `02-ami-30-corrige.png` | console EC2, AMI `pfa-dc01-30-corrige` enregistree | 30-corrige | hote | *a produire* |

## Resultat

| Id | Controle | Attendu | Avant | Apres | |
|---|---|---|---|---|---|
| K1 | Comptes a SPN acceptant RC4 | 0 | 5 sur 5 | **0 sur 5** | OK |
| K2 | Comptes de service dans Backup Operators | 0 | 1 | **0** | OK |
| K3 | Comptes a SPN dont le secret date d'avant le durcissement | 0 | 5 | **1** | temoin, delibere |
| A1 | Comptes sans pre-authentification Kerberos | 0 | 3 | **0** | OK |
| C1 | Droits de replication accordes hors administration | 0 | 2 | **0** | OK |
| C2 | Droits dangereux non herites sur les objets sensibles | 0 | 14 | **8** | 8 defauts Windows |
| D1 | Delegation non contrainte hors controleur de domaine | 0 | 1 | **0** | OK |
| D2 | Transition de protocole activee | 0 | 1 | **0** | OK |
| D3 | Ordinateurs portant une delegation RBCD | 0 | 1 | **0** | OK |
| D4 | Quota de creation de comptes machine | 0 | 10 | **0** | OK |
| D5 | Comptes machine non prevus dans l'annuaire | 0 | 1 : EVIL | **0** | OK |
| S1 | Fichiers SYSVOL contenant un cpassword | 0 | 1 | **0** | OK |
| S2 | Scripts SYSVOL contenant un identifiant en dur | 0 | 1 | **0** | OK |
| P1 | Longueur minimale de mot de passe | >= 14 | 7 | **14** | OK |
| P2 | Seuil de verrouillage de compte | 1 a 10 | 0 | **5** | OK |
| P3 | Historique des mots de passe | >= 12 | 2 | **24** | OK |
| P4 | Comptes en chiffrement reversible | 0 | 2 | **0** | OK |
| P5 | Attributs d'annuaire contenant un secret apparent | 0 | 1 : f.girard | **0** | OK |
| J1 | Audit des droits de replication sur l'objet domaine | >= 1 | 0 | **2** | OK |
| J2 | Taille du journal de securite | >= 256 Mo | 128 Mo | **1024 Mo** | OK |

**0 sur 20 → 18 sur 20.** Les vingt controles bougent dans le bon sens, sans
exception. Les deux non conformes sont lus en detail dans
`../08-durcissement/notes.md` : huit permissions que Windows pose lui-meme sur
tout objet utilisateur, et le compte temoin dont le mot de passe est conserve
par conception.
