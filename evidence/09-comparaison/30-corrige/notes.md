# Preuves du rejeu sur l'etat 30-corrige

Rejeu de la campagne complete apres durcissement, le **2026-12-29 a 00:38 UTC**,
depuis KALI01, avec `ETAT_LAB=30-corrige ./campagne-complete.sh`.

Ces fichiers ne remplacent pas ceux de `evidence/02-reconnaissance/`,
`04-kerberoasting/`, etc. : ceux-la portent l'etat **20-vulnerable** et restent
la moitie gauche de la comparaison. Les deux jeux se lisent cote a cote.

## Un piege rencontre au rapatriement, qui vaut d'etre dit

L'archive tiree de KALI01 contenait **64 fichiers, dont 34 perimes** : les
phases ROMPUE ne produisent presque rien, donc les fichiers de la campagne
precedente (2026-12-24 et 2026-12-28) n'avaient pas ete ecrases et trainaient
dans les memes dossiers. Les conserver sous un dossier nomme `30-corrige`
aurait fait mentir le dossier -- variante exacte du piege deja connu :
**`ETAT_LAB` est declaratif, jamais detecte.**

Tri effectue sur deux criteres recoupes : date de modification posterieure au
2026-12-29 00:00, **et** en-tete `# Etat du lab :` quand il existe. Zero
desaccord entre les deux. 30 fichiers conserves.

## Recapitulatif du rejeu

| N | Etat | Phase | Ce que la preuve montre |
|---|---|---|---|
| 1 | REUSSIE | Reconnaissance | l'enumeration authentifiee reste possible : c'est une fonction de l'annuaire, pas une faille |
| 2 | ROMPUE | AS-REP Roasting | 0 reponse chiffree ; 29 comptes ecartes par Impacket (`doesn't have UF_DONT_REQUIRE_PREAUTH set`) et 2 verrouilles (`KDC_ERR_CLIENT_REVOKED`) |
| 3 | ROMPUE | Kerberoasting | `KDC_ERR_ETYPE_NOSUPP` : 7 SPN listes, compte authentifie, mais le KDC refuse d'emettre en RC4 |
| 4 | ROMPUE | Delegation contrainte | prerequis `SVC_WEB_USER` / `SVC_WEB_PASS` absent du butin |
| 5 | ROMPUE | Chaine d'ACL vers DCSync | prerequis `PIVOT_USER` / `PIVOT_PASS` absent |
| 6 | ROMPUE | Ticket forge | prerequis `KRBTGT_NT` absent |
| 7 | ROMPUE | Mouvement lateral RBCD | prerequis `PIVOT_USER` / `PIVOT_PASS` absent |
| 8 | REUSSIE | Cartographie BloodHound | la collecte reste possible, les chemins ont disparu |

**Six phases sur huit arretees faute de prerequis.** Duree totale : 35 secondes,
contre environ cinq minutes sur `20-vulnerable`.

Les phases 4 a 7 n'ont laisse que leur `00-contexte.txt` : elles se sont
arretees **avant la premiere commande**. C'est en soi la preuve recherchee --
le correctif n'a pas rendu l'attaque difficile, il l'a rendue sans objet.

## Trois pieces a citer en priorite

| Fichier | Ce qu'on y lit |
|---|---|
| `04-kerberoasting/02-getuserspns-tickets.txt` | les sept SPN listes, puis `KDC_ERR_ETYPE_NOSUPP` sur les quatre comptes. L'enumeration marche, le chiffrement a disparu. |
| `02-reconnaissance/B7-nxc-politique-mots-de-passe.txt` | `Minimum password length: 14` -- le durcissement est visible **depuis le poste de l'attaquant**, sans privilege |
| `02-reconnaissance/B9-nxc-quota-comptes-machine.txt` | `MachineAccountQuota: 0` -- plus aucun compte machine creable par un utilisateur ordinaire |

Dans `05-asrep/01-getnpusers.txt` figure aussi un
`KDC_ERR_CLIENT_REVOKED(Clients credentials have been revoked)` : un compte
s'est verrouille pendant l'enumeration. Le seuil de verrouillage, passe de
*aucun* a 5, agit.
