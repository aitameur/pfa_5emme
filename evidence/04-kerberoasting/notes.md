# Chapitre 4 — Kerberoasting

Menée depuis **KALI01** contre `pfa.local` en état **`20-vulnerable`**, le
2026-12-22 à 17:43 UTC. Cassage sur le poste de l'étudiant à 17:44 UTC.

**Compte utilisé : `l.fontaine`**, obtenu au chapitre 5 par AS-REP Roasting.
Aucun identifiant n'a été fourni : la campagne reste autonome de bout en bout.

## Mécanisme

Tout utilisateur authentifié a le droit de demander un **ticket de service** pour
n'importe quel SPN. C'est le fondement de Kerberos, pas un défaut. Le ticket rendu
est chiffré avec la clé du compte de service — et comme la reconnaissance a montré
`msDS-SupportedEncryptionTypes: 4` (RC4-HMAC seul), **cette clé est le condensat NT
du mot de passe**.

La partie offensive en ligne se réduit donc à une requête légitime. Le cassage se
fait ensuite hors ligne, sur le matériel de l'attaquant, sans plus aucun contact
avec le domaine. C'est ce qui rend l'attaque si difficile à détecter.

## Traçabilité

| Pièce | Commande exacte | Horodatage |
|---|---|---|
| `01-getuserspns-liste.png` | `GetUserSPNs.py pfa.local/l.fontaine:'Football1' -dc-ip 10.10.10.10 -request -outputfile ~/tickets.hash` | 17:40 UTC |
| `02-tickets-hash-1.png`, `-2.png` | `cat ~/tickets.hash` | 17:43 UTC |
| `03-hashcat-1.png` à `-3.png` | `hashcat -m 13100 -a 0 tickets.hash rockyou.txt -o tickets-casses.txt` | 17:44 UTC |
| **`03-hashcat-4-resultat-2-sur-4.png`** | **statut final `Recovered : 2/4`** | 17:44 UTC |

Fichiers bruts : `tickets.hash` (4 condensats), `tickets-casses.txt` (2 résultats).

## Ce que `GetUserSPNs.py` révèle au passage

La sortie ne donne pas que des condensats. Elle confirme, **depuis l'outil
d'attaque lui-même**, ce que la reconnaissance avait lu dans l'annuaire :

- `svc_web` marqué `constrained` — la délégation contrainte vers
  `ldap/DC01.pfa.local`, le chemin le plus court vers le DCSync ;
- `svc_backup` : `MemberOf CN=GG_Backup_Operators,OU=Groupes,OU=PFA,DC=pfa,DC=local` ;
- **`LastLogon : <never>` pour les quatre comptes.**

Ce dernier point est un constat d'audit à part entière : quatre comptes de
service dormants, avec des SPN actifs, des mots de passe qui n'expirent jamais
(`maxPwdAge` infini, relevé en B8) et que personne ne surveille parce que
personne ne s'en sert.

## Cassage

| | |
|---|---|
| Mode | `13100 (Kerberos 5, etype 23, TGS-REP)` |
| Matériel | RTX 4060 Laptop, OpenCL sans CUDA Toolkit |
| Vitesse | **59 621,7 kH/s**, soit près de 60 millions d'essais par seconde |
| Candidats | 57 377 564 (4 sels) |
| Durée | 14 secondes, dont environ 1 seconde de calcul utile |
| Résultat | **`Recovered : 2/4 (50 %)`** |

| Compte | Mot de passe | Verdict |
|---|---|---|
| `svc_sql` | `Password1` | cassé |
| `svc_web` | `Sunshine1` | cassé |
| `svc_backup` | — | a résisté à `rockyou.txt` |
| `svc_share` | — | a résisté *(témoin attendu)* |

## Le point le plus important du chapitre : deux résistances très différentes

Deux comptes ont survécu, **pour des raisons opposées**, et les confondre serait
une faute d'analyse.

**`svc_share` est réellement robuste.** Son mot de passe fait 32 caractères
aléatoires. Aucun dictionnaire, aucune règle, aucun masque réaliste ne
l'atteindra. C'est le témoin du protocole d'essai : s'il tombait, la méthode
serait à revoir.

**`svc_backup` est faible, mais absent du dictionnaire.** Son mot de passe suit
le motif le plus répandu en entreprise — **nom de l'organisation + année +
caractère spécial**. `rockyou.txt` date de 2009 : il ne peut contenir aucune
combinaison avec une année future. L'échec vient du dictionnaire, pas de la
qualité du secret.

> **« A résisté » ne veut pas dire « est robuste ».** Un dictionnaire générique
> mesure la popularité d'un mot de passe, pas son entropie. Contre une cible
> nommée, l'attaquant construit son vocabulaire à partir de ce que la
> reconnaissance lui a appris — ici le nom de domaine `pfa.local`, public dès le
> rootDSE anonyme (A3).

## La démonstration : attaque hybride sur `svc_backup`

Le vocabulaire de l'attaque est tiré de ce que la reconnaissance a livré **sans
aucun identifiant** : le nom de domaine `pfa.local`, lisible dans le rootDSE
anonyme (A3).

```
hashcat -m 13100 -a 6 tickets.hash mots-cibles.txt ?d?d?d?d?s
```

`-a 6` est l'attaque hybride : chaque mot de la liste est suffixé par toutes les
combinaisons du masque. `?d?d?d?d?s` = quatre chiffres puis un caractère spécial.
Liste de 5 mots (`pfa`, `Pfa`, `PFA`, `pfalocal`, `Pfalocal`) × 10 000 années ×
33 caractères spéciaux ≈ **1,6 million de candidats**, contre 14 millions pour
`rockyou.txt`.

**Résultat : `svc_backup` = `Pfa2026!`.**

Un espace de recherche **neuf fois plus petit** que le dictionnaire générique, et
pourtant il réussit là où l'autre a échoué. Parce qu'il est *ciblé*, pas parce
qu'il est gros.

### Bilan du chapitre

| Compte | Mot de passe | Obtenu par |
|---|---|---|
| `svc_sql` | `Password1` | `rockyou.txt` |
| `svc_web` | `Sunshine1` | `rockyou.txt` |
| `svc_backup` | `Pfa2026!` | **hybride ciblé** |
| `svc_share` | — | **résiste aux deux** |

**Trois comptes de service sur quatre compromis**, à partir d'un compte
utilisateur lui-même obtenu sans aucun accès initial.

Et les conséquences sont immédiates, toutes relevées en reconnaissance :

- `svc_backup` est membre de `GG_Backup_Operators` → `SeBackupPrivilege` sur le
  contrôleur → lecture de `NTDS.dit` → **tous les condensats du domaine** ;
- `svc_web` porte une délégation contrainte vers `ldap/DC01.pfa.local` → via
  S4U2Proxy, usurpation de n'importe quel compte auprès du service LDAP du
  contrôleur → **DCSync**.

Deux chemins indépendants vers la compromission totale, ouverts par un seul
cassage de mot de passe chacun.

### Pièce manquante

La capture de l'attaque hybride (`Recovered : 3/4`) n'a pas été prise. Elle est
pourtant la plus démonstrative du chapitre, puisqu'elle oppose les deux
résistances. À rejouer : le fichier `tickets-casses-hybride.txt` existe, mais
l'image manque.

## Correctifs attendus en phase 4

- `msDS-SupportedEncryptionTypes` à `24` (AES128 + AES256) sur les quatre comptes :
  le condensat ne dérive plus directement du mot de passe, le cassage coûte des
  ordres de grandeur de plus ;
- **gMSA** à la place des comptes de service classiques : mot de passe de 240
  caractères géré par le domaine, tournant tous les 30 jours, jamais connu d'un
  humain ;
- retrait de `svc_backup` de `GG_Backup_Operators` ;
- suppression de la délégation contrainte de `svc_web`.
