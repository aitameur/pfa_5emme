# Notes de preuves — phase 4, durcissement

Une ligne par piece. Sans cette tracabilite, une preuve n'est pas reproductible.

**Etat de depart, a lire avant toute citation.** L'annuaire n'a pas ete restaure
depuis l'AMI avant cette phase : il portait encore les ecritures de la campagne
d'attaque du 2026-12-22 (`l.fontaine` ajoutee a deux groupes, mot de passe de
`t.dubois` reinitialise, deux ACE de porte derobee sur `GG_IT_Admins`, compte
machine `EVIL$`). La colonne « Etat de depart » le dit explicitement pour chaque
piece. Ce choix est assume et documente au chapitre 7 : un auditeur mesure
toujours un annuaire deja compromis, jamais un etat vierge, et les correctifs
traitent justement ces residus en plus des vulnerabilites.

| Fichier | Commande exacte / vue | Etat de depart | Machine | Date et heure |
|---|---|---|---|---|
| `01-avant-bilan-controles.png` | `Test-Durcissement.ps1 -CsvPath C:\lab\logs\avant.csv` — bilan `0 sur 20` | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-28 23:52 |
| `02-avant-evil-dans-annuaire.png` | `dsa.msc` → `pfa.local` → `Computers` : `EVIL$` present | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:02 |
| `03-avant-acl-backdoor.png` | `dsa.msc` → `GG_IT_Admins` → Proprietes → Securite → `l.fontaine` selectionnee : Full control / Allow | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:04 |
| `04-avant-fontaine-membre.png` | meme boite, onglet Membres : `Lucas Fontaine` dans `GG_IT_Admins` | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:05 |
| `05-correctif-01-comptes-service.png` | `Invoke-Harden.ps1 -Force -SkipVerification` — correctif 1 : mots de passe 32 caracteres, AES, `svc_backup` retire de Backup Operators | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:06 |
| `06-correctif-03-acl-rompue.png` | meme execution, correctif 3 : `La chaine d'ACL est entierement rompue` | — | DC01 | 2026-12-29 00:06 |
| `07-correctif-04-evil-supprime.png` | meme execution, correctif 4 : `EVIL$ supprime`, quota machine a 0 | — | DC01 | 2026-12-29 00:06 |
| `08-correctif-07-audit.png` | meme execution, correctif 7 : audit avance et journal porte a 1024 Mo | — | DC01 | 2026-12-29 00:06 |
| `09-bilan-sept-correctifs.png` | meme execution, recapitulatif : 7 correctifs OK, duree 00:43, `Domaine en etat 30-corrige` | — | DC01 | 2026-12-29 00:08 |
| `10-apres-bilan-controles.png` | `Test-Durcissement.ps1 -CsvPath C:\lab\logs\apres.csv` — tableau des 20 controles et bilan `18 sur 20` | 30-corrige | DC01 | 2026-12-29 00:17 |
| `11-apres-acl-detail.png` | `Show-AclRestantes.ps1` — les trois groupes propres, les 8 ACE restantes nommees | 30-corrige | DC01 | 2026-12-29 00:12 |
| `fix-01-kerberoasting-20261229-000613.log` | transcript du correctif 1 — **contient les nouveaux mots de passe des comptes de service** | 20-vulnerable + campagne | DC01 | 2026-12-29 00:06 |
| `fix-02-asrep-20261229-000617.log` | transcript du correctif 2 | — | DC01 | 2026-12-29 00:06 |
| `fix-03-acl-20261229-000618.log` | transcript du correctif 3, avec l'audit des droits restants | — | DC01 | 2026-12-29 00:06 |
| `fix-04-delegation-20261229-000620.log` | transcript du correctif 4 | — | DC01 | 2026-12-29 00:06 |
| `fix-05-gpp-20261229-000621.log` | transcript du correctif 5 | — | DC01 | 2026-12-29 00:06 |
| `fix-06-gpo-20261229-000645.log` | transcript du correctif 6 | — | DC01 | 2026-12-29 00:06 |
| `fix-07-journalisation-20261229-000654.log` | transcript du correctif 7 | — | DC01 | 2026-12-29 00:06 |

## Les deux controles non conformes, et pourquoi

**C2 = 8.** Les trois groupes sensibles sont entierement propres. Les huit ACE
restantes sont toutes sur les deux objets *utilisateur*, et ce sont des
permissions que Windows pose lui-meme a la creation du compte, depuis le
`defaultSecurityDescriptor` de la classe `user` :

- `Everyone` → ExtendedRight *User-Change-Password* : ce qui permet a un
  utilisateur de changer **son propre** mot de passe en connaissant l'ancien.
  Ce n'est pas `ForceChangePassword`.
- `BUILTIN\Terminal Server License Servers` → deux jeux de proprietes TS.
- `PFA\Cert Publishers` → attribut `userCertificate`.

Elles existaient donc aussi dans l'etat vulnerable. Lecture correcte :
**14 → 8, dont 8 defauts Windows constants ⇒ six chemins d'attaque supprimes,
zero restant.** Preuve : `11-apres-acl-detail.png`.

Le detecteur n'a volontairement pas ete modifie pour les ecarter : `avant.csv`
etait deja mesure, et changer la regle de mesure entre les deux fichiers aurait
casse la comparaison.

**K3 = 1.** Le compte temoin `svc_share` conserve son mot de passe, par
conception : 32 caracteres aleatoires des l'origine, il doit resister dans les
deux etats. Le garder isole la variable — meme compte, meme secret, seul le
chiffrement change — de sorte que l'echec de l'attaque rejouee prouve le
durcissement et rien d'autre. Le controle a neanmoins raison sur le fond : le
condensat TGS de ce compte a ete exfiltre pendant la campagne. Non casse n'est
pas non compromis ; en production il serait change.
