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
| `01-avant-tableau-controles.png` | `Test-Durcissement.ps1 -CsvPath C:\lab\logs\avant.csv` — les 20 controles, tous en ECHEC | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-28 23:53 |
| `02-avant-bilan-controles.png` | meme execution, bilan : `Conformes : 0 sur 20` | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-28 23:53 |
| `03-avant-evil-dans-annuaire.png` | `dsa.msc` → `pfa.local` → `Computers` : `EVIL$` present | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:02 |
| `04-avant-acl-backdoor.png` | `dsa.msc` → `GG_IT_Admins` → Proprietes → Securite, `l.fontaine` selectionnee : Full control / Allow | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:04 |
| `05-avant-fontaine-membre.png` | meme boite, onglet Membres : `Lucas Fontaine` dans `GG_IT_Admins` | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:05 |
| `06-correctifs-lancement.png` | `Invoke-Harden.ps1 -Force -SkipVerification` — les sept correctifs annonces et l'avertissement sur l'etat de depart | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-29 00:07 |
| `07-correctif-01-comptes-service.png` | meme execution, correctif 1 : mots de passe 32 caracteres, `krbtgt` 0 → 24, `svc_backup` retire de Backup Operators | — | DC01 | 2026-12-29 00:08 |
| `08-bilan-sept-correctifs.png` | meme execution, recapitulatif : 7 correctifs OK, duree 00:43, `Domaine en etat 30-corrige` | — | DC01 | 2026-12-29 00:08 |
| `09-apres-acl-detail.png` | `Show-AclRestantes.ps1` — les trois groupes propres, les 8 ACE restantes nommees | 30-corrige | DC01 | 2026-12-29 00:12 |
| `10-apres-bilan-controles.png` | `Test-Durcissement.ps1 -CsvPath C:\lab\logs\apres.csv` — tableau des 20 controles et bilan `18 sur 20` | 30-corrige | DC01 | 2026-12-29 00:17 |
| `11-verificateur-defaut-bool.png` | le verificateur s'arretant au controle D4 avant correction : `Cannot convert value "System.Object[]" to type "System.Boolean"` | 20-vulnerable + campagne 2026-12-22 | DC01 | 2026-12-28 23:44 |
| `fix-01-kerberoasting-20261229-000613.log` | transcript du correctif 1 — **contient les nouveaux mots de passe des comptes de service** | 20-vulnerable + campagne | DC01 | 2026-12-29 00:06 |
| `fix-02-asrep-20261229-000617.log` | transcript du correctif 2 | — | DC01 | 2026-12-29 00:06 |
| `fix-03-acl-20261229-000618.log` | transcript du correctif 3 — contient `La chaine d'ACL est entierement rompue` | — | DC01 | 2026-12-29 00:06 |
| `fix-04-delegation-20261229-000620.log` | transcript du correctif 4 — contient `EVIL$ supprime` et le quota machine a 0 | — | DC01 | 2026-12-29 00:06 |
| `fix-05-gpp-20261229-000621.log` | transcript du correctif 5 | — | DC01 | 2026-12-29 00:06 |
| `fix-06-gpo-20261229-000645.log` | transcript du correctif 6 | — | DC01 | 2026-12-29 00:06 |
| `fix-07-journalisation-20261229-000654.log` | transcript du correctif 7 — audit avance et journal porte a 1024 Mo | — | DC01 | 2026-12-29 00:06 |

Les correctifs 3, 4 et 7 n'ont pas de capture d'ecran : ils ont defile pendant
l'execution continue. Leurs transcripts, joints ci-dessus, portent le texte
exact a citer dans le rapport. Une ligne de journal horodatee vaut une capture :
elle est verifiable et elle se cite sans image.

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
zero restant.** Preuve : `09-apres-acl-detail.png`.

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

## Deux ecarts entre les journaux et `apres.csv`, expliques

Verifies le 2026-12-29 ; aucun des deux n'est un correctif manquant.

**J1 observe 2 regles, `fix-07-journalisation-*.log` en ecrit 3.** Le correctif
pose l'audit sur les trois droits etendus de replication
(`DS-Replication-Get-Changes`, `-All`, `-In-Filtered-Set`, lignes 44-47 du
journal). Le verificateur, lui, ne compte que les deux premiers : son tableau
`$guidsRepl` ne contient que deux GUID
(`Test-Durcissement.ps1` l. 155-158). Le controle exigeant `>= 1 regle`, il est
conforme dans les deux lectures. L'ecart est une difference de perimetre de
mesure, pas une regle absente.

**`fix-02-asrep-*.log` annonce que chaque compte est refuse « avec
`KDC_ERR_PREAUTH_REQUIRED` ».** Le mecanisme est exact, la citation ne l'est
pas : ce code ne figure nulle part dans la sortie de l'attaque. Le KDC le
renvoie bien sur le fil, mais `GetNPUsers.py` le reconnait et le reecrit en
`User <nom> doesn't have UF_DONT_REQUIRE_PREAUTH set`. La preuve de cette
traduction tient dans le fichier lui-meme : les codes qu'Impacket ne traite pas
specialement y passent bruts, d'ou les deux
`Kerberos SessionError: KDC_ERR_CLIENT_REVOKED(...)`. Dans
`evidence/09-comparaison/30-corrige/05-asrep/01-getnpusers.txt`, le libelle
traduit apparait **29 fois** et la chaine `KDC_ERR_PREAUTH_REQUIRED` **0 fois**.

Le journal est conserve tel quel : une transcription brute ne se reecrit pas,
sinon elle cesse d'etre une preuve. En revanche les deux scripts qui produisaient
cette formulation ont ete corriges pour *observer* leur sortie au lieu de
l'affirmer (`03-attaques/02-asrep-roasting.sh`,
`04-durcissement/02-asrep-roasting.ps1`). Le resultat de l'attaque est inchange —
zero condensat `$krb5asrep$` — seule la justification l'est, et c'est elle qui
est citee dans le rapport (chapitre 7, encadre « Un detail de lecture qui compte
devant un jury »).

**K1 compte 5 comptes a SPN, `GetUserSPNs.py` n'en liste que 4.** Le cinquieme
est **`krbtgt`**, qui porte `kadmin/changepw`. Preuve directe dans le depot :
`evidence/02-reconnaissance/B5-ldap-comptes-avec-spn.txt` le nomme avec son SPN,
et le dump compte bien cinq `sAMAccountName` (`krbtgt`, `svc_sql`, `svc_web`,
`svc_backup`, `svc_share`). Le correctif et le verificateur utilisent le meme
filtre LDAP `(servicePrincipalName=*)` sur `Get-ADUser`, donc tous deux voient 5 ;
Impacket, lui, ajoute a son filtre
`(UserAccountControl:1.2.840.113556.1.4.803:=512)` et
`(!(UserAccountControl:1.2.840.113556.1.4.803:=2))` — compte normal, non
desactive. `krbtgt` etant desactive par construction, il en est exclu. Les deux
comptages sont donc justes sur leur propre perimetre, et les 7 SPN de la trace
se repartissent bien sur 4 comptes attaquables.

Ces deux fichiers portent au passage une preuve utile au rapport : le
`msDS-SupportedEncryptionTypes` de `krbtgt` y passe de **0** (`20-vulnerable`) a
**24** (`30-corrige`). C'est le durcissement du compte krbtgt constate **depuis
le poste de l'attaquant**, par simple lecture LDAP, sans aucun acces au DC.
