# Chapitre 2 — Reconnaissance

Campagne menée depuis **KALI01** (`10.10.10.100`, Ubuntu 24.04) contre le domaine
`pfa.local` en état **`20-vulnerable`**, le 2026-12-22 à partir de 15:50 UTC.

Mode opératoire suivi, commande par commande :
[../../lab/07-mode-operatoire-reconnaissance.md](../../lab/07-mode-operatoire-reconnaissance.md).

## Traçabilité des pièces

| Pièce | Vue ou commande exacte | Posture | Horodatage |
|---|---|---|---|
| `A1-verification-dc-et-srv-kerberos.png` | `nmap -Pn -p 88,389,445 10.10.10.10` puis `dig ... _kerberos._tcp.dc._msdcs.pfa.local SRV` | anonyme | 15:50 UTC |
| `A2-nmap-dc01.png` | `nmap -sV -Pn -p 53,88,...,5985 --script "smb2-security-mode,smb2-time"` — partie DC01 | anonyme | 15:51 UTC |
| `A2-nmap-postes-ws01-ws02.png` | même commande — fin WS01 et WS02 | anonyme | 15:51 UTC |
| `A5-smb-session-nulle.png` | `smbclient -L //10.10.10.10 -N` | anonyme | 16:00 UTC |
| `A6-kerbrute-enumeration.png` | `kerbrute userenum --dc 10.10.10.10 -d pfa.local /tmp/noms-probables.txt` — **déplacée dans `../05-asrep/`**, où elle ouvre la chaîne d'attaque | anonyme | 16:00 UTC |
| `B1-ldap-utilisateurs-1.png` | `ldapsearch ... -D j.martin@pfa.local -b DC=pfa,DC=local "(&(objectCategory=person)(objectClass=user))"` — début | `j.martin` | 16:02 UTC |
| `B1-ldap-utilisateurs-2.png` | même commande — fin | `j.martin` | 16:02 UTC |
| `_rejete-B1-variables-non-definies.png` | même commande lancée avant `B0`, variables vides → `Can't contact LDAP server (-1)` | — | 16:01 UTC |
| `B2-liste-utilisateurs-31.png` | `grep -i '^sAMAccountName:' B1-... \| awk \| sort -u \| tee utilisateurs.txt \| wc -l` | `j.martin` | 16:07 UTC |
| `B3-ldap-groupes-integres.png` | `ldapsearch ... "(objectCategory=group)" sAMAccountName description member` — **début seulement, groupes intégrés** | `j.martin` | 16:07 UTC |
| `B5-ldap-comptes-avec-spn.png` | `ldapsearch ... "(&(objectCategory=person)(servicePrincipalName=*))"` | `j.martin` | 16:08 UTC |
| `B3b-ldap-groupes-gg.png` | même requête filtrée `(cn=GG_*)` — **tronquée avant les membres de `GG_IT_Admins`** | `j.martin` | 16:10 UTC |
| `A4-ldap-enumeration-anonyme.png` | `ldapsearch -x -b "DC=pfa,DC=local" "(objectClass=user)"` sans identifiant | anonyme | 16:11 UTC |
| `B6-ldap-sans-preauth.png` | filtre `userAccountControl:1.2.840.113556.1.4.803:=4194304` | `j.martin` | 16:11 UTC |
| `B7-ldap-delegations.png` | filtre `:=524288` ou `msDS-AllowedToDelegateTo=*` ou `msDS-AllowedToActOnBehalfOfOtherIdentity=*` | `j.martin` | 16:11 UTC |
| `B7b-rbcd-ws02-absente.png` | `ldapsearch ... '(sAMAccountName=WS02$)' msDS-AllowedToActOnBehalfOfOtherIdentity userAccountControl` | `j.martin` | 16:17 UTC |
| `B8-politique-mots-de-passe.png` | `ldapsearch ... -s base minPwdLength lockoutThreshold maxPwdAge pwdProperties` | `j.martin` | 16:17 UTC |

Sorties texte correspondantes à rapatrier depuis Kali : `A1-dns-srv-kerberos.txt`,
`A2-nmap-services.txt`, `00-session-complete.log`.

## Résultats acquis

### Le DNS du domaine est interrogeable sans identifiant

`_kerberos._tcp.dc._msdcs.pfa.local. 600 IN SRV 0 100 88 dc01.pfa.local.`

Comportement nominal d'Active Directory, pas une faille : c'est ainsi qu'un poste
trouve son contrôleur. Premier maillon de la chaîne de reconnaissance.

Nmap a par ailleurs résolu `10.10.10.10` en `dc01.pfa.local` sans qu'on le lui
demande, ce qui confirme que Kali utilise bien le DC comme unique résolveur —
règle imposée par `CLAUDE.md`.

### Les horloges sont alignées

`smb2-time` renvoie `2026-12-22T15:51:23` sur les trois machines, alors que Kali
affichait 15:50-15:51. L'écart est nul : Kerberos fonctionnera, aucun
`KRB_AP_ERR_SKEW` n'est à craindre. Cette preuve sert de garantie pour tous les
chapitres suivants.

### La signature SMB n'est exigée que sur le contrôleur de domaine

| Machine | `smb2-security-mode` |
|---|---|
| DC01 `10.10.10.10` | *Message signing enabled **and required*** |
| WS01 `10.10.10.20` | *Message signing enabled **but not required*** |
| WS02 `10.10.10.21` | *Message signing enabled **but not required*** |

**C'est le résultat le plus exploitable de la posture anonyme.** Le DC se protège
(valeur par défaut d'un contrôleur de domaine, que l'on n'a pas touchée), mais les
deux postes acceptent une session SMB non signée. Un relais NTLM vers `.20` ou
`.21` est donc recevable côté cible.

À nuancer dans le rapport : sur VMware, l'amorce classique serait Responder
(LLMNR/NBT-NS). Le VPC AWS ne transporte ni diffusion ni multidiffusion, donc
cette amorce-là est hors de portée ici. Une amorce par coercition unicast
(PetitPotam, MS-RPRN) resterait en revanche envisageable — **à vérifier
expérimentalement avant d'être affirmé**.

### La surface des postes est exactement celle attendue

Sur WS01 et WS02 : `135`, `139`, `445`, `3389`, `5985` ouverts ; `53`, `88`, `389`,
`464`, `636`, `3268` filtrés. C'est la signature de la GPO
*PFA - Administration des postes* appliquée en phase 0 : elle ouvre les trois
ports d'administration et rien d'autre. **Ce n'est pas une vulnérabilité** mais une
base d'administration saine, sans laquelle tout le chapitre « mouvement latéral »
serait impossible.

Le port `5985` (WinRM) ouvert sur les trois machines est à relever : c'est le
vecteur de mouvement latéral retenu pour ce projet, en lieu et place d'un
framework de commande et contrôle, interdit sans autorisation AWS préalable.

## Caviardage

Rien n'est masqué dans ces captures, conformément à la politique du projet :
adresses privées, noms de machines et nom de domaine restent lisibles. Seules
l'adresse IP publique personnelle de l'étudiant et l'identifiant de compte AWS
sont masqués, et aucune des deux n'apparaît ici.

## Réserve

`A1-verification-dc-et-srv-kerberos.png` montre en première ligne une commande
PowerShell lancée par erreur dans le terminal Linux (`cd infra\aws ; terraform
plan`), sans effet. Reprise souhaitable si la capture est retenue comme figure du
rapport, sans caractère bloquant.

## Posture B — résultats

### La bascule A4 → B1

| | A4 (anonyme) | B1 (`j.martin`) |
|---|---|---|
| Commande | `ldapsearch -x -b "DC=pfa,DC=local" "(objectClass=user)"` | la même, plus `-D` et `-w` |
| Résultat | `Operations error` — *a successful bind must be completed* | **31 comptes**, avec fonction et service |

Seules deux options changent. **C'est le résultat central du chapitre** : un compte
sans aucun privilège obtient l'organigramme complet de l'entreprise. Aucune faille
n'est exploitée — c'est le fonctionnement nominal d'Active Directory.

### Décompte

31 entrées : 3 comptes intégrés (`Administrator`, `Guest`, `krbtgt`), 24 comptes
nominatifs répartis en 5 services, 4 comptes de service. Conforme au décompte
relevé sur DC01 après `01-build-ad.ps1` (`Users=31`).

### A6 et B1 se recoupent

kerbrute n'avait validé que 5 comptes sur 8, sans `guest` ni `krbtgt`. B1 montre
que ces deux comptes **existent bel et bien**. L'explication est qu'ils sont
désactivés : un compte désactivé renvoie `KDC_ERR_CLIENT_REVOKED`, que kerbrute ne
compte pas comme valide. **Une absence dans kerbrute ne prouve donc pas
l'inexistence** — nuance à tenir en soutenance.

### Ce que la seule lecture des DN livre

Les noms distingués portent toute la structure : `OU=Direction`, `OU=IT`,
`OU=Finance`, `OU=RH`, `OU=Commercial` sous `OU=Utilisateurs,OU=PFA`, plus
`OU=ComptesService`. Un attaquant sait immédiatement qui viser.

Deux cibles se désignent d'elles-mêmes :

- les quatre comptes `svc_*` dans `OU=ComptesService`, dont le `title` annonce
  « Compte de service » — cibles du Kerberoasting ;
- `l.fontaine`, *Alternant infrastructure* dans l'OU IT — un compte d'alternant
  dans le service informatique est le maillon faible classique. C'est en effet
  l'un des comptes sans pré-authentification Kerberos.

### Sur le caviardage de B1

Le mot de passe `Str0ng-Lab-P@ssw0rd-2026!` est lisible dans la capture, à la
ligne `B0`. C'est conforme à la politique du projet : les identifiants de
`pfa.local` restent visibles, le domaine étant un laboratoire jetable. Les masquer
rendrait la preuve invérifiable.

## Pièces encore manquantes

- capture de **A3** (rootDSE anonyme) — sortie texte obtenue, image non prise
- capture de **A4** (refus d'énumération anonyme) — **la plus importante**, puisque
  c'est elle qui se met en vis-à-vis de B1 dans le rapport
- les fichiers `.txt` sont encore dans `/home/ubuntu` sur KALI01, à déplacer puis
  rapatrier par `scp`

## B5 — le résultat le plus exploitable de toute la reconnaissance

| Compte | SPN | `msDS-SupportedEncryptionTypes` |
|---|---|---|
| `krbtgt` | `kadmin/changepw` | `0` |
| `svc_sql` | `MSSQLSvc/dc01.pfa.local`, `…:1433` | **`4`** |
| `svc_web` | `HTTP/intranet`, `HTTP/intranet.pfa.local` | **`4`** |
| `svc_backup` | `CIFS/backup.pfa.local` | **`4`** |
| `svc_share` | `HOST/files.pfa.local`, `CIFS/files.pfa.local` | **`4`** |

`msDS-SupportedEncryptionTypes` est un masque de bits : `1` DES-CBC-CRC, `2`
DES-CBC-MD5, **`4` RC4-HMAC**, `8` AES128, `16` AES256.

**La valeur `4` signifie RC4-HMAC et rien d'autre.** C'est ce qui rend le
Kerberoasting praticable : la clé de chiffrement d'un ticket RC4 **est le
condensat NT du mot de passe du compte**. Une fois le ticket obtenu, il se casse
hors ligne en mode hashcat 13100, à plusieurs centaines de millions d'essais par
seconde sur un GPU modeste. Avec AES (mode 19700), la dérivation PBKDF2 ralentit
l'attaque de plusieurs ordres de grandeur.

Correctif correspondant en phase 4 : repasser ces comptes en AES seul (`24`), et
mieux, les remplacer par des gMSA à mot de passe de 240 caractères tournant tous
les 30 jours.

`krbtgt` apparaît parce qu'il porte un SPN, mais ce n'est pas une cible de
Kerberoasting : son intérêt est ailleurs, c'est son condensat qui permet de
forger un Golden Ticket, et il ne s'obtient qu'après compromission du DC.

## B3 — chaîne d'escalade déjà visible dans les groupes intégrés

La capture ne montre que le **début** de la sortie, les groupes intégrés. Elle
contient déjà l'essentiel :

```
CN=Backup Operators : member CN=Service Backup,OU=ComptesService
CN=Remote Desktop Users : member CN=Service Backup,OU=ComptesService
```

`svc_backup` est donc membre de **Backup Operators**, groupe qui confère
`SeBackupPrivilege` — le droit de contourner les ACL « dans le seul but de
sauvegarder ou restaurer des fichiers », comme le dit sa propre description. Sur
un contrôleur de domaine, cela permet de lire `NTDS.dit`, donc tous les condensats
du domaine. Et il peut ouvrir une session RDP dessus.

La chaîne est complète et lisible par un utilisateur sans privilège :

> casser `svc_backup` par Kerberoasting (RC4, mot de passe faible) → Backup
> Operators → `SeBackupPrivilege` sur DC01 → `NTDS.dit` → domaine entier.

**Reprise nécessaire** : il manque la fin de la sortie, celle des groupes `GG_*`,
où se trouvent `GG_Helpdesk`, `GG_IT_Admins` et le décompte de `GG_Commercial`.

## B3b — les groupes métier

### La dérive d'audit est confirmée

`GG_Commercial` compte **8 membres** : `z.olivier`, `a.lambert`, `r.gauthier`,
`y.breton`, `b.masson`, `c.noel`, `k.robin`, `d.faure`. L'OU `Commercial` en
contient **9**. **`g.renard` est dans l'OU mais pas dans le groupe.**

Origine : un oubli dans `scripts/01-build-ad.ps1`. Conservé en l'état et
documenté comme constat d'audit — un annuaire réel comporte toujours ce genre
d'écart, et le détecter fait partie du travail.

### Le compte de départ est déjà bien placé

`GG_Helpdesk` (*Guichet unique, reinitialisation de mots de passe*) a pour
membres `a.rousseau` et **`j.martin`** — le compte dont on est parti. L'attaquant
hérite donc immédiatement des droits délégués à ce groupe, sans rien exploiter.

### L'imbrication est visible

`GG_FileShare_RW` n'a pas d'utilisateur pour membre mais trois **groupes** :
`GG_Commercial`, `GG_RH`, `GG_Finance`. Les droits d'écriture sur les partages
sont donc hérités en cascade. C'est exactement ce que BloodHound exploitera pour
tracer les chemins.

## B6 — trois comptes sans pré-authentification Kerberos

`l.fontaine` (IT), `o.chevalier` (RH), `y.breton` (Commercial).

Conforme à l'injection. `o.chevalier` est le témoin : son drapeau est posé mais
son mot de passe est long, il doit résister au cassage. Les deux autres non.

## B7 — délégations

| Objet | Type |
|---|---|
| `DC01$` | non contrainte — **normal**, tout DC l'est par construction |
| `WS01$` | non contrainte — **anormal**, un poste ne devrait jamais l'être |
| `svc_web` | contrainte vers `ldap/DC01.pfa.local`, `host/DC01.pfa.local`, `cifs/DC01`, `cifs/DC01.pfa.local` |

**La délégation contrainte de `svc_web` vers `ldap/DC01.pfa.local` est le chemin
le plus court du domaine.** Via S4U2Proxy, qui détient `svc_web` peut obtenir un
ticket pour le service LDAP du contrôleur **en se faisant passer pour n'importe
quel utilisateur**, y compris un administrateur du domaine. Un ticket LDAP sur un
DC au nom d'un administrateur, c'est un DCSync.

Et `svc_web` porte un SPN avec `msDS-SupportedEncryptionTypes: 4` (B5), donc il
est kerberoastable en RC4. La chaîne tient en deux sauts.

### Point à vérifier

`WS02$` **n'apparaît pas** dans B7 alors que le scénario 4 devait y poser une
délégation contrainte basée sur les ressources (RBCD). Deux explications
possibles, non tranchées : l'attribut
`msDS-AllowedToActOnBehalfOfOtherIdentity` est un descripteur de sécurité et un
filtre de présence peut s'y comporter différemment, ou la RBCD n'a pas été
appliquée. **À vérifier explicitement avant toute conclusion dans le rapport.**

## B7b — la RBCD de WS02 est introuvable

Interrogé nommément, `WS02` ne renvoie que `userAccountControl: 4096`
(`WORKSTATION_TRUST_ACCOUNT`, valeur normale d'un poste).
`msDS-AllowedToActOnBehalfOfOtherIdentity` a été demandé explicitement et
**n'apparaît pas**.

L'attribut est en principe lisible par tout utilisateur authentifié, ce qui
oriente vers l'hypothèse la plus simple : **la RBCD n'a pas été appliquée**,
contrairement à ce qu'annonçait le scénario 4. À confirmer depuis DC01 avec un
compte privilégié avant d'en tirer une conclusion :

```powershell
Get-ADComputer WS02 -Properties PrincipalsAllowedToDelegateToAccount,msDS-AllowedToActOnBehalfOfOtherIdentity | Format-List
```

Si l'attribut est bien vide, le scénario 4 est à rejouer partiellement. Ce n'est
pas bloquant : les délégations non contrainte (`WS01$`) et contrainte (`svc_web`)
sont en place et suffisent au chapitre.

## B8 — la politique de mots de passe

| Attribut | Valeur | Lecture |
|---|---|---|
| `minPwdLength` | `7` | sept caractères suffisent |
| `lockoutThreshold` | `0` | **aucun verrouillage de compte** |
| `maxPwdAge` | `-9223372036854775808` | `Int64.MinValue`, sentinelle de **n'expire jamais** |
| `pwdProperties` | `1` | `DOMAIN_PASSWORD_COMPLEX` — la complexité **est** exigée |

Trois enseignements pour le rapport.

**La complexité n'est pas la robustesse.** Le bit de complexité est actif, et
pourtant `Password1` la satisfait : majuscule, minuscule, chiffre, neuf
caractères. Il figure dans toutes les listes de mots de passe depuis vingt ans.
La règle de Microsoft valide la forme, pas l'entropie.

**`lockoutThreshold: 0` ouvre la porte à la pulvérisation de mots de passe.**
Aucun compteur d'échecs, aucun blocage, donc un attaquant peut tester
indéfiniment. Dans ce projet l'attaque reste volontairement bridée (liste courte,
un seul mot de passe par cycle, pauses), mais la faiblesse est réelle.

**`maxPwdAge` infini** signifie qu'un condensat cassé reste valable
indéfiniment. Combiné au chiffrement RC4 des comptes de service (B5), le
Kerberoasting des phases suivantes donne un accès durable.

`pwdProperties: 1` montre par ailleurs que le bit `16`
(`DOMAIN_PASSWORD_STORE_CLEARTEXT`) **n'est pas** posé au niveau du domaine : le
chiffrement réversible injecté par le scénario 6 l'a été compte par compte, pas
globalement. Distinction à respecter dans le rapport.

## État du chapitre

**Posture A complète**, **posture B complète**. 16 captures acquises.

Restent à faire :
- rapatrier les fichiers `.txt` et `utilisateurs.txt` depuis `/home/ubuntu` sur KALI01
- capture de A3 (rootDSE), facultative, la sortie texte suffit
- confirmer depuis DC01 l'absence de RBCD sur WS02
