# Phase 3.1 — Reconnaissance, mode opératoire manuel

À exécuter **commande par commande depuis KALI01**, pas en bloc. Chaque commande
est accompagnée de ce qu'elle doit renvoyer et de ce qu'elle démontre dans le
rapport. Si une sortie ne ressemble pas à ce qui est annoncé, arrête-toi et
cherche la cause avant de passer à la suivante : en Active Directory, une erreur
ignorée en produit cinq autres, toutes trompeuses.

## Le principe du chapitre

On enquête deux fois sur le même domaine, avec deux niveaux d'accès :

| Posture | Accès | Ce qu'elle représente |
|---|---|---|
| **A** | aucun identifiant | un inconnu branché sur le réseau |
| **B** | un compte standard | un employé lambda, ou un attaquant après un hameçonnage |

**L'écart entre A et B est le résultat du chapitre.** En A, l'annuaire refuse
l'énumération. En B, avec un compte qui n'a strictement aucun privilège, on
obtient la liste complète des utilisateurs, des groupes, des machines, et on
désigne déjà les cibles des attaques suivantes. C'est l'argument à défendre :
*un seul compte compromis suffit à cartographier l'entreprise.*

---

## 0. Préparation

### 0.1 — Ouvrir la session Kali

Depuis le poste de travail. L'adresse publique change à chaque démarrage, relis-la
avec `aws ec2 describe-instances`.

```bash
ssh -i ~/.ssh/pfa_lab_rsa ubuntu@<ip-publique-kali>
```

### 0.2 — Créer le dossier de preuves

```bash
mkdir -p ~/evidence/02-reconnaissance && cd ~/evidence/02-reconnaissance
```

### 0.3 — Enregistrer toute la session

`script` capture l'intégralité du terminal, commandes et sorties mélangées dans
l'ordre réel. C'est la trace brute qu'exige le rapport, et elle est impossible à
reconstituer après coup.

```bash
script -a ~/evidence/02-reconnaissance/00-session-complete.log
```

Tout ce qui suit se déroule **à l'intérieur** de cet enregistrement. Pour le
fermer à la fin : `exit`.

### 0.4 — Horodater le début

```bash
echo "=== Reconnaissance pfa.local - etat 20-vulnerable - $(date -u '+%Y-%m-%dT%H:%M:%SZ') UTC - depuis $(hostname -I | awk '{print $1}') ==="
```

### 0.5 — Recaler l'horloge

Kerberos refuse un écart de plus de cinq minutes. `ntpdate` n'existe plus sur
Ubuntu 24.04 ; chrony se synchronise sur le service de temps AWS, comme DC01.

```bash
sudo chronyc -a makestep
```

```bash
chronyc tracking | grep -E "Reference ID|System time|Last offset"
```

> **Attendu** : `System time` inférieur à une seconde. Au-delà de deux minutes,
> rien de ce qui suit ne fonctionnera en Kerberos.

### 0.6 — Vérifier que DC01 est debout

```bash
nmap -Pn -p 88,389,445 10.10.10.10
```

> **Attendu** : les trois ports `open`. Sinon DC01 démarre encore, attends une
> minute. Ne continue pas avant.

---

## A. Posture anonyme — aucun identifiant

### A1 — Le DNS du domaine

Premier point de rupture d'un lab AD. Si Kali n'interroge pas le contrôleur de
domaine, la découverte Kerberos échoue et tout le reste part en erreurs
incompréhensibles.

```bash
dig +noall +answer @10.10.10.10 _kerberos._tcp.dc._msdcs.pfa.local SRV 2>&1 | tee A1-dns-srv-kerberos.txt
```

> **Attendu** : un enregistrement SRV pointant vers `dc01.pfa.local`, port 88.
> **Prouve** : le domaine se laisse découvrir par n'importe qui sur le segment.
> C'est voulu par conception — c'est ainsi qu'un poste trouve son DC.

### A2 — Balayage des services

`-Pn` parce que le pare-feu Windows ne répond pas au ping : sans cette option on
conclurait à tort que les machines sont éteintes. Aucun script de la catégorie
`dos`, interdite par la politique AWS et par le périmètre du projet.

```bash
nmap -sV -Pn -p 53,88,135,139,389,445,464,636,3268,3389,5985 --script "smb2-security-mode,smb2-time" 10.10.10.10 10.10.10.20 10.10.10.21 2>&1 | tee A2-nmap-services.txt
```

> **Attendu** : sur `10.10.10.10`, les ports 88 (Kerberos), 389 et 636 (LDAP),
> 3268 (catalogue global) ouverts — la signature d'un contrôleur de domaine.
> Sur `.20` et `.21`, 135/139/445 ouverts grâce à la GPO d'administration.
> **Prouve** : la cartographie des rôles s'obtient sans aucun identifiant.
> **Capture d'écran** : oui, c'est la vue d'ensemble du domaine.

### A3 — Le rootDSE

```bash
ldapsearch -x -LLL -H ldap://10.10.10.10 -s base -b '' namingContexts dnsHostName domainFunctionality supportedSASLMechanisms 2>&1 | tee A3-ldap-rootdse-anonyme.txt
```

> **Attendu** : `namingContexts: DC=pfa,DC=local`, `dnsHostName: DC01.pfa.local`.
> **Prouve** : sans s'authentifier, on apprend le nom exact du domaine, celui du
> contrôleur et le niveau fonctionnel de la forêt. Le rootDSE est public par
> conception ; ce n'est pas une faille, mais c'est le point de départ de tout.

### A4 — Tenter l'énumération anonyme

**C'est la commande la plus importante de la posture A.**

```bash
ldapsearch -x -LLL -H ldap://10.10.10.10 -b "DC=pfa,DC=local" "(objectClass=user)" sAMAccountName 2>&1 | tee A4-ldap-enumeration-anonyme.txt
```

> **Attendu** : un refus, `Operations error` ou `In order to perform this
> operation a successful bind must be completed`.
> **Prouve** : l'annuaire se comporte correctement sur ce point. Un bind anonyme
> qui énumérerait les objets serait une faute grave de configuration.
> **Garde impérativement cette sortie** : c'est le point de comparaison de B1.
> Un code de retour non nul n'est pas un échec de ta démarche, c'est un résultat.

### A5 — Session SMB nulle

```bash
smbclient -L //10.10.10.10 -N 2>&1 | tee A5-smb-session-nulle.txt
```

> **Attendu** : `NT_STATUS_ACCESS_DENIED`, ou la liste des partages si la
> configuration est laxiste. Les deux sont des résultats, à commenter.

### A6 — Énumération d'utilisateurs par Kerberos

Le KDC distingue « utilisateur inconnu » (`KDC_ERR_C_PRINCIPAL_UNKNOWN`) de
« mot de passe requis ». On devine donc des noms de comptes valides **sans
aucun identifiant et sans tenter le moindre mot de passe** : rien n'est
verrouillé. C'est une fuite d'information inhérente au protocole.

```bash
printf 'administrator\nguest\nkrbtgt\nj.martin\nc.bernard\nsvc_sql\nsvc_backup\nnexistepas.du.tout\n' > /tmp/noms-probables.txt
```

```bash
kerbrute userenum --dc 10.10.10.10 -d pfa.local /tmp/noms-probables.txt 2>&1 | tee A6-kerbrute-enumeration.txt
```

> **Attendu** : tous les comptes réels marqués `VALID`, et `nexistepas.du.tout`
> absent. C'est le témoin : il confirme que l'outil distingue vraiment les deux
> cas et ne valide pas tout en bloc.
> **Capture d'écran** : oui, l'effet est parlant en soutenance.
> Si `kerbrute` est absent : `curl -sSL -o ~/.local/bin/kerbrute https://github.com/ropnop/kerbrute/releases/latest/download/kerbrute_linux_amd64 && chmod +x ~/.local/bin/kerbrute`

---

## B. Posture authentifiée — un compte sans privilège

Le compte `j.martin` est technicien support. Il n'est membre d'aucun groupe
d'administration. Hypothèse de départ : son mot de passe a été obtenu par
hameçonnage, le cas le plus courant en intrusion réelle.

Son mot de passe est défini dans `scripts/00-common.ps1` (`$Lab.StrongPassword`)
et partagé par tous les comptes humains du lab.

### B0 — Poser les variables

Évite de retaper le mot de passe douze fois, et surtout évite les fautes de
frappe qui finiraient par verrouiller le compte.

```bash
U='j.martin'; P='Str0ng-Lab-P@ssw0rd-2026!'; DC='10.10.10.10'; BASE='DC=pfa,DC=local'
```

### B1 — Énumérer tous les utilisateurs

**La commande à mettre en regard de A4.**

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" "(&(objectCategory=person)(objectClass=user))" sAMAccountName displayName title department 2>&1 | tee B1-ldap-utilisateurs.txt
```

> **Attendu** : les 29 comptes du domaine, avec fonction et service.
> **Prouve** : le cœur du chapitre. A4 refusait tout ; ici un compte sans le
> moindre privilège obtient l'organigramme complet de l'entreprise. Aucune
> faille n'a été exploitée — c'est le comportement normal d'Active Directory,
> et c'est précisément ce qui le rend si exposé.
> **Capture d'écran** : oui, côte à côte avec A4. C'est l'image du chapitre.

### B2 — Extraire la liste des comptes

Matière première des phases suivantes.

```bash
grep -i '^sAMAccountName:' B1-ldap-utilisateurs.txt | awk '{print $2}' | sort -u | tee utilisateurs.txt | wc -l
```

### B3 — Les groupes et leurs membres

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" "(objectCategory=group)" sAMAccountName description member 2>&1 | tee B3-ldap-groupes.txt
```

> **Prouve** : l'imbrication des groupes est lisible, donc les chemins
> d'élévation de privilèges le sont aussi. Repère `GG_Helpdesk` et
> `GG_IT_Admins` : ils forment la chaîne d'ACL de la phase suivante.

### B4 — Les machines du domaine

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" "(objectCategory=computer)" sAMAccountName operatingSystem dNSHostName 2>&1 | tee B4-ldap-ordinateurs.txt
```

> **Attendu** : `DC01$`, `WS01$`, `WS02$` avec leur version de Windows.
> **Prouve** : l'inventaire du parc, utile pour choisir où rebondir.

### B5 — Les comptes de service (cibles du Kerberoasting)

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" "(&(objectCategory=person)(servicePrincipalName=*))" sAMAccountName servicePrincipalName msDS-SupportedEncryptionTypes 2>&1 | tee B5-ldap-comptes-avec-spn.txt
```

> **Attendu** : `svc_sql`, `svc_web`, `svc_backup`, `svc_share` avec leurs SPN.
> **Prouve** : tout utilisateur authentifié peut demander un ticket de service
> pour ces comptes, donc les attaquer hors ligne. C'est la cible directe de la
> phase 3.2.
> **Capture d'écran** : oui.

### B6 — Les comptes sans pré-authentification Kerberos

Le filtre `:1.2.840.113556.1.4.803:` est un test de bit sur
`userAccountControl`. `4194304` = `0x400000` = `DONT_REQUIRE_PREAUTH`.

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" "(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" sAMAccountName 2>&1 | tee B6-ldap-sans-preauth.txt
```

> **Attendu** : `l.fontaine`, `y.breton`, `o.chevalier`.
> **Prouve** : ces trois comptes sont vulnérables à l'AS-REP Roasting, qui
> récupère un condensat **sans aucun identifiant**. Cible de la phase 3.3.

### B7 — Les délégations

`524288` = `0x80000` = délégation non contrainte, la plus dangereuse.

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" "(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))" sAMAccountName msDS-AllowedToDelegateTo 2>&1 | tee B7-ldap-delegations.txt
```

> **Attendu** : `WS01$` en délégation non contrainte, `svc_web` en contrainte,
> `WS02$` en RBCD.
> **Prouve** : trois voies d'usurpation d'identité, pour la phase de mouvement
> latéral.

### B8 — La politique de mots de passe

```bash
ldapsearch -x -LLL -H ldap://$DC -D "$U@pfa.local" -w "$P" -b "$BASE" -s base minPwdLength lockoutThreshold maxPwdAge pwdProperties 2>&1 | tee B8-politique-mots-de-passe.txt
```

> **Attendu** : `minPwdLength: 7`, `lockoutThreshold: 0`.
> **Prouve** : sept caractères minimum et **aucun verrouillage de compte**. Les
> attaques hors ligne des phases suivantes réussiront, et une pulvérisation de
> mots de passe ne bloquerait personne. Deux faiblesses majeures lues par un
> simple utilisateur.
> **Capture d'écran** : oui.

---

## Clôture

### Horodater la fin

```bash
echo "=== Fin de la reconnaissance - $(date -u '+%Y-%m-%dT%H:%M:%SZ') UTC ==="
```

### Fermer l'enregistrement

```bash
exit
```

### Vérifier la récolte

```bash
ls -la ~/evidence/02-reconnaissance/
```

> **Attendu** : `00-session-complete.log`, six fichiers `A*`, huit fichiers `B*`,
> et `utilisateurs.txt`.

### Rapatrier dans le dépôt

Depuis le poste de travail, pas depuis Kali.

```powershell
scp -i $env:USERPROFILE\.ssh\pfa_lab_rsa -r ubuntu@<ip-publique-kali>:~/evidence/02-reconnaissance "C:\Users\aitam\OneDrive\Documents\school\pfa_5emme\evidence\"
```

**Tant que cette dernière commande n'est pas passée, les preuves n'existent que
sur une instance que tu arrêteras ce soir.**

---

## Ce qu'il faut retenir pour le rapport

Trois conclusions se défendent à partir de ces seules preuves, avant même
d'avoir exploité quoi que ce soit :

1. **A4 contre B1** — l'annuaire refuse l'anonyme, mais s'ouvre entièrement au
   premier compte venu. L'authentification n'est pas une autorisation.
2. **B5, B6 et B7** — les cibles des trois attaques suivantes se désignent
   elles-mêmes, par simple lecture de l'annuaire. Aucune devinette.
3. **B8** — sans verrouillage de compte et avec sept caractères, les attaques
   hors ligne sont mathématiquement gagnées d'avance.

## Périmètre

Seules les trois adresses `10.10.10.10`, `.20` et `.21` sont interrogées. Pas de
framework de commande et contrôle : AWS exige une autorisation préalable, sans
exception. Pas de script `nmap` de la catégorie `dos`. Aucune pulvérisation de
mots de passe dans cette phase.
