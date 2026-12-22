# Phase 3 — Attaques depuis KALI01

Scripts d'attaque, à exécuter **depuis KALI01** (`10.10.10.100`). Ils ne
tournent jamais depuis le poste de travail de l'étudiant ni depuis le DC.

## Le mode de travail est manuel

**Les attaques se jouent commande par commande**, depuis le terminal de KALI01.
Le mode opératoire à suivre est
[../../lab/07-mode-operatoire-reconnaissance.md](../../lab/07-mode-operatoire-reconnaissance.md) :
chaque commande y est donnée seule, avec la sortie attendue et ce qu'elle
démontre. C'est ce qui se présente en soutenance et ce qui se filme.

Les scripts de ce dossier ne servent **pas** à découvrir quoi que ce soit. Ils
**rejouent** ce qui a déjà été fait à la main, pour les deux seuls besoins où
l'automatisation est la bonne réponse :

1. **la comparaison `20-vulnerable` / `30-corrige`** exigée par le sujet — là,
   l'égalité stricte des commandes compte plus que la démonstration, et une
   divergence de frappe fausserait le diff ;
2. **la vidéo de démonstration** — `MODE_DEMO=1` affiche chaque commande,
   laisse défiler la sortie et interprète le résultat à l'écran.

| Fichier | Rôle | Chapitre de preuves |
|---|---|---|
| `00-commun.sh` | bibliothèque à sourcer : cibles, `trace()`, butin, mode démo | — |
| `campagne-complete.sh` | **enchaîne les huit phases** et produit le récapitulatif | toutes |
| `01-reconnaissance.sh` | reconnaissance anonyme puis authentifiée | `evidence/02-reconnaissance/` |
| `02-asrep-roasting.sh` | AS-REP Roasting, le premier compte sans identifiant | `evidence/05-asrep/` |
| `03-kerberoasting.sh` | Kerberoasting, dictionnaire puis attaque hybride ciblée | `evidence/04-kerberoasting/` |
| `04-delegation.sh` | première voie vers DCSync, par la délégation contrainte | `evidence/06-acl/` |
| `05-acl-dcsync.sh` | seconde voie, chaîne d'ACL en quatre sauts | `evidence/06-acl/` |
| `06-golden-ticket.sh` | ticket forgé pour un compte inexistant | `evidence/06-acl/` |
| `07-mouvement-lateral.sh` | RBCD vers WS02, secrets locaux du poste | `evidence/07-lateral/` |
| `08-bloodhound.sh` | collecte complète de l'annuaire | `evidence/03-bloodhound/` |

## Lancer la campagne

```bash
./campagne-complete.sh
```

```bash
ETAT_LAB=30-corrige ./campagne-complete.sh
```

```bash
MODE_DEMO=1 ./campagne-complete.sh
```

Le mode démo marque une pause entre les étapes. Pour un enregistrement d'un
seul tenant, sans interaction :

```bash
MODE_DEMO=1 PAUSE_DEMO=0 ./campagne-complete.sh
```

Une sélection de phases :

```bash
./campagne-complete.sh 1 2 3
```

## Le butin, et pourquoi la cascade d'arrêts *est* le résultat

Aucun identifiant n'est écrit en dur dans les phases. Chaque phase **dépose
dans un fichier de butin** ce qu'elle a réellement arraché à l'annuaire, et
les suivantes le lisent.

C'est ce mécanisme qui rend la campagne rejouable telle quelle après
durcissement. Sans lui, sur `30-corrige`, la phase 2 ne casserait rien et la
phase 3 échouerait sur une authentification — avec un message qui ne dirait
rien de la cause. Avec lui, la phase 3 s'arrête en annonçant **« chaîne rompue
en amont »** et nomme le maillon manquant.

Le récapitulatif distingue donc trois états, et la nuance est tout le propos
du chapitre 7 du rapport :

| État | Signification |
|---|---|
| `REUSSIE` | la phase a obtenu ce qu'elle visait |
| `ROMPUE` | la phase n'a **même pas pu démarrer** : un correctif l'a privée de son prérequis |
| `ECHEC(n)` | la commande a échoué pour une raison technique — à diagnostiquer, ce n'est pas un résultat |

Porter `ROMPUE` au tableau comparatif, et non « la commande a échoué » : le
correctif n'a pas rendu l'attaque difficile, il l'a rendue **sans objet**.

## Deux pièges qui ont coûté du temps, encodés dans les scripts

**`KRB5CCNAME` laissée en place.** Une variable d'environnement oubliée par une
phase précédente fait échouer `getST.py` sur `KDC_ERR_TGT_REVOKED`, message qui
désigne une révocation inexistante. Les phases 4 et 7 font `unset KRB5CCNAME`
avant toute demande de ticket.

**`rbcd.py` réclame MD4.** Ubuntu 24.04 livre OpenSSL 3, qui a retiré MD4 ; le
chemin LDAP d'Impacket n'a pas de repli, alors que son chemin SMB en a un — ce
qui explique qu'`addcomputer.py` fonctionne juste à côté. La phase 7 passe donc
par `bloodyAD`.

Plus généralement : **ne jamais conclure qu'une attaque échoue sur le message
d'un seul outil.** `netexec -k --use-kcache` a rendu
`STATUS_MORE_PROCESSING_REQUIRED` avec un ticket forgé parfaitement valide,
là où `secretsdump.py` réussissait avec le même cache.

## Ce que les scripts modifient

Les phases **5** et **7** écrivent dans l'annuaire : appartenance ajoutée, mot
de passe réinitialisé, deux entrées de contrôle d'accès posées, compte machine
créé. L'annuaire **ne revient pas seul** à son état initial.

Avant toute mesure comparative, relancer une instance depuis
`ami-0776ebb2558d996a3` — sur AWS ce n'est pas un retour de snapshot mais une
nouvelle instance avec `--private-ip-address 10.10.10.10`.

## Le contrat de traçabilité

`CLAUDE.md` exige que chaque attaque enregistrée porte **la commande exacte, la
sortie brute non éditée, un horodatage et l'état du lab d'où elle part**. C'est
le rôle de la fonction `trace()` : elle écrit un en-tête à six lignes puis
redirige `stdout` et `stderr` mélangés dans l'ordre réel, sans filtrage.

Un fichier de preuve ressemble donc toujours à ceci :

```
# Preuve      : B4-ldap-comptes-avec-spn
# Date (UTC)  : 2026-12-22T14:03:11Z
# Etat du lab : 20-vulnerable
# Machine     : ip-10-10-10-100 / 10.10.10.100
# Commande    : ldapsearch -x -LLL -H ldap://10.10.10.10 ...
# --- debut de la sortie brute, non editee ---
...
# --- fin de la sortie brute ---
# Code de retour : 0
```

**Un code de retour non nul n'est pas un échec du script.** Un refus de bind
anonyme est un résultat : il prouve que l'annuaire se comporte correctement sur
ce point précis. Les fichiers sont conservés dans tous les cas.

## Lancer la reconnaissance

```bash
cd ~/scripts/03-attaques && ./01-reconnaissance.sh
```

Les preuves atterrissent dans `~/evidence/02-reconnaissance/` sur Kali. Pour les
rapatrier dans le dépôt, depuis le poste de l'étudiant :

```powershell
scp -i $env:USERPROFILE\.ssh\pfa_lab_rsa -r ubuntu@<ip-publique-kali>:~/evidence/02-reconnaissance evidence\
```

## Outillage

Les scripts dégradent proprement : un outil absent fait sauter son étape avec un
avertissement, le reste continue. Sont indispensables `nmap`, `ldapsearch`
(paquet `ldap-utils`) et `dig` (paquet `dnsutils`).

```bash
sudo apt-get update && sudo apt-get install -y nmap ldap-utils dnsutils smbclient
```

### Ce que le user data installe déjà

Sur l'instance `KALI01` (Ubuntu 24.04, pas Kali — le Learner Lab n'autorise pas
les souscriptions Marketplace), tout est posé au premier démarrage par
`infra/aws/userdata/attacker-ubuntu.sh.tftpl` : `nmap`, `ldap-utils`,
`smbclient`, `krb5-user`, `dnsutils`, `hashcat`, `john` par apt, puis `impacket`,
`netexec`, `certipy-ad` et `bloodhound-ce` par pipx, et `kerbrute` en binaire Go
dans `/usr/local/bin`.

Vérifier l'inventaire après un redéploiement :

```bash
pipx list --short
```

**Attention au nom des commandes Impacket.** L'empaquetage Debian/Kali les
préfixe (`impacket-GetNPUsers`), **le paquet PyPI ne le fait pas** : ici elles
s'appellent `GetNPUsers.py`, `GetUserSPNs.py`, `secretsdump.py`, `ntlmrelayx.py`,
`findDelegation.py`, `getST.py`. Tous les modes opératoires de ce projet utilisent
les noms PyPI.

Si elles manquent de `/usr/local/bin` alors que pipx dit le paquet installé, c'est
que l'étape d'exposition n'a pas eu lieu. `--force` la rejoue :

```bash
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install --force impacket
```

### kerbrute

Binaire Go, sans paquet Debian.

```bash
curl -sSL -o ~/.local/bin/kerbrute https://github.com/ropnop/kerbrute/releases/latest/download/kerbrute_linux_amd64 && chmod +x ~/.local/bin/kerbrute
```

## Limites de l'environnement AWS

Le VPC ne transporte **ni diffusion ni multidiffusion**. Trois familles
d'attaques ne fonctionnent donc pas ici, et c'est une limite à énoncer dans le
rapport plutôt qu'à contourner :

- Responder (empoisonnement LLMNR, NBT-NS, mDNS)
- l'usurpation ARP
- mitm6 (DHCPv6 malveillant)

Kerberoasting, AS-REP Roasting, l'abus d'ACL, BloodHound, DCSync et les
attaques ADCS se comportent en revanche exactement comme sur VMware.

## Périmètre

Les cibles sont les trois adresses du segment `10.10.10.0/24`, et rien d'autre.
Pas de framework de commande et contrôle : AWS exige une autorisation préalable
pour tout C2, sans exception. Le mouvement latéral s'appuie sur Impacket et
WinRM. Aucun script `nmap` de la catégorie `dos`.
