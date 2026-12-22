# Phase 3 — Attaques depuis KALI01

Scripts d'attaque, à exécuter **depuis KALI01** (`10.10.10.100`). Ils ne
tournent jamais depuis le poste de travail de l'étudiant ni depuis le DC.

## Le mode de travail est manuel

**Les attaques se jouent commande par commande**, depuis le terminal de KALI01.
Le mode opératoire à suivre est
[../../lab/07-mode-operatoire-reconnaissance.md](../../lab/07-mode-operatoire-reconnaissance.md) :
chaque commande y est donnée seule, avec la sortie attendue et ce qu'elle
démontre. C'est ce qui se présente en soutenance et ce qui se filme.

Les scripts de ce dossier ne servent **pas** à mener la campagne. Ils existent
pour une seule chose : **rejouer les mêmes commandes à l'identique** après
durcissement, pour la comparaison `20-vulnerable` / `30-corrige` exigée par le
sujet. Là, l'égalité stricte des commandes compte plus que la démonstration, et
une divergence de frappe fausserait le diff.

| Fichier | Rôle | Chapitre de preuves |
|---|---|---|
| `00-commun.sh` | bibliothèque à sourcer : cibles, journalisation, `trace()` | — |
| `01-reconnaissance.sh` | rejeu automatisé de la phase 3.1, pour la comparaison | `evidence/02-reconnaissance/` |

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
