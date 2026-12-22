# Phase 3 — Attaques depuis KALI01

Scripts d'attaque, à exécuter **depuis KALI01** (`10.10.10.100`). Ils ne
tournent jamais depuis le poste de travail de l'étudiant ni depuis le DC.

| Script | Rôle | Chapitre de preuves |
|---|---|---|
| `00-commun.sh` | bibliothèque à sourcer : cibles, journalisation, `trace()` | — |
| `01-reconnaissance.sh` | cartographie du domaine, en lecture seule | `evidence/02-reconnaissance/` |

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

### NetExec

**`pipx install netexec` échoue** : le projet n'est pas publié sur PyPI sous ce
nom. L'installation correcte passe par le dépôt Git.

```bash
pipx install git+https://github.com/Pennyw0rth/NetExec
```

### Impacket

```bash
pipx install impacket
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
