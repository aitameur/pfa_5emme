# Laboratoire AD — Architecture et inventaire des machines virtuelles

> Sujet 2 : Advanced Active Directory Penetration Testing
> Partie 1/8 : déploiement de l'environnement
> Hyperviseur : VMware Workstation Pro 17.6.1 — Hôte : Windows 11 Home

---

## 1. Contraintes mesurées sur la machine hôte

| Ressource | Valeur | Conséquence pour le lab |
|---|---|---|
| CPU | Intel i5-13500H — 12 cœurs / 16 threads | Largement suffisant |
| RAM | **15,7 Go** | **Facteur limitant n°1** : pas plus de ~11 Go alloués aux VMs |
| Disque C: | 42 Go libres | Trop juste → **ne pas y mettre les VMs** |
| Disque D: | 136 Go libres | **Emplacement des VMs : `D:\VMs\`** |
| VBS / Memory Integrity | **Actif** (hyperviseur Windows chargé) | VMware tourne en mode compatibilité Hyper-V → perfs dégradées |
| OS hôte | Windows 11 **Home** | **Ne peut pas rejoindre un domaine** (limitation produit) |

### Deux décisions qui en découlent

**a) L'hôte physique ne fait pas partie du domaine.**
Windows 11 Home n'a pas la fonction de jonction de domaine (réservée à Pro/Enterprise). Et même techniquement possible, on ne joint jamais sa machine réelle à un domaine où l'on exécute Mimikatz, DCSync et du mouvement latéral. L'hôte ne sert que de :
- hyperviseur ;
- poste de rédaction du rapport LaTeX ;
- éventuellement interface BloodHound (via navigateur vers Kali).

Le « 3ᵉ poste » devient donc **WS02**, une VM clone.

**b) Memory Integrity (optionnel mais recommandé)**
Tant que VBS est actif, VMware passe par *Windows Hypervisor Platform* : démarrages plus lents, I/O moins bonnes, virtualisation imbriquée indisponible. Pour récupérer les perfs natives (VT-x direct) :

`Paramètres > Confidentialité et sécurité > Sécurité Windows > Sécurité de l'appareil > Isolation du noyau > Intégrité de la mémoire → Désactivé`, puis redémarrer.

C'est réversible, et cela réduit la protection de l'hôte (Credential Guard/HVCI). À faire seulement si le lab est trop lent. Le lab fonctionne sans y toucher.

---

## 2. Inventaire des machines virtuelles

### VM 1 — `DC01` : contrôleur de domaine

| Paramètre | Valeur |
|---|---|
| OS | Windows Server 2022 Standard **Desktop Experience** (Evaluation 180 j) |
| Rôle | AD DS, DNS, (plus tard : ADCS pour la partie ESC1) |
| Domaine | `pfa.local` — NetBIOS `PFA` |
| Nom machine | `DC01` |
| vCPU | 2 |
| RAM | 3072 Mo (4096 si Memory Integrity désactivé) |
| Disque | 60 Go, *thin provisioned*, en 1 seul fichier |
| Firmware | UEFI (sans Secure Boot) |
| Réseau | 1 carte → `VMnet2` (Host-only) |
| IP | `10.10.10.10/24` — DNS : `127.0.0.1` — pas de passerelle |

ISO : Microsoft Evaluation Center → *Windows Server 2022*. 180 jours, suffisant pour le PFA.

### VM 2 — `WS01` : poste de travail principal

| Paramètre | Valeur |
|---|---|
| OS | Windows 10 Enterprise (Evaluation 90 j) |
| Nom machine | `WS01` |
| vCPU | 2 |
| RAM | 3072 Mo |
| Disque | 60 Go, thin provisioned |
| Firmware | BIOS ou UEFI — **pas de TPM** |
| Réseau | 1 carte → `VMnet2` |
| IP | `10.10.10.20/24` — DNS : `10.10.10.10` |
| Jonction | Membre du domaine `pfa.local` |

**Pourquoi Windows 10 et pas Windows 11 :** Windows 11 exige un TPM. Sur VMware 17, ajouter un vTPM impose de **chiffrer la VM entière** — ce qui casse la portabilité, complique les snapshots et alourdit les I/O. Windows 10 Enterprise Eval évite tout ce détour et se comporte exactement pareil face à Kerberoasting, AS-REP Roasting et les ACL.

Rôle dans le scénario : poste où ouvrent leur session les utilisateurs du domaine, et où l'on laisse traîner les sessions / identifiants mis en cache qui servent de point de départ au mouvement latéral.

### VM 3 — `KALI01` : machine de l'attaquant

| Paramètre | Valeur |
|---|---|
| OS | Kali Linux — **image VMware pré-construite** (`.7z`) |
| Nom machine | `KALI01` |
| vCPU | 2 |
| RAM | 4096 Mo (BloodHound CE + Neo4j sont gourmands) |
| Disque | 80 Go (image par défaut) |
| Réseau | **2 cartes** : `VMnet2` (lab) + `VMnet8` (NAT, pour `apt`) |
| IP eth0 | `10.10.10.100/24` — DNS : `10.10.10.10` |
| IP eth1 | DHCP NAT (internet uniquement) |
| Identifiants | `kali` / `kali` |

Télécharger l'image **VMware** pré-construite sur kali.org → aucune installation, on importe et on démarre. Pas membre du domaine.

Outils à installer : `nmap`, `ldap-utils` (ldapsearch), `netexec`, `bloodhound-ce`, `impacket-scripts`, `kerbrute`, `certipy-ad`.

### VM 4 — `WS02` : second poste (clone lié)

| Paramètre | Valeur |
|---|---|
| OS | Clone **lié** (*linked clone*) de WS01, pris avant jonction au domaine |
| Nom machine | `WS02` |
| vCPU | 2 |
| RAM | 2048 Mo |
| Disque | ~5 Go réels (le clone lié partage le disque de base) |
| IP | `10.10.10.21/24` — DNS : `10.10.10.10` |

Nécessaire pour démontrer le **mouvement latéral** (WS01 → WS02 via Pass-the-Hash / WinRM / SMB) : avec un seul poste, il n'y a rien vers quoi pivoter, et le sujet demande explicitement « plusieurs postes Windows ».

Le clone lié coûte quelques Go au lieu de 60. **À créer depuis le snapshot `02-sysprep-ready`, avant la jonction au domaine**, sinon les deux postes partagent le même SID machine et la jonction échoue.

---

## 3. Budget RAM : ne jamais tout démarrer en même temps

15,7 Go ne permettent pas de faire tourner les 4 VMs ensemble. Le lab se mène par phases :

| Phase | VMs allumées | RAM VMs | Reste à l'hôte |
|---|---|---|---|
| Installation / configuration AD | DC01 | 3 Go | 12,7 Go |
| Jonction des postes, GPO | DC01 + WS01 | 6 Go | 9,7 Go |
| Reconnaissance (nmap, ldapsearch, NetExec) | DC01 + KALI01 | 7 Go | 8,7 Go |
| Collecte BloodHound | DC01 + WS01 + KALI01 | 10 Go | 5,7 Go |
| **Analyse BloodHound** | KALI01 seul | 4 Go | 11,7 Go |
| Kerberoasting / AS-REP | DC01 + KALI01 | 7 Go | 8,7 Go |
| Mouvement latéral | DC01 + WS01 + WS02 + KALI01 | 12 Go | 3,7 Go — tendu, fermer navigateur et Teams |

L'analyse BloodHound se fait **hors ligne** : une fois les fichiers JSON collectés, le DC et les postes peuvent être éteints. C'est la phase la plus lourde en RAM et elle n'a besoin que de Kali.

---

## 4. Plan réseau

Segment unique, isolé de la box et du réseau de l'école.

```
                    Hôte Windows 11 (VMware Workstation 17.6.1)
                                    |
                    VMnet2 — Host-only — 10.10.10.0/24 — DHCP DÉSACTIVÉ
                                    |
   +----------------+----------------+----------------+
   |                |                |                |
 DC01            WS01             WS02            KALI01
.10              .20               .21              .100
Server 2022    Windows 10       Windows 10       Kali Linux
AD DS + DNS    membre PFA       membre PFA       attaquant
                                                     |
                                                 VMnet8 (NAT) → internet
```

Configuration dans *Virtual Network Editor* (à lancer en administrateur) :

| Réglage | Valeur |
|---|---|
| VMnet2 | Host-only |
| Subnet IP | `10.10.10.0` / `255.255.255.0` |
| « Connect a host virtual adapter » | **coché** (l'hôte reçoit `10.10.10.1`, pratique pour RDP et transfert de fichiers) |
| « Use local DHCP service » | **décoché** — les IP sont statiques, un DHCP parasiterait les tests DNS |

### Règles non négociables

**DNS.** Chaque machine du domaine, Kali compris, doit avoir `10.10.10.10` comme **unique** serveur DNS. Pas de 8.8.8.8 en secondaire : dès que Windows bascule dessus, la résolution des SRV `_ldap._tcp.dc._msdcs.pfa.local` échoue et la jonction au domaine ou l'énumération Kerberos tombe en erreur. C'est la cause n°1 des labs AD qui ne marchent pas.

**Horloge.** Kerberos refuse tout ticket avec plus de 5 minutes d'écart. Sur Kali, avant chaque session de test :

```bash
sudo systemctl stop systemd-timesyncd
sudo ntpdate 10.10.10.10     # ou: sudo rdate -n 10.10.10.10
```

Sans cela, Kerberoasting et AS-REP Roasting renvoient `KRB_AP_ERR_SKEW` et on perd des heures à chercher ailleurs.

**Pare-feu.** Laisser le pare-feu Windows **actif** sur DC01 et WS01 : un lab réaliste doit l'être. Les ports AD nécessaires sont ouverts automatiquement par l'installation du rôle.

---

## 5. Ordre de déploiement

1. *Virtual Network Editor* → créer VMnet2 comme ci-dessus.
2. Créer `D:\VMs\`, y placer toutes les VMs.
3. Installer **DC01** (Server 2022, Desktop Experience). Snapshot `01-base-clean`.
4. IP statique, renommer en `DC01`, redémarrer.
5. Promouvoir en contrôleur de domaine `pfa.local`. Snapshot `03-ad-vierge`.
6. Installer **WS01** (Windows 10). Snapshot `02-sysprep-ready` **avant jonction**.
7. Depuis ce snapshot → clone lié **WS02**.
8. Joindre WS01 et WS02 au domaine.
9. Importer **KALI01**, configurer les deux cartes réseau, synchroniser l'horloge.
10. Vérifier de bout en bout (section 6).
11. Snapshot sur les 4 VMs : `10-lab-sain` ← **point de retour de référence**.

---

## 6. Vérification avant de passer à la suite

Depuis WS01 :
```cmd
nslookup pfa.local
nltest /dsgetdc:pfa.local
whoami /groups
```

Depuis KALI01 :
```bash
nmap -sV -p 53,88,135,139,389,445,464,636,3268,3389 10.10.10.10
ldapsearch -x -H ldap://10.10.10.10 -s base namingcontexts
nxc smb 10.10.10.0/24
nxc ldap 10.10.10.10 -u <user> -p <pass>
```

Le port **88 (Kerberos)** ouvert et un `namingcontexts` renvoyant `DC=pfa,DC=local` confirment que le domaine est opérationnel.

---

## 7. Stratégie de snapshots

La comparaison **avant/après correction** est un livrable du sujet. Les snapshots la rendent reproductible :

| Snapshot | Contenu | Usage |
|---|---|---|
| `10-lab-sain` | AD propre, postes joints | Retour de référence |
| `20-vulnerable` | Comptes de service SPN, ACL dangereuses, GPO faibles, utilisateur sans pré-auth Kerberos | État attaqué — **tous les tests partent d'ici** |
| `30-corrige` | gMSA, mots de passe longs, ACL nettoyées, pré-auth réactivée | Mesure de l'efficacité des corrections |

Reprendre `20-vulnerable` avant chaque nouvelle série de tests : les attaques laissent des traces (comptes verrouillés, tickets en cache, journaux) qui faussent les tests suivants.

**Attention à l'espace disque :** un snapshot pris VM allumée stocke aussi la RAM (3 à 4 Go par snapshot). Prendre les snapshots **VM éteinte** et ne pas dépasser 3 snapshots par VM. Budget total sur D: ≈ 100 Go.

---

## 8. Récapitulatif

| VM | OS | vCPU | RAM | Disque | IP |
|---|---|---|---|---|---|
| DC01 | Windows Server 2022 | 2 | 3 Go | 60 Go | 10.10.10.10 |
| WS01 | Windows 10 Enterprise | 2 | 3 Go | 60 Go | 10.10.10.20 |
| WS02 | Clone lié de WS01 | 2 | 2 Go | ~5 Go | 10.10.10.21 |
| KALI01 | Kali Linux (image VMware) | 2 | 4 Go | 80 Go | 10.10.10.100 |
| — | Hôte Windows 11 Home | — | — | — | 10.10.10.1 (VMnet2) |

Domaine : `pfa.local` / `PFA` — Segment : `10.10.10.0/24` sur VMnet2 (Host-only, sans DHCP)
