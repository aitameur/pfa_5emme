# Notes de preuves — Chapitre 1, architecture et déploiement

Une ligne par pièce. Sans cette traçabilité, une preuve n'est pas reproductible — et la reproductibilité est le livrable 3.

Environnement : AWS Academy Learner Lab, région `us-east-1`, VPC `pfa-lab-vpc` (`10.10.10.0/24`), déployé par `terraform apply` depuis `infra/aws/`.

## Pièces

| Fichier | Vue / commande exacte | État du lab | Machine | Date et heure |
|---|---|---|---|---|
| `architecture-aws.pdf` / `.png` | `python scripts/diagrams/architecture-aws.py evidence/01-architecture` | après `terraform apply` | générée (KALI01) | 2026-12-22 11:27 UTC |
| `01-instances-ec2.png` | Console EC2 → Instances, colonne *Private IP addresses* activée | 4 instances *running*, DC01 promu, WS01/WS02 joints | poste étudiant | 2026-12-22 11:21 UTC |
| `02-dhcp-option-set.png` | Console VPC → DHCP option sets → `dopt-0e4992d9eb707e902` (détail) | idem | poste étudiant | 2026-12-22 11:15 UTC |
| `03-vpc-resource-map.png` | Console VPC → Your VPCs → `vpc-05dd77cbee38217ad` → onglet *Resource map* | idem | poste étudiant | 2026-12-22 11:22 UTC |
| `04-security-group-kali-admin.png` | Console VPC → Security groups → `sg-0f60164025d97b422` → onglet *Inbound rules* | idem | poste étudiant | 2026-12-22 11:17 UTC |
| `11-gpo-pare-feu.png` | `gpmc.msc` → Forêt `pfa.local` → Domaines → `pfa.local` → GPO *PFA - Administration des postes* | socle sain, après `Set-MemberFirewall.ps1` | DC01, via tunnel SSM | 2026-12-22 12:23 |
| `12-ou-arborescence.png` | `dsa.msc` → arborescence `pfa.local`, nœud `PFA` déplié | `10-lab-sain`, après `01-build-ad.ps1` | DC01 | 2026-12-22 12:30 |
| `13-utilisateurs-commercial.png` | `dsa.msc` → `PFA` → `Utilisateurs` → `Commercial` (9 comptes) | `10-lab-sain` | DC01 | 2026-12-22 12:30 |
| `14-groupes-liste.png` | `dsa.msc` → `PFA` → `Groupes` (11 groupes de sécurité) | `10-lab-sain` | DC01 | 2026-12-22 12:31 |
| `16-comptes-service.png` | `dsa.msc` → `PFA` → `ComptesService` (4 comptes `svc_*`) | `10-lab-sain` | DC01 | 2026-12-22 12:31 |
| `_rejete-server-manager-dns-par-dessus.png` | **Écartée** — le DNS Manager masque les vignettes de rôles ; remplacée par `07` | — | — | 2026-12-22 12:49 |
| `_rejete-instances-sans-ip-privees.png` | **Rejetée** — colonne *Private IP addresses* absente, remplacée par `01` | — | — | 2026-12-22 11:13 UTC |

Heures relevées sur l'horloge du poste étudiant ; l'horloge de DC01 affiche les mêmes
valeurs, ce qui confirme au passage l'absence de dérive — Kerberos refuse un écart
supérieur à 5 minutes.

## Caviardage — principe retenu

On ne masque que ce dont la divulgation nuit, et rien d'autre. Un rapport illisible à force de rectangles noirs ne prouve plus rien : le correcteur ne peut plus recouper les figures entre elles.

**Reste visible, délibérément :**

| Élément | Pourquoi on ne le masque pas |
|---|---|
| Les adresses IP privées `10.10.10.0/24` | C'est l'objet même de la figure : elles prouvent que le déploiement correspond au schéma d'architecture |
| Le nom de l'étudiant et son identifiant AWS Academy | Le rapport porte son nom en couverture |
| Les identifiants de ressources (`vpc-`, `sg-`, `dopt-`, `i-`, `sgr-`, `rtb-`) | Exploitables uniquement depuis le compte lui-même, et ils permettent de recouper les figures |
| L'adresse IP publique de KALI01 | Éphémère : elle change à chaque redémarrage et disparaît au `terraform destroy` |
| Les mots de passe et condensats de `pfa.local` | Domaine fictif, isolé dans un VPC sans accès entrant, détruit après la soutenance. À préciser une fois en introduction du chapitre de preuves |

**Masqué :**

| Élément | Fichiers | Motif |
|---|---|---|
| Adresse IP publique **personnelle** de l'étudiant (colonne *Source*) | `04` | Ce n'est pas une donnée du laboratoire : elle désigne sa connexion Internet, donc son opérateur et sa région. Le rapport doit montrer que la source est un `/32`, pas lequel |
| Identifiant de compte AWS (bandeau, champs *Owner*, ARN) | `01` à `04` | AWS ne le classe pas comme secret, mais il permet l'énumération de rôles entre comptes et sert aux tentatives d'ingénierie sociale auprès du support. Réflexe de rapport professionnel ; le risque réel reste faible sur un compte Learner Lab détruit à la fin |

Caviardage appliqué par `scripts/evidence/mask-captures-01-architecture.py`.
Pour tout afficher sans aucun masquage : `python scripts/evidence/mask-captures-01-architecture.py --sans-masquage`

> **À faire.** Les captures d'origine (`Screenshot 2026-12-22 *.png`) sont **toujours présentes**
> dans ce dossier. Supprime-les après avoir vérifié les versions renommées — ce dossier est
> synchronisé par OneDrive.

## Inventaire au 2026-12-22 13:00

**Acquis — 15 pièces, plus 2 traces texte**

| # | Fichier | Sujet |
|---|---|---|
| — | `architecture-aws.png` / `.pdf` | Schéma d'architecture, icônes officielles AWS |
| 01 | `01-instances-ec2.png` | Les 4 instances, avec leurs IP privées |
| 02 | `02-dhcp-option-set.png` | Jeu d'options DHCP : un seul résolveur, `10.10.10.10` |
| 03 | `03-vpc-resource-map.png` | Carte des ressources du VPC |
| 04 | `04-security-group-kali-admin.png` | Règles entrantes du groupe de sécurité |
| 06 | `06-dc01-bureau-ec2.png` | Bandeau EC2 : nom d'hôte, instance, **champ *Public IPv4* vide** |
| 07 | `07-server-manager-dc01.png` | `Roles: 3` — AD DS, DNS et File and Storage Services, tous verts |
| 08 | `08-dns-srv-msdcs.png` | SRV `_kerberos` (88) et `_ldap` (389) sous `_msdcs.pfa.local/dc/_tcp` |
| 10 | `10-postes-dans-lannuaire.png` | WS01 et WS02 dans l'OU `Postes` |
| 11 | `11-gpo-pare-feu.png` | GPO d'ouverture SMB/WMI sur les postes |
| 12 | `12-ou-arborescence.png` | Arborescence des unités d'organisation |
| 13 | `13-utilisateurs-commercial.png` | Utilisateurs de l'OU Commercial |
| 14 | `14-groupes-liste.png` | Les 11 groupes de sécurité |
| 15 | `15-imbrication-groupes.png` | `GG_FileShare_RW` ← `GG_Commercial`, `GG_Finance`, `GG_RH` |
| 16 | `16-comptes-service.png` | Les 4 comptes de service |

**Manquant — 2 pièces**

| # | Fichier | Où le prendre | Pourquoi c'est nécessaire |
|---|---|---|---|
| 05 | `05-terraform-apply.txt` | poste étudiant, **texte** | Preuve du livrable 3 : l'infrastructure vient du code, pas de clics |
| 09 | `09-ws01-membre-domaine.png` | WS01, `sysdm.cpl` (second tunnel, port 13390) | Jonction au domaine vue depuis le poste |

**Traces texte rapatriées depuis `C:\lab\` sur DC01**

- [x] `log-firewall.txt` — sortie de `Set-MemberFirewall.ps1`
- [x] `log-build-ad.txt` — sortie de `01-build-ad.ps1`
- [ ] `etat-sain-utilisateurs.txt` — les 28 comptes avant toute vulnérabilité

## Deux reprises souhaitables

`13` et `16` affichent le nom d'affichage (`Chloe Noel`, `Service SQL`) mais pas le
`sAMAccountName` (`c.noel`, `svc_sql`), qui est la forme que produiront les outils
offensifs. Sans ce lien, la capture ne se raccorde pas aux sorties de Kerberoasting.

Correctif dans ADUC : **Affichage → Ajouter/Supprimer des colonnes → Nom d'ouverture de
session (antérieur à Windows 2000)**, puis reprendre les deux captures.

## Écart repéré dans l'annuaire

L'OU `Commercial` contient 9 comptes, mais `GG_Commercial` n'en compte que 8 :
`g.renard` est absent du groupe de son service. Conséquence : il n'a accès ni aux
partages (`GG_FileShare_RW`) ni au VPN (`GG_VPN_Users`), contrairement à ses collègues.

Oubli d'écriture dans `scripts/01-build-ad.ps1` ligne 158, conservé **en l'état** car il
reproduit une dérive courante en production et fournit une constatation d'audit
exploitable. Décision à confirmer avant de figer l'AMI `10-lab-sain`.
