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
| `_rejete-instances-sans-ip-privees.png` | **Rejetée** — colonne *Private IP addresses* absente, remplacée par `01` | — | — | 2026-12-22 11:13 UTC |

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

## Reste à produire pour ce chapitre

- [ ] `05-terraform-apply.txt` — sortie de `terraform apply` et de `terraform output`, **en texte**, IP publique retirée. C'est la preuve du livrable 3 : l'infrastructure vient du code.
- [ ] `06-dhcp-option-sets-liste.png` — la vue liste, qui montre le jeu d'options du lab **à côté** de celui par défaut d'AWS (`ec2.internal` / AmazonProvidedDNS). Le contraste établit que le comportement par défaut a été délibérément remplacé.
- [ ] `07-server-manager-dc01.png` — rôles AD DS et DNS sur DC01
- [ ] `08-dns-srv-msdcs.png` — `dnsmgmt.msc`, enregistrements `_ldap` et `_kerberos` sous `_msdcs.pfa.local`
- [ ] `09-ws01-membre-domaine.png` — `sysdm.cpl` sur WS01
- [ ] `10-computers-dans-lannuaire.png` — `dsa.msc`, conteneur *Computers* avec WS01 et WS02
