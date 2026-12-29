# États du lab et points de restauration

Le sujet demande une comparaison **avant / après durcissement**. Elle n'a de valeur
que si chaque état est figé et restaurable à l'identique.

Sur VMware, ce sont des snapshots. Sur AWS, ce sont des **AMI** — avec une différence
de nature importante, décrite plus bas.

## Les trois états

| État | Contenu | Produit par |
|---|---|---|
| `10-lab-sain` | Domaine réaliste, aucune faiblesse introduite : 11 OU, 24 utilisateurs, 4 comptes de service, 11 groupes imbriqués, mots de passe forts | `scripts/01-build-ad.ps1` |
| `20-vulnerable` | Les six familles de faiblesses injectées : SPN à mot de passe faible, absence de pré-authentification, ACL dangereuses, délégation, GPP `cpassword`, politique affaiblie | `scripts/02-vulnerable/Invoke-MakeVulnerable.ps1` |
| `30-corrige` | Correctifs appliqués, même annuaire | `scripts/04-durcissement/` |

Les attaques se rejouent depuis `20-vulnerable` puis depuis `30-corrige` : le delta
entre les deux séries de résultats **est** la démonstration.

## Registre des AMI

| État | AMI | Instance source | Créée le |
|---|---|---|---|
| `10-lab-sain` | `ami-065c0790ef6a772e7` | DC01 `i-0c7a2702639a69981` | 2026-12-22 |
| `20-vulnerable` | `ami-0776ebb2558d996a3` | DC01 `i-0c7a2702639a69981` | 2026-12-22 |
| `30-corrige` | `ami-0167f6ef1320f44fb` | DC01 `i-0259a18e53fdb9257` | 2026-12-29 |

Créer un point de restauration :

```powershell
aws ec2 create-image --region us-east-1 --instance-id i-0259a18e53fdb9257 --name "pfa-lab-dc01-20-vulnerable" --description "DC01 apres Invoke-MakeVulnerable.ps1" --no-reboot
```

Lister :

```powershell
aws ec2 describe-images --region us-east-1 --owners self --query "Images[].[ImageId,Name,State,CreationDate]" --output table
```

## Restaurer : ce n'est pas un `revertToSnapshot`

C'est la différence qui surprend. Sur VMware, revenir en arrière remet la machine
dans son état. Sur AWS, une AMI est un **modèle** : on ne restaure pas une instance,
on en **lance une nouvelle** à partir du modèle. L'ancienne doit disparaître d'abord,
sinon l'adresse `10.10.10.10` est déjà prise.

```powershell
# 1. Supprimer l'instance en cours
aws ec2 terminate-instances --region us-east-1 --instance-ids i-0259a18e53fdb9257

# 2. Attendre sa disparition effective, sinon l'IP reste reservee
aws ec2 wait instance-terminated --region us-east-1 --instance-ids i-0259a18e53fdb9257

# 3. Relancer depuis l'AMI, avec la meme IP privee
aws ec2 run-instances --region us-east-1 --image-id ami-065c0790ef6a772e7 --instance-type t3.medium --subnet-id subnet-0793601c4768ddcc3 --private-ip-address 10.10.10.10 --security-group-ids sg-04aa24d23445456a3 --key-name pfa-lab-key --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=DC01}]"
```

L'identifiant d'instance change à chaque restauration. **Il faut le reporter** dans les
commandes de tunnel SSM et dans ce document.

### Conséquences sur Terraform

L'état Terraform ne connaît pas l'instance relancée à la main : un `terraform plan`
suivant proposera de la recréer. Deux options, à choisir avant de restaurer :

- **Restauration ponctuelle** (démonstration, erreur à rattraper) : relancer à la main
  comme ci-dessus et ne plus lancer `terraform apply` sur DC01 d'ici la fin de la session.
- **Restauration propre** : ajouter une variable `dc01_ami` dans `infra/aws/variables.tf`,
  la pointer sur l'AMI voulue, puis `terraform apply -replace=aws_instance.dc01`.

### Conséquence sur les postes membres

Restaurer DC01 seul remet l'annuaire en arrière, mais WS01 et WS02 gardent leur mot de
passe de compte machine actuel. Tant que le lab vit quelques jours, c'est sans effet :
Windows ne renouvelle ce mot de passe que tous les 30 jours. Au-delà, le canal sécurisé
casse et il faut rejoindre les postes au domaine à nouveau
(`scripts/00-infra/Join-LabDomain.ps1`).

## Coût

Une AMI facture les instantanés EBS sous-jacents, environ **0,05 USD par Go et par mois**.
DC01 porte 30 Go, soit ~1,50 USD par mois et par point de restauration. Trois états
restent largement sous le plafond de 50 USD.

Supprimer un point de restauration devenu inutile :

```powershell
aws ec2 deregister-image --region us-east-1 --image-id <ami-id>
```

> `deregister-image` ne supprime pas les instantanés EBS, qui continuent d'être facturés.
> Les retrouver puis les supprimer :
> `aws ec2 describe-snapshots --owner-ids self --query "Snapshots[].[SnapshotId,Description]" --output table`
