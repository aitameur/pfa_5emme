# Lab AD sur AWS — déploiement Terraform

Réplique du laboratoire décrit dans [`lab/01-architecture-lab.md`](../../lab/01-architecture-lab.md), sur EC2 au lieu de VMware. Même domaine, mêmes adresses IP, mêmes noms de machines : les scripts PowerShell et les commandes d'attaque sont interchangeables entre les deux environnements.

```
                    Internet
                        |
                   [ ton IP /32 ]  ──SSH──┐
                        |                 │
              Internet Gateway            │
                        |                 ▼
   VPC 10.10.10.0/24 ───┴──────────── KALI01 (10.10.10.100)  ← seule IP publique
                                           │
         ┌─────────────────┬───────────────┘
         ▼                 ▼               ▼
      DC01 .10          WS01 .20        WS02 .21
   Server 2022 GUI    Server 2022 GUI   Server 2022 Core
   AD DS + DNS        membre PFA        membre PFA (pivot)
         └── DHCP option set : DNS unique = 10.10.10.10 ──┘
```

Les trois machines Windows n'ont **aucune IP publique**. L'accès RDP passe par un tunnel SSH via Kali : c'est gratuit, et aucun port RDP n'est exposé sur Internet.

---

## 1. Ce qui change par rapport au lab VMware

| | VMware | AWS (ce module) |
|---|---|---|
| WS01 / WS02 | Windows 10 Enterprise | **Windows Server 2022** — AWS ne propose aucune AMI de système client Windows |
| WS02 | clone lié, Desktop Experience | **Server Core**, pour tenir dans le budget |
| Snapshots | `vmrun revertToSnapshot`, quelques secondes | **AMI**, plusieurs minutes (voir §7) |
| Responder, ARP spoofing, mitm6 | fonctionnent | **impossibles** — le VPC ne transporte ni broadcast ni multicast |
| Horloge Kerberos | à resynchroniser à la main | Amazon Time Sync, réglé par le user data |
| Coût | 0 € | ~0,20 $/h + ~13 $/mois de stockage |

Kerberoasting, AS-REP Roasting, abus d'ACL, BloodHound, DCSync, Pass-the-Hash et ADCS fonctionnent à l'identique. Seule la famille d'attaques par empoisonnement de résolution de noms est perdue.

---

## 2. Prérequis

**Ni Terraform ni l'AWS CLI ne sont installés sur ta machine.** Depuis PowerShell :

```powershell
winget install --id Hashicorp.Terraform -e
winget install --id Amazon.AWSCLI -e
```

Ferme et rouvre le terminal, puis vérifie : `terraform -version` et `aws --version`.

**Identifiants AWS :**

```powershell
aws configure
# Access key / Secret key fournis avec ton compte étudiant
# Default region : eu-west-3
```

**Abonnement à l'AMI Kali — à faire une seule fois, sinon `terraform apply` échoue avec `OptInRequired` :**

Va sur la [page Kali Linux de l'AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-fznsw3f7mq7to), clique sur *Continue to Subscribe* puis *Accept Terms*. C'est **gratuit** : tu ne paies que l'instance EC2.

Si la résolution automatique de l'AMI échoue malgré l'abonnement, récupère l'identifiant à la main et renseigne `kali_ami_id` dans `terraform.tfvars` :

```bash
aws ec2 describe-images --region eu-west-3 --owners 679593333241 \
  --filters "Name=name,Values=kali-last-snapshot-amd64-*" \
  --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text
```

**Une clé SSH :**

```bash
ssh-keygen -t ed25519 -C "pfa-lab" -f ~/.ssh/pfa_lab
cat ~/.ssh/pfa_lab.pub      # contenu à coller dans ssh_public_key
```

---

## 3. Budget : faire tenir le lab dans 50 $

### Coûts fixes, facturés même instances arrêtées

| Poste | Estimation |
|---|---|
| EBS gp3, 110 Go au total (30+30+30+20) | ~10 $/mois |
| 1 adresse IPv4 publique (Kali) | ~3,60 $/mois |
| **Total fixe** | **~13,60 $/mois** |

### Coûts variables, uniquement instances allumées

| Instance | Type | ~$/h |
|---|---|---|
| DC01 | t3.medium Windows | 0,067 |
| WS01 | t3.medium Windows | 0,067 |
| WS02 | t3.small Windows | 0,038 |
| KALI01 | t3.medium Linux | 0,046 |
| **Les 4 ensemble** | | **~0,22 $/h** |

> Ordres de grandeur en eu-west-3, à vérifier dans le [calculateur AWS](https://calculator.aws). Les prix varient selon la région et évoluent.

### Ce que 50 $ te permettent

| Scénario | Calcul | Reste pour le calcul | Heures de lab |
|---|---|---|---|
| Projet sur 1 mois | 50 − 14 | 36 $ | **~165 h** |
| Projet sur 2 mois | 50 − 27 | 23 $ | **~105 h** |
| Projet sur 3 mois | 50 − 41 | 9 $ | **~40 h** |

La leçon : **le stockage te coûte plus cher que le calcul si le projet traîne.** Quand tu ne touches plus au lab pendant plusieurs semaines, crée les AMI (§7) puis lance `terraform destroy` — une AMI coûte ~1 $/mois contre ~3 $/mois pour le volume vivant.

### Le risque réel

Quatre instances oubliées allumées coûtent **~5,30 $ par jour**. Un week-end d'oubli, c'est 11 $ ; dix jours et les 50 $ sont partis.

Ce module installe donc un **arrêt automatique quotidien à 21h00 Europe/Paris** (variable `auto_stop_cron`). C'est la ressource la plus utile du module. Une alerte budget par email à 50 %, 80 % et 100 % projeté complète le dispositif.

---

## 4. Déploiement

```bash
cd infra/aws
cp terraform.tfvars.example terraform.tfvars
# remplis terraform.tfvars — il est déjà ignoré par git

terraform init
terraform plan
terraform apply
```

`terraform apply` rend la main en 3 à 5 minutes, mais **le domaine n'est pas prêt pour autant**. La séquence réelle :

| Temps | Ce qui se passe |
|---|---|
| 0 min | Les 4 instances démarrent |
| +5 min | DC01 : mot de passe posé, renommage, redémarrage |
| +8 min | DC01 : installation d'AD DS et DNS |
| +15 min | DC01 : promotion de la forêt, redémarrage |
| +20 min | DC01 prêt — le fichier `C:\lab\DC-READY` apparaît |
| +20 à 35 min | WS01 et WS02 détectent le DC et le rejoignent |

WS01 et WS02 réessaient la jonction toutes les 30 secondes pendant 30 minutes, puis au redémarrage suivant si besoin. **Ne touche à rien avant 35 minutes.**

---

## 5. Vérifier que le lab est prêt

```bash
terraform output ssh_kali        # récupère la commande de connexion
ssh -i ~/.ssh/pfa_lab kali@<ip>
```

Depuis Kali :

```bash
# Le DC répond-il ?
nmap -sV -p 53,88,135,139,389,445,464,636,3268,3389 10.10.10.10

# Le domaine est-il monté ?
ldapsearch -x -H ldap://10.10.10.10 -s base namingcontexts
# attendu : namingContexts: DC=pfa,DC=local

# Les postes ont-ils rejoint le domaine ?
nxc smb 10.10.10.0/24
# attendu : DC01, WS01 et WS02 avec (domain:pfa.local)
```

Si un poste n'a pas rejoint, ouvre `C:\lab\logs\stage2.log` dessus — le journal dit exactement où ça bloque.

---

## 6. Accès quotidien

```bash
terraform output start_all       # puis colle la commande
terraform output rdp_tunnels     # tunnels RDP
terraform output stop_all        # À LANCER DÈS QUE TU AS FINI
```

Pour RDP sur WS01, dans un terminal :

```bash
ssh -i ~/.ssh/pfa_lab -N -L 23389:10.10.10.20:3389 kali@<ip-kali>
```

puis dans un autre : `mstsc /v:127.0.0.1:23389`, avec `PFA\Administrator` et le mot de passe de ton `terraform.tfvars`.

Pour BloodHound CE, une fois `sudo bash /root/lab-setup.sh` passé sur Kali :

```bash
ssh -i ~/.ssh/pfa_lab -N -L 8080:127.0.0.1:8080 kali@<ip-kali>
# puis http://127.0.0.1:8080 dans ton navigateur
```

---

## 7. Snapshots : l'équivalent AWS de `revertToSnapshot`

La chaîne `10-lab-sain` → `20-vulnerable` → `30-corrige` reste la même, mais le mécanisme change.

**Créer un état de référence :**

```bash
aws ec2 create-image --region eu-west-3 \
  --instance-id $(terraform output -json instance_ids | jq -r '.[0]') \
  --name "pfa-dc01-20-vulnerable" \
  --description "AD avec erreurs de configuration volontaires" \
  --no-reboot
```

> `--no-reboot` évite l'interruption mais produit une image non cohérente sur disque. Pour un état de référence qui compte, **arrête l'instance avant** et retire ce drapeau.

**Revenir à un état :** il n'existe pas de `revert` en un clic. Tu as deux voies.

1. *Relancer depuis l'AMI* — remplace `ami` par ton AMI dans `instances.tf`, puis `terraform apply -replace=aws_instance.dc01`. Propre, mais reconstruit l'instance.
2. *Échanger le volume* — arrêter l'instance, détacher `/dev/sda1`, créer un volume depuis le snapshot, rattacher, redémarrer. Plus rapide sur une grosse instance, plus manuel.

C'est le vrai inconvénient d'AWS pour ce projet : compte quelques minutes et plusieurs commandes là où VMware demande 10 secondes. Prévois tes séries de tests en conséquence — groupe les attaques qui partent du même état.

---

## 8. Détruire

```bash
terraform destroy
```

Supprime tout sauf les AMI et snapshots que tu as créés à la main. Pour les lister et les nettoyer :

```bash
aws ec2 describe-images --region eu-west-3 --owners self \
  --query 'Images[].[ImageId,Name]' --output table
```

**Lance `terraform destroy` dès que la soutenance est passée.** Un lab oublié continue de facturer le stockage.

---

## 9. Dépannage

| Symptôme | Cause et remède |
|---|---|
| `AuthFailure` sur un appel EC2, mais `aws sts get-caller-identity` passe | Horloge locale décalée de plus de 5 min : la signature SigV4 est rejetée. `sts get-caller-identity` n'exige aucune permission et masque le problème. Mesure l'écart contre l'en-tête `Date` de `https://sts.us-east-1.amazonaws.com/`, puis lance `scripts\Repair-HostClock.ps1` en administrateur |
| `OptInRequired` sur l'AMI Kali | Abonnement Marketplace non accepté — voir §2 |
| `AccessDenied` sur `aws_budgets_budget` | Compte sans droits de facturation. Passe `enable_budget = false` |
| WS01 reste en WORKGROUP | Lis `C:\lab\logs\stage2.log`. Dans 9 cas sur 10 : DC01 pas encore promu, attends |
| `KRB_AP_ERR_SKEW` sur Kali | `sudo chronyc makestep` puis `chronyc tracking` |
| `nslookup pfa.local` échoue sur un poste | Vérifie `Get-DnsClientServerAddress` : doit renvoyer **uniquement** 10.10.10.10 |
| RDP refuse le mot de passe | Le mot de passe est celui de `terraform.tfvars`, pas celui d'`ec2 get-password-data` |
| `terraform apply` bloque sur une instance | Normal, EC2 attend l'état *running*, pas la fin du user data |

Les journaux de déploiement sont dans `C:\lab\logs\` sur chaque machine Windows, et dans `/var/log/pfa-lab-userdata.log` sur Kali.

---

## 10. Périmètre

Toutes les attaques restent à l'intérieur de `10.10.10.0/24`. EC2 figure dans les *Permitted Services* de la [politique AWS de tests d'intrusion](https://aws.amazon.com/security/penetration-testing/) : aucune autorisation préalable n'est nécessaire pour tester ses propres instances.

Trois choses restent interdites sans formulaire préalable, et aucune n'est requise par le sujet :

- **framework C2** (Sliver, Havoc, Empire, Meterpreter) — « All security testing that includes Command and Control (C2) requires prior approval »
- **test de contournement d'antivirus** — relève du *Malware Testing*
- **DoS et inondation de requêtes** — garde le password spraying tempéré : liste courte, un mot de passe par cycle, pause entre les essais

Si le compte vient d'**AWS Academy**, sa charte s'applique en plus de celle d'AWS : à valider avec l'encadrant avant de déployer.
