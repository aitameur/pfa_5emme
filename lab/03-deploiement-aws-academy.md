# Déploiement pas à pas dans AWS Academy Learner Lab

Ton compte n'est pas un compte AWS ordinaire. Le rôle `voclabs` visible en haut à droite de la console le confirme : c'est un **AWS Academy Learner Lab**, un bac à sable encadré par des règles qui changent plusieurs choses du plan initial.

---

## 1. Les cinq contraintes à connaître avant de cliquer

| Contrainte | Conséquence pour le projet |
|---|---|
| **Régions verrouillées** sur `us-east-1` et `us-west-2` | `region = "us-east-1"` dans le Terraform. Toute autre valeur échoue |
| **Session de ~4 heures** | À la fin, les instances sont **arrêtées** automatiquement. Les ressources, elles, persistent |
| **Identifiants temporaires** | Ils changent **à chaque démarrage du lab**. À réinjecter avant chaque `terraform apply` |
| **Pas de création de rôle IAM** | Un rôle `LabRole` pré-existe. L'arrêt automatique et AWS Budgets sont désactivés dans notre Terraform |
| **Pas d'abonnement Marketplace** | **L'AMI Kali est inutilisable.** La machine d'attaque passe sur Ubuntu 24.04 |

Types d'instance autorisés : de `nano` à `large`, dans la limite de **32 vCPU** au total. Nos quatre machines par défaut en consomment 8.

Vérifie les règles exactes de *ton* cours : AWS les ajuste par formation. Elles figurent dans la page *Learner Lab – Foundational Services* de ton espace Academy.

### Le point qui peut tout coûter

Dépasser le budget **désactive le compte et détruit tout le travail**. Le solde restant s'affiche en haut de la page du lab, à côté du bouton de démarrage. Regarde-le à chaque séance.

---

## 2. Terraform ou la console ?

**Reste sur Terraform.** La console te fait recommencer 40 clics à chaque erreur, et surtout le livrable 3 du sujet exige « les configurations nécessaires à la reproduction du laboratoire » : un dossier Terraform vaut bien mieux qu'une suite de captures de formulaires.

Tout ce dont le lab a besoin — VPC, sous-réseau, groupes de sécurité, paire de clés, instances EC2, DHCP option set — est autorisé par le rôle `voclabs`. Seuls le rôle IAM de l'arrêt automatique et AWS Budgets sont bloqués, et ils sont déjà désactivés par défaut dans nos variables.

**Ferme donc l'assistant « Launch an instance » que tu as ouvert.** Lancer une instance à la main maintenant te donnerait une machine dans le VPC par défaut en `172.31.x.x`, sans paire de clés, en `t3.large` — c'est-à-dire ni le bon réseau, ni le bon plan d'adressage, ni le bon dimensionnement.

---

## 3. Préparer ton poste — une seule fois

```powershell
winget install --id Hashicorp.Terraform -e
winget install --id Amazon.AWSCLI -e
```

Ferme et rouvre le terminal, puis vérifie : `terraform -version` et `aws --version`.

Génère une clé SSH si tu n'en as pas :

```bash
ssh-keygen -t ed25519 -C "pfa-lab" -f ~/.ssh/pfa_lab
cat ~/.ssh/pfa_lab.pub
```

Prépare le fichier de variables :

```bash
cd infra/aws
cp terraform.tfvars.example terraform.tfvars
```

Remplis-le :

```hcl
region         = "us-east-1"          # obligatoire en Learner Lab
attacker_os    = "ubuntu"             # Kali est inaccessible ici
my_ip_cidr     = "<ton IP>/32"        # curl -s https://checkip.amazonaws.com
ssh_public_key = "ssh-ed25519 AAAA... pfa-lab"

domain_admin_password = "<12+ caracteres, sans guillemets>"
dsrm_password         = "<12+ caracteres, different>"

enable_auto_stop = false              # role IAM interdit en Learner Lab
enable_budget    = false              # pas de droits de facturation
```

Laisse les types d'instance par défaut : `t3.medium` pour DC01, WS01 et l'attaquant, `t3.small` pour WS02. Le `t3.large` que tu avais sélectionné dans l'assistant coûte environ deux fois plus cher pour aucun gain ici.

---

## 4. Au début de **chaque** séance

C'est la routine à répéter — les identifiants expirent à la fin de chaque session.

**a.** Dans ton espace AWS Academy, ouvre le lab et clique sur **Start Lab**. Attends que le point à côté de *AWS* passe au **vert**.

**b.** Clique sur **AWS Details**, puis sur **Show** à côté de *AWS CLI*. Tu obtiens un bloc de ce type :

```
[default]
aws_access_key_id=ASIA...
aws_secret_access_key=...
aws_session_token=...
```

**c.** Colle ce bloc, en écrasant tout, dans `C:\Users\aitam\.aws\credentials`.

Les trois valeurs changent à chaque session, le `aws_session_token` compris. Si tu oublies cette étape, Terraform échouera avec `ExpiredToken` ou `InvalidClientTokenId`.

**d.** Vérifie :

```bash
aws sts get-caller-identity
```

Tu dois voir un ARN contenant `voclabs` et `AYOUB_AITAMEUR`.

---

## 5. Le premier déploiement

```bash
cd infra/aws
terraform init
terraform validate
terraform plan
```

Lis le plan : tu dois voir **4 instances**, 1 VPC, 1 sous-réseau, 1 passerelle Internet, 1 DHCP option set, 2 ou 3 groupes de sécurité, 1 paire de clés. **Aucune ressource IAM, aucun budget.** Si tu en vois, tes variables ne sont pas bonnes.

```bash
terraform apply
```

La commande rend la main en 3 à 5 minutes, mais **le domaine n'est pas prêt**. Ce qui se passe ensuite, sans intervention de ta part :

| Temps | Étape |
|---|---|
| 0 min | Les 4 instances démarrent |
| +5 min | DC01 pose le mot de passe, se renomme, redémarre |
| +8 min | Installation des rôles AD DS et DNS |
| +15 min | Promotion de la forêt `pfa.local`, redémarrage |
| +20 min | DC01 prêt — le fichier `C:\lab\DC-READY` apparaît |
| +20 à 35 min | WS01 et WS02 détectent le DC et le rejoignent |
| +10 min (en parallèle) | L'attaquant Ubuntu installe ses outils |

**N'interviens pas avant 35 minutes.** Les postes réessaient la jonction toutes les 30 secondes pendant une demi-heure.

Attention au calendrier : une session de 4 heures moins 35 minutes de déploiement laisse un peu plus de 3 heures de travail effectif. Pour la première séance, prévois large.

---

## 6. Vérifier

```bash
terraform output ssh_kali
ssh -i ~/.ssh/pfa_lab ubuntu@<ip-publique>
```

Depuis la machine d'attaque :

```bash
sudo chronyc makestep                      # toujours, avant tout test Kerberos

nmap -sV -p 53,88,135,139,389,445,464,636,3268,3389 10.10.10.10
ldapsearch -x -H ldap://10.10.10.10 -s base namingcontexts
# attendu : namingContexts: DC=pfa,DC=local

nxc smb 10.10.10.0/24
# attendu : DC01, WS01 et WS02 avec (domain:pfa.local)
```

Le port **88** ouvert et un `namingContexts` qui répond `DC=pfa,DC=local` signent un domaine opérationnel.

Si un poste manque à l'appel, lis `C:\lab\logs\stage2.log` dessus : il dit exactement où ça coince. Neuf fois sur dix, le DC n'était pas encore promu.

---

## 7. Fin de séance, et séances suivantes

**À la fin de chaque séance :**

```bash
terraform output stop_all     # puis colle la commande
```

Le lab arrête les instances tout seul à l'expiration de la session, mais ne compte pas dessus : chaque heure gagnée est du budget conservé. Les volumes EBS, eux, sont facturés même à l'arrêt — c'est la dépense de fond du projet.

**Au début de la séance suivante :** Start Lab → recopier les identifiants → `aws ec2 start-instances ...` (commande donnée par `terraform output start_all`). Inutile de refaire un `apply` : les ressources sont toujours là.

Laisse 5 à 10 minutes au domaine après redémarrage avant de lancer des tests Kerberos, et refais `sudo chronyc makestep` sur la machine d'attaque.

---

## 8. Les deux AMI à ne pas oublier

Avant de lancer la moindre attaque, tu dois avoir figé deux états. Sans eux, la comparaison avant/après du livrable est impossible à produire.

```bash
# Instances ARRETEES, pour une image coherente
aws ec2 create-image --region us-east-1 \
  --instance-id <id-dc01> \
  --name "pfa-dc01-10-lab-sain" \
  --description "AD realiste, mots de passe forts"
```

| Moment | Nom de l'AMI |
|---|---|
| Après `01-build-ad.ps1` | `pfa-<machine>-10-lab-sain` |
| Après `Invoke-MakeVulnerable.ps1` | `pfa-<machine>-20-vulnerable` |
| Après le durcissement | `pfa-<machine>-30-corrige` |

Attention au budget : chaque AMI occupe de l'espace de snapshot facturé au mois. Trois états sur quatre machines, c'est acceptable ; n'en accumule pas davantage.

---

## 9. Dépannage propre au Learner Lab

| Message | Cause | Remède |
|---|---|---|
| `ExpiredToken`, `InvalidClientTokenId` | Identifiants de session périmés | Recopier le bloc *AWS CLI* depuis *AWS Details* |
| `AuthFailure` sur EC2 **alors que `sts get-caller-identity` réussit** | **Horloge du poste décalée de plus de 5 min.** AWS signe chaque requête avec l'heure du client (SigV4) ; `sts get-caller-identity` ne requiert aucune permission et tolère un écart plus large, d'où le faux positif | Console admin : `.\scripts\Repair-HostClock.ps1` |
| `UnauthorizedOperation` sur une région | Région autre que `us-east-1` ou `us-west-2` | `region = "us-east-1"` |
| `OptInRequired` sur l'AMI | Tu as mis `attacker_os = "kali"` | Repasser à `"ubuntu"` |
| `AccessDenied` sur `iam:CreateRole` | `enable_auto_stop = true` | Repasser à `false` |
| `AccessDenied` sur `budgets:` | `enable_budget = true` | Repasser à `false` |
| Instance refusée au lancement | Type au-delà de `large`, ou plus de 32 vCPU | Garder les types par défaut |
| Tout a disparu | Budget dépassé, compte désactivé | Rien à faire — d'où l'importance de surveiller le solde |

---

## 10. Ce que ça change pour le rapport

Deux honnêtetés à écrire noir sur blanc dans le chapitre « environnement » — elles valorisent le travail plutôt qu'elles ne le diminuent, parce qu'elles montrent que tu as compris les contraintes de la plateforme :

- **Les postes clients sont des Windows Server 2022**, pas des Windows 10 : AWS ne publie aucune AMI de système client Windows. Sans incidence sur le Kerberoasting, l'AS-REP Roasting ou les abus d'ACL.
- **Les attaques par empoisonnement de résolution de noms sont hors de portée** : un VPC AWS ne transporte ni diffusion ni multidiffusion, donc Responder, l'ARP spoofing et mitm6 ne fonctionnent pas. Les chemins retenus dans ce projet n'en dépendent pas.
