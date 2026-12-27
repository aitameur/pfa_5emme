# Mode opératoire — enregistrement des attaques, durcissement, comparaison

Ce document couvre les trois livrables qui restent : les **vidéos des attaques**,
l'**état `30-corrige`** et la **comparaison avant/après**. Il s'exécute en deux
séances AWS Academy de moins de quatre heures chacune.

Les commandes sont données **une par bloc**, et chaque bloc indique sur quelle
machine il tourne. Les scripts existent déjà : ce document dit dans quel ordre
les lancer et quoi filmer.

---

## Pourquoi deux séances, et pas une

La campagne d'attaque **écrit dans l'annuaire** — les phases 5 et 7 ajoutent une
appartenance, réinitialisent un mot de passe, posent deux entrées de contrôle
d'accès et créent un compte machine. Mesurer le durcissement sur un annuaire
déjà modifié par une campagne enlèverait toute valeur à la comparaison.

Chaque séance repart donc d'un annuaire propre restauré depuis
`ami-0776ebb2558d996a3`.

| Séance | Objet | Produit |
|---|---|---|
| **A** | Campagne filmée sur `20-vulnerable` | vidéo « avant », preuves brutes |
| **B** | Durcissement, puis rejeu de la même campagne | AMI `30-corrige`, vidéo « après », tableau comparatif |

---

## Séance A — filmer les attaques

### A.0 Reprendre la main sur AWS

La session expire au bout de quatre heures et les identifiants deviennent
invalides. Le symptôme est `RequestExpired` ou `UnauthorizedOperation`.

> `aws sts get-caller-identity` **réussit même sur des identifiants morts**,
> parce que cet appel ne demande aucune permission. Toujours tester avec
> `describe-instances`.

1. Ouvrir AWS Academy, cliquer **Start Lab**, attendre le point vert.
2. Cliquer **AWS Details** → **AWS CLI** → copier le bloc.
3. Le coller dans `C:\Users\aitam\.aws\credentials`, en remplaçant le contenu.

**Sur le poste de travail**, vérifier que les identifiants vivent :

```powershell
aws ec2 describe-instances --region us-east-1 --instance-ids i-0055b161b4dcc7115 --query "Reservations[].Instances[].State.Name" --output text
```

`Start Lab` redémarre les instances tout seul : ni `terraform apply`, ni
`start-instances`.

### A.1 Restaurer un contrôleur de domaine propre

L'annuaire en place porte encore les traces de la campagne du 2026-12-22.
Sur AWS, restaurer n'est **pas** un retour de snapshot : on détruit l'instance
et on en lance une nouvelle depuis l'AMI, à la même adresse privée.

**Sur le poste de travail** :

```powershell
aws ec2 terminate-instances --region us-east-1 --instance-ids i-0259a18e53fdb9257
```

Attendre que l'état passe à `terminated` — l'adresse `10.10.10.10` doit être
libérée avant d'être reprise :

```powershell
aws ec2 wait instance-terminated --region us-east-1 --instance-ids i-0259a18e53fdb9257
```

```powershell
aws ec2 run-instances --region us-east-1 --image-id ami-0776ebb2558d996a3 --instance-type t3.medium --subnet-id subnet-0793601c4768ddcc3 --private-ip-address 10.10.10.10 --security-group-ids sg-04aa24d23445456a3 --key-name pfa-lab-key --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=DC01}]"
```

**Noter le nouvel identifiant d'instance** rendu par la commande : il change à
chaque restauration, et il faut le reporter dans `CLAUDE.md` et dans
`lab/06-etats-du-lab.md`.

Laisser trois à quatre minutes aux services Active Directory pour démarrer.

### A.2 Ouvrir l'accès à KALI01

Aucune machine du laboratoire n'a d'adresse publique. L'accès passe par une
session managée, qui ouvre un canal **sortant** depuis KALI01.

**Sur le poste de travail** :

```powershell
aws ssm start-session --region us-east-1 --target i-0055b161b4dcc7115
```

Puis, dans la session ouverte :

```bash
sudo -iu ubuntu
```

> Si la commande échoue sur *SessionManagerPlugin is not found*, le greffon est
> installé mais absent du `PATH` :
> `C:\Program Files\Amazon\SessionManagerPlugin\bin\`.

### A.3 Préparer KALI01

**Sur KALI01**, systématiquement, en début de séance :

```bash
sudo chronyc -a makestep
```

Kerberos refuse un écart supérieur à cinq minutes. Sans ce recalage, le
Kerberoasting renvoie `KRB_AP_ERR_SKEW` et on cherche la panne ailleurs.

Vérifier que le domaine répond :

```bash
nxc ldap 10.10.10.10 -u j.martin -p 'Str0ng-Lab-P@ssw0rd-2026!'
```

### A.4 Copier les scripts sur KALI01

Les scripts vivent dans le dépôt, sur le poste. Le plus simple est de les
recopier par le tunnel. **Sur le poste de travail**, dans un second terminal :

```powershell
aws ssm start-session --region us-east-1 --target i-0055b161b4dcc7115 --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"22\"],\"localPortNumber\":[\"2222\"]}'
```

Laisser ce terminal ouvert, puis dans un troisième :

```powershell
scp -P 2222 -i C:\Users\aitam\.ssh\pfa_lab_rsa -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -r "C:\Users\aitam\OneDrive\Documents\school\pfa_5emme\scripts\03-attaques" ubuntu@127.0.0.1:~/
```

**Sur KALI01** :

```bash
chmod +x ~/03-attaques/*.sh
```

Vérifier que le dictionnaire est là — il n'est pas livré avec Ubuntu :

```bash
ls -lh ~/rockyou.txt /usr/share/wordlists/rockyou.txt 2>/dev/null
```

S'il manque, l'indiquer au lancement par `DICO_ROCKYOU=/chemin/rockyou.txt`.

### A.5 Répétition à blanc, sans filmer

**Ne jamais filmer une première exécution.** Faire tourner la campagne une fois
pour voir ce qui casse, puis restaurer, puis filmer.

**Sur KALI01** :

```bash
cd ~/03-attaques && ./campagne-complete.sh
```

Lire le récapitulatif. Les huit phases doivent être `REUSSIE`. Si l'une est
`ECHEC(n)`, c'est un problème technique à régler avant de filmer — le fichier
de preuve correspondant dans `~/evidence/` donne la commande exacte et sa
sortie brute.

Cette répétition **repollue l'annuaire** : reprendre l'étape A.1 avant de
filmer.

### A.6 Filmer

**Cette étape est désormais automatisée.** La capture d'écran manuelle décrite
ci-dessous est conservée comme solution de repli seulement.

Sur KALI01, depuis `scripts/05-video/` :

```bash
./00-preparer.sh
```

```bash
./01-enregistrer.sh
```

`asciinema` enregistre le flux du terminal, pas des pixels. Cela supprime d'un
coup les trois défauts de la capture d'écran : la sélection rapide qui fige la
sortie, la police illisible après recompression, et la résolution qui varie
avec la fenêtre. La géométrie est fixée à `120x32` pour toutes les prises, donc
les plans se raccordent au montage.

Le fichier `.cast` est en outre une preuve brute horodatée, citable dans le
rapport au même titre qu'un fichier de trace — il remplace le `script -q` qui
était fait à part.

Détail de la chaîne : [../scripts/05-video/README.md](../scripts/05-video/README.md).

#### Repli manuel

Si `agg` ne s'installe pas, la trace texte reste récupérable sur KALI01 :

```bash
script -q ~/campagne-20-vulnerable.typescript
```

Et la vidéo se filme depuis le poste avec **Win + Alt + R** (Xbox Game Bar,
déjà installé), sortie dans `C:\Users\aitam\Videos\Captures\`. Dans ce cas
seulement, agrandir la police du terminal **avant** de lancer la prise.

Puis, **sur KALI01** :

```bash
MODE_DEMO=1 ./campagne-complete.sh
```

Le mode démonstration affiche la commande, laisse défiler la sortie brute et
**interprète le résultat à l'écran** (`-> Un compte INEXISTANT vient de
répliquer les secrets du domaine`). Il marque une pause entre les étapes :
c'est voulu, cela laisse le temps de commenter.

Pour un enregistrement d'un seul tenant, sans toucher au clavier :

```bash
MODE_DEMO=1 PAUSE_DEMO=0 ./campagne-complete.sh
```

Arrêter la trace texte :

```bash
exit
```

### A.7 Rapatrier les preuves

**Sur KALI01** :

```bash
tar czf ~/preuves-20-vulnerable.tgz -C ~/evidence .
```

**Sur le poste de travail**, par le tunnel du A.4 :

```powershell
scp -P 2222 -i C:\Users\aitam\.ssh\pfa_lab_rsa -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL ubuntu@127.0.0.1:~/preuves-20-vulnerable.tgz .
```

Puis extraire dans `evidence/`, chaque phase ayant déjà écrit dans le bon
sous-dossier.

---

## Séance B — durcir, puis rejouer

### B.1 Repartir d'un annuaire propre

Reprendre **A.0** puis **A.1**. La campagne de la séance A a modifié
l'annuaire : sans cette restauration, la comparaison ne vaut rien.

### B.2 Mesurer l'état *avant*

Ouvrir une session Bureau à distance sur DC01. **Sur le poste de travail**,
premier terminal, à laisser ouvert :

```powershell
aws ssm start-session --region us-east-1 --target i-0055b161b4dcc7115 --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters '{\"host\":[\"10.10.10.10\"],\"portNumber\":[\"3389\"],\"localPortNumber\":[\"13389\"]}'
```

Second terminal :

```powershell
mstsc scripts\00-infra\DC01-via-ssm.rdp
```

**Sur DC01**, copier les scripts depuis le lecteur redirigé, puis les
débloquer — Windows marque comme non sûrs les fichiers venus du réseau :

```powershell
Copy-Item -Recurse -Force "\\tsclient\C\Users\aitam\OneDrive\Documents\school\pfa_5emme\scripts" "C:\lab\scripts"
```

```powershell
Get-ChildItem C:\lab\scripts -Recurse -Filter *.ps1 | Unblock-File
```

Désactiver la sélection rapide **avant** toute séance filmée : un clic dans la
console la fige jusqu'à l'appui sur Échap, et cela ruine une prise.

```powershell
Set-ItemProperty HKCU:\Console QuickEdit 0
```

Cette valeur ne s'applique qu'aux **nouvelles** consoles : en ouvrir une autre.

Puis la mesure de référence :

```powershell
cd C:\lab\scripts\04-durcissement
```

```powershell
.\Test-Durcissement.ps1 -CsvPath C:\lab\logs\avant.csv
```

Sur `20-vulnerable`, la plupart des vingt contrôles doivent être en `ECHEC`.
C'est le point de départ de la comparaison.

### B.3 Durcir

```powershell
.\Invoke-Harden.ps1
```

Sept correctifs, du plus grave au moins grave. Le script change les mots de
passe des comptes de service : les nouveaux sont écrits dans `C:\lab\logs\`.

**Sur WS01 puis sur WS02**, appliquer les stratégies :

```cmd
gpupdate /force
```

### B.4 Mesurer l'état *après*

```powershell
.\Test-Durcissement.ps1 -CsvPath C:\lab\logs\apres.csv
```

Les vingt contrôles doivent être `CONFORME`. Si l'un reste en `ECHEC`, le
corriger **avant** de créer l'AMI : une image prise sur un durcissement
incomplet fausserait toute la suite.

Récupérer les deux fichiers par le lecteur redirigé, dans
`evidence/09-comparaison/`.

### B.5 Figer l'état `30-corrige`

**Sur le poste de travail**, arrêter les instances puis créer l'image :

```powershell
aws ec2 stop-instances --region us-east-1 --instance-ids <id-dc01> i-02fe8b5516f00ec10 i-02b25b67049e46a3d
```

```powershell
aws ec2 create-image --region us-east-1 --instance-id <id-dc01> --name "pfa-dc01-30-corrige" --description "DC01 apres les 7 correctifs" --no-reboot
```

Reporter l'identifiant de l'AMI dans `lab/06-etats-du-lab.md` et dans
`CLAUDE.md`.

### B.6 Rejouer la campagne — la vidéo « après »

Redémarrer les instances, refaire **A.2** et **A.3**, relancer
l'enregistrement, puis **sur KALI01** :

```bash
ETAT_LAB=30-corrige MODE_DEMO=1 ./campagne-complete.sh
```

C'est **la séquence la plus importante du projet**. Les preuves partent dans un
dossier distinct et le butin repart de zéro, donc rien n'est mélangé avec la
séance A.

Le récapitulatif doit afficher une **cascade de `ROMPUE`** : la phase 2
n'obtient aucun condensat, et toutes celles qui en dépendent s'arrêtent en
nommant le maillon manquant.

> **Ce qu'il faut dire, et ne pas se tromper.** Une phase `ROMPUE` n'a pas
> échoué : elle n'a **même pas pu démarrer**, faute de prérequis. Le correctif
> n'a pas rendu l'attaque difficile, il l'a rendue **sans objet**. C'est cette
> formulation qui va au tableau comparatif, pas « la commande a échoué ».

Rapatrier comme en A.7, sous `preuves-30-corrige.tgz`.

---

## Monter les deux minutes

Le sujet demande **une** vidéo de deux minutes. Les enregistrements des séances
A et B durent bien plus : il faut couper. Deux minutes, c'est environ six plans.

| # | Durée | Plan | Ce qu'on entend |
|---|---|---|---|
| 1 | 15 s | Le schéma d'architecture, puis `nmap` sur le contrôleur | « Un domaine Active Directory de quatre machines. L'attaquant n'a qu'un accès réseau : aucun compte, aucun identifiant. » |
| 2 | 20 s | `GetNPUsers.py` qui rend trois condensats, puis hashcat | « Trois comptes répondent **sans authentification**. Deux mots de passe tombent en une seconde et demie. » |
| 3 | 20 s | L'attaque hybride du Kerberoasting | « Un dictionnaire de quatorze millions d'entrées avait échoué. Cinq mots construits sur le nom du domaine, neuf fois moins de candidats, et le mot de passe tombe. » |
| 4 | 25 s | Les deux `secretsdump.py`, côte à côte, même condensat `krbtgt` | « Deux chemins sans aucun rapport technique, le même secret. Corriger un seul des deux ne protégerait pas le domaine. » |
| 5 | 20 s | Le ticket forgé : compte introuvable, puis réplication | « Ce compte n'existe pas dans l'annuaire. Et il vient de répliquer le mot de passe de l'administrateur. » |
| 6 | 20 s | Le récapitulatif `30-corrige`, la cascade de `ROMPUE` | « Après durcissement, l'attaque ne démarre pas. Pas parce qu'elle est devenue difficile : parce qu'elle n'a plus d'objet. » |

Le plan 4 est le cœur de la démonstration et le plan 6 la chute. Si le temps
manque, couper dans les plans 1 et 3, jamais dans ceux-là.

**Ce tableau est désormais exécutable.** Il est encodé dans la table `PLANS` de
[../scripts/05-video/02-monter.sh](../scripts/05-video/02-monter.sh), qui fait
foi : le script mesure la durée réelle de chaque segment et la recale
exactement sur son budget. La somme des budgets fait 120, donc le livrable ne
peut pas dépasser deux minutes — et le script affiche la durée finale pour
qu'on le vérifie.

```bash
./02-monter.sh
```

Plus besoin de découper à la main. L'application **Photos** de Windows 11 ne
sert plus qu'à poser la voix off par-dessus le MP4 produit.

---

## Ce qui doit exister à la fin

| Dossier | Contenu attendu |
|---|---|
| `evidence/02` à `evidence/07` | preuves brutes de la campagne sur `20-vulnerable` |
| `evidence/08-durcissement` | journaux de `Invoke-Harden.ps1`, captures de la console |
| `evidence/09-comparaison` | `avant.csv`, `apres.csv`, récapitulatif des deux campagnes |
| `evidence/10-detection` | journal de sécurité après le correctif 4.7 : 4662, 4769, 5136 |
| `rapport/` | tableau comparatif du chapitre 7 rempli |
| `video/` | les rushes et le montage final de deux minutes |

---

## Pièges qui coûtent une prise

- **La sélection rapide de la console Windows.** Un clic fige la sortie. B.2.
- **L'horloge.** Plus de cinq minutes d'écart et Kerberos refuse tout.
  `sudo chronyc -a makestep` au début de **chaque** séance.
- **La police du terminal.** Une capture illisible ne prouve rien. L'agrandir
  avant d'enregistrer, pas après.
- **Filmer la première exécution.** Toujours répéter à blanc d'abord.
- **La session de quatre heures.** Lancer un enregistrement à la troisième
  heure, c'est risquer de le perdre au milieu.
- **L'adresse publique de KALI01 change** à chaque redémarrage. Les
  identifiants d'instance et les adresses privées, non.
