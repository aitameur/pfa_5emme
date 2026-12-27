# Feuille de route — Sujet 2 : Advanced AD Penetration Testing

Suivi des tâches. Coche au fur et à mesure. La colonne **Qui** distingue ce que tu fais sur la console AWS ou dans les VMs de ce qui s'écrit ici.

Correspondance avec la chaîne de snapshots de `CLAUDE.md` :
`10-lab-sain` = après la phase 1 · `20-vulnerable` = après la phase 2 · `30-corrige` = après la phase 4.

---

## Où on en est — 2026-12-22

**État atteint : `20-vulnerable`.** Le domaine `pfa.local` est déployé sur AWS, peuplé,
et les six scénarios de vulnérabilité sont appliqués.

| | |
|---|---|
| Phase 0 — infrastructure | ✅ sauf AMI des 4 instances (seul DC01 en a une) |
| Phase 1 — annuaire sain | ✅ complet, figé dans `ami-065c0790ef6a772e7` |
| Phase 2 — vulnérabilités | ✅ les 6 scénarios appliqués le 2026-12-22 à 13:14 UTC, figés dans `ami-0776ebb2558d996a3` |
| Phase 3 — attaques | 🟡 **8 sur 9** — domaine entièrement compromis le 2026-12-22, mouvement latéral RBCD vers WS02 inclus. Reste **3.3 BloodHound** (collecte faite, analyse à faire) |
| Phase 4 — durcissement | 🟡 **scripts écrits, jamais exécutés** — 7 correctifs + vérificateur dans `scripts/04-durcissement/`, à lancer sur un annuaire restauré |
| Phase 5 — comparaison | ⬜ dépend de la phase 4 |
| Phase 6 — livrables | 🟡 rapport LaTeX à **64 pages**, 44 captures insérées. Reste la vidéo de 2 min et le diaporama |

**Mode opératoire des deux séances qui restent** (enregistrement des attaques,
durcissement, comparaison, plan de montage de la vidéo) :
[08-mode-operatoire-video-et-durcissement.md](08-mode-operatoire-video-et-durcissement.md).
Au 2026-12-24 la session AWS Academy a expiré : tout commence par `Start Lab` et
la recopie des identifiants.

**Chapitre 1 des preuves : 16 pièces sur 17.** Il manque `05-terraform-apply.txt`.
Inventaire détaillé : [../evidence/01-architecture/notes.md](../evidence/01-architecture/notes.md).

**Rapport : 64 pages, compile sans erreur.** Sources dans `rapport/`, build par
`rapport/build.ps1` (trois passes `pdflatex`, jamais `latexmk` — Perl n'est pas
installé). Les 44 captures de `evidence/` sont insérées via la macro `\preuve`
de `main.tex`. Les deux chapitres encore creux sont **Durcissement** (tableau
comparatif vide, marqué *à mesurer*) et les deux figures TODO : diagramme de
Gantt (ch. 2) et chaîne de déploiement (ch. 5).

**À faire en début de prochaine séance**

Les quatre instances sont **arrêtées, pas détruites** : disques et adresses privées
conservés. Ce n'est donc pas un redéploiement, et `terraform apply` est inutile.

```powershell
# 1. Start Lab sur AWS Academy, puis recopier les identifiants (ils changent)
aws ec2 start-instances --region us-east-1 --instance-ids i-0259a18e53fdb9257 i-02fe8b5516f00ec10 i-02b25b67049e46a3d i-0055b161b4dcc7115

# 2. Relire la nouvelle IP publique de KALI01 (auto-attribuée, elle change)
aws ec2 describe-instances --region us-east-1 --instance-ids i-0055b161b4dcc7115 --query "Reservations[].Instances[].PublicIpAddress" --output text
```

3. Laisser 3 à 4 minutes aux machines Windows pour démarrer les services AD
4. Recaler l'horloge depuis Kali : `sudo chronyc -a makestep` (`ntpdate` n'existe plus)
5. Les GPO sont déjà appliquées sur WS01 et WS02 (`gpupdate /force` du 2026-12-22
   13:28 UTC) — WDigest et les administrateurs locaux sont actifs, inutile de recommencer
6. Copier les scripts d'attaque sur Kali et lancer la reconnaissance :
   voir [../scripts/03-attaques/README.md](../scripts/03-attaques/README.md)

**À faire en FIN de séance, dans cet ordre**

La session Learner Lab dure quatre heures puis s'interrompt sans préavis : la
politique `voc-cancel-cred` refuse alors tout appel API et les instances sont
arrêtées. Ce qui n'a pas été rapatrié reste sur un disque auquel on n'a plus
accès jusqu'au prochain *Start Lab*.

1. **Rapatrier les preuves** depuis Kali vers `evidence/` — avant tout le reste
2. Figer l'état en AMI si quelque chose d'irréversible a été produit
3. `aws ec2 stop-instances` sur les quatre instances
4. `git add` + commit de ce qui a changé dans le dépôt

**Restes en suspens, à trancher**

- `g.renard` est dans l'OU Commercial mais absent de `GG_Commercial` — oubli conservé
  en l'état, à documenter comme dérive d'audit ou à corriger
- Écart 1 du cahier des charges : relations de confiance. Un domaine unique n'y répond
  pas. Voir [04-conformite-cahier-des-charges.md](04-conformite-cahier-des-charges.md)
- Cinq captures originales en double dans `evidence/01-architecture/`, à supprimer

---

## Phase 0 -- compte AWS Academy Learner Lab

> Le compte est un **Learner Lab** (role `voclabs`) : region verrouillee sur `us-east-1`, session de 4 h, identifiants qui changent a chaque demarrage, pas de role IAM, pas de Marketplace.
> **Procedure complete : [03-deploiement-aws-academy.md](03-deploiement-aws-academy.md).**

| # | Tâche | Qui | État |
|---|---|---|---|
| 0.1 | `winget install Hashicorp.Terraform` et `Amazon.AWSCLI` | toi | ☑ |
| 0.2 | **Start Lab**, attendre le point vert, puis recopier *AWS Details → AWS CLI* dans `~/.aws/credentials` — **à refaire à chaque séance** | toi | ☑ |
| 0.3 | ☑ Remplir `infra/aws/terraform.tfvars` : `region = "us-east-1"`, `attacker_os = "ubuntu"`, IP publique, clé SSH, mots de passe | toi | ☐ |
| 0.4 | `terraform init && terraform validate && terraform plan` — vérifier qu'**aucune ressource IAM ni budget** n'apparaît | toi | ☑ |
| 0.5 | `terraform apply`, puis **attendre 35 min** | toi | ☑ |
| 0.6 | Vérifier : `ldapsearch` renvoie `DC=pfa,DC=local`, `nxc smb` voit les 3 machines | toi | ☑ |
| 0.7 | `sudo bash /root/lab-setup.sh` sur la machine d'attaque (BloodHound CE) | toi | ☐ |
| 0.8 | AMI de référence `pfa-*-10-lab-sain` sur les 4 instances, **instances arrêtées** | toi | ☐ |

**Livrable :** un domaine `pfa.local` vide mais fonctionnel, et une machine d'attaque outillée.

---

## Phase 1 — Contenu Active Directory réaliste

| # | Tâche | Qui | État |
|---|---|---|---|
| 1.1 | Script de création des OU, utilisateurs, groupes, comptes de service | moi | ☑ |
| 1.2 | Exécuter `01-build-ad.ps1` sur DC01 | toi | ☑ |
| 1.3 | Vérifier : 24 utilisateurs, 11 groupes, 4 comptes de service | toi | ☑ 12 OU, 31 comptes, 59 groupes |
| 1.4 | Captures d'écran de l'arborescence dans `dsa.msc` → **`evidence/01-architecture/`** (captures 12 à 16) | toi | ☑ |

**Livrable :** un annuaire qui ressemble à une PME, tout en mots de passe forts. C'est l'état `10-lab-sain`.

---

## Phase 2 — Scénarios de vulnérabilité

Un script par chemin d'attaque, pour pouvoir les activer indépendamment et faire correspondre chacun à une section du rapport.

| # | Scénario | Attaque visée | Qui | État |
|---|---|---|---|---|
| 2.1 | Comptes de service avec SPN et mots de passe faibles, chiffrement RC4 | Kerberoasting | moi | ☑ |
| 2.2 | Comptes sans pré-authentification Kerberos | AS-REP Roasting | moi | ☑ |
| 2.3 | Chaîne d'ACL dangereuses sur 4 sauts jusqu'à DCSync | Abus d'ACL, BloodHound | moi | ☑ |
| 2.4 | Délégation non contrainte, contrainte et RBCD | Abus de délégation | moi | ☑ |
| 2.5 | Mot de passe GPP (`cpassword`) dans SYSVOL | Lecture SYSVOL | moi | ☑ |
| 2.6 | GPO faibles : WDigest, exclusion Defender, Restricted Groups | Dump LSASS, mouvement latéral | moi | ☑ |
| 2.7 | Exécuter `Invoke-MakeVulnerable.ps1` sur DC01 | — | toi | ☑ les 6 scénarios OK |
| 2.8 | AMI `pfa-*-20-vulnerable` sur les 4 instances | toi | ☐ |

**Livrable :** l'état `20-vulnerable`. **Toutes les séries de tests repartent de là.**

---

## Phase 3 — Simulation des attaques

Chaque attaque produit : la commande exacte, la sortie brute non retouchée, l'horodatage, le snapshot de départ. Tout va dans `evidence/`.

**Avant de lancer la moindre attaque, lis [02-plan-captures.md](02-plan-captures.md)** : il dit quoi capturer, sous quel format et avec quel cadrage. Une capture oubliee impose un retour de snapshot pour etre refaite.

| # | Tâche | Qui | État |
|---|---|---|---|
| 3.1 | Reconnaissance : nmap, bind LDAP anonyme, énumération SMB | moi + toi | ☑ 16 captures + 14 `.txt` rapatriés |
| 3.2 | Énumération des utilisateurs : kerbrute | moi + toi | ☑ fait en A6, 5 comptes sur 8 |
| 3.3 | Collecte BloodHound et analyse des chemins | moi + toi | 🟡 **collecte ☑** (ZIP 7 JSON dans `03-bloodhound/`) ; analyse graphique à faire hors ligne sur le PC |
| 3.4 | Kerberoasting puis cassage hashcat | moi + toi | ☑ 3/4 — `svc_sql:Password1`, `svc_web:Sunshine1`, `svc_backup:Pfa2026!` |
| 3.5 | AS-REP Roasting puis cassage | moi + toi | ☑ 2/3 cassés — `l.fontaine:Football1`, `y.breton:Welcome1` |
| 3.6 | Exploitation de la chaîne d'ACL jusqu'à DCSync | moi + toi | ☑ **les deux chemins** — A (délégation `svc_web` → S4U2Proxy) et B (4 sauts d'ACL depuis `l.fontaine`) aboutissent au même condensat `krbtgt` |
| 3.7 | Mouvement latéral WS01 → WS02 (Impacket, pas de C2) | moi + toi | ☑ RBCD : `l.fontaine` → `EVIL$` → ticket `cifs/WS02` au nom d'`Administrator` → secrets locaux de WS02 |
| 3.8 | Dump LSASS et récupération d'identifiants privilégiés | moi + toi | 🟡 secrets WS02 par `secretsdump` (SAM, LSA, `$MACHINE.ACC`, cache `c.bernard`) ; LSASS sur machine reste optionnel |
| 3.9 | Compromission du domaine : DCSync, puis Golden Ticket en démonstration | moi + toi | ☑ DCSync par 2 chemins + **Golden Ticket pour `fantome`, compte inexistant, qui réplique le condensat d'`Administrator`** |

**Livrable :** les traces et preuves du livrable 2, et la matière de la démo vidéo.

---

## Phase 4 — Durcissement

| # | Tâche | Qui | État |
|---|---|---|---|
| 4.1 | gMSA à la place des comptes de service, AES imposé | moi | ☐ |
| 4.2 | Réactivation de la pré-authentification Kerberos | moi | ☐ |
| 4.3 | Nettoyage des ACL, retrait des droits de réplication | moi | ☐ |
| 4.4 | Suppression des délégations, `Protected Users`, comptes sensibles | moi | ☐ |
| 4.5 | Purge de SYSVOL, correction des GPO, LAPS | moi | ☐ |
| 4.6 | Exécuter le durcissement, puis AMI `pfa-*-30-corrige` | toi | ☐ |

---

## Phase 5 — Comparaison avant/après

| # | Tâche | Qui | État |
|---|---|---|---|
| 5.1 | Rejouer **les mêmes** scripts d'attaque sur `30-corrige` | toi | ☐ |
| 5.2 | Tableau comparatif : chaque attaque, son résultat avant, son résultat après | moi + toi | ☐ |
| 5.3 | Nouvelle collecte BloodHound : les chemins ont-ils disparu ? | toi | ☐ |

**Livrable :** la réponse à la problématique du sujet, chiffres à l'appui.

---

## Phase 6 — Rendus

| # | Tâche | Qui | État |
|---|---|---|---|
| 6.1 | Squelette LaTeX du rapport, bibliographie, charte | moi | ☐ |
| 6.2 | Rédaction des chapitres à partir des preuves | moi + toi | ☐ |
| 6.3 | Présentation (PowerPoint ou Beamer) | moi + toi | ☐ |
| 6.4 | Démonstration vidéo de 2 minutes : script et découpage | moi | ☐ |
| 6.5 | `terraform destroy` une fois la soutenance passée | toi | ☐ |

---

## Règles de conduite pendant tout le projet

- **Toujours `terraform output stop_all` en fin de séance.** Quatre instances oubliées coûtent ~5,30 $/jour, soit 10 % du budget.
- Repartir de `20-vulnerable` avant chaque série de tests : les attaques laissent des comptes verrouillés et des tickets en cache.
- Pas de framework C2, pas de test de contournement d'antivirus, spraying tempéré — voir `infra/aws/README.md` §10.
- Tout geste fait à la souris devient un script avant de passer à la suite (livrable 3).
