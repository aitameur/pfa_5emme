# Scripts du laboratoire

Tout ce qui construit, casse, attaque et répare le domaine `pfa.local`. Conformément au livrable 3 du sujet, **rien ne se fait à la souris sans finir ici en script**.

## Ordre d'exécution

```
01-build-ad.ps1                 ──►  snapshot / AMI  10-lab-sain
02-vulnerable/Invoke-MakeVulnerable.ps1  ──►  snapshot / AMI  20-vulnerable
03-attaques/                    ──►  preuves dans evidence/   (phase 3)
04-durcissement/                ──►  snapshot / AMI  30-corrige  (phase 4)
```

Les scripts PowerShell s'exécutent **sur DC01**, en tant qu'administrateur du domaine. Les scripts d'attaque s'exécutent **depuis Kali**.

## Transfert des scripts sur DC01

Les machines Windows n'ont pas d'accès Internet dans l'infrastructure AWS. Deux voies :

```powershell
# Depuis ton hôte, via le tunnel SSH ouvert sur Kali
scp -i ~/.ssh/pfa_lab -r scripts/ kali@<ip-kali>:/tmp/
# puis depuis Kali
smbclient //10.10.10.10/C$ -U 'PFA/Administrator' -c 'mkdir lab\scripts; cd lab\scripts; prompt; recurse; mput *'
```

Ou plus simple : copier-coller par le presse-papiers RDP dans `C:\lab\scripts\`.

## Convention commune

Tous les scripts chargent `00-common.ps1`, qui apporte :

- `$script:Lab` — domaine, NetBIOS, mot de passe fort de référence, chemins
- `Write-LabLog -Level INFO|OK|SKIP|WARN|VULN|FIX` — journal lisible et colorisé
- `Start-LabTranscript` — transcription horodatée dans `C:\lab\logs\`
- `Assert-LabPrerequisites` — **refuse de s'exécuter ailleurs que sur le DC du bon domaine**
- `New-LabOU`, `New-LabUser`, `New-LabGroup`, `Add-LabGroupMember` — helpers idempotents

**Tous les scripts sont idempotents.** Les relancer ne crée pas de doublons et ne casse rien : indispensable quand on restaure un snapshot et qu'on rejoue une partie de la configuration.

## Phase 1 — `01-build-ad.ps1`

Crée l'organisation : 5 OU métier, **24 utilisateurs** avec noms, fonctions et services réalistes, **4 comptes de service**, **11 groupes de sécurité** avec imbrications.

Tous les mots de passe sont **forts**. Aucune vulnérabilité n'est introduite ici — c'est l'état de référence qui sert de point de comparaison au chapitre « avant/après ».

## Phase 2 — `02-vulnerable/`

Un script par chemin d'attaque, pour qu'ils correspondent chacun à une section du rapport et puissent être activés séparément.

| Script | Faiblesse introduite | Attaque | Mode hashcat |
|---|---|---|---|
| `01-kerberoasting.ps1` | SPN sur comptes utilisateur, mots de passe faibles, RC4 imposé | Kerberoasting | `13100` |
| `02-asrep-roasting.ps1` | `DONT_REQ_PREAUTH` | AS-REP Roasting | `18200` |
| `03-acl-dangereuses.ps1` | GenericAll, ForceChangePassword, WriteDacl, droits de réplication | Abus d'ACL → DCSync | — |
| `04-delegation.ps1` | Délégation non contrainte, contrainte, RBCD | Usurpation Kerberos | — |
| `05-gpp-cpassword.ps1` | `cpassword` et mot de passe en dur dans SYSVOL | Lecture SYSVOL | — |
| `06-gpo-et-postes.ps1` | WDigest, admins locaux, tâche sous compte DA | Dump LSASS et secrets LSA | — |

### Le chemin complet

```
AS-REP sur l.fontaine        (aucun identifiant requis au départ)
      │  mot de passe cassé
      ▼
GenericAll sur GG_Helpdesk   → il s'ajoute au groupe
      │  ForceChangePassword
      ▼
t.dubois                     → réinitialisation de son mot de passe
      │  WriteDacl
      ▼
GG_IT_Admins                 → il s'octroie GenericAll puis s'ajoute
      │  DS-Replication-Get-Changes(-All)
      ▼
DCSync                       → tous les hashs du domaine, krbtgt compris
```

Chemin parallèle, plus court, pour montrer qu'une seule correction ne suffit pas :

```
Kerberoasting sur svc_backup → membre de Backup Operators
      │  SeBackupPrivilege sur le DC
      ▼
Copie de NTDS.dit + ruche SYSTEM → extraction hors ligne de tous les hashs
```

Troisième chemin, celui qui marque le plus en soutenance :

```
GG_Helpdesk administrateur local de WS01
      │  dump des secrets LSA
      ▼
Mot de passe EN CLAIR de c.bernard (Domain Admin)
```

Il démontre qu'un mot de passe de 25 caractères ne protège de rien dès lors qu'il est entreposé sur un poste — la tâche planifiée nocturne le stocke dans les secrets LSA de la machine.

### Les témoins

Trois comptes sont volontairement **non cassables** :

| Compte | Faiblesse posée | Attendu |
|---|---|---|
| `svc_share` | SPN + RC4, mais mot de passe de 32 caractères | Kerberoasting échoue |
| `o.chevalier` | pré-authentification désactivée, mot de passe long | AS-REP échoue |

Ils servent à démontrer dans le rapport que **le SPN et le drapeau de pré-authentification ne sont pas vulnérables en soi** : c'est la faiblesse du mot de passe qui les rend exploitables. Sans témoin, la conclusion « il faut supprimer les SPN » serait fausse.

## Ce que ces scripts ne font pas

- **Aucun framework de commande et contrôle.** Le mouvement latéral se fait avec Impacket et WinRM. La politique AWS exige une autorisation préalable pour tout C2, sans exception.
- **Aucun contournement d'antivirus.** L'exclusion Defender sur `C:\Tools` est posée *par GPO*, comme la mauvaise configuration qu'elle est en production. L'antivirus n'est jamais l'objet du test.
- **Aucune action hors de `10.10.10.0/24`.**

## Avertissement

Le domaine produit par la phase 2 est délibérément vulnérable à une compromission totale en moins d'une heure. Il ne doit jamais être relié à un réseau de production, ni à un annuaire réel, ni être joint par une machine physique.
