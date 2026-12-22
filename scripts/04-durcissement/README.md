# Phase 4 — Durcissement

Ces scripts transforment l'état `20-vulnerable` en état `30-corrige`. Ils
s'exécutent **sur DC01**, dans une console PowerShell élevée, et chacun est
le miroir exact de son homologue dans [`../02-vulnerable/`](../02-vulnerable/).

| Correctif | Fichier | Annule |
|---|---|---|
| 4.1 | `01-kerberoasting.ps1` | `02-vulnerable/01-kerberoasting.ps1` |
| 4.2 | `02-asrep-roasting.ps1` | `02-vulnerable/02-asrep-roasting.ps1` |
| 4.3 | `03-acl-dangereuses.ps1` | `02-vulnerable/03-acl-dangereuses.ps1` |
| 4.4 | `04-delegation.ps1` | `02-vulnerable/04-delegation.ps1` |
| 4.5 | `05-gpp-cpassword.ps1` | `02-vulnerable/05-gpp-cpassword.ps1` |
| 4.6 | `06-gpo-et-postes.ps1` | `02-vulnerable/06-gpo-et-postes.ps1` |
| 4.7 | `07-journalisation.ps1` | *(aucun — ajout net)* |

Le correctif 4.7 n'annule rien : il rend **visible** ce qui se reproduirait.
Sans lui, une campagne identique à celle du chapitre 5 ne laisserait aucune
trace exploitable dans le journal de sécurité.

## Marche à suivre

Restaurer un annuaire propre depuis `ami-0776ebb2558d996a3`, puis, depuis
`C:\lab\scripts\04-durcissement` sur DC01 :

```powershell
.\Test-Durcissement.ps1 -CsvPath C:\lab\logs\avant.csv
```

```powershell
.\Invoke-Harden.ps1
```

```powershell
.\Test-Durcissement.ps1 -CsvPath C:\lab\logs\apres.csv
```

Sur WS01 puis sur WS02 :

```cmd
gpupdate /force
```

Les deux fichiers CSV se comparent ligne à ligne : **leur différence est la
preuve du durcissement**, et elle alimente directement le tableau comparatif
du chapitre 7 du rapport.

Pour ne rejouer qu'une partie :

```powershell
.\Invoke-Harden.ps1 -Only 3,4
```

## Ce que `Test-Durcissement.ps1` mesure

Vingt contrôles, chacun rattaché à une technique MITRE ATT&CK. Le script
**ne modifie rien** et s'exécute sans erreur sur les deux états — un
vérificateur qui plante sur l'état qu'il doit mesurer ne mesure rien.

| Série | Portée |
|---|---|
| `K1`–`K3` | Kerberoasting : RC4, privilèges, fraîcheur des secrets |
| `A1` | AS-REP : pré-authentification |
| `C1`–`C2` | ACL : droits de réplication, droits dangereux non hérités |
| `D1`–`D5` | Délégations, quota de comptes machine, comptes machine illégitimes |
| `S1`–`S2` | SYSVOL : `cpassword`, identifiants en dur |
| `P1`–`P5` | Politique de mots de passe, chiffrement réversible, attributs |
| `J1`–`J2` | Audit de la réplication, dimensionnement du journal |

## Trois choix à savoir défendre devant un jury

**Les SPN ne sont pas retirés.** Un service a besoin de son SPN pour que
Kerberos fonctionne ; le retirer casserait le service sans rien corriger.
Ce qu'on corrige, c'est ce qui rend le ticket exploitable : un mot de passe
de 32 caractères aléatoires et AES à la place de RC4. L'attaquant obtiendra
toujours un ticket — c'est inévitable, tout utilisateur authentifié peut en
demander un — mais il n'en tirera rien.

**Le compte `Administrateur` n'entre pas dans les utilisateurs protégés.**
Ce groupe interdit NTLM à ses membres. Or l'accès d'administration au
laboratoire passe par un transfert de port vers une adresse IP, situation où
Kerberos ne peut pas être utilisé et où le client bascule sur NTLM. L'y
placer reviendrait à se fermer à soi-même le seul accès disponible. Les trois
comptes d'administration nommés y entrent, lui non, et la raison est écrite
dans le script.

**`krbtgt` n'est pas réinitialisé automatiquement.** Son condensat est
compromis par les deux voies d'attaque : tout ticket forgé avant le
durcissement reste valable. La procédure correcte est une **double**
réinitialisation espacée de la durée de vie maximale d'un ticket (10 h par
défaut) — une seule ne suffit pas, le contrôleur accepte encore la clé
précédente. Elle invalide toutes les sessions en cours et ne doit jamais
partir d'un script non supervisé.

## Pièges déjà rencontrés, déjà corrigés ici

Le mode strict est actif dans tout le projet. Trois lectures courantes y
deviennent des erreurs terminantes, et les trois sont neutralisées par
`Get-LabProperty` / `Get-LabValues` dans `00-commun-durcissement.ps1` :

- `$null.Propriete` lève ;
- `$objet.AttributAbsent` lève — et les cmdlets Active Directory n'ajoutent
  un attribut à l'objet rendu que s'il porte une valeur, **même demandé
  explicitement par `-Properties`** ;
- `@().Propriete` lève sur un **tableau vide**, c'est-à-dire précisément
  quand un contrôle est conforme. C'est le piège le plus traître : il ne se
  déclenche que sur un domaine durci.

Les appels natifs (`auditpol`, `wevtutil`) sont encadrés par un passage
temporaire de `$ErrorActionPreference` à `Continue`. Sous `Stop`,
PowerShell 5.1 transforme en erreur terminante toute ligne écrite sur la
sortie d'erreur, même quand le code de retour est nul — et `2>&1`
**déclenche** le problème au lieu de l'éviter.

## Après

1. Arrêter les quatre instances.
2. Créer les AMI `pfa-<machine>-30-corrige`.
3. Rejouer la campagne depuis KALI01 avec [`../03-attaques/`](../03-attaques/) —
   les **mêmes commandes, dans le même ordre, avec les mêmes options**. Ici
   l'égalité stricte compte plus que la démonstration : c'est elle qui rend
   la comparaison opposable.
4. Remplir le tableau comparatif du chapitre 7 du rapport et déposer les
   preuves dans `evidence/08-durcissement/` et `evidence/09-comparaison/`.
