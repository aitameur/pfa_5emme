# Chapitre 3 — BloodHound : cartographie des chemins d'attaque

Collecte menée depuis **KALI01** contre `pfa.local` en état `20-vulnerable`
**déjà modifié par les chapitres 6 et 7** (voir l'avertissement en tête de
`06-acl/notes.md`), le 2026-12-22 à 18:46 UTC.

**Deux temps à ne pas confondre :**

| Étape | État | Où |
|---|---|---|
| **Collecte** — interroger l'annuaire, produire le ZIP | ✅ fait | KALI01, domaine vivant |
| **Analyse** — importer le ZIP, dessiner le graphe, capturer les chemins | ⬜ à faire | PC de l'étudiant, hors ligne |

La collecte exige le domaine en fonctionnement ; l'analyse non. C'est pourquoi la
collecte a été faite en fin de séance, juste avant l'arrêt des instances, et que
l'analyse pourra se faire plus tard sur le PC sans consommer de crédit AWS.

## Traçabilité

| Pièce | Commande exacte | Machine | Horodatage |
|---|---|---|---|
| **`01-collecte-bloodhound-ce.png`** | `bloodhound-ce-python -u l.fontaine -p 'Football1' -d pfa.local -ns 10.10.10.10 -c All --zip` | KALI01 | 18:46 UTC |
| `40-bloodhound.zip` | le ZIP produit : 7 fichiers JSON (users, computers, groups, gpos, ous, domains, containers) | KALI01 | 18:46 UTC |

Snapshot de départ : `20-vulnerable` (`ami-0776ebb2558d996a3`), modifié par les
sessions d'attaque 18:13–18:42.

## Ce que la collecte a dénombré

```
Found 1 domains, 4 computers, 32 users, 63 groups, 5 gpos, 12 ous,
19 containers, 0 trusts. Done in 00M 01S.
```

Ces chiffres recoupent la reconnaissance manuelle du chapitre 2 et la valident :

- **`0 trusts`** confirme le domaine unique — pas de `corp.pfa.local` enfant.
  C'est la raison de la décision ouverte sur les « relations de confiance »
  demandées par le sujet (voir feuille de route).
- **`4 computers`** inclut `EVIL$`, le compte machine créé au chapitre 7 à
  18:36. BloodHound voit donc déjà l'artefact de l'attaque — à mentionner comme
  tel, pour ne pas le présenter comme un poste légitime.
- **`32 users`** : les 31 comptes relevés en B1, plus `EVIL$`… non : `EVIL$` est
  un compte *machine*, compté dans `computers`. Le 32ᵉ utilisateur par rapport
  aux 31 de B1 est `krbtgt`, que la collecte LDAP authentifiée voit et que
  l'énumération anonyme de B1 ne montrait pas toujours. À vérifier à l'analyse.

## Analyse — procédure prévue (étudiant, sur PC, hors ligne)

1. démarrer BloodHound CE en local (Docker : `docker compose up`) ;
2. importer `40-bloodhound.zip` par glisser-déposer ;
3. requête **Shortest Paths to Domain Admins** → capturer le graphe ;
4. partir de `l.fontaine`, requête **Shortest Paths from Owned** → doit dessiner
   la chaîne jouée à la main : `GenericAll` → `ForceChangePassword` → `WriteDacl`
   → `DS-Replication-Get-Changes` ;
5. marquer les comptes cassés comme *Owned* (`l.fontaine`, `svc_web`, `svc_sql`,
   `svc_backup`, `y.breton`) pour que les requêtes « from Owned » soient justes ;
6. capturer les délégations : requête sur `TRUSTED_FOR_DELEGATION`
   (WS01$ anormal) et le RBCD de WS02.

**Chaque graphe capturé est une diapositive de la soutenance** : il résume en une
image ce que les chapitres 4 à 7 démontrent commande par commande.

## À prévoir pour le rapport

La force de BloodHound ici n'est pas de *trouver* les chemins — ils étaient déjà
connus, posés par les scripts `02-vulnerable/`. Elle est de **montrer qu'un
outil standard les trouve instantanément**, là où un administrateur ne les voit
pas en lisant les ACL une par une. C'est l'argument défensif : ce que l'attaquant
cartographie en une seconde, le défenseur doit pouvoir l'auditer de même.
