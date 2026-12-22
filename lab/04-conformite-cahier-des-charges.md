# Conformité au cahier des charges

Confrontation ligne par ligne entre `tasks.md` et l'état réel du projet. À tenir à jour : c'est aussi une annexe utile au rapport, un jury apprécie une matrice de traçabilité.

Légende : ✅ couvert · 🔶 partiellement couvert · ⬜ à faire · ⚠️ **écart à traiter**

---

## Objectifs

| Objectif du sujet | État | Où |
|---|---|---|
| Déployer un environnement Active Directory réaliste | ✅ | `infra/aws/` + `scripts/01-build-ad.ps1` — 24 utilisateurs, 11 groupes, 5 OU métier, 4 comptes de service |
| Identifier les services et mécanismes d'authentification du domaine | 🔶 | Phase 3.1. **Attention** : « mécanismes d'authentification » veut dire NTLM *et* Kerberos, bind LDAP simple contre SASL, signature SMB, LDAP channel binding — pas seulement un scan de ports |
| Énumérer les utilisateurs, groupes, permissions **et relations de confiance** | ⚠️ | Utilisateurs, groupes et permissions : couverts. **Relations de confiance : aucune dans le lab** — voir §Écart 1 |
| Analyser les faiblesses de configuration Kerberos | ✅ | Scénarios 2.1, 2.2, 2.4 — SPN, RC4, pré-authentification, délégations |
| Identifier les chemins d'élévation de privilèges | ✅ | Scénario 2.3, trois chaînes distinctes, cartographiées par BloodHound |
| Simuler des attaques Active Directory dans un laboratoire contrôlé | ⬜ | Phase 3, à écrire |
| Proposer des corrections et évaluer leur efficacité | ⬜ | Phases 4 et 5, à écrire |

## Méthodologie

| Point de méthode | État | Remarque |
|---|---|---|
| Windows Server avec AD DS, DNS et **plusieurs postes Windows** | ✅ | DC01 + WS01 + WS02. Le pluriel est satisfait |
| Comptes, groupes, **GPO** et comptes de service mal configurés | ✅ | Les quatre catégories sont présentes, GPO comprises (scénario 2.6) |
| Reconnaissance avec **Nmap, ldapsearch et NetExec** | ⬜ | Les trois outils sont nommément cités par le sujet : ils **doivent** apparaître dans le rapport |
| Cartographie avec **BloodHound** | ⬜ | Phase 3.3 |
| Tests sur **Kerberoasting, AS-REP Roasting et ACL mal configurées** | 🔶 | Les trois scénarios sont en place, les tests restent à jouer |
| Privilege Escalation et Lateral Movement | 🔶 | Chemins construits, exploitation à jouer |
| Identification des chemins menant à des privilèges élevés | ✅ | Trois chaînes documentées dans `scripts/README.md` |
| Correction et **comparaison avant/après** | ⬜ | Phases 4 et 5. Le chapitre comparatif répond à la problématique |

## Livrables

| # | Livrable | État | Où |
|---|---|---|---|
| 1 | Rapport écrit en LaTeX (PDF) | ⬜ | Rien encore. `pdflatex`, `xelatex` et `latexmk` sont installés |
| 2 | Documentation technique : **architecture**, captures d'écran, traces, preuves | 🔶 | Architecture ✅, plan de captures ✅, dossiers `evidence/` ✅, contenu ⬜ |
| 3 | Code source, scripts et configurations de reproduction | ✅ | Terraform + 9 scripts PowerShell. **Le livrable le plus avancé** |
| 4 | Présentation PowerPoint ou équivalent | ⬜ | |
| 5 | Démonstration vidéo de 2 minutes | ⬜ | |

---

## Ce que le livrable 2 dit exactement des captures

> « Documentation technique (**architecture**, captures d'écran, traces et preuves des tests). »

Quatre éléments, et la formulation répond à deux questions qu'on se pose souvent.

**L'architecture est un élément à part entière, cité en premier.** Documenter l'infrastructure n'est donc pas optionnel : schéma, plan d'adressage, rôles des machines, et preuves que le déploiement a réellement eu lieu. Un rapport qui n'exposerait que des attaques ne répondrait pas à ce livrable.

**« Captures d'écran » et « traces » sont deux choses distinctes.** Le sujet ne demande pas de tout transformer en image. Les *traces* — sorties brutes de Nmap, ldapsearch, NetExec, Impacket — se rendent en blocs de texte verbatim, qui restent lisibles et vérifiables en PDF. Les *captures* servent à ce qui est intrinsèquement visuel : `dsa.msc`, GPMC, les graphes BloodHound, l'Observateur d'événements, le tableau de bord hashcat.

Cette distinction est exactement la règle posée dans [02-plan-captures.md](02-plan-captures.md). Elle vient du cahier des charges, pas d'une préférence de style.

---

## Écart 1 — Les relations de confiance

**C'est le seul objectif du sujet que l'architecture actuelle ne permet pas de traiter.**

> « Énumérer les utilisateurs, groupes, permissions **et relations de confiance**. »

Le lab est une forêt mono-domaine : `pfa.local`, un seul contrôleur, aucune relation de confiance. Lancer `nltest /domain_trusts` ou `Get-ADTrust` y renverrait un résultat vide. On ne peut pas énumérer ce qui n'existe pas.

Trois façons de traiter l'écart.

### Option A — Domaine enfant dans la même forêt *(recommandée)*

Promouvoir `corp.pfa.local` comme domaine enfant sur une cinquième instance. La relation de confiance parent-enfant est **créée automatiquement** par la promotion : rien à configurer.

Ce que ça débloque :
- énumération réelle des relations de confiance, dans tous les outils et dans BloodHound
- le chapitre **« escalade du domaine enfant vers la racine de forêt »** : compromettre le DC enfant permet, via le SID History et la clé krbtgt du domaine enfant, de forger un ticket valide sur le domaine racine. C'est une attaque classique, spectaculaire, et elle démontre que **la limite de sécurité est la forêt, pas le domaine** — une idée fausse très répandue

Coût : une instance `t3.small` de plus, soit environ 0,04 $/h et ~2,4 $/mois de stockage. On passe à 10 vCPU, largement sous le plafond de 32 du Learner Lab. Compter deux heures de travail supplémentaires, script compris.

### Option B — Forêt séparée avec approbation externe

Un second domaine `partenaire.local` dans une forêt distincte, avec une approbation bidirectionnelle. Plus réaliste pour illustrer un scénario fournisseur ou filiale, et permet les attaques inter-forêts.

Même coût matériel que l'option A, mais l'approbation doit être montée à la main des deux côtés, et le DNS conditionnel configuré. Compter une demi-journée.

### Option C — Assumer la mono-forêt

Lancer quand même les commandes d'énumération, montrer qu'elles ne renvoient rien, et traiter le sujet théoriquement dans une section « limites ».

C'est défendable à la lettre — l'objectif dit « énumérer », et une énumération vide reste une énumération — mais c'est mince. Un correcteur qui lit « relations de confiance » dans les objectifs et trouve un paragraphe disant « il n'y en a pas » le remarquera.

**Recommandation : l'option A.** Elle coûte peu, la relation de confiance est gratuite puisqu'elle découle de la promotion, et elle apporte le chapitre le plus marquant du rapport pour deux heures de travail.

---

## Écart 2 — « Mécanismes d'authentification », à ne pas réduire à un scan

> « Identifier les services **et mécanismes d'authentification** du domaine. »

Un `nmap -sV` identifie les *services*. Les *mécanismes* demandent d'aller plus loin, et c'est une section vite écrite mais souvent oubliée :

- NTLM encore accepté, et dans quelles versions
- Kerberos : types de chiffrement proposés par le KDC, présence de RC4
- LDAP : bind anonyme autorisé ? bind simple en clair sur le port 389 ?
- Signature LDAP et *channel binding* imposés ou non
- Signature SMB imposée, requise, désactivée

`nxc smb 10.10.10.10` et `nxc ldap 10.10.10.10 -M ldap-checker` donnent l'essentiel en deux commandes. À placer au chapitre reconnaissance.

---

## Synthèse

| | Objectifs | Méthodologie | Livrables |
|---|---|---|---|
| Couvert | 4 / 7 | 4 / 8 | 1 / 5 |
| Partiel | 1 | 3 | 1 |
| À faire | 1 | 1 | 3 |
| **Écart** | **1** (relations de confiance) | — | — |

Le livrable 3 — code, scripts et configurations de reproduction — est le plus avancé et sera probablement le point fort du dossier. Le chemin critique restant est : phase 3 (attaques et preuves), puis phase 4 (durcissement), puis la rédaction.

La décision à prendre maintenant porte sur l'écart 1, parce qu'elle change l'infrastructure : plus elle est prise tôt, moins elle coûte.
