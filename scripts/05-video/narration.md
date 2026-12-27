# Narration — 2 minutes

Texte à dire **par-dessus** le montage produit par `02-monter.sh`. Les durées
correspondent exactement aux budgets de la table `PLANS` : si tu modifies un
budget dans le script, reprends la durée ici.

Débit visé : **environ 150 mots par minute**, soit à peu près 2,5 mots par
seconde. Chaque texte ci-dessous a été calibré sur son plan.

---

## Plan 1 — 0:00 → 0:15 — Reconnaissance

> Un domaine Active Directory de quatre machines, isolé sur son propre segment.
> L'attaquant n'a qu'un accès réseau : aucun compte, aucun identifiant, aucun
> privilège. Il commence par écouter ce que le contrôleur de domaine accepte de
> dire à un inconnu.

*(36 mots — 14 s)*

## Plan 2 — 0:15 → 0:35 — AS-REP Roasting

> Trois comptes de l'annuaire acceptent de répondre **sans authentification
> préalable**. Le contrôleur leur renvoie un bloc chiffré avec leur mot de
> passe. Deux de ces mots de passe tombent en une seconde et demie contre un
> dictionnaire public. À ce stade, l'attaquant possède un compte du domaine —
> et il n'a jamais eu à deviner un seul identifiant.

*(50 mots — 19 s)*

## Plan 3 — 0:35 → 0:55 — Kerberoasting

> Les comptes de service portent un nom de principal, donc n'importe quel
> utilisateur authentifié peut demander leur ticket. Un dictionnaire de
> quatorze millions d'entrées échoue. Mais cinq mots construits sur le nom du
> domaine, neuf fois moins de candidats, et le mot de passe tombe. La faiblesse
> n'était pas dans la longueur : elle était dans la prévisibilité.

*(52 mots — 19 s)*

## Plan 4 — 0:55 → 1:20 — Les deux voies — **le cœur**

> Deux chemins mènent à la compromission totale. Le premier abuse d'une
> délégation contrainte. Le second remonte une chaîne de quatre droits d'accès
> mal posés. Ils n'ont **aucun rapport technique** entre eux. Et ils aboutissent
> au même secret : le condensat du compte krbtgt, celui qui signe tous les
> tickets du domaine. Corriger une seule des deux voies ne protégerait pas le
> domaine.

*(62 mots — 24 s)*

## Plan 5 — 1:20 → 1:40 — Golden Ticket

> Avec ce secret, l'attaquant forge un ticket pour un compte qui **n'existe
> pas** dans l'annuaire. Le contrôleur l'accepte. Et ce compte fantôme réplique
> le mot de passe de l'administrateur du domaine. Changer les mots de passe ne
> suffirait plus : tant que krbtgt n'est pas réinitialisé deux fois, l'accès
> reste ouvert.

*(51 mots — 19 s)*

## Plan 6 — 1:40 → 2:00 — Après durcissement — **la chute**

> Les mêmes commandes, rejouées à l'identique sur l'état corrigé. L'attaque ne
> démarre pas. Pas parce qu'elle est devenue difficile : parce qu'elle n'a plus
> d'objet. Chaque phase annonce « chaîne rompue » en nommant le maillon qui lui
> manque. C'est exactement ce qu'on attend d'un correctif.

*(47 mots — 18 s)*

---

## Si le temps manque

Les plans 4 et 6 sont intouchables : l'un est la démonstration, l'autre la
conclusion. Couper d'abord dans le plan 1, puis dans le plan 3.

## Enregistrer la voix

Rien à installer : l'**Enregistreur vocal** de Windows 11 suffit. Enregistrer
plan par plan en regardant le montage, puis assembler dans l'application
**Photos**. Une voix off enregistrée en une seule prise sur deux minutes se
rate presque toujours ; six prises de vingt secondes se refont sans douleur.
