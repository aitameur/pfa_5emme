# Chapitre 5 — AS-REP Roasting

Menée depuis **KALI01** contre `pfa.local` en état **`20-vulnerable`**, le
2026-12-22 à 17:29 UTC.

## Pourquoi cette attaque ouvre la campagne

C'est **la seule attaque du laboratoire qui ne demande aucun identifiant**. Elle
fournit le premier mot de passe, celui que toutes les attaques suivantes
supposent acquis. Sans elle, la chaîne partirait d'un identifiant tombé du ciel
et le rapport serait attaquable sur ce point précis.

Enchaînement complet, sans rien de donné :

> `kerbrute` sur une liste de noms plausibles → comptes valides → `GetNPUsers.py
> -no-pass` → condensats AS-REP → cassage hors ligne → premier accès authentifié

En mission réelle, la liste de noms se construit depuis LinkedIn, le site de
l'entreprise ou les signatures de courriels. Ici elle est simulée : 24 noms réels
et 6 inventés servant de témoins. **Limite assumée, à énoncer dans le rapport.**

## Traçabilité

| Pièce | Commande exacte | Horodatage |
|---|---|---|
| `01-getnpusers-1.png` | `GetNPUsers.py pfa.local/ -usersfile ~/noms-candidats.txt -dc-ip 10.10.10.10 -no-pass -format hashcat -outputfile ~/asrep.hash` — début | 17:29 UTC |
| `01-getnpusers-2.png` | même commande — fin | 17:29 UTC |

Sortie texte correspondante : `01-getnpusers.txt`, `asrep.hash`, encore sur
KALI01 dans `/home/ubuntu`.

## Mécanisme

Par défaut, un client Kerberos prouve son identité **avant** que le KDC ne
réponde : il chiffre un horodatage avec la clé dérivée de son mot de passe. C'est
la pré-authentification.

Quand le drapeau `UF_DONT_REQUIRE_PREAUTH` est posé, le KDC répond **sans rien
demander**. Sa réponse contient une partie chiffrée avec cette même clé. Un
inconnu peut donc la réclamer, puis la casser chez lui, hors ligne.

Le `-no-pass` de la commande dit exactement cela : **rien n'est fourni**.

## Résultat

Sur 30 noms soumis :

| Catégorie | Nombre | Sortie du KDC |
|---|---|---|
| Condensats obtenus | **3** | `$krb5asrep$23$<compte>@PFA.LOCAL:…` |
| Comptes protégés | 21 | `doesn't have UF_DONT_REQUIRE_PREAUTH set` |
| Comptes inexistants | 6 | `KDC_ERR_C_PRINCIPAL_UNKNOWN` |

Les trois condensats : `l.fontaine`, `o.chevalier`, `y.breton`.

**L'écart entre 3 et 21 est le résultat du chapitre.** Le protocole protège
correctement les 21 autres ; seuls les comptes dont on a désactivé la
pré-authentification se laissent prendre. La faille n'est pas dans Kerberos, elle
est dans la configuration de trois comptes.

Les 6 `KDC_ERR_C_PRINCIPAL_UNKNOWN` sont les témoins inventés. Ils valident la
méthode : l'outil distingue réellement un compte absent d'un compte protégé, et
ne valide pas tout en bloc.

## Le `23` du préfixe

`$krb5asrep$23$` — le `23` est le type de chiffrement Kerberos **RC4-HMAC**.
C'est le même `23` que dans `$krb5tgs$23$` du Kerberoasting, et il vaut la peine
de le signaler : la clé RC4 est directement dérivée du condensat NT, ce qui rend
le cassage rapide. En AES le préfixe serait `17` ou `18`, et l'attaque coûterait
plusieurs ordres de grandeur de plus.

## Témoin de cassage

`o.chevalier` porte bien le drapeau, mais son mot de passe fait 26 caractères
aléatoires. **Il doit résister au cassage.** S'il tombe, c'est le protocole
d'essai qui est faux, pas la cryptographie. `l.fontaine` et `y.breton` doivent
tomber.

## Correctif attendu en phase 4

Retirer `UF_DONT_REQUIRE_PREAUTH` des trois comptes, et surveiller l'événement
`4768` avec un type de pré-authentification à `0`, qui signale précisément cette
demande.

## Pièce manquante

La capture de `kerbrute userenum` sur les 30 noms (24 valides, 6 rejetés) n'a pas
été prise — seule la sortie texte existe. Elle démontre l'étape « découverte des
comptes sans identifiant » et mériterait d'être rejouée.

## Cassage — hashcat, sur le poste de l'étudiant

Le cassage se fait **hors du laboratoire**, sur le matériel de l'attaquant. C'est
la réalité de l'attaque : la partie offensive en ligne se limite à une requête
Kerberos légitime, le reste se passe ailleurs et ne laisse aucune trace sur le
domaine.

```
hashcat -m 18200 -a 0 asrep.hash rockyou.txt -o asrep-casses.txt
```

| | |
|---|---|
| Matériel | NVIDIA GeForce RTX 4060 Laptop (OpenCL, sans CUDA Toolkit) |
| Dictionnaire | `rockyou.txt`, 14 344 391 entrées |
| Candidats évalués | 43 033 173 (3 sels) |
| Vitesse | **30 482,8 kH/s**, soit 30,5 millions d'essais par seconde |
| Durée réelle de calcul | **environ 1,4 seconde** |
| Résultat | **`Recovered : 2/3 (66,67 %)`** |

### Résultat

| Compte | Mot de passe | Verdict |
|---|---|---|
| `l.fontaine` | `Football1` | cassé |
| `y.breton` | `Welcome1` | cassé |
| `o.chevalier` | — | **a résisté**, dictionnaire épuisé |

### Les deux enseignements du chapitre

**La complexité n'est pas la robustesse.** `Football1` et `Welcome1` satisfont
toutes les exigences du domaine relevées en B8 : majuscule, minuscule, chiffre,
neuf caractères pour un minimum de sept, et `pwdProperties: 1` qui impose la
complexité. Ils figurent pourtant tous deux dans `rockyou.txt`, une liste
publique depuis 2009. La règle de Microsoft valide la forme, jamais l'entropie.

**La mauvaise configuration expose, le mot de passe décide.** Les trois comptes
portent exactement le même défaut, `UF_DONT_REQUIRE_PREAUTH`. Un seul survit, et
non grâce à sa configuration : grâce à ses 26 caractères aléatoires. Les deux
correctifs sont nécessaires, aucun ne suffit seul.

### Le pied dans la porte

`l.fontaine` / `Football1` est désormais un **compte de domaine valide, obtenu
sans aucun accès préalable**. Toute la suite de la campagne part de là, et plus
d'un identifiant fourni d'avance. La chaîne est close :

> liste de noms publique → `kerbrute` → `GetNPUsers.py -no-pass` → `hashcat`
> → compte `l.fontaine`

### Pièces du cassage

| Pièce | Contenu |
|---|---|
| `02-hashcat-1-commande.png` | ligne de commande complète, repli CUDA → OpenCL |
| `02-hashcat-2-materiel-et-dictionnaire.png` | RTX 4060 Laptop retenue, Iris Xe écartée ; `rockyou.txt`, 14 344 391 entrées |
| `02-hashcat-3-parametres.png` | mode `18200 (Kerberos 5, etype 23, AS-REP)`, noyaux purs, 30 482,8 kH/s |
| **`02-hashcat-4-resultat-2-sur-3.png`** | **`Recovered : 2/3` et les mots de passe en clair** |

La quatrième est la **figure du chapitre** : elle porte à la fois le compteur
`2/3` et la sortie de `--show`, donc le résultat et sa vérification dans la même
image. C'est celle à retenir pour le rapport et pour la vidéo.

Une précision utile en soutenance : `Status: Exhausted` ne signifie pas un échec.
Le dictionnaire a été parcouru en entier, et il restait un condensat non cassé —
celui du témoin `o.chevalier`. Un `Status: Cracked` aurait voulu dire que les
trois étaient tombés, donc que le témoin avait échoué.

Fichiers bruts : `asrep.hash` (3 condensats), `asrep-casses.txt` (2 résultats).

### Réserve

`02-hashcat-2` montre l'avertissement « CUDA SDK Toolkit not installed » et le
repli sur OpenCL. Les 30,5 MH/s mesurés sont donc un **plancher** : avec le
Toolkit et l'option `-O`, le même matériel irait sensiblement plus vite. À
mentionner, car cela renforce l'argument plutôt que l'affaiblir.

## Vérification du pied dans la porte

```
nxc smb 10.10.10.10 -u l.fontaine -p 'Football1' -d pfa.local
```

```
SMB  10.10.10.10  445  DC01  [*] Windows Server 2022 Build 20348 x64
     (name:DC01) (domain:pfa.local) (signing:True) (SMBv1:False)
     (Null Auth:True) (DC:True)
SMB  10.10.10.10  445  DC01  [+] pfa.local\l.fontaine:Football1
```

Pièce : `03-verif-acces-fontaine.png`.

Le `[+]` ferme la démonstration : la chaîne ne produit pas seulement une chaîne
de caractères, elle produit **un accès authentifié réel au domaine**, obtenu sans
aucun identifiant de départ.

Trois détails de la bannière méritent d'être relevés, car ils recoupent la
reconnaissance :

- `signing:True` — la signature SMB est exigée **sur le contrôleur**, conforme à
  ce que `smb2-security-mode` avait montré en A2. Pas de relais NTLM vers DC01.
- `SMBv1:False` — le protocole de 1996 est désactivé, comme vu en A5.
- `Null Auth:True` — la session nulle est acceptée, ce qui recoupe A5 également,
  sans pour autant permettre d'énumérer quoi que ce soit.

## Pièce venue du chapitre 2

`A6-kerbrute-enumeration.png` a été déplacée ici depuis
`../02-reconnaissance/`. Elle montre la découverte de comptes valides par
Kerberos sans aucun identifiant, c'est-à-dire la toute première marche de la
chaîne AS-REP. Sa place est défendable dans les deux chapitres ; elle est ici.
