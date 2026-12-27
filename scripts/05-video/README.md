# Chaîne vidéo automatisée

Produit le livrable 5 — **la démonstration de 2 minutes** — en trois commandes,
sans capture d'écran manuelle et sans montage à la souris.

## Pourquoi pas une capture d'écran

Le plan initial reposait sur la Xbox Game Bar et l'application Photos. Trois
défauts, chacun coûtant une prise :

| Défaut | Conséquence |
|---|---|
| La sélection rapide de la console Windows | un clic fige la sortie, la prise est perdue |
| La police du terminal | illisible après recompression, la preuve ne prouve rien |
| La taille de la fenêtre | chaque prise a une résolution différente, les plans ne se raccordent pas |

`asciinema` enregistre le **flux** du terminal, pas des pixels. La police est
choisie au rendu, le texte reste net à n'importe quelle taille, et la géométrie
est fixée à `120x32` pour toutes les prises. Le fichier `.cast` est en plus une
preuve brute horodatée, citable dans le rapport au même titre qu'un fichier de
trace.

Tout tourne **sur KALI01** et non sur le poste : `ffmpeg` n'est pas installé
sous Windows et ne peut pas l'être proprement, alors que sous Ubuntu c'est un
`apt install`.

## Les trois commandes

Toutes sur **KALI01**, depuis `scripts/05-video/`.

```bash
./00-preparer.sh
```

```bash
./01-enregistrer.sh
```

```bash
./02-monter.sh
```

La première installe `asciinema`, `agg` et `ffmpeg`, puis vérifie l'horloge et
que l'annuaire répond. La deuxième enregistre une prise par phase. La troisième
produit `~/video/montage-2min.mp4`.

## Comment les deux minutes sont garanties

Chaque plan reçoit un budget en secondes dans la table `PLANS` de
`02-monter.sh`, dont la somme fait **120**. Le script mesure la durée réelle du
segment rendu puis applique un facteur `setpts` qui la ramène exactement au
budget.

Le total ne peut donc pas dériver : une campagne qui dure 2 min 35 et une qui
dure 5 minutes donnent le même montage. C'est ce qui rend le livrable
reproductible — et c'est vérifiable, le script affiche la durée finale.

Conséquence assumée : les plans sont accélérés, typiquement de 2 à 4 fois. Sur
une sortie de terminal c'est lisible, et c'est l'usage courant en
démonstration. Le plan 4, cœur de la démonstration, a le plus gros budget donc
la plus faible accélération.

## Les deux états

Le montage a besoin de **deux** séries de prises.

| État | Commande | Donne les plans |
|---|---|---|
| `20-vulnerable` | `./01-enregistrer.sh` | 1 à 5 |
| `30-corrige` | `ETAT_LAB=30-corrige ./01-enregistrer.sh --complet` | 6 |

L'option `--complet` enregistre la campagne entière en une prise. Elle est
indispensable pour le plan 6 : le dernier plan montre le **tableau
récapitulatif** avec la cascade de `ROMPUE`, or l'orchestrateur n'imprime le
récapitulatif que des phases qu'on lui demande. Invoqué phase par phase, il ne
rendrait qu'une ligne.

## Le piège du butin

L'orchestrateur archive le fichier de butin à chaque démarrage, pour qu'une
exécution précédente ne fasse jamais croire qu'une phase a réussi. Mais
enregistrer plan par plan signifie une invocation par phase : sans précaution,
le butin serait vidé entre chaque plan et tout s'arrêterait à la phase 2.

`01-enregistrer.sh` passe donc `GARDER_BUTIN=1` à partir de la phase 2, seule
la phase 1 partant de zéro. **Ne jamais utiliser `GARDER_BUTIN=1` ailleurs** :
un butin hérité d'une campagne antérieure ferait passer pour `REUSSIE` une
phase qui vient de casser, et c'est précisément le faux positif qui ruinerait
la comparaison du chapitre 7.

## Rapatrier le montage

```bash
scp -P 2222 -i ~/.ssh/pfa_lab_rsa ubuntu@127.0.0.1:~/video/montage-2min.mp4 video/
```

Par le tunnel de session managée — l'allowlist SSH ne s'applique pas.

## La voix

[narration.md](narration.md) donne le texte de chaque plan, calibré sur sa
durée. L'Enregistreur vocal de Windows 11 suffit ; enregistrer plan par plan,
jamais les deux minutes d'un coup.

## Ce qui reste manuel

- La voix off, et son assemblage dans l'application Photos.
- Les captures d'interface graphique — BloodHound, Server Manager — qui ne
  passent pas par un terminal et restent des captures d'écran.
