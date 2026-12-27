# Vidéo de démonstration

Livrable 5 du sujet : **2 minutes**.

- `rushes/` — enregistrements bruts, non versionnés (trop lourds).
- `montage-2min.mp4` — le livrable.

## Comment elle se fabrique

La chaîne est **automatisée** et tourne sur KALI01 :
[../scripts/05-video/](../scripts/05-video/). Trois commandes.

```bash
./00-preparer.sh
```

```bash
./01-enregistrer.sh
```

```bash
./02-monter.sh
```

Les deux minutes sont garanties par construction : chaque plan a un budget en
secondes dont la somme fait 120, et le script recale temporellement chaque
segment sur son budget. Détail dans
[../scripts/05-video/README.md](../scripts/05-video/README.md).

Le texte de la voix off, chronométré plan par plan, est dans
[../scripts/05-video/narration.md](../scripts/05-video/narration.md).

## Ce qui reste manuel

- La voix off — Enregistreur vocal de Windows 11, puis assemblage dans
  l'application **Photos**.
- Les captures d'interface graphique (BloodHound, Server Manager), qui ne
  passent pas par un terminal.

## Pourquoi pas la capture d'écran

La Xbox Game Bar reste installée sur le poste, mais elle n'est plus le chemin
principal : un clic dans la console Windows fige la sortie, la police du
terminal passe mal la recompression, et la résolution dépend de la fenêtre.
`asciinema` enregistre le flux du terminal et supprime les trois problèmes.

Le plan de montage détaillé et le mode opératoire des deux séances sont dans
[../lab/08-mode-operatoire-video-et-durcissement.md](../lab/08-mode-operatoire-video-et-durcissement.md).
