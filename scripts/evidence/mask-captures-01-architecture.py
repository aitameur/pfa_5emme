#!/usr/bin/env python3
"""
Range les captures du chapitre 1 selon la convention de nommage, et caviarde
le strict necessaire.

PRINCIPE
--------
On ne masque que ce dont la divulgation nuit, et rien d'autre. Un rapport
illisible a force de rectangles noirs ne prouve plus rien, et le correcteur
ne peut plus recouper les figures entre elles.

Ce qui reste VISIBLE, deliberement :

  - les adresses IP privees (10.10.10.0/24) : c'est l'objet meme de la figure,
    elles prouvent que le deploiement correspond au schema d'architecture ;
  - le nom de l'etudiant et son identifiant AWS Academy : le rapport porte son
    nom en couverture, les masquer n'aurait aucun sens ;
  - les identifiants de ressources (vpc-, sg-, dopt-, i-, sgr-, rtb-) : ils ne
    sont exploitables que depuis le compte lui-meme, et ils permettent de
    recouper les figures ;
  - l'adresse IP publique de la machine attaquante : ephemere, elle change a
    chaque redemarrage et disparait au terraform destroy.

Ce qui est MASQUE :

  - l'adresse IP publique personnelle de l'etudiant (colonne Source du
    security group). Ce n'est pas une donnee du laboratoire : elle designe sa
    connexion Internet, donc son operateur et sa region. Le rapport a besoin
    de montrer que la source est un /32, pas lequel.
  - l'identifiant de compte AWS. AWS ne le classe pas comme secret, mais il
    permet l'enumeration de roles entre comptes et sert aux tentatives
    d'ingenierie sociale aupres du support. Reflexe de rapport professionnel ;
    le risque reel est faible sur un compte Learner Lab detruit a la fin.

Pour tout afficher sans aucun caviardage, passer --sans-masquage.
"""

import argparse
import os
import sys

from PIL import Image, ImageDraw

BASE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "evidence", "01-architecture",
)

MASK = (24, 28, 38)  # gris tres sombre : lit comme un caviardage volontaire

# Zones en coordonnees pixels relevees sur chaque image (x1, y1, x2, y2).
# Le bandeau en haut a droite tient sur deux lignes : la premiere porte
# l'identifiant de compte, la seconde le nom de l'etudiant. On ne noircit
# que la premiere.
JOBS = [
    {
        "src": "Screenshot 2026-12-22 112130.png",
        "dst": "01-instances-ec2.png",
        "boxes": [(1712, 70, 1908, 92)],  # ligne Account ID seulement
    },
    {
        "src": "Screenshot 2026-12-22 111510.png",
        "dst": "02-dhcp-option-set.png",
        "boxes": [
            (1714, 70, 1912, 92),    # ligne Account ID
            (1066, 344, 1184, 366),  # champ Owner
        ],
    },
    {
        "src": "Screenshot 2026-12-22 112241.png",
        "dst": "03-vpc-resource-map.png",
        "boxes": [
            (1712, 70, 1906, 92),    # ligne Account ID
            (426, 410, 534, 430),    # champ Owner ID
            (1500, 410, 1590, 430),  # identifiant de compte dans l'ARN
        ],
    },
    {
        "src": "Screenshot 2026-12-22 111744.png",
        "dst": "04-security-group-kali-admin.png",
        "boxes": [
            (1712, 70, 1910, 92),    # ligne Account ID
            (426, 284, 534, 304),    # champ Owner
            (1406, 472, 1514, 494),  # Source : IP publique personnelle
        ],
    },
    {
        "src": "Screenshot 2026-12-22 111356.png",
        "dst": "_rejete-instances-sans-ip-privees.png",
        "boxes": [(1712, 70, 1910, 92)],
    },
]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sans-masquage", action="store_true",
                    help="copie les captures telles quelles, sans rien noircir")
    args = ap.parse_args()

    if not os.path.isdir(BASE):
        sys.exit("Dossier introuvable : %s" % BASE)

    for job in JOBS:
        src = os.path.join(BASE, job["src"])
        dst = os.path.join(BASE, job["dst"])

        if not os.path.exists(src):
            print("  ABSENT : %s" % job["src"])
            continue

        im = Image.open(src).convert("RGB")
        w, h = im.size
        applied = 0

        if not args.sans_masquage:
            draw = ImageDraw.Draw(im)
            for (x1, y1, x2, y2) in job["boxes"]:
                x1, x2 = max(0, min(x1, w)), max(0, min(x2, w))
                y1, y2 = max(0, min(y1, h)), max(0, min(y2, h))
                if x2 > x1 and y2 > y1:
                    draw.rectangle([x1, y1, x2, y2], fill=MASK)
                    applied += 1

        im.save(dst, "PNG", optimize=True)
        print("  %-42s -> %-40s (%d zone(s))" % (job["src"], job["dst"], applied))


if __name__ == "__main__":
    main()
