#!/usr/bin/env python3
"""
Schema d'architecture du laboratoire PFA deploye sur AWS.

Genere une figure aux icones officielles AWS a partir de la topologie decrite
dans infra/aws/. Le schema est ecrit en code, pas dessine : il reste donc
exact quand l'infrastructure change, et il fait partie du livrable 3
(« tout ce qui est fait en GUI doit exister en script »).

Dependances :
    apt-get install -y graphviz
    pip install diagrams

Utilisation :
    python3 architecture-aws.py [dossier_de_sortie]

Produit : architecture-aws.png et architecture-aws.pdf
Le PDF est la version a inclure dans le rapport LaTeX : c'est du vectoriel,
il reste net a n'importe quelle echelle d'impression.

Projet PFA - Sujet 2 : Advanced Active Directory Penetration Testing
"""

import sys
import os

from diagrams import Diagram, Cluster, Edge
from diagrams.aws.network import VPC, InternetGateway, PublicSubnet
from diagrams.generic.os import Windows, LinuxGeneral
from diagrams.onprem.client import User

# ---------------------------------------------------------------------------
# Topologie : doit rester synchronisee avec infra/aws/ et CLAUDE.md
# ---------------------------------------------------------------------------
DOMAIN = "pfa.local"
NETBIOS = "PFA"
CIDR = "10.10.10.0/24"
REGION = "us-east-1"
AZ = "us-east-1a"

IP_DC = "10.10.10.10"
IP_WS01 = "10.10.10.20"
IP_WS02 = "10.10.10.21"
IP_KALI = "10.10.10.100"

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else "."
OUT_NAME = os.path.join(OUT_DIR, "architecture-aws")

# ---------------------------------------------------------------------------
# Mise en page
# ---------------------------------------------------------------------------
graph_attr = {
    "fontsize": "16",
    "fontname": "DejaVu Sans",
    "bgcolor": "white",
    "pad": "0.6",
    "splines": "spline",
    "nodesep": "1.1",
    "ranksep": "1.4",
}

cluster_cloud = {
    "fontsize": "15",
    "fontname": "DejaVu Sans Bold",
    "bgcolor": "#FFFFFF",
    "pencolor": "#232F3E",
    "style": "dashed",
    "penwidth": "2",
    "margin": "22",
}

cluster_vpc = {
    "fontsize": "14",
    "fontname": "DejaVu Sans Bold",
    "bgcolor": "#F2F8FD",
    "pencolor": "#248814",
    "penwidth": "2",
    "margin": "20",
}

cluster_subnet = {
    "fontsize": "13",
    "fontname": "DejaVu Sans",
    "bgcolor": "#EAF5EA",
    "pencolor": "#7AA116",
    "style": "dashed",
    "margin": "18",
}

node_attr = {
    "fontsize": "12",
    "fontname": "DejaVu Sans",
}

# Couleurs des flux, pour qu'une legende soit lisible en noir et blanc aussi
C_ADMIN = "#CC3333"   # acces administrateur depuis l'exterieur
C_AD = "#1A73E8"      # trafic Active Directory
C_ATTACK = "#B8860B"  # trafic offensif
C_NET = "#6B6B6B"     # sortie Internet

with Diagram(
    f"Laboratoire {DOMAIN} — deploiement AWS ({REGION})",
    filename=OUT_NAME,
    outformat=["png", "pdf"],
    show=False,
    direction="TB",
    graph_attr=graph_attr,
    node_attr=node_attr,
):

    poste = User("Poste de l'etudiant\n(hors AWS)")

    with Cluster("AWS Cloud", graph_attr=cluster_cloud):
        with Cluster(f"Region {REGION}", graph_attr=cluster_cloud):

            igw = InternetGateway("pfa-lab-igw")

            with Cluster(
                f"VPC pfa-lab-vpc — {CIDR}\n"
                f"Jeu d'options DHCP : serveur DNS = {IP_DC} uniquement",
                graph_attr=cluster_vpc,
            ):
                vpc_dns = VPC(f"pfa-lab-dhcp\nDNS -> {IP_DC}")

                with Cluster(f"Sous-reseau pfa-lab-subnet — {AZ}",
                             graph_attr=cluster_subnet):

                    with Cluster("Domaine Active Directory",
                                 graph_attr=cluster_subnet):
                        dc01 = Windows(
                            f"DC01 — {IP_DC}\nAD DS + DNS\nForet {DOMAIN}"
                        )
                        ws01 = Windows(
                            f"WS01 — {IP_WS01}\nmembre du domaine"
                        )
                        ws02 = Windows(
                            f"WS02 — {IP_WS02}\nmembre, Server Core"
                        )

                    kali = LinuxGeneral(
                        f"KALI01 — {IP_KALI}\nattaquant, non joint\nseule IP publique"
                    )

    # -----------------------------------------------------------------------
    # Flux
    # -----------------------------------------------------------------------

    # Acces administrateur : une seule porte d'entree, depuis une seule IP
    poste >> Edge(
        label="  SSH 22 — source /32  ",
        color=C_ADMIN, penwidth="2.2", fontcolor=C_ADMIN, fontsize="11",
    ) >> kali

    # Les machines Windows n'ont aucune IP publique : on les atteint par tunnel
    kali >> Edge(
        label="  tunnels SSH -> RDP 3389  ",
        color=C_ADMIN, style="dashed", fontcolor=C_ADMIN, fontsize="11",
    ) >> dc01

    # Trafic Active Directory normal
    ws01 >> Edge(
        label="  Kerberos 88 · LDAP 389\n  SMB 445  ",
        color=C_AD, fontcolor=C_AD, fontsize="11",
    ) >> dc01
    ws02 >> Edge(color=C_AD) >> dc01

    # Trafic offensif
    kali >> Edge(
        label="  roasting · ACL · DCSync  ",
        color=C_ATTACK, style="bold", fontcolor=C_ATTACK, fontsize="11",
    ) >> dc01

    # Resolution de noms
    dc01 >> Edge(label="  zone autoritaire  ", color=C_AD,
                 style="dotted", fontcolor=C_AD, fontsize="10") >> vpc_dns

    # Sortie Internet
    kali >> Edge(label="  sortie Internet  ", color=C_NET,
                 style="dotted", fontcolor=C_NET, fontsize="10") >> igw

print(f"Genere : {OUT_NAME}.png et {OUT_NAME}.pdf")
