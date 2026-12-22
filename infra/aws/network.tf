# ---------------------------------------------------------------------------
# VPC : un seul subnet, une seule AZ, 10.10.10.0/24.
# Volontairement identique au segment VMware (VMnet2) pour que les scripts
# PowerShell et les commandes d'attaque soient interchangeables entre les
# deux environnements.
#
# AWS reserve 10.10.10.0, .1, .2, .3 et .255. La passerelle est .1 -- la meme
# adresse que l'hote VMware dans le lab local, ce qui n'est pas un hasard :
# les deux topologies restent superposables.
# ---------------------------------------------------------------------------

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "pfa-lab-vpc" }
}

resource "aws_subnet" "lab" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.vpc_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = false

  tags = { Name = "pfa-lab-subnet" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "pfa-lab-igw" }
}

resource "aws_route_table" "lab" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "pfa-lab-rt" }
}

resource "aws_route_table_association" "lab" {
  subnet_id      = aws_subnet.lab.id
  route_table_id = aws_route_table.lab.id
}

# ---------------------------------------------------------------------------
# DHCP option set : UN SEUL serveur DNS, le controleur de domaine.
#
# Pas de resolveur AWS en secondaire, pas de 8.8.8.8. Des qu'une machine
# Windows bascule sur un resolveur public, _ldap._tcp.dc._msdcs.pfa.local
# ne resout plus et la jonction au domaine echoue avec un message trompeur.
# C'est la cause numero 1 des labs AD qui ne demarrent pas.
#
# Consequence assumee : les machines Windows n'ont pas de resolution Internet.
# Elles n'en ont pas besoin -- les AMI Windows Server s'activent aupres du KMS
# AWS sur 169.254.169.250:1688, une adresse link-local qui ne demande aucun DNS,
# et l'installation d'AD DS se fait depuis les binaires locaux.
# ---------------------------------------------------------------------------

resource "aws_vpc_dhcp_options" "lab" {
  domain_name         = var.domain_name
  domain_name_servers = [var.ip_dc01]

  tags = { Name = "pfa-lab-dhcp" }
}

resource "aws_vpc_dhcp_options_association" "lab" {
  vpc_id          = aws_vpc.lab.id
  dhcp_options_id = aws_vpc_dhcp_options.lab.id
}

# ---------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------

# Tout est permis a l'interieur du lab. C'est le but : les attaques AD ont
# besoin de LDAP, Kerberos, SMB, RPC, WinRM et de ports RPC dynamiques.
# Le filtrage se fait a la frontiere du VPC, pas a l'interieur.
resource "aws_security_group" "lab_internal" {
  name        = "pfa-lab-internal"
  description = "Trafic interne du lab AD, sans restriction"
  vpc_id      = aws_vpc.lab.id

  tags = { Name = "pfa-lab-internal" }
}

resource "aws_vpc_security_group_ingress_rule" "internal_all" {
  security_group_id            = aws_security_group.lab_internal.id
  referenced_security_group_id = aws_security_group.lab_internal.id
  ip_protocol                  = "-1"
  description                  = "Tout protocole entre membres du lab"
}

resource "aws_vpc_security_group_egress_rule" "internal_all" {
  security_group_id = aws_security_group.lab_internal.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  description       = "Sortie libre (apt sur Kali, activation Windows)"
}

# Seule porte d'entree depuis Internet : SSH sur Kali, depuis TON IP seulement.
resource "aws_security_group" "kali_admin" {
  name        = "pfa-lab-kali-admin"
  description = "Acces administrateur a Kali depuis le poste etudiant"
  vpc_id      = aws_vpc.lab.id

  tags = { Name = "pfa-lab-kali-admin" }
}

resource "aws_vpc_security_group_ingress_rule" "kali_ssh" {
  # Supprimable des que SSM Session Manager est verifie : passer
  # enable_ssh_ingress a false laisse le lab sans aucun port entrant.
  count = var.enable_ssh_ingress ? 1 : 0

  security_group_id = aws_security_group.kali_admin.id
  cidr_ipv4         = var.my_ip_cidr
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  description       = "SSH depuis le poste etudiant - sert aussi de tunnel RDP"
}

# RDP optionnel vers les machines Windows, uniquement si tu passes
# assign_public_ip_windows a true. Par defaut cette regle ne sert a rien
# puisque les machines Windows n'ont pas d'IP publique.
resource "aws_security_group" "windows_admin" {
  count = var.assign_public_ip_windows ? 1 : 0

  name        = "pfa-lab-windows-admin"
  description = "RDP direct vers les machines Windows depuis le poste etudiant"
  vpc_id      = aws_vpc.lab.id

  tags = { Name = "pfa-lab-windows-admin" }
}

resource "aws_vpc_security_group_ingress_rule" "windows_rdp" {
  count = var.assign_public_ip_windows ? 1 : 0

  security_group_id = aws_security_group.windows_admin[0].id
  cidr_ipv4         = var.my_ip_cidr
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
  description       = "RDP depuis le poste etudiant"
}
