# ---------------------------------------------------------------------------
# AMI
# ---------------------------------------------------------------------------

data "aws_ami" "windows_2022_full" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["Windows_Server-2022-English-Full-Base-*"]
  }
}

data "aws_ami" "windows_2022_core" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["Windows_Server-2022-English-Core-Base-*"]
  }
}

# --- Machine d'attaque ------------------------------------------------------
#
# Deux images possibles, pilotees par var.attacker_os.
#
# "ubuntu" (defaut) : Ubuntu 24.04 LTS publie par Canonical. C'est une AMI
#   publique ordinaire, donc utilisable dans un compte AWS Academy Learner
#   Lab, qui n'a PAS le droit de souscrire sur la Marketplace. Les outils
#   (netexec, impacket, bloodhound, certipy) sont installes par le user data.
#
# "kali" : l'AMI Kali officielle. Plus confortable -- tout est deja la -- mais
#   elle vient de la Marketplace. Sur un compte classique il faut accepter
#   l'abonnement gratuit une fois dans la console, sinon le lancement echoue
#   avec OptInRequired. En Learner Lab, elle echouera quoi qu'il arrive.

data "aws_ami" "ubuntu_2404" {
  count = (var.kali_ami_id == "" && var.attacker_os == "ubuntu") ? 1 : 0

  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

data "aws_ami" "kali" {
  count = (var.kali_ami_id == "" && var.attacker_os == "kali") ? 1 : 0

  most_recent = true
  owners      = ["679593333241"] # editeur Kali sur la Marketplace AWS

  filter {
    name   = "name"
    values = ["kali-last-snapshot-amd64-*"]
  }
}

locals {
  attacker_ami = (
    var.kali_ami_id != "" ? var.kali_ami_id :
    var.attacker_os == "kali" ? data.aws_ami.kali[0].id :
    data.aws_ami.ubuntu_2404[0].id
  )

  attacker_user = var.attacker_os == "kali" ? "kali" : "ubuntu"

  attacker_userdata = var.attacker_os == "kali" ? "kali.sh.tftpl" : "attacker-ubuntu.sh.tftpl"

  windows_sg_ids = compact([
    aws_security_group.lab_internal.id,
    var.assign_public_ip_windows ? aws_security_group.windows_admin[0].id : "",
  ])
}

resource "aws_key_pair" "lab" {
  key_name   = "pfa-lab-key"
  public_key = var.ssh_public_key
}

# ---------------------------------------------------------------------------
# DC01 - controleur de domaine
#
# Note importante : l'IP fixe est portee par l'ENI (private_ip), PAS par une
# configuration statique dans Windows. Ne JAMAIS passer une carte reseau EC2
# en IP statique cote invite : l'instance perd le reseau au redemarrage.
# Windows reste en DHCP, AWS lui sert toujours la meme adresse.
# ---------------------------------------------------------------------------

resource "aws_instance" "dc01" {
  ami                         = data.aws_ami.windows_2022_full.id
  instance_type               = var.instance_type_dc
  subnet_id                   = aws_subnet.lab.id
  private_ip                  = var.ip_dc01
  vpc_security_group_ids      = local.windows_sg_ids
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = var.assign_public_ip_windows
  get_password_data           = true

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb_windows
    encrypted   = var.ebs_encrypted
  }

  user_data = templatefile("${path.module}/userdata/dc01.ps1.tftpl", {
    computer_name  = "DC01"
    admin_password = var.domain_admin_password
    dsrm_password  = var.dsrm_password
    domain_name    = var.domain_name
    domain_netbios = var.domain_netbios
  })

  # Un changement de user_data ne doit pas detruire un DC deja promu.
  user_data_replace_on_change = false

  # ---------------------------------------------------------------------
  # Garde-fou contre la destruction accidentelle.
  #
  # Les sources de donnees AMI ci-dessus utilisent "most_recent = true".
  # Amazon republie ses images Windows chaque mois ; le jour ou elle change,
  # "terraform apply" verrait un nouvel "ami" et, l'AMI n'etant pas modifiable
  # a chaud, DETRUIRAIT puis recreerait l'instance. Sur DC01 cela effacerait
  # l'annuaire entier : OU, comptes, groupes, GPO, ACL, soit des heures de
  # travail et toutes les preuves deja collectees.
  #
  # ignore_changes garde l'AMI figee a celle du deploiement initial. Pour
  # repartir volontairement d'une image neuve :
  #   terraform apply -replace=aws_instance.dc01
  # ---------------------------------------------------------------------
  lifecycle {
    ignore_changes = [ami]
  }

  tags = {
    Name = "DC01"
    Role = "domain-controller"
  }
}

# ---------------------------------------------------------------------------
# WS01 - poste principal (Desktop Experience, celui des captures d'ecran)
# ---------------------------------------------------------------------------

resource "aws_instance" "ws01" {
  ami                         = data.aws_ami.windows_2022_full.id
  instance_type               = var.instance_type_ws01
  subnet_id                   = aws_subnet.lab.id
  private_ip                  = var.ip_ws01
  vpc_security_group_ids      = local.windows_sg_ids
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = var.assign_public_ip_windows
  get_password_data           = true

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb_windows
    encrypted   = var.ebs_encrypted
  }

  user_data = templatefile("${path.module}/userdata/member.ps1.tftpl", {
    computer_name  = "WS01"
    admin_password = var.domain_admin_password
    domain_name    = var.domain_name
    domain_netbios = var.domain_netbios
    dc_ip          = var.ip_dc01
  })

  user_data_replace_on_change = false
  depends_on                  = [aws_instance.dc01]

  # ---------------------------------------------------------------------
  # Garde-fou contre la destruction accidentelle.
  #
  # Les sources de donnees AMI ci-dessus utilisent "most_recent = true".
  # Amazon republie ses images Windows chaque mois ; le jour ou elle change,
  # "terraform apply" verrait un nouvel "ami" et, l'AMI n'etant pas modifiable
  # a chaud, DETRUIRAIT puis recreerait l'instance. Sur DC01 cela effacerait
  # l'annuaire entier : OU, comptes, groupes, GPO, ACL, soit des heures de
  # travail et toutes les preuves deja collectees.
  #
  # ignore_changes garde l'AMI figee a celle du deploiement initial. Pour
  # repartir volontairement d'une image neuve :
  #   terraform apply -replace=aws_instance.ws01
  # ---------------------------------------------------------------------
  lifecycle {
    ignore_changes = [ami]
  }

  tags = {
    Name = "WS01"
    Role = "member-workstation"
  }
}

# ---------------------------------------------------------------------------
# WS02 - cible de pivot, en Server Core pour economiser la RAM et le budget
# ---------------------------------------------------------------------------

resource "aws_instance" "ws02" {
  ami                         = data.aws_ami.windows_2022_core.id
  instance_type               = var.instance_type_ws02
  subnet_id                   = aws_subnet.lab.id
  private_ip                  = var.ip_ws02
  vpc_security_group_ids      = local.windows_sg_ids
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = var.assign_public_ip_windows
  get_password_data           = true

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb_windows
    encrypted   = var.ebs_encrypted
  }

  user_data = templatefile("${path.module}/userdata/member.ps1.tftpl", {
    computer_name  = "WS02"
    admin_password = var.domain_admin_password
    domain_name    = var.domain_name
    domain_netbios = var.domain_netbios
    dc_ip          = var.ip_dc01
  })

  user_data_replace_on_change = false
  depends_on                  = [aws_instance.dc01]

  # ---------------------------------------------------------------------
  # Garde-fou contre la destruction accidentelle.
  #
  # Les sources de donnees AMI ci-dessus utilisent "most_recent = true".
  # Amazon republie ses images Windows chaque mois ; le jour ou elle change,
  # "terraform apply" verrait un nouvel "ami" et, l'AMI n'etant pas modifiable
  # a chaud, DETRUIRAIT puis recreerait l'instance. Sur DC01 cela effacerait
  # l'annuaire entier : OU, comptes, groupes, GPO, ACL, soit des heures de
  # travail et toutes les preuves deja collectees.
  #
  # ignore_changes garde l'AMI figee a celle du deploiement initial. Pour
  # repartir volontairement d'une image neuve :
  #   terraform apply -replace=aws_instance.ws02
  # ---------------------------------------------------------------------
  lifecycle {
    ignore_changes = [ami]
  }

  tags = {
    Name = "WS02"
    Role = "member-pivot"
  }
}

# ---------------------------------------------------------------------------
# KALI01 - attaquant. Seule machine avec une IP publique.
# ---------------------------------------------------------------------------

resource "aws_instance" "kali01" {
  ami                         = local.attacker_ami
  instance_type               = var.instance_type_kali
  subnet_id                   = aws_subnet.lab.id
  private_ip                  = var.ip_kali
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true

  # Active AWS Systems Manager Session Manager : transfert de port vers les
  # machines du lab sans aucune regle entrante. Voir var.ssm_instance_profile.
  iam_instance_profile = var.ssm_instance_profile != "" ? var.ssm_instance_profile : null

  vpc_security_group_ids = [
    aws_security_group.lab_internal.id,
    aws_security_group.kali_admin.id,
  ]

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb_kali
    encrypted   = var.ebs_encrypted
  }

  user_data = templatefile("${path.module}/userdata/${local.attacker_userdata}", {
    dc_ip       = var.ip_dc01
    domain_name = var.domain_name
  })

  user_data_replace_on_change = false

  # ---------------------------------------------------------------------
  # Garde-fou contre la destruction accidentelle.
  #
  # Les sources de donnees AMI ci-dessus utilisent "most_recent = true".
  # Amazon republie ses images Windows chaque mois ; le jour ou elle change,
  # "terraform apply" verrait un nouvel "ami" et, l'AMI n'etant pas modifiable
  # a chaud, DETRUIRAIT puis recreerait l'instance. Sur DC01 cela effacerait
  # l'annuaire entier : OU, comptes, groupes, GPO, ACL, soit des heures de
  # travail et toutes les preuves deja collectees.
  #
  # ignore_changes garde l'AMI figee a celle du deploiement initial. Pour
  # repartir volontairement d'une image neuve :
  #   terraform apply -replace=aws_instance.kali01
  # ---------------------------------------------------------------------
  lifecycle {
    ignore_changes = [ami]
  }

  tags = {
    Name = "KALI01"
    Role = "attacker"
  }
}
