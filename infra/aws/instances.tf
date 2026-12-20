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

# AMI Kali officielle. 679593333241 est le compte editeur de Kali sur la
# Marketplace AWS. L'image est gratuite (tu ne paies que l'EC2) mais il faut
# avoir accepte l'abonnement une fois dans la console, sinon le lancement
# echoue avec OptInRequired. Voir README.
data "aws_ami" "kali" {
  count = var.kali_ami_id == "" ? 1 : 0

  most_recent = true
  owners      = ["679593333241"]

  filter {
    name   = "name"
    values = ["kali-last-snapshot-amd64-*"]
  }
}

locals {
  kali_ami = var.kali_ami_id != "" ? var.kali_ami_id : data.aws_ami.kali[0].id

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
    encrypted   = true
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
    encrypted   = true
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
    encrypted   = true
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

  tags = {
    Name = "WS02"
    Role = "member-pivot"
  }
}

# ---------------------------------------------------------------------------
# KALI01 - attaquant. Seule machine avec une IP publique.
# ---------------------------------------------------------------------------

resource "aws_instance" "kali01" {
  ami                         = local.kali_ami
  instance_type               = var.instance_type_kali
  subnet_id                   = aws_subnet.lab.id
  private_ip                  = var.ip_kali
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true

  vpc_security_group_ids = [
    aws_security_group.lab_internal.id,
    aws_security_group.kali_admin.id,
  ]

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_gb_kali
    encrypted   = true
  }

  user_data = templatefile("${path.module}/userdata/kali.sh.tftpl", {
    dc_ip       = var.ip_dc01
    domain_name = var.domain_name
  })

  user_data_replace_on_change = false

  tags = {
    Name = "KALI01"
    Role = "attacker"
  }
}
