output "kali_public_ip" {
  description = "IP publique de KALI01, seule porte d'entree du lab."
  value       = aws_instance.kali01.public_ip
}

output "ssh_kali" {
  description = "Connexion a Kali."
  value       = "ssh -i ${var.ssh_private_key_path} ${local.attacker_user}@${aws_instance.kali01.public_ip}"
}

output "rdp_tunnels" {
  description = <<-EOT
    Tunnels SSH pour atteindre les machines Windows, qui n'ont aucune IP
    publique. Lance la commande, puis connecte mstsc sur 127.0.0.1:<port>.
  EOT
  value = {
    dc01 = "ssh -i ${var.ssh_private_key_path} -N -L 13389:${var.ip_dc01}:3389 ${local.attacker_user}@${aws_instance.kali01.public_ip}   # puis mstsc /v:127.0.0.1:13389"
    ws01 = "ssh -i ${var.ssh_private_key_path} -N -L 23389:${var.ip_ws01}:3389 ${local.attacker_user}@${aws_instance.kali01.public_ip}   # puis mstsc /v:127.0.0.1:23389"
    ws02 = "ssh -i ${var.ssh_private_key_path} -N -L 33389:${var.ip_ws02}:3389 ${local.attacker_user}@${aws_instance.kali01.public_ip}   # puis mstsc /v:127.0.0.1:33389"
  }
}

output "bloodhound_tunnel" {
  description = "Tunnel vers l'interface BloodHound CE qui tourne sur Kali."
  value       = "ssh -i ${var.ssh_private_key_path} -N -L 8080:127.0.0.1:8080 ${local.attacker_user}@${aws_instance.kali01.public_ip}   # puis http://127.0.0.1:8080"
}

output "instance_ids" {
  description = "Identifiants des 4 instances, pour les commandes start/stop groupees."
  value       = local.lab_instance_ids
}

output "start_all" {
  description = "Demarrer tout le lab."
  value       = "aws ec2 start-instances --region ${var.region} --instance-ids ${join(" ", local.lab_instance_ids)}"
}

output "stop_all" {
  description = "Arreter tout le lab. A lancer des que tu as fini : c'est la seule chose qui protege le budget."
  value       = "aws ec2 stop-instances --region ${var.region} --instance-ids ${join(" ", local.lab_instance_ids)}"
}

output "domain" {
  description = "Identite du domaine deploye."
  value = {
    fqdn    = var.domain_name
    netbios = var.domain_netbios
    dc_ip   = var.ip_dc01
    admin   = "${var.domain_netbios}\\Administrator"
  }
}

output "ec2_original_passwords" {
  description = <<-EOT
    Mots de passe Administrateur generes par EC2 au premier demarrage,
    chiffres avec ta cle. Ils ne servent QUE si l'etape 1 du user data a
    echoue : sinon le mot de passe reel est celui de ton terraform.tfvars.
    Dechiffrement : aws ec2 get-password-data --instance-id <id> --priv-launch-key <cle.pem>
  EOT
  value = {
    dc01 = "aws ec2 get-password-data --region ${var.region} --instance-id ${aws_instance.dc01.id} --priv-launch-key ${var.ssh_private_key_path} --query PasswordData --output text"
    ws01 = "aws ec2 get-password-data --region ${var.region} --instance-id ${aws_instance.ws01.id} --priv-launch-key ${var.ssh_private_key_path} --query PasswordData --output text"
    ws02 = "aws ec2 get-password-data --region ${var.region} --instance-id ${aws_instance.ws02.id} --priv-launch-key ${var.ssh_private_key_path} --query PasswordData --output text"
  }
}

output "cout_estime" {
  description = <<-EOT
    Ordre de grandeur du cout, types par defaut, tarif on-demand us-east-1.
    A recouper avec le calculateur AWS : les prix changent.

    Deux postes a ne pas confondre :
      - les instances et l'IPv4 publique ne sont factures QUE machines allumees,
      - les volumes EBS sont factures en permanence, meme instances arretees.
    D'ou l'interet de "terraform destroy" en fin de projet, pas seulement d'un stop.
  EOT
  value = {
    region = var.region

    par_heure_allume = {
      "DC01   (${var.instance_type_dc}, Windows)"              = "0.0608 USD/h"
      "WS01   (${var.instance_type_ws01}, Windows)"            = "0.0608 USD/h"
      "WS02   (${var.instance_type_ws02}, Windows)"            = "0.0304 USD/h"
      "KALI01 (${var.instance_type_kali}, ${var.attacker_os})" = "0.0416 USD/h"
      "IPv4 publique (KALI01)"                                 = "0.0050 USD/h"
      "TOTAL"                                                  = "~0.20 USD/h"
    }

    permanent = {
      "EBS gp3, 110 Go au total" = "~8.80 USD/mois, soit ~0.29 USD/jour"
    }

    budget_50_usd = "~8.80 USD de stockage sur un mois, il reste ~41 USD, soit environ 200 h de lab allume"
  }
}
