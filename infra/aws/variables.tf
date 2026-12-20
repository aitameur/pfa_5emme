# ---------------------------------------------------------------------------
# Region et acces
# ---------------------------------------------------------------------------

variable "region" {
  description = "Region AWS. eu-west-3 (Paris) pour la latence RDP depuis l'Europe/Maghreb."
  type        = string
  default     = "eu-west-3"
}

variable "my_ip_cidr" {
  description = <<-EOT
    TON adresse IP publique en /32, seule autorisee a joindre Kali en SSH.
    Recupere-la avec : curl -s https://checkip.amazonaws.com
    Ne mets JAMAIS 0.0.0.0/0 ici.
  EOT
  type        = string

  validation {
    condition     = var.my_ip_cidr != "0.0.0.0/0"
    error_message = "Refuse : 0.0.0.0/0 exposerait Kali au monde entier."
  }
}

variable "ssh_public_key" {
  description = "Contenu de ta cle publique SSH (ssh-ed25519 AAAA...), pour l'acces a Kali."
  type        = string
}

# ---------------------------------------------------------------------------
# Domaine
# ---------------------------------------------------------------------------

variable "domain_name" {
  description = "FQDN du domaine AD."
  type        = string
  default     = "pfa.local"
}

variable "domain_netbios" {
  description = "Nom NetBIOS du domaine."
  type        = string
  default     = "PFA"
}

variable "domain_admin_password" {
  description = <<-EOT
    Mot de passe du compte Administrateur / Domain Admin.
    DOIT respecter la complexite Windows : 12+ caracteres, majuscule, minuscule, chiffre, symbole.
    Ce mot de passe n'est PAS une des faiblesses volontaires du lab : garde-le fort.
  EOT
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.domain_admin_password) >= 12 && !can(regex("[\\x22\\x27]", var.domain_admin_password))
    error_message = "12 caracteres minimum, sans guillemet simple ni double : ils casseraient les scripts PowerShell."
  }
}

variable "dsrm_password" {
  description = "Mot de passe DSRM (Directory Services Restore Mode) du controleur de domaine."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.dsrm_password) >= 12 && !can(regex("[\\x22\\x27]", var.dsrm_password))
    error_message = "12 caracteres minimum, sans guillemet simple ni double : ils casseraient les scripts PowerShell."
  }
}

# ---------------------------------------------------------------------------
# Reseau
# ---------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "CIDR du VPC. Identique au segment VMware pour que les scripts soient interchangeables."
  type        = string
  default     = "10.10.10.0/24"
}

variable "ip_dc01" {
  type    = string
  default = "10.10.10.10"
}

variable "ip_ws01" {
  type    = string
  default = "10.10.10.20"
}

variable "ip_ws02" {
  type    = string
  default = "10.10.10.21"
}

variable "ip_kali" {
  type    = string
  default = "10.10.10.100"
}

# ---------------------------------------------------------------------------
# Dimensionnement - pense a ton budget de 50 $
# ---------------------------------------------------------------------------

variable "instance_type_dc" {
  description = "DC01. t3.medium = 4 Go, minimum vivable pour Server 2022 avec interface graphique."
  type        = string
  default     = "t3.medium"
}

variable "instance_type_ws01" {
  description = "WS01, le poste visible sur les captures d'ecran."
  type        = string
  default     = "t3.medium"
}

variable "instance_type_ws02" {
  description = "WS02, simple cible de pivot en Server Core : 2 Go suffisent."
  type        = string
  default     = "t3.small"
}

variable "instance_type_kali" {
  description = "KALI01. t3.medium tient BloodHound CE + Neo4j; t3.large si c'est trop juste."
  type        = string
  default     = "t3.medium"
}

variable "root_volume_gb_windows" {
  description = "30 Go est le minimum des AMI Windows Server."
  type        = number
  default     = 30
}

variable "root_volume_gb_kali" {
  type    = number
  default = 20
}

variable "kali_ami_id" {
  description = <<-EOT
    Laisse vide pour une resolution automatique de la derniere AMI Kali officielle.
    Renseigne un ami-xxxx si la resolution echoue (voir README, section AMI Kali).
  EOT
  type        = string
  default     = ""
}

variable "assign_public_ip_windows" {
  description = <<-EOT
    false (defaut) : les machines Windows n'ont aucune IP publique. RDP passe par un
    tunnel SSH via Kali. C'est gratuit et ca n'expose aucun port RDP sur Internet.
    true : +0,005 $/h par IPv4 publique, et RDP expose. A eviter.
  EOT
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Garde-fous de cout
# ---------------------------------------------------------------------------

variable "auto_stop_cron" {
  description = <<-EOT
    Arret automatique quotidien de toutes les instances. C'est le garde-fou qui
    evite de bruler les 50 $ en une nuit d'oubli.
    Format EventBridge Scheduler. Defaut : tous les jours a 21h00.
  EOT
  type        = string
  default     = "cron(0 21 * * ? *)"
}

variable "auto_stop_timezone" {
  type    = string
  default = "Europe/Paris"
}

variable "enable_auto_stop" {
  type    = bool
  default = true
}

variable "enable_budget" {
  description = <<-EOT
    Alerte budgetaire AWS Budgets. Necessite des droits de facturation que les
    comptes etudiants/sandbox n'accordent pas toujours : passe a false si le
    terraform apply echoue sur cette ressource.
  EOT
  type        = bool
  default     = true
}

variable "budget_limit_usd" {
  type    = string
  default = "40"
}

variable "budget_alert_email" {
  description = "Email qui recoit les alertes de budget. Vide = pas d'alerte email."
  type        = string
  default     = ""
}
