# ---------------------------------------------------------------------------
# Region et acces
# ---------------------------------------------------------------------------

variable "region" {
  description = <<-EOT
    Region AWS.

    us-east-1 par defaut : les comptes AWS Academy Learner Lab sont
    VERROUILLES sur cette region. Toute autre valeur fera echouer le apply
    avec UnauthorizedOperation.

    Sur un compte AWS classique, eu-west-3 (Paris) donnerait une bien
    meilleure latence RDP depuis l'Europe et le Maghreb.
  EOT
  type        = string
  default     = "us-east-1"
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
  description = <<-EOT
    Contenu de ta cle publique SSH, pour l'acces a la machine attaquante.

    ELLE DOIT ETRE RSA, pas ED25519. AWS chiffre le mot de passe
    Administrateur des instances Windows avec cette cle publique et ne
    supporte que RSA pour cet usage : une cle ED25519 fait echouer
    RunInstances avec "ED25519 key pairs are not supported with Windows AMIs".

    Generation :
      ssh-keygen -t rsa -b 4096 -f ~/.ssh/pfa_lab_rsa -N "" -C "pfa-lab"
  EOT
  type        = string

  validation {
    condition     = startswith(var.ssh_public_key, "ssh-rsa ")
    error_message = "La cle doit etre RSA (ssh-rsa ...). AWS refuse ED25519 sur les AMI Windows."
  }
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
  description = <<-EOT
    Arret automatique quotidien via EventBridge Scheduler.

    DESACTIVE PAR DEFAUT a cause des comptes AWS Academy Learner Lab : le role
    voclabs ne peut pas creer de role IAM, or le planificateur en exige un. Le
    apply echouerait sur AccessDenied.

    Ce n'est pas grave en Learner Lab : la session du lab s'arrete d'elle-meme
    au bout de quelques heures et ARRETE les instances. Le garde-fou est deja
    la, impose par la plateforme.

    Sur un compte AWS classique, passe a true : c'est la protection la plus
    utile du module.
  EOT
  type        = bool
  default     = false
}

variable "enable_budget" {
  description = <<-EOT
    Alerte budgetaire AWS Budgets.

    DESACTIVE PAR DEFAUT : exige des droits de facturation que les comptes
    etudiants et sandbox n'accordent pas. En Learner Lab, le budget restant
    s'affiche directement sur la page du lab.
  EOT
  type        = bool
  default     = false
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

# ---------------------------------------------------------------------------
# Compatibilite sandbox
# ---------------------------------------------------------------------------

variable "ebs_encrypted" {
  description = <<-EOT
    Chiffrement des volumes EBS avec la cle KMS geree par AWS (aws/ebs).

    DESACTIVE PAR DEFAUT : certains comptes sandbox restreignent KMS, ce qui
    fait echouer le lancement des instances. Le lab ne contient aucune donnee
    reelle, donc le chiffrement au repos n'y apporte rien.

    Passe a true sur un compte AWS classique.
  EOT
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Machine d'attaque
# ---------------------------------------------------------------------------

variable "attacker_os" {
  description = <<-EOT
    Image de la machine d'attaque.

    "ubuntu" (defaut) : Ubuntu 24.04 LTS de Canonical. AMI publique ordinaire,
    donc lancable dans un compte AWS Academy Learner Lab. Les outils sont
    installes par le user data : nmap, ldap-utils, netexec, impacket,
    bloodhound-ce, certipy, kerbrute. Compter 5 a 10 minutes au premier
    demarrage.

    "kali" : l'AMI Kali officielle, tout est deja installe. Elle vient de la
    Marketplace AWS : sur un compte classique il faut accepter l'abonnement
    gratuit une fois, et en Learner Lab elle echouera -- le role voclabs n'a
    pas le droit aws-marketplace:Subscribe.
  EOT
  type        = string
  default     = "ubuntu"

  validation {
    condition     = contains(["ubuntu", "kali"], var.attacker_os)
    error_message = "Valeurs acceptees : ubuntu ou kali."
  }
}

variable "ssh_private_key_path" {
  description = <<-EOT
    Chemin de la cle privee correspondant a ssh_public_key, tel qu'il sera
    ecrit dans les commandes affichees par les outputs. Purement cosmetique :
    Terraform ne lit jamais ce fichier.
  EOT
  type        = string
  default     = "~/.ssh/pfa_lab_rsa"
}

variable "ssm_instance_profile" {
  description = <<-EOT
    Profil d'instance a attacher a la machine attaquante pour activer
    AWS Systems Manager Session Manager.

    Pourquoi : SSM permet d'ouvrir un transfert de port vers les machines du
    lab SANS AUCUNE REGLE ENTRANTE. L'agent SSM sort vers les endpoints AWS,
    il n'ecoute rien. On peut donc supprimer la regle SSH 22 et fermer
    completement le security group en entree.

    Avantages sur le tunnel SSH :
      - zero port ouvert, donc rien a scanner ;
      - fonctionne quelle que soit l'adresse IP source, donc plus besoin de
        mettre a jour my_ip_cidr quand la connexion change ;
      - authentification par identifiants AWS, pas par fichier de cle ;
      - chaque session est tracee dans CloudTrail.

    Sur AWS Academy Learner Lab, le seul profil utilisable est
    "LabInstanceProfile" (role LabRole) : le role voclabs ne peut pas en creer.

    Reserve a documenter dans le rapport : attacher ce profil depose des
    identifiants AWS accessibles par le service de metadonnees de l'instance.
    KALI01 n'est pas membre du domaine vulnerable et n'est joignable que par
    l'etudiant, donc le risque reste faible.

    Mettre "" pour ne pas attacher de profil.
  EOT
  type        = string
  default     = "LabInstanceProfile"
}

variable "enable_ssh_ingress" {
  description = <<-EOT
    Ouvre SSH 22 vers la machine attaquante depuis my_ip_cidr.

    Passer a false une fois SSM verifie fonctionnel : le laboratoire n'a alors
    plus aucun port ouvert en entree. C'est l'etat a montrer dans le chapitre
    durcissement du rapport.

    Garde-le a true tant que SSM n'est pas confirme, sous peine de perdre
    l'acces a l'instance.
  EOT
  type        = bool
  default     = true
}
