<#
.SYNOPSIS
    Socle commun a tous les scripts du laboratoire : configuration, journalisation,
    helpers idempotents.

.DESCRIPTION
    A sourcer en debut de chaque script :  . "$PSScriptRoot\00-common.ps1"

    Tous les scripts du lab sont IDEMPOTENTS : les relancer ne casse rien et ne
    cree pas de doublons. C'est indispensable quand on restaure un snapshot et
    qu'on rejoue une partie de la configuration.
#>

#Requires -Version 5.1
#Requires -Modules ActiveDirectory

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Configuration du laboratoire
# ---------------------------------------------------------------------------

$script:Lab = @{
    DomainFqdn    = 'pfa.local'
    DomainNetbios = 'PFA'

    # Mot de passe applique aux comptes crees en phase 1. Fort a dessein :
    # les faiblesses sont introduites en phase 2, jamais ici.
    StrongPassword = 'Str0ng-Lab-P@ssw0rd-2026!'

    # Racine de l'arborescence metier
    RootOuName = 'PFA'

    LogDirectory = 'C:\lab\logs'
}

# DistinguishedName du domaine, lu a chaud plutot que code en dur :
# les scripts restent valables si le domaine est renomme.
function Get-LabDomainDN {
    (Get-ADDomain).DistinguishedName
}

function Get-LabOuPath {
    param(
        [Parameter(Mandatory)][string]$Path   # ex: 'Utilisateurs/IT'
    )
    $dn = Get-LabDomainDN
    $parts = $Path -split '/' | Where-Object { $_ }
    [array]::Reverse($parts)
    $ouChain = ($parts | ForEach-Object { "OU=$_" }) -join ','
    if ($ouChain) {
        return "$ouChain,OU=$($script:Lab.RootOuName),$dn"
    }
    return "OU=$($script:Lab.RootOuName),$dn"
}

# ---------------------------------------------------------------------------
# Journalisation
# ---------------------------------------------------------------------------

function Write-LabLog {
    param(
        # AllowEmptyString : Write-LabLog '' sert a aerer la sortie. Sans cet
        # attribut, un parametre Mandatory de type [string] rejette la chaine
        # vide et le script s'arrete en fin de parcours.
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'OK', 'SKIP', 'WARN', 'VULN', 'FIX')]
        [string]$Level = 'INFO'
    )

    $color = switch ($Level) {
        'OK'   { 'Green' }
        'SKIP' { 'DarkGray' }
        'WARN' { 'Yellow' }
        'VULN' { 'Red' }
        'FIX'  { 'Cyan' }
        default { 'White' }
    }

    $stamp = Get-Date -Format 'HH:mm:ss'
    Write-Host ("[{0}] {1,-4} {2}" -f $stamp, $Level, $Message) -ForegroundColor $color
}

function Start-LabTranscript {
    param([Parameter(Mandatory)][string]$Name)

    if (-not (Test-Path $script:Lab.LogDirectory)) {
        New-Item -ItemType Directory -Force -Path $script:Lab.LogDirectory | Out-Null
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $path  = Join-Path $script:Lab.LogDirectory "$Name-$stamp.log"
    Start-Transcript -Path $path -Append | Out-Null
    Write-LabLog "Journal : $path"
    return $path
}

# ---------------------------------------------------------------------------
# Verifications prealables
# ---------------------------------------------------------------------------

function Assert-LabPrerequisites {
    $role = (Get-CimInstance Win32_ComputerSystem).DomainRole
    if ($role -lt 4) {
        throw "Ce script doit s'executer SUR le controleur de domaine. DomainRole = $role."
    }

    $domain = (Get-ADDomain).DNSRoot
    if ($domain -ne $script:Lab.DomainFqdn) {
        throw "Domaine inattendu : '$domain' au lieu de '$($script:Lab.DomainFqdn)'. Verifie la cible avant de continuer."
    }

    Write-LabLog "Controleur de domaine $env:COMPUTERNAME, domaine $domain." -Level OK
}

# ---------------------------------------------------------------------------
# Helpers idempotents
# ---------------------------------------------------------------------------

function New-LabOU {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$ParentDN,
        [string]$Description = ''
    )

    $dn = "OU=$Name,$ParentDN"
    if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue) {
        Write-LabLog "OU deja presente : $Name" -Level SKIP
        return $dn
    }

    New-ADOrganizationalUnit -Name $Name -Path $ParentDN -Description $Description `
        -ProtectedFromAccidentalDeletion $false
    Write-LabLog "OU creee : $dn" -Level OK
    return $dn
}

function New-LabUser {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$GivenName,
        [Parameter(Mandatory)][string]$Surname,
        [Parameter(Mandatory)][string]$OuPath,
        [string]$Title = '',
        [string]$Department = '',
        [string]$Description = '',
        [string]$Password = $script:Lab.StrongPassword
    )

    if (Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction SilentlyContinue) {
        Write-LabLog "Utilisateur deja present : $SamAccountName" -Level SKIP
        return
    }

    $secure = ConvertTo-SecureString $Password -AsPlainText -Force

    New-ADUser `
        -Name              "$GivenName $Surname" `
        -GivenName         $GivenName `
        -Surname           $Surname `
        -SamAccountName    $SamAccountName `
        -UserPrincipalName "$SamAccountName@$($script:Lab.DomainFqdn)" `
        -Path              $OuPath `
        -Title             $Title `
        -Department        $Department `
        -Description       $Description `
        -AccountPassword   $secure `
        -Enabled           $true `
        -ChangePasswordAtLogon $false `
        -PasswordNeverExpires  $false

    Write-LabLog "Utilisateur cree : $SamAccountName ($Title)" -Level OK
}

function New-LabGroup {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$OuPath,
        [ValidateSet('Global', 'DomainLocal', 'Universal')]
        [string]$Scope = 'Global',
        [string]$Description = ''
    )

    if (Get-ADGroup -Filter "Name -eq '$Name'" -ErrorAction SilentlyContinue) {
        Write-LabLog "Groupe deja present : $Name" -Level SKIP
        return
    }

    New-ADGroup -Name $Name -GroupScope $Scope -GroupCategory Security `
        -Path $OuPath -Description $Description
    Write-LabLog "Groupe cree : $Name" -Level OK
}

function Add-LabGroupMember {
    param(
        [Parameter(Mandatory)][string]$Group,
        [Parameter(Mandatory)][string[]]$Members
    )

    foreach ($m in $Members) {
        $already = Get-ADGroupMember -Identity $Group -ErrorAction SilentlyContinue |
                   Where-Object { $_.SamAccountName -eq $m }
        if ($already) {
            Write-LabLog "$m deja membre de $Group" -Level SKIP
            continue
        }
        Add-ADGroupMember -Identity $Group -Members $m
        Write-LabLog "$m ajoute a $Group" -Level OK
    }
}
