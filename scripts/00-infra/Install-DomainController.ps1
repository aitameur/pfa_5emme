<#
.SYNOPSIS
    Promeut un Windows Server 2022 nu en controleur de domaine de la foret pfa.local.

.DESCRIPTION
    Equivalent scripte de la manipulation GUI :
        Gestionnaire de serveur > Gerer > Ajouter des roles et fonctionnalites
          > Services AD DS + Serveur DNS
          > Promouvoir ce serveur en controleur de domaine
          > Ajouter une nouvelle foret > pfa.local

    Le script est IDEMPOTENT et se deroule en deux passes, parce que le
    renommage de la machine impose un redemarrage et qu'on ne renomme pas un
    controleur de domaine deja promu :

        Passe 1 : renommage  -> demande un redemarrage
        Passe 2 : promotion  -> redemarre automatiquement
        Passe 3 : constat que tout est fait

    Relance-le simplement apres chaque redemarrage jusqu'a "DEJA PROMU".

.PARAMETER DomainName
    FQDN de la foret a creer. Defaut : pfa.local

.PARAMETER NetbiosName
    Nom NetBIOS. Defaut : PFA

.PARAMETER ComputerName
    Nom attendu de la machine. Defaut : DC01

.PARAMETER SafeModePassword
    Mot de passe DSRM (mode restauration des services d'annuaire).
    Demande de maniere interactive s'il n'est pas fourni.

.PARAMETER IPAddress
    Facultatif, VMware uniquement : adresse IP statique a poser sur la carte.
    REFUSE sur EC2, ou l'adresse privee vient de l'ENI : la poser dans l'invite
    casse le reseau de l'instance au redemarrage suivant.

.EXAMPLE
    # Sur AWS (l'IP vient de l'ENI, le DNS du jeu d'options DHCP du VPC)
    .\Install-DomainController.ps1

.EXAMPLE
    # Sur VMware, avec IP statique
    .\Install-DomainController.ps1 -IPAddress 10.10.10.10 -PrefixLength 24 -DefaultGateway 10.10.10.1

.NOTES
    A lancer en tant qu'administrateur local, AVANT 01-build-ad.ps1.
    Projet PFA - Sujet 2 : Advanced Active Directory Penetration Testing
#>

[CmdletBinding()]
param(
    [string]$DomainName   = 'pfa.local',
    [string]$NetbiosName  = 'PFA',
    [string]$ComputerName = 'DC01',
    [securestring]$SafeModePassword,

    [string]$IPAddress,
    [int]$PrefixLength = 24,
    [string]$DefaultGateway
)

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) {
        'OK'   { 'Green' }   'WARN' { 'Yellow' }
        'FAIL' { 'Red' }     'STEP' { 'Magenta' }
        default { 'Cyan' }
    }
    Write-Host ("[{0,-4}] {1}" -f $Level, $Message) -ForegroundColor $color
}

# --- Privileges --------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal(
                [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Ce script exige une session PowerShell elevee (administrateur)."
}

New-Item -ItemType Directory -Force -Path C:\lab\logs | Out-Null
Start-Transcript -Path "C:\lab\logs\Install-DomainController.log" -Append | Out-Null

try {
    Write-Host ""
    Write-Step "Promotion du controleur de domaine $DomainName" 'STEP'
    Write-Host ""

    # --- Detection de la plateforme ------------------------------------------
    $onEc2 = $false
    try {
        $tok = Invoke-RestMethod -Method Put -Uri 'http://169.254.169.254/latest/api/token' `
                 -Headers @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '60' } -TimeoutSec 2
        if ($tok) { $onEc2 = $true }
    } catch { $onEc2 = $false }
    Write-Step ("Plateforme : {0}" -f $(if ($onEc2) { 'AWS EC2' } else { 'VMware / physique' }))

    # --- Etat courant ---------------------------------------------------------
    $cs   = Get-CimInstance Win32_ComputerSystem
    $role = $cs.DomainRole   # 0/1 = poste, 2/3 = serveur membre, 4 = DC secondaire, 5 = DC principal

    Write-Step "Nom de machine : $($cs.Name)  (attendu : $ComputerName)"
    Write-Step "DomainRole     : $role"
    Write-Host ""

    # --- Passe 3 : deja fait ---------------------------------------------------
    if ($role -ge 4) {
        Write-Step "DEJA PROMU. Rien a faire." 'OK'
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        $d = Get-ADDomain -ErrorAction SilentlyContinue
        if ($d) {
            Write-Host ""
            Write-Host "        Foret          : $($d.Forest)"
            Write-Host "        Domaine        : $($d.DNSRoot)  ($($d.NetBIOSName))"
            Write-Host "        DN             : $($d.DistinguishedName)"
            Write-Host "        Niveau domaine : $($d.DomainMode)"
            Write-Host "        Maitre PDC     : $($d.PDCEmulator)"
        }
        Write-Host ""
        Write-Step "Etape suivante : .\scripts\01-build-ad.ps1" 'OK'
        return
    }

    # --- IP statique, VMware uniquement ---------------------------------------
    if ($IPAddress) {
        if ($onEc2) {
            throw "-IPAddress est refuse sur EC2 : l'adresse privee est fournie par l'ENI. " +
                  "La poser en statique dans l'invite casse le reseau au redemarrage."
        }
        $nic = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
        Write-Step "Configuration de $IPAddress/$PrefixLength sur '$($nic.Name)'"
        Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -EA SilentlyContinue |
            Remove-NetIPAddress -Confirm:$false -EA SilentlyContinue
        Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -EA SilentlyContinue |
            Remove-NetRoute -Confirm:$false -EA SilentlyContinue
        $p = @{ InterfaceIndex = $nic.ifIndex; IPAddress = $IPAddress; PrefixLength = $PrefixLength }
        if ($DefaultGateway) { $p['DefaultGateway'] = $DefaultGateway }
        New-NetIPAddress @p | Out-Null
        Write-Step "IP posee." 'OK'
    }

    # --- DNS : un DC se resout lui-meme ----------------------------------------
    # Regle qui casse silencieusement un lab AD : JAMAIS de resolveur public en
    # secondaire. Des que Windows bascule dessus, _ldap._tcp.dc._msdcs.<domaine>
    # echoue et la jonction de domaine meurt sur une erreur trompeuse.
    Write-Step "DNS de la carte -> 127.0.0.1 (et rien d'autre)"
    Get-NetAdapter -Physical | Set-DnsClientServerAddress -ServerAddresses 127.0.0.1

    # --- Passe 1 : renommage ---------------------------------------------------
    if ($cs.Name -ne $ComputerName) {
        Write-Host ""
        Write-Step "Renommage de '$($cs.Name)' en '$ComputerName'" 'STEP'
        Write-Step "On renomme AVANT la promotion : renommer un DC apres coup est" 'WARN'
        Write-Step "une operation delicate qui touche le SPN du compte machine." 'WARN'
        Rename-Computer -NewName $ComputerName -Force
        Write-Host ""
        Write-Step "PASSE 1 TERMINEE. Redemarre, puis relance ce meme script." 'OK'
        Write-Host "        Restart-Computer -Force" -ForegroundColor White
        return
    }

    # --- Passe 2 : roles puis promotion ----------------------------------------
    Write-Host ""
    Write-Step "Installation des roles AD DS et DNS" 'STEP'
    $feat = Install-WindowsFeature -Name AD-Domain-Services, DNS -IncludeManagementTools
    Write-Step "Resultat : $($feat.ExitCode). Redemarrage requis : $($feat.RestartNeeded)" 'OK'

    if (-not $SafeModePassword) {
        Write-Host ""
        Write-Step "Mot de passe DSRM (mode restauration des services d'annuaire)." 'WARN'
        Write-Step "Il est distinct du mot de passe Administrateur. Note-le." 'WARN'
        $SafeModePassword = Read-Host -AsSecureString "Mot de passe DSRM"
    }

    Write-Host ""
    Write-Step "Promotion : creation de la foret $DomainName ($NetbiosName)" 'STEP'
    Write-Step "La machine va redemarrer toute seule a la fin. Compte 10 a 15 minutes." 'WARN'
    Write-Host ""

    Import-Module ADDSDeployment

    # WinThreshold = niveau fonctionnel 2016, le plus eleve propose par
    # Server 2022 (2019 et 2022 n'introduisent pas de nouveau niveau).
    Install-ADDSForest `
        -DomainName                    $DomainName `
        -DomainNetbiosName             $NetbiosName `
        -SafeModeAdministratorPassword $SafeModePassword `
        -ForestMode                    'WinThreshold' `
        -DomainMode                    'WinThreshold' `
        -InstallDns `
        -NoDnsOnNetwork `
        -CreateDnsDelegation:$false `
        -DatabasePath                  'C:\Windows\NTDS' `
        -SysvolPath                    'C:\Windows\SYSVOL' `
        -LogPath                       'C:\Windows\NTDS' `
        -Force `
        -NoRebootOnCompletion:$false
}
finally {
    Stop-Transcript | Out-Null
}
