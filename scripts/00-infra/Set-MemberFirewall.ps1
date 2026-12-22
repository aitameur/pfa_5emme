<#
.SYNOPSIS
    Ouvre sur les postes membres les flux qu'une entreprise ouvre reellement.

.DESCRIPTION
    Constat fait sur le lab deploye le 2026-12-22 : apres jonction au domaine,
    WS01 et WS02 n'exposaient que RDP (3389) et WinRM (5985). Les ports 135,
    139 et 445 etaient fermes, parce que le pare-feu Windows desactive par
    defaut le groupe "Partage de fichiers et d'imprimantes" sur un serveur
    membre. Le role AD DS ouvre ce qu'il faut sur un controleur de domaine,
    mais rien sur les membres.

    Consequence : aucune attaque de mouvement lateral ne fonctionne
    (secretsdump, psexec, smbexec, wmiexec, nxc smb passent tous par 445).

    CE N'EST PAS UNE VULNERABILITE QU'ON INTRODUIT. Dans un parc reel, SMB et
    WMI sont ouverts sur les postes par GPO, pour l'administration, les
    partages et l'inventaire. Ce script appartient donc au socle SAIN, pas a
    la couche vulnerable : il rend le lab representatif, il ne l'affaiblit pas.

    Deux mecanismes, volontairement :

      1. Une GPO liee au domaine, qui est la facon dont ca se fait en vrai et
         qui survit a la creation de nouveaux postes. C'est elle qu'on montre
         dans le rapport.
      2. Une application immediate par WinRM sur les postes existants, pour ne
         pas attendre le cycle de rafraichissement des GPO.

.PARAMETER ComputerName
    Postes a traiter immediatement. Defaut : WS01, WS02.

.PARAMETER SkipGpo
    N'applique que l'ouverture immediate, sans creer la GPO.

.PARAMETER SkipImmediate
    Ne cree que la GPO, sans toucher aux postes.

.EXAMPLE
    .\Set-MemberFirewall.ps1

.NOTES
    A lancer SUR LE CONTROLEUR DE DOMAINE, en tant qu'administrateur du domaine.
    A executer apres la jonction des postes et avant 01-build-ad.ps1.
    Projet PFA - Sujet 2 : Advanced Active Directory Penetration Testing
#>

[CmdletBinding()]
param(
    [string[]]$ComputerName = @('WS01', 'WS02'),
    [switch]$SkipGpo,
    [switch]$SkipImmediate
)

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) {
        'OK'   { 'Green' }   'WARN' { 'Yellow' }
        'FAIL' { 'Red' }     'STEP' { 'Magenta' }
        'SKIP' { 'DarkGray' }
        default { 'Cyan' }
    }
    Write-Host ("[{0,-4}] {1}" -f $Level, $Message) -ForegroundColor $color
}

# Groupes de regles a activer. Ce sont des groupes Windows standard : on
# n'invente aucune regle, on active ce que Microsoft livre desactive.
$ruleGroups = @(
    'Partage de fichiers et d''imprimantes',
    'File and Printer Sharing',
    'Infrastructure de gestion Windows (WMI)',
    'Windows Management Instrumentation (WMI)'
)

New-Item -ItemType Directory -Force -Path C:\lab\logs | Out-Null
Start-Transcript -Path 'C:\lab\logs\Set-MemberFirewall.log' -Append | Out-Null

try {
    Write-Host ""
    Write-Step "Ouverture des flux d'administration sur les postes membres" 'STEP'
    Write-Host ""

    $role = (Get-CimInstance Win32_ComputerSystem).DomainRole
    if ($role -lt 4) {
        throw "A lancer sur le controleur de domaine. DomainRole = $role."
    }
    $domain = (Get-ADDomain).DNSRoot
    Write-Step "Controleur de domaine $env:COMPUTERNAME, domaine $domain." 'OK'
    Write-Host ""

    # -----------------------------------------------------------------------
    # 1. La GPO : la bonne facon de faire, et celle qu'on montre
    # -----------------------------------------------------------------------
    if (-not $SkipGpo) {
        Write-Step "1/2  GPO 'PFA - Administration des postes'" 'STEP'
        Import-Module GroupPolicy

        $gpoName = 'PFA - Administration des postes'
        $gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
        if (-not $gpo) {
            $gpo = New-GPO -Name $gpoName -Comment (
                'Ouvre SMB et WMI sur les postes membres, comme le fait tout parc ' +
                'administre. Fait partie du socle sain du lab, pas des ' +
                'vulnerabilites volontaires.')
            Write-Step "GPO creee." 'OK'
        } else {
            Write-Step "GPO deja presente." 'SKIP'
        }

        # Profil Domaine uniquement : on n'ouvre rien sur un reseau public.
        $base = 'HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile'
        Set-GPRegistryValue -Name $gpoName -Key $base `
            -ValueName 'EnableFirewall' -Type DWord -Value 1 | Out-Null

        $svc = "$base\Services\FileAndPrint"
        Set-GPRegistryValue -Name $gpoName -Key $svc `
            -ValueName 'Enabled' -Type DWord -Value 1 | Out-Null
        # Restreint a notre segment : le partage n'est pas ouvert au monde.
        Set-GPRegistryValue -Name $gpoName -Key $svc `
            -ValueName 'RemoteAddresses' -Type String -Value '10.10.10.0/24' | Out-Null

        $domainDn = (Get-ADDomain).DistinguishedName
        $linked = (Get-GPInheritance -Target $domainDn).GpoLinks |
                    Where-Object { $_.DisplayName -eq $gpoName }
        if (-not $linked) {
            New-GPLink -Name $gpoName -Target $domainDn -LinkEnabled Yes | Out-Null
            Write-Step "GPO liee a $domainDn." 'OK'
        } else {
            Write-Step "Lien deja en place." 'SKIP'
        }
        Write-Host ""
    } else {
        Write-Step "1/2  GPO ignoree (-SkipGpo)." 'SKIP'
        Write-Host ""
    }

    # -----------------------------------------------------------------------
    # 2. Application immediate, pour ne pas attendre le cycle de GPO
    # -----------------------------------------------------------------------
    if ($SkipImmediate) {
        Write-Step "2/2  Application immediate ignoree (-SkipImmediate)." 'SKIP'
        return
    }

    Write-Step "2/2  Application immediate par WinRM" 'STEP'

    foreach ($cn in $ComputerName) {
        Write-Host ""
        Write-Step "--- $cn ---"

        if (-not (Test-NetConnection -ComputerName $cn -Port 5985 `
                    -WarningAction SilentlyContinue -InformationLevel Quiet)) {
            Write-Step "WinRM injoignable sur $cn. Poste ignore." 'FAIL'
            continue
        }

        try {
            $result = Invoke-Command -ComputerName $cn -ArgumentList (, $ruleGroups) -ScriptBlock {
                param($groups)

                $enabled = @()
                foreach ($g in $groups) {
                    $rules = Get-NetFirewallRule -DisplayGroup $g -ErrorAction SilentlyContinue
                    if ($rules) {
                        # Profil Domaine seulement.
                        $rules | Where-Object { $_.Profile -match 'Domain|Any' } |
                            Enable-NetFirewallRule -ErrorAction SilentlyContinue
                        $enabled += $g
                    }
                }

                # Le service Serveur doit tourner pour que 445 ecoute.
                $lanman = Get-Service LanmanServer -ErrorAction SilentlyContinue
                if ($lanman -and $lanman.Status -ne 'Running') {
                    Set-Service LanmanServer -StartupType Automatic
                    Start-Service LanmanServer
                }

                $listening = (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                              Where-Object LocalPort -in 135, 139, 445 |
                              Select-Object -ExpandProperty LocalPort -Unique | Sort-Object) -join ', '

                [pscustomobject]@{
                    Machine       = $env:COMPUTERNAME
                    Profil        = (Get-NetConnectionProfile | Select-Object -First 1 -Expand NetworkCategory)
                    GroupesActifs = ($enabled -join ' / ')
                    PortsEcoute   = $listening
                    LanmanServer  = (Get-Service LanmanServer).Status
                }
            }

            Write-Step "Profil reseau   : $($result.Profil)"
            Write-Step "Groupes actives : $($result.GroupesActifs)"
            Write-Step "Service Serveur : $($result.LanmanServer)"
            Write-Step "Ports en ecoute : $($result.PortsEcoute)" 'OK'
        }
        catch {
            Write-Step "Echec sur $cn : $($_.Exception.Message)" 'FAIL'
        }
    }

    # -----------------------------------------------------------------------
    # 3. Verification depuis le DC
    # -----------------------------------------------------------------------
    Write-Host ""
    Write-Step "Verification de l'atteignabilite depuis le DC" 'STEP'
    foreach ($cn in $ComputerName) {
        foreach ($p in 135, 445) {
            $ok = Test-NetConnection -ComputerName $cn -Port $p `
                    -WarningAction SilentlyContinue -InformationLevel Quiet
            Write-Step ("{0}:{1} {2}" -f $cn, $p, $(if ($ok) { 'ouvert' } else { 'toujours ferme' })) `
                       $(if ($ok) { 'OK' } else { 'FAIL' })
        }
    }

    Write-Host ""
    Write-Step "Termine. Etape suivante : .\scripts\01-build-ad.ps1" 'OK'
}
finally {
    Stop-Transcript | Out-Null
}
