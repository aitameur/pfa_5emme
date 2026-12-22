<#
.SYNOPSIS
    Enchaine les six scenarios de vulnerabilite dans l'ordre.

.DESCRIPTION
    A executer SUR DC01, apres 01-build-ad.ps1 et apres avoir pris les AMI
    "10-lab-sain".

    Chaque scenario reste executable seul : si tu ne veux rejouer que le
    Kerberoasting, lance directement 01-kerberoasting.ps1.

.PARAMETER Only
    Numeros des scenarios a executer. Par defaut : tous.

.PARAMETER Force
    Saute la demande de confirmation.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-MakeVulnerable.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-MakeVulnerable.ps1 -Only 1,3

    Rejoue uniquement les scenarios 1 et 3. Fonctionne aussi avec -Command.
#>

[CmdletBinding()]
param(
    # [string[]] et non [int[]] : avec powershell.exe -File, l'argument
    # "-Only 5,6" arrive comme la chaine unique "5,6". PowerShell la convertit
    # alors en l'entier 56, parce qu'il lit la virgule comme un separateur de
    # milliers. On recoit donc du texte et on decoupe soi-meme, ce qui rend les
    # deux invocations equivalentes :
    #   powershell -File    .\Invoke-MakeVulnerable.ps1 -Only 5,6
    #   powershell -Command ".\Invoke-MakeVulnerable.ps1 -Only 5,6"
    [string[]]$Only,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# Les cles sont des CHAINES, volontairement. Avec des cles entieres,
# [ordered] produit un OrderedDictionary dont l'indexeur traite un entier
# comme une POSITION et non comme une cle : $scenarios[1] rend le deuxieme
# element et $scenarios[6] sort des limites. Le scenario 1 (Kerberoasting)
# etait silencieusement saute et le 6 echouait sur un chemin vide.
$scenarios = [ordered]@{
    '1' = @{ File = '01-kerberoasting.ps1';   Name = 'Kerberoasting (SPN + mots de passe faibles + RC4)' }
    '2' = @{ File = '02-asrep-roasting.ps1';  Name = 'AS-REP Roasting (pre-authentification desactivee)' }
    '3' = @{ File = '03-acl-dangereuses.ps1'; Name = 'Chaine d''ACL sur 4 sauts jusqu''a DCSync' }
    '4' = @{ File = '04-delegation.ps1';      Name = 'Delegations non contrainte, contrainte et RBCD' }
    '5' = @{ File = '05-gpp-cpassword.ps1';   Name = 'cpassword et identifiants en dur dans SYSVOL' }
    '6' = @{ File = '06-gpo-et-postes.ps1';   Name = 'GPO faibles, WDigest, admins locaux, secrets LSA' }
}

$selected = if ($Only) {
    @($Only -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
} else {
    @($scenarios.Keys)
}

$inconnus = @($selected | Where-Object { -not $scenarios.Contains($_) })
if ($inconnus.Count -gt 0) {
    throw "Scenario(s) inconnu(s) : $($inconnus -join ', '). Valeurs acceptees : 1 a 6."
}

Write-Host ''
Write-Host '=============================================================' -ForegroundColor Red
Write-Host '  MISE EN VULNERABILITE DU DOMAINE pfa.local' -ForegroundColor Red
Write-Host '=============================================================' -ForegroundColor Red
Write-Host ''
Write-Host 'Scenarios a appliquer :' -ForegroundColor Yellow
foreach ($k in $selected) {
    Write-Host ("  {0}. {1}" -f $k, $scenarios[$k].Name)
}
Write-Host ''
Write-Host 'Ce domaine deviendra deliberement vulnerable. Il ne doit' -ForegroundColor Yellow
Write-Host 'JAMAIS etre connecte a un reseau de production.' -ForegroundColor Yellow
Write-Host ''

if (-not $Force) {
    $answer = Read-Host 'Continuer ? (oui/non)'
    if ($answer -notin @('oui', 'o', 'yes', 'y')) {
        Write-Host 'Abandon.' -ForegroundColor Cyan
        return
    }
}

$results = @()
$start = Get-Date

foreach ($k in $selected) {
    $file = Join-Path $PSScriptRoot $scenarios[$k].File
    Write-Host ''
    Write-Host ("=== Scenario {0} : {1} ===" -f $k, $scenarios[$k].Name) -ForegroundColor Magenta

    if (-not (Test-Path $file)) {
        Write-Host "Fichier introuvable : $file" -ForegroundColor Red
        $results += [pscustomobject]@{ Scenario = $k; Nom = $scenarios[$k].Name; Etat = 'ABSENT' }
        continue
    }

    try {
        & $file
        $results += [pscustomobject]@{ Scenario = $k; Nom = $scenarios[$k].Name; Etat = 'OK' }
    }
    catch {
        Write-Host "ECHEC : $($_.Exception.Message)" -ForegroundColor Red
        $results += [pscustomobject]@{ Scenario = $k; Nom = $scenarios[$k].Name; Etat = 'ECHEC' }
    }
}

$duration = (Get-Date) - $start

Write-Host ''
Write-Host '=============================================================' -ForegroundColor Red
Write-Host '  RECAPITULATIF' -ForegroundColor Red
Write-Host '=============================================================' -ForegroundColor Red
$results | Format-Table -AutoSize

Write-Host ("Duree : {0:mm\:ss}" -f $duration)
Write-Host ''

if ($results.Etat -contains 'ECHEC') {
    Write-Host 'Des scenarios ont echoue. Consulte C:\lab\logs\ avant de continuer.' -ForegroundColor Yellow
} else {
    Write-Host 'Domaine en etat 20-vulnerable.' -ForegroundColor Green
    Write-Host ''
    Write-Host 'Etapes suivantes :' -ForegroundColor Cyan
    Write-Host '  1. gpupdate /force sur WS01 et WS02'
    Write-Host '  2. Arreter les 4 instances'
    Write-Host '  3. Creer les AMI "pfa-<machine>-20-vulnerable"'
    Write-Host '  4. Toutes les series de tests repartent de la'
}
