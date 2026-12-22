<#
.SYNOPSIS
    Installe les identifiants AWS Academy depuis le presse-papiers, puis
    verifie qu'ils fonctionnent reellement.

.DESCRIPTION
    A lancer au debut de CHAQUE seance de travail. Les identifiants du
    Learner Lab changent a chaque demarrage du lab.

    Marche a suivre :
      1. Page AWS Academy -> Start Lab -> attendre le point VERT
      2. AWS Details -> Show (a cote de "AWS CLI")
      3. Selectionner les 4 lignes, Ctrl+C
      4. Lancer ce script

    Le script refuse d'ecrire un bloc incomplet, et il teste un appel EC2
    reel apres ecriture. C'est important : "sts get-caller-identity" reussit
    meme avec des identifiants perimes, parce que cet appel ne demande aucune
    permission. Seul un vrai appel de service prouve que la session est
    active.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\Set-LabCredentials.ps1
#>

[CmdletBinding()]
param(
    [string]$Region = 'us-east-1'
)

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) {
        'OK'   { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        default { 'Cyan' }
    }
    Write-Host ("[{0,-4}] {1}" -f $Level, $Message) -ForegroundColor $color
}

# ---------------------------------------------------------------------------
# Localiser l'AWS CLI
#
# winget l'installe au niveau utilisateur, donc pas dans Program Files.
# ---------------------------------------------------------------------------

$awsCandidates = @(
    (Get-Command aws -ErrorAction SilentlyContinue).Source,
    "$env:LOCALAPPDATA\Programs\Amazon\AWSCLIV2\aws.exe",
    "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
) | Where-Object { $_ -and (Test-Path $_) }

if (-not $awsCandidates) {
    Write-Step "aws.exe introuvable. Installe l'AWS CLI puis relance." 'FAIL'
    exit 1
}
$aws = $awsCandidates[0]

# ---------------------------------------------------------------------------
# Lire et valider le presse-papiers
# ---------------------------------------------------------------------------

$clip = Get-Clipboard -Raw

if ([string]::IsNullOrWhiteSpace($clip)) {
    Write-Step "Presse-papiers vide." 'FAIL'
    Write-Step "Copie le bloc depuis AWS Details -> Show, puis relance." 'WARN'
    exit 1
}

$required = @('aws_access_key_id', 'aws_secret_access_key', 'aws_session_token')
$missing  = $required | Where-Object { $clip -notmatch $_ }

if ($missing) {
    Write-Step "Bloc incomplet, il manque : $($missing -join ', ')" 'FAIL'
    Write-Step "Tu as peut-etre copie l'onglet PowerShell au lieu de l'onglet AWS CLI." 'WARN'
    exit 1
}

# [default] est parfois absent de ce que l'on selectionne : on le remet.
$clip = $clip.Trim()
if ($clip -notmatch '(?m)^\s*\[default\]') {
    $clip = "[default]`r`n$clip"
    Write-Step "En-tete [default] ajoute automatiquement."
}

# ---------------------------------------------------------------------------
# Ecriture
# ---------------------------------------------------------------------------

$awsDir  = Join-Path $env:USERPROFILE '.aws'
$credsPath = Join-Path $awsDir 'credentials'

New-Item -ItemType Directory -Force -Path $awsDir | Out-Null

# Sans BOM : certains clients lisent mal un fichier INI qui en contient un.
[System.IO.File]::WriteAllText($credsPath, $clip + "`r`n", (New-Object System.Text.UTF8Encoding $false))
Write-Step "Ecrit dans $credsPath" 'OK'

# Region par defaut, pour que les commandes aws n'aient pas besoin de --region
$configPath = Join-Path $awsDir 'config'
[System.IO.File]::WriteAllText($configPath, "[default]`r`nregion = $Region`r`noutput = json`r`n", (New-Object System.Text.UTF8Encoding $false))
Write-Step "Region par defaut : $Region" 'OK'

# ---------------------------------------------------------------------------
# Verification en deux temps
# ---------------------------------------------------------------------------

Write-Host ''
Write-Step "Verification 1/2 : identite"

$identity = & $aws sts get-caller-identity --output json 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Step "Echec de sts get-caller-identity :" 'FAIL'
    $identity | ForEach-Object { Write-Host "    $_" }
    exit 1
}

$arn = ($identity | ConvertFrom-Json).Arn
Write-Step "ARN : $arn" 'OK'

if ($arn -notmatch 'voclabs') {
    Write-Step "L'ARN ne contient pas 'voclabs' - est-ce bien le compte Learner Lab ?" 'WARN'
}

Write-Host ''
Write-Step "Verification 2/2 : appel EC2 reel"

$az = & $aws ec2 describe-availability-zones --region $Region --query "AvailabilityZones[0].ZoneName" --output text 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Step "EC2 refuse les identifiants." 'FAIL'
    Write-Host ''
    Write-Host "  Cause la plus frequente : la session du lab n'est pas active." -ForegroundColor Yellow
    Write-Host "  Sur la page AWS Academy, le point a cote d'AWS doit etre VERT." -ForegroundColor Yellow
    Write-Host "  Clique Start Lab, attends le vert, recopie le bloc, relance ce script." -ForegroundColor Yellow
    Write-Host ''
    Write-Host "  Note : sts get-caller-identity reussit meme avec des identifiants" -ForegroundColor DarkGray
    Write-Host "  perimes, car cet appel ne demande aucune permission. Seul un appel" -ForegroundColor DarkGray
    Write-Host "  de service comme celui-ci prouve que la session est vivante." -ForegroundColor DarkGray
    exit 1
}

Write-Step "EC2 repond : zone $az" 'OK'

Write-Host ''
Write-Host "Session AWS operationnelle. Tu peux lancer terraform." -ForegroundColor Green
Write-Host ''
Write-Host "  cd infra\aws" -ForegroundColor DarkGray
Write-Host "  terraform plan" -ForegroundColor DarkGray
