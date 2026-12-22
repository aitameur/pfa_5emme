<#
.SYNOPSIS
    Scenario 2.5 - Mot de passe en clair dans SYSVOL via les preferences de
    strategie de groupe (GPP cpassword).

.DESCRIPTION
    Les Group Policy Preferences permettaient de definir un mot de passe de
    compte local et de le distribuer par GPO. Le mot de passe est chiffre en
    AES-256... avec une cle que Microsoft a elle-meme PUBLIEE dans sa
    documentation [MS-GPPREF]. Le dechiffrement est donc trivial.

    Le vrai probleme n'est pas le chiffrement : c'est que SYSVOL est LISIBLE
    PAR TOUT UTILISATEUR AUTHENTIFIE du domaine. N'importe quel stagiaire peut
    lire ce fichier.

    Microsoft a corrige en 2014 (MS14-025) en empechant la CREATION de
    nouvelles preferences de ce type -- mais sans jamais supprimer celles qui
    existaient deja. Dix ans apres, on en trouve encore dans des SYSVOL en
    production.

    Comme Windows Server 2022 refuse de creer la preference via la console, ce
    script ecrit directement le fichier XML dans SYSVOL, ce qui reproduit
    exactement l'etat laisse par un ancien parc migre.
#>

. "$PSScriptRoot\..\00-common.ps1"

$transcript = Start-LabTranscript -Name 'vuln-05-gpp'
Assert-LabPrerequisites

Write-LabLog 'Scenario 2.5 : cpassword dans SYSVOL' -Level VULN

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    Write-LabLog 'Module GroupPolicy absent. Installation de GPMC...' -Level WARN
    Install-WindowsFeature -Name GPMC | Out-Null
}
Import-Module GroupPolicy

# ---------------------------------------------------------------------------
# Chiffrement GPP
#
# Cle AES-256 publiee par Microsoft dans [MS-GPPREF] section 2.2.1.1.4.
# Vecteur d'initialisation a zero, texte clair en UTF-16LE.
#
# Verifie le resultat cote Kali avec :  gpp-decrypt <cpassword>
# ---------------------------------------------------------------------------

function ConvertTo-GppCpassword {
    param([Parameter(Mandatory)][string]$Plaintext)

    $key = [byte[]] @(
        0x4e,0x99,0x06,0xe8,0xfc,0xb6,0x6c,0xc9,0xfa,0xf4,0x93,0x10,0x62,0x0f,0xfe,0xe8,
        0xf4,0x96,0xe8,0x06,0xcc,0x05,0x79,0x90,0x20,0x9b,0x09,0xa4,0x33,0xb6,0x6c,0x1b
    )

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Key     = $key
        $aes.IV      = New-Object byte[] 16
        $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

        $plainBytes = [System.Text.Encoding]::Unicode.GetBytes($Plaintext)
        $encryptor  = $aes.CreateEncryptor()
        $cipher     = $encryptor.TransformFinalBlock($plainBytes, 0, $plainBytes.Length)
        $encryptor.Dispose()

        return [Convert]::ToBase64String($cipher)
    }
    finally {
        $aes.Dispose()
    }
}

# ---------------------------------------------------------------------------
# GPO porteuse
# ---------------------------------------------------------------------------

$gpoName = 'PFA - Compte administrateur local (heritage)'
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue

if (-not $gpo) {
    $gpo = New-GPO -Name $gpoName -Comment 'Migre depuis l''ancien domaine - a nettoyer'
    Write-LabLog "GPO creee : $gpoName" -Level OK
} else {
    Write-LabLog "GPO deja presente : $gpoName" -Level SKIP
}

$ouWks = Get-LabOuPath -Path 'Postes'
# @() autour de GpoLinks : une OU sans aucune GPO liee rend une collection
# vide, et sous Set-StrictMode -Version Latest lire .DisplayName dessus leve
# une erreur terminante. Le passage par ForEach-Object est sur dans les deux cas.
$linked = @(@((Get-GPInheritance -Target $ouWks).GpoLinks) | ForEach-Object { $_.DisplayName })
if ($linked -notcontains $gpoName) {
    New-GPLink -Name $gpoName -Target $ouWks -ErrorAction SilentlyContinue | Out-Null
    Write-LabLog "GPO liee a $ouWks" -Level OK
} else {
    Write-LabLog 'GPO deja liee' -Level SKIP
}

# ---------------------------------------------------------------------------
# Ecriture de la preference
# ---------------------------------------------------------------------------

$localAdminPassword = 'Lab-GPP-Secret-2026!'
$cpassword = ConvertTo-GppCpassword -Plaintext $localAdminPassword

$gpoGuid  = '{' + $gpo.Id.ToString().ToUpper() + '}'
$prefPath = "\\$($script:Lab.DomainFqdn)\SYSVOL\$($script:Lab.DomainFqdn)\Policies\$gpoGuid\Machine\Preferences\Groups"

if (-not (Test-Path $prefPath)) {
    New-Item -ItemType Directory -Force -Path $prefPath | Out-Null
}

$xml = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}"
        name="Administrateur_Local"
        image="2"
        changed="2019-03-14 09:21:07"
        uid="{A1B2C3D4-E5F6-4789-ABCD-1234567890AB}">
    <Properties action="U"
                newName=""
                fullName="Compte d'administration local"
                description="Compte de maintenance deploye par GPO"
                cpassword="$cpassword"
                changeLogon="0"
                noChange="1"
                neverExpires="1"
                acctDisabled="0"
                userName="Administrateur_Local" />
  </User>
</Groups>
"@

Set-Content -Path (Join-Path $prefPath 'Groups.xml') -Value $xml -Encoding UTF8
Write-LabLog 'Groups.xml ecrit dans SYSVOL' -Level VULN
Write-LabLog "  mot de passe en clair : $localAdminPassword"
Write-LabLog "  cpassword             : $cpassword"

# Le compteur de version doit bouger pour que la GPO soit vue comme modifiee
# par les clients.
$gpoDN = "CN=$gpoGuid,CN=Policies,CN=System,$(Get-LabDomainDN)"
$current = (Get-ADObject -Identity $gpoDN -Properties versionNumber).versionNumber
Set-ADObject -Identity $gpoDN -Replace @{ versionNumber = ($current + 2) }

# ---------------------------------------------------------------------------
# Deuxieme trace : un script de logon contenant un identifiant en dur.
# Moins connu que cpassword, et tout aussi frequent en production.
# ---------------------------------------------------------------------------

$scriptsPath = "\\$($script:Lab.DomainFqdn)\SYSVOL\$($script:Lab.DomainFqdn)\scripts"
if (-not (Test-Path $scriptsPath)) {
    New-Item -ItemType Directory -Force -Path $scriptsPath | Out-Null
}

$logonScript = @"
@echo off
REM Montage des partages departementaux - maintenu par l'equipe IT
REM TODO : basculer sur un compte gere, ticket INC-2019-0412

net use P: \\DC01\Partages /persistent:yes
net use S: \\DC01\Sauvegardes /user:PFA\svc_share Str0ng-Lab-P@ssw0rd-2026! /persistent:no

exit /b 0
"@

Set-Content -Path (Join-Path $scriptsPath 'mappage_lecteurs.bat') -Value $logonScript -Encoding ASCII
Write-LabLog 'mappage_lecteurs.bat ecrit dans SYSVOL\scripts avec un mot de passe en dur' -Level VULN

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Attaques desormais possibles, avec un simple compte du domaine :' -Level VULN
Write-LabLog '  nxc smb 10.10.10.10 -u <user> -p <pass> -M gpp_password'
Write-LabLog '  nxc smb 10.10.10.10 -u <user> -p <pass> -M gpp_autologin'
Write-LabLog '  smbclient //10.10.10.10/SYSVOL -U <user> -c "recurse; ls"'
Write-LabLog '  gpp-decrypt <cpassword>'

Stop-Transcript | Out-Null
