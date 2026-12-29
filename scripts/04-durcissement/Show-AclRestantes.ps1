<#
.SYNOPSIS
    Enumere nommement les droits dangereux qui subsistent sur les objets
    sensibles, avec le GUID d'objet traduit en clair.

.DESCRIPTION
    Le controle C2 de Test-Durcissement.ps1 ne rend qu'un NOMBRE. Quand ce
    nombre n'est pas zero, il ne dit ni sur quel objet, ni au profit de qui,
    ni pour quel droit -- donc il ne permet pas de decider si ce qui reste
    est une negligence ou une permission normale d'Active Directory.

    Ce script repond a cette question. Il n'ecrit rien : il lit les ACL des
    cinq memes objets que C2 et affiche chaque ACE non heritee, en traduisant
    le GUID de type d'objet en nom lisible lorsqu'il est connu.

    A lancer sur DC01, sur 20-vulnerable comme sur 30-corrige. La difference
    entre les deux sorties est la preuve detaillee que le tableau du rapport
    resume en une ligne.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Show-AclRestantes.ps1
#>

[CmdletBinding()]
param()

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

Assert-LabPrerequisites

# Traduction des GUID les plus frequents. Un GUID absent de cette table reste
# affiche tel quel : mieux vaut un GUID brut qu'un nom invente.
$nomsGuid = @{
    '00299570-246d-11d0-a768-00aa006e0529' = 'ForceChangePassword'
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
    '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79' = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    'bf9679c0-0de6-11d0-a285-00aa003049e2' = 'member'
    'bf967a68-0de6-11d0-a285-00aa003049e2' = 'userAccountControl'
    'ab721a53-1e2f-11d0-9819-00aa0040529b' = 'Changer le mot de passe'
    'bf967950-0de6-11d0-a285-00aa003049e2' = 'description'
    '4c164200-20c0-11d0-a768-00aa006e0529' = 'Informations de compte'
    '5f202010-79a5-11d0-9020-00c04fc2d4cf' = 'Informations d''ouverture de session'
    'bc0ac240-79a9-11d0-9020-00c04fc2d4cf' = 'Appartenance aux groupes'
    '77b5b886-944a-11d1-aebd-0000f80367c1' = 'Informations personnelles'
    'e45795b2-9455-11d1-aebd-0000f80367c1' = 'Informations telephoniques'
    'e45795b3-9455-11d1-aebd-0000f80367c1' = 'Informations web'
    '59ba2f42-79a2-11d0-9020-00c04fc2d3cf' = 'Informations generales'
    '037088f8-0ae1-11d2-b422-00a0c968f939' = 'Informations personnelles (RAS)'
    '5b47d60f-6090-40b2-9f37-2a4de88f3063' = 'msDS-KeyCredentialLink'
    '28630ebf-41d5-11d1-a9c1-0000f80367c1' = 'userPrincipalName'
}

function Resolve-LabGuidName {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Guid)
    if (-not $Guid -or $Guid -eq [guid]::Empty.ToString()) { return '(tout l''objet)' }
    if ($nomsGuid.ContainsKey($Guid)) { return $nomsGuid[$Guid] }
    return $Guid
}

$objets = @(
    @{ Nom = 'GG_IT_Admins';        DN = Get-LabProperty (Get-ADGroup -Filter "Name -eq 'GG_IT_Admins'"        -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 'GG_Helpdesk';         DN = Get-LabProperty (Get-ADGroup -Filter "Name -eq 'GG_Helpdesk'"         -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 'GG_Backup_Operators'; DN = Get-LabProperty (Get-ADGroup -Filter "Name -eq 'GG_Backup_Operators'" -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 't.dubois';            DN = Get-LabProperty (Get-ADUser  -Filter "SamAccountName -eq 't.dubois'"  -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 'h.perrin';            DN = Get-LabProperty (Get-ADUser  -Filter "SamAccountName -eq 'h.perrin'"  -ErrorAction SilentlyContinue) 'DistinguishedName' }
)

Write-Host ''
Write-Host '=============================================================' -ForegroundColor Cyan
Write-Host '  DROITS DANGEREUX NON HERITES -- detail par objet' -ForegroundColor Cyan
Write-Host '=============================================================' -ForegroundColor Cyan

$lignes = @()

foreach ($o in $objets) {
    if (-not $o.DN) {
        Write-Host ''
        Write-Host "$($o.Nom) : objet introuvable" -ForegroundColor Yellow
        continue
    }

    # Affectation directe : un bloc qui rend @() le deplierait en $null, et
    # .Count disparaitrait alors sous Set-StrictMode -Version Latest.
    $aces = @(Get-LabDangerousAce -TargetDN $o.DN | Where-Object { -not $_.Herite })

    Write-Host ''
    if ($aces.Count -eq 0) {
        Write-Host "$($o.Nom) : aucun droit dangereux non herite" -ForegroundColor Green
        continue
    }

    Write-Host "$($o.Nom) : $($aces.Count) ACE" -ForegroundColor Red
    foreach ($a in $aces) {
        $lignes += [pscustomobject]@{
            Objet   = $o.Nom
            Trustee = $a.Trustee
            Droits  = $a.Droits
            Portee  = Resolve-LabGuidName ($a.TypeObjet -replace '^\(tous\)$', '')
        }
    }
}

Write-Host ''
if ($lignes.Count -gt 0) {
    $lignes | Format-Table Objet, Trustee, Droits, Portee -AutoSize -Wrap
    Write-Host "Total : $($lignes.Count) ACE non heritees" -ForegroundColor Red
    Write-Host ''
    Write-Host 'Lire avant d''agir : une ACE portant sur un ATTRIBUT precis au' -ForegroundColor Yellow
    Write-Host 'profit de SELF ou d''un groupe systeme est une permission normale' -ForegroundColor Yellow
    Write-Host 'd''Active Directory. Seule une ACE large au profit d''un compte' -ForegroundColor Yellow
    Write-Host 'nominatif constitue un chemin d''attaque.' -ForegroundColor Yellow
} else {
    Write-Host 'Aucun droit dangereux non herite sur les cinq objets sensibles.' -ForegroundColor Green
}
