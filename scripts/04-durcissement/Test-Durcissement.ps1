<#
.SYNOPSIS
    Verifie l'etat de durcissement du domaine et rend un tableau de controles.

.DESCRIPTION
    Ce script NE MODIFIE RIEN. Il se contente de lire l'annuaire et de
    comparer chaque valeur a l'etat attendu apres durcissement.

    Il est concu pour etre execute DEUX FOIS :
      - sur l'etat 20-vulnerable, ou il doit echouer presque partout ;
      - sur l'etat 30-corrige, ou il doit passer partout.

    La difference entre les deux executions EST la preuve du durcissement,
    et elle alimente directement le tableau comparatif du rapport. C'est
    pourquoi le script fonctionne sans erreur sur un domaine vulnerable :
    un verificateur qui plante sur l'etat qu'il doit mesurer ne mesure rien.

    Chaque controle porte une reference a la technique MITRE ATT&CK
    correspondante, pour que le tableau du rapport puisse etre lu par un
    lecteur qui ne connait pas le laboratoire.

.PARAMETER CsvPath
    Chemin d'export du tableau au format CSV. Par defaut, un fichier
    horodate dans C:\lab\logs\.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Test-Durcissement.ps1

.EXAMPLE
    .\Test-Durcissement.ps1 -CsvPath C:\lab\logs\avant.csv

    A lancer sur 20-vulnerable, puis a nouveau avec -CsvPath apres.csv sur
    30-corrige. Les deux fichiers se comparent ligne a ligne.
#>

[CmdletBinding()]
param(
    [string]$CsvPath
)

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

Assert-LabPrerequisites

$domainDN  = Get-LabDomainDN
$domainSid = (Get-ADDomain).DomainSID.Value

$resultats = @()

function Add-Controle {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Controle,
        [Parameter(Mandatory)][string]$Attendu,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Observe,
        # PAS de type [bool] ici. Plusieurs attributs d'annuaire reviennent
        # dans une ADPropertyValueCollection et non dans un entier ; sur une
        # collection, « $x -eq 0 » n'est pas une comparaison mais un FILTRE,
        # qui rend un TABLEAU. Le convertisseur de parametre [bool] refuse un
        # tableau, et le verificateur plantait donc sur l'etat qu'il doit
        # mesurer -- exactement ce que son en-tete promet de ne jamais faire.
        [Parameter(Mandatory)][AllowNull()]$Conforme,
        [string]$Attck = ''
    )

    # Normalisation. Un tableau vient d'un filtre : il est vrai s'il a trouve
    # une correspondance, donc s'il n'est pas vide. On ne peut pas s'en
    # remettre a [bool] seul, qui deplie @(0) en 0, c'est-a-dire en $false,
    # alors que le filtre a precisement trouve la valeur 0 cherchee.
    $estConforme = if ($Conforme -is [array] -or $Conforme -is [System.Collections.ICollection]) {
        @($Conforme).Count -gt 0
    } else {
        [bool]$Conforme
    }

    $script:resultats += [pscustomobject]@{
        Id       = $Id
        Controle = $Controle
        Attendu  = $Attendu
        Observe  = $Observe
        Etat     = if ($estConforme) { 'CONFORME' } else { 'ECHEC' }
        Attck    = $Attck
    }
}

Write-Host ''
Write-Host '=============================================================' -ForegroundColor Cyan
Write-Host '  VERIFICATION DU DURCISSEMENT -- pfa.local' -ForegroundColor Cyan
Write-Host '=============================================================' -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# Kerberoasting
# ---------------------------------------------------------------------------

$spnUsers = @(Get-ADUser -LDAPFilter '(servicePrincipalName=*)' `
                  -Properties servicePrincipalName, 'msDS-SupportedEncryptionTypes', PasswordLastSet)

$rc4 = @($spnUsers | Where-Object {
    # Attribut absent de l'objet rendu quand il n'a jamais ete pose :
    # Get-LabProperty evite l'exception du mode strict et vaut alors 0,
    # ce qui signifie "heritage de la politique du domaine", donc RC4 permis.
    $e = Get-LabProperty $_ 'msDS-SupportedEncryptionTypes' -Default 0
    ($e -eq 0) -or (($e -band 4) -eq 4)
})

Add-Controle -Id 'K1' -Controle 'Comptes a SPN acceptant RC4' `
    -Attendu '0' -Observe "$($rc4.Count) sur $($spnUsers.Count)" `
    -Conforme ($rc4.Count -eq 0) -Attck 'T1558.003'

$backupOps = Get-ADGroup -Filter "SID -eq 'S-1-5-32-551'" -ErrorAction SilentlyContinue
# Affectation DIRECTE, et surtout pas « $x = if (...) { @(...) } else { @() } » :
# un tableau VIDE rendu par un bloc if est deplie en $null a l'affectation, et
# sous Set-StrictMode -Version Latest le .Count disparait alors de l'objet.
# Le defaut ne se manifeste que lorsque la requete ne rend rien, c'est-a-dire
# exactement quand le controle est CONFORME : le verificateur affichait une
# case vide et prononcait ECHEC sur un domaine correctement durci.
$svcDansBackup = @()
if ($backupOps) {
    $svcDansBackup = @(Get-ADGroupMember -Identity $backupOps -ErrorAction SilentlyContinue |
                       Where-Object { $_.SamAccountName -like 'svc_*' })
}

Add-Controle -Id 'K2' -Controle 'Comptes de service dans Backup Operators' `
    -Attendu '0' -Observe "$($svcDansBackup.Count)" `
    -Conforme ($svcDansBackup.Count -eq 0) -Attck 'T1078.002'

# Un mot de passe change par le durcissement l'a ete aujourd'hui. Ce controle
# est indicatif : il signale les comptes de service dont le secret n'a pas
# bouge depuis la campagne.
$spnVieux = @($spnUsers | Where-Object {
    $pls = Get-LabProperty $_ 'PasswordLastSet'
    $pls -and $pls -lt (Get-Date).AddDays(-1)
})

Add-Controle -Id 'K3' -Controle 'Comptes a SPN dont le secret date d''avant le durcissement' `
    -Attendu '0' -Observe "$($spnVieux.Count)" `
    -Conforme ($spnVieux.Count -eq 0) -Attck 'T1558.003'

# ---------------------------------------------------------------------------
# AS-REP Roasting
# ---------------------------------------------------------------------------

$sansPreauth = @(Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)')

Add-Controle -Id 'A1' -Controle 'Comptes sans pre-authentification Kerberos' `
    -Attendu '0' -Observe "$($sansPreauth.Count)" `
    -Conforme ($sansPreauth.Count -eq 0) -Attck 'T1558.004'

# ---------------------------------------------------------------------------
# ACL et replication
# ---------------------------------------------------------------------------

$aclDomaine = Get-Acl -Path "AD:\$domainDN"
$guidsRepl = @(
    $script:GUID.DSReplicationGetChanges.ToString()
    $script:GUID.DSReplicationGetChangesAll.ToString()
)

# Les detenteurs legitimes des droits de replication : les controleurs de
# domaine, les administrateurs du domaine et de l'entreprise, et les deux
# groupes systeme dedies a la replication.
$replLegitimes = @(
    'S-1-5-18', 'S-1-5-32-544', 'S-1-5-9',
    "$domainSid-516", "$domainSid-498", "$domainSid-512", "$domainSid-519", "$domainSid-521"
)

$replIllegitimes = @($aclDomaine.Access | ForEach-Object {
    $ace = $_
    if ($ace.AccessControlType -ne 'Allow') { return }
    if ($guidsRepl -notcontains $ace.ObjectType.ToString()) { return }
    $sid = ConvertTo-LabSidString $ace.IdentityReference
    if (-not $sid -or $replLegitimes -contains $sid) { return }
    "$($ace.IdentityReference)"
})

Add-Controle -Id 'C1' -Controle 'Droits de replication accordes hors administration' `
    -Attendu '0' -Observe "$($replIllegitimes.Count) : $($replIllegitimes -join ', ')" `
    -Conforme ($replIllegitimes.Count -eq 0) -Attck 'T1003.006'

# .DistinguishedName directement sur le resultat d'un Get-AD* leverait si
# l'objet n'existe pas : Get-LabProperty rend $null et le controle se poursuit.
$objetsSensibles = @(
    @{ Nom = 'GG_IT_Admins';        DN = Get-LabProperty (Get-ADGroup -Filter "Name -eq 'GG_IT_Admins'"        -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 'GG_Helpdesk';         DN = Get-LabProperty (Get-ADGroup -Filter "Name -eq 'GG_Helpdesk'"         -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 'GG_Backup_Operators'; DN = Get-LabProperty (Get-ADGroup -Filter "Name -eq 'GG_Backup_Operators'" -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 't.dubois';            DN = Get-LabProperty (Get-ADUser  -Filter "SamAccountName -eq 't.dubois'"  -ErrorAction SilentlyContinue) 'DistinguishedName' }
    @{ Nom = 'h.perrin';            DN = Get-LabProperty (Get-ADUser  -Filter "SamAccountName -eq 'h.perrin'"  -ErrorAction SilentlyContinue) 'DistinguishedName' }
)

$aceDangereuses = @()
foreach ($o in $objetsSensibles) {
    if (-not $o.DN) { continue }
    $aceDangereuses += @(Get-LabDangerousAce -TargetDN $o.DN | Where-Object { -not $_.Herite })
}

Add-Controle -Id 'C2' -Controle 'Droits dangereux non herites sur les objets sensibles' `
    -Attendu '0' -Observe "$($aceDangereuses.Count)" `
    -Conforme ($aceDangereuses.Count -eq 0) -Attck 'T1222.001'

# ---------------------------------------------------------------------------
# Delegations
# ---------------------------------------------------------------------------

$dcDNs = @(Get-ADDomainController -Filter * | ForEach-Object { $_.ComputerObjectDN })

$nonContrainte = @(
    @(Get-ADComputer -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)') |
        Where-Object { $dcDNs -notcontains $_.DistinguishedName }
) + @(Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)')

Add-Controle -Id 'D1' -Controle 'Delegation non contrainte hors controleur de domaine' `
    -Attendu '0' -Observe "$($nonContrainte.Count)" `
    -Conforme ($nonContrainte.Count -eq 0) -Attck 'T1558.003'

$transition = @(Get-ADUser     -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=16777216)') +
              @(Get-ADComputer -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=16777216)')

Add-Controle -Id 'D2' -Controle 'Transition de protocole activee' `
    -Attendu '0' -Observe "$($transition.Count)" `
    -Conforme ($transition.Count -eq 0) -Attck 'T1550.003'

$rbcd = @(Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)')

Add-Controle -Id 'D3' -Controle 'Ordinateurs portant une delegation RBCD' `
    -Attendu '0' -Observe "$($rbcd.Count)" `
    -Conforme ($rbcd.Count -eq 0) -Attck 'T1550.003'

# L'attribut revient dans une ADPropertyValueCollection : on en extrait le
# scalaire, sinon la comparaison plus bas devient un filtre (voir Add-Controle).
$quotaBrut = @(Get-LabProperty (Get-ADObject -Identity $domainDN -Properties 'ms-DS-MachineAccountQuota') 'ms-DS-MachineAccountQuota' -Default 0)
$quota = if ($quotaBrut.Count -gt 0) { [int]$quotaBrut[0] } else { 0 }

Add-Controle -Id 'D4' -Controle 'Quota de creation de comptes machine' `
    -Attendu '0' -Observe "$quota" `
    -Conforme ($quota -eq 0) -Attck 'T1136.002'

$ordisInconnus = @(Get-ADComputer -Filter * | Where-Object { @('DC01','WS01','WS02') -notcontains $_.Name })

# $ordisInconnus.Name leverait sur un tableau VIDE, c'est-a-dire exactement
# quand le controle est conforme. Get-LabValues rend un tableau vide.
$nomsInconnus = (Get-LabValues $ordisInconnus 'Name') -join ', '
Add-Controle -Id 'D5' -Controle 'Comptes machine non prevus dans l''annuaire' `
    -Attendu '0' -Observe "$($ordisInconnus.Count) : $nomsInconnus" `
    -Conforme ($ordisInconnus.Count -eq 0) -Attck 'T1136.002'

# ---------------------------------------------------------------------------
# SYSVOL
# ---------------------------------------------------------------------------

$sysvol = "\\$($script:Lab.DomainFqdn)\SYSVOL\$($script:Lab.DomainFqdn)"
$cpass = @()
try {
    $cpass = @(Get-ChildItem -Path $sysvol -Include '*.xml' -Recurse -File -ErrorAction SilentlyContinue |
               Where-Object { (Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue) -match 'cpassword\s*=\s*"[^"]+"' })
} catch { }

Add-Controle -Id 'S1' -Controle 'Fichiers SYSVOL contenant un cpassword' `
    -Attendu '0' -Observe "$($cpass.Count)" `
    -Conforme ($cpass.Count -eq 0) -Attck 'T1552.006'

$scriptsSecrets = @()
try {
    $scriptsSecrets = @(Get-ChildItem -Path $sysvol -Include '*.bat','*.cmd','*.ps1','*.vbs' -Recurse -File -ErrorAction SilentlyContinue |
                        Where-Object { (Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue) -match '/user:\S+\s+\S+' })
} catch { }

Add-Controle -Id 'S2' -Controle 'Scripts SYSVOL contenant un identifiant en dur' `
    -Attendu '0' -Observe "$($scriptsSecrets.Count)" `
    -Conforme ($scriptsSecrets.Count -eq 0) -Attck 'T1552.001'

# ---------------------------------------------------------------------------
# Politique de mots de passe
# ---------------------------------------------------------------------------

$pol = Get-ADDefaultDomainPasswordPolicy

Add-Controle -Id 'P1' -Controle 'Longueur minimale de mot de passe' `
    -Attendu '>= 14' -Observe "$($pol.MinPasswordLength)" `
    -Conforme ($pol.MinPasswordLength -ge 14) -Attck 'T1110'

Add-Controle -Id 'P2' -Controle 'Seuil de verrouillage de compte' `
    -Attendu 'entre 1 et 10' -Observe "$($pol.LockoutThreshold)" `
    -Conforme ($pol.LockoutThreshold -gt 0 -and $pol.LockoutThreshold -le 10) -Attck 'T1110'

Add-Controle -Id 'P3' -Controle 'Historique des mots de passe' `
    -Attendu '>= 12' -Observe "$($pol.PasswordHistoryCount)" `
    -Conforme ($pol.PasswordHistoryCount -ge 12) -Attck 'T1110'

$reversibles = @(Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=128)')

Add-Controle -Id 'P4' -Controle 'Comptes en chiffrement reversible' `
    -Attendu '0' -Observe "$($reversibles.Count)" `
    -Conforme ($reversibles.Count -eq 0) -Attck 'T1003.003'

# ---------------------------------------------------------------------------
# Secrets dans les attributs
# ---------------------------------------------------------------------------

$motifsSecret = @('(?i)mot\s*de\s*passe', '(?i)password', '(?i)\bpwd\b', '(?i)identifiant')
$attributsSuspects = @()

foreach ($u in @(Get-ADUser -Filter * -Properties Description, info)) {
    foreach ($champ in @('Description', 'info')) {
        $v = "$(Get-LabProperty $u $champ)"
        if (-not $v) { continue }
        foreach ($m in $motifsSecret) {
            if ($v -match $m) { $attributsSuspects += "$($u.SamAccountName).$champ"; break }
        }
    }
}

Add-Controle -Id 'P5' -Controle 'Attributs d''annuaire contenant un secret apparent' `
    -Attendu '0' -Observe "$($attributsSuspects.Count) : $($attributsSuspects -join ', ')" `
    -Conforme ($attributsSuspects.Count -eq 0) -Attck 'T1552.001'

# ---------------------------------------------------------------------------
# Journalisation
# ---------------------------------------------------------------------------

$sacl = $null
try { $sacl = (Get-Acl -Path "AD:\$domainDN" -Audit).Audit } catch { }

$auditRepl = @($sacl | Where-Object {
    $guidsRepl -contains $_.ObjectType.ToString()
})

Add-Controle -Id 'J1' -Controle 'Audit des droits de replication sur l''objet domaine' `
    -Attendu '>= 1 regle' -Observe "$($auditRepl.Count)" `
    -Conforme ($auditRepl.Count -ge 1) -Attck 'T1003.006'

$tailleJournal = 0
# Appel natif : voir la note de 07-journalisation.ps1 sur NativeCommandError.
$preferenceInitiale = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $ligne = @(& wevtutil.exe gl Security | Select-String 'maxSize')
    if ($ligne.Count -gt 0 -and "$($ligne[0])" -match '(\d+)') {
        $tailleJournal = [int64]$Matches[1]
    }
} catch { }
$ErrorActionPreference = $preferenceInitiale

Add-Controle -Id 'J2' -Controle 'Taille du journal de securite' `
    -Attendu '>= 256 Mo' -Observe "$([math]::Round($tailleJournal / 1MB)) Mo" `
    -Conforme ($tailleJournal -ge 268435456) -Attck 'T1070.001'

# ---------------------------------------------------------------------------
# Restitution
# ---------------------------------------------------------------------------

Write-Host ''
$resultats | Format-Table -Property Id, Controle, Attendu, Observe, Etat -AutoSize -Wrap

$conformes = @($resultats | Where-Object { $_.Etat -eq 'CONFORME' })
$echecs    = @($resultats | Where-Object { $_.Etat -eq 'ECHEC' })

Write-Host ''
Write-Host "Conformes : $($conformes.Count) sur $($resultats.Count)" -ForegroundColor Green
if ($echecs.Count -gt 0) {
    Write-Host "Echecs    : $($echecs.Count)" -ForegroundColor Red
    foreach ($e in $echecs) {
        Write-Host ("  {0}  {1} -- attendu {2}, observe {3}" -f $e.Id, $e.Controle, $e.Attendu, $e.Observe) -ForegroundColor Red
    }
}

if (-not $CsvPath) {
    if (-not (Test-Path $script:Lab.LogDirectory)) {
        New-Item -ItemType Directory -Force -Path $script:Lab.LogDirectory | Out-Null
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $CsvPath = Join-Path $script:Lab.LogDirectory "verification-durcissement-$stamp.csv"
}

$resultats | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
Write-Host ''
Write-Host "Tableau exporte : $CsvPath" -ForegroundColor Cyan
Write-Host 'A executer une fois sur 20-vulnerable et une fois sur 30-corrige :'
Write-Host 'la difference entre les deux fichiers est la preuve du durcissement.'

# Code de retour exploitable par un appelant.
if ($echecs.Count -gt 0) { exit 1 } else { exit 0 }
