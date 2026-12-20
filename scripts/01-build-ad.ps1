<#
.SYNOPSIS
    Phase 1 : peuple le domaine pfa.local avec une organisation realiste.

.DESCRIPTION
    Cree l'arborescence d'OU, 24 utilisateurs, 11 groupes et 4 comptes de
    service. TOUS les mots de passe sont forts : aucune vulnerabilite n'est
    introduite ici.

    L'etat produit par ce script correspond au snapshot "10-lab-sain".
    Les faiblesses viennent ensuite, via 02-vulnerable\.

    A executer SUR DC01, en tant qu'administrateur du domaine.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\lab\scripts\01-build-ad.ps1
#>

. "$PSScriptRoot\00-common.ps1"

$transcript = Start-LabTranscript -Name '01-build-ad'
Assert-LabPrerequisites

$domainDN = Get-LabDomainDN
Write-LabLog "Construction de l'organisation dans $domainDN"

# ---------------------------------------------------------------------------
# 1. Arborescence d'unites d'organisation
#
# Structure volontairement banale : c'est ce qu'on trouve dans une PME, et
# c'est justement ce qui rend les erreurs de delegation credibles.
# ---------------------------------------------------------------------------

Write-LabLog '--- Unites d''organisation ---'

$ouRoot = New-LabOU -Name $script:Lab.RootOuName -ParentDN $domainDN `
    -Description 'Racine de l''organisation PFA'

$ouUsers    = New-LabOU -Name 'Utilisateurs'   -ParentDN $ouRoot -Description 'Comptes nominatifs'
$ouGroups   = New-LabOU -Name 'Groupes'        -ParentDN $ouRoot -Description 'Groupes de securite'
$ouServers  = New-LabOU -Name 'Serveurs'       -ParentDN $ouRoot -Description 'Serveurs membres'
$ouWks      = New-LabOU -Name 'Postes'         -ParentDN $ouRoot -Description 'Postes de travail'
$ouSvc      = New-LabOU -Name 'ComptesService' -ParentDN $ouRoot -Description 'Comptes de service applicatifs'

$ouIT       = New-LabOU -Name 'IT'         -ParentDN $ouUsers -Description 'Direction des systemes d''information'
$ouFinance  = New-LabOU -Name 'Finance'    -ParentDN $ouUsers -Description 'Comptabilite et finance'
$ouRH       = New-LabOU -Name 'RH'         -ParentDN $ouUsers -Description 'Ressources humaines'
$ouCom      = New-LabOU -Name 'Commercial' -ParentDN $ouUsers -Description 'Force de vente'
$ouDir      = New-LabOU -Name 'Direction'  -ParentDN $ouUsers -Description 'Comite de direction'

# ---------------------------------------------------------------------------
# 2. Utilisateurs
# ---------------------------------------------------------------------------

Write-LabLog '--- Utilisateurs ---'

$users = @(
    # --- Direction ---
    @{ Sam='p.lefevre';   Given='Pierre';    Sur='Lefevre';   Ou=$ouDir;     Title='Directeur general';            Dept='Direction' }
    @{ Sam='s.moreau';    Given='Sophie';    Sur='Moreau';    Ou=$ouDir;     Title='Directrice administrative';    Dept='Direction' }

    # --- IT ---
    @{ Sam='c.bernard';   Given='Claire';    Sur='Bernard';   Ou=$ouIT;      Title='Administratrice systeme';      Dept='IT' }
    @{ Sam='t.dubois';    Given='Thomas';    Sur='Dubois';    Ou=$ouIT;      Title='Administrateur reseau';        Dept='IT' }
    @{ Sam='j.martin';    Given='Julien';    Sur='Martin';    Ou=$ouIT;      Title='Technicien support';           Dept='IT' }
    @{ Sam='a.rousseau';  Given='Amelie';    Sur='Rousseau';  Ou=$ouIT;      Title='Technicienne support';         Dept='IT' }
    @{ Sam='n.garnier';   Given='Nicolas';   Sur='Garnier';   Ou=$ouIT;      Title='Ingenieur bases de donnees';   Dept='IT' }
    @{ Sam='l.fontaine';  Given='Lucas';     Sur='Fontaine';  Ou=$ouIT;      Title='Alternant infrastructure';     Dept='IT' }

    # --- Finance ---
    @{ Sam='m.leroy';     Given='Marie';     Sur='Leroy';     Ou=$ouFinance; Title='Responsable comptable';        Dept='Finance' }
    @{ Sam='f.girard';    Given='Francois';  Sur='Girard';    Ou=$ouFinance; Title='Comptable';                    Dept='Finance' }
    @{ Sam='e.blanc';     Given='Emma';      Sur='Blanc';     Ou=$ouFinance; Title='Comptable';                    Dept='Finance' }
    @{ Sam='h.perrin';    Given='Hugo';      Sur='Perrin';    Ou=$ouFinance; Title='Controleur de gestion';        Dept='Finance' }

    # --- RH ---
    @{ Sam='v.mercier';   Given='Valerie';   Sur='Mercier';   Ou=$ouRH;      Title='Directrice des RH';            Dept='RH' }
    @{ Sam='o.chevalier'; Given='Olivier';   Sur='Chevalier'; Ou=$ouRH;      Title='Charge de recrutement';        Dept='RH' }
    @{ Sam='i.lemaire';   Given='Ines';      Sur='Lemaire';   Ou=$ouRH;      Title='Gestionnaire de paie';         Dept='RH' }

    # --- Commercial ---
    @{ Sam='d.faure';     Given='David';     Sur='Faure';     Ou=$ouCom;     Title='Directeur commercial';         Dept='Commercial' }
    @{ Sam='k.robin';     Given='Karim';     Sur='Robin';     Ou=$ouCom;     Title='Commercial grands comptes';    Dept='Commercial' }
    @{ Sam='c.noel';      Given='Chloe';     Sur='Noel';      Ou=$ouCom;     Title='Commerciale';                  Dept='Commercial' }
    @{ Sam='b.masson';    Given='Benjamin';  Sur='Masson';    Ou=$ouCom;     Title='Commercial';                   Dept='Commercial' }
    @{ Sam='y.breton';    Given='Yasmine';   Sur='Breton';    Ou=$ouCom;     Title='Assistante commerciale';       Dept='Commercial' }
    @{ Sam='r.gauthier';  Given='Romain';    Sur='Gauthier';  Ou=$ouCom;     Title='Commercial';                   Dept='Commercial' }
    @{ Sam='a.lambert';   Given='Anais';     Sur='Lambert';   Ou=$ouCom;     Title='Commerciale';                  Dept='Commercial' }
    @{ Sam='g.renard';    Given='Gabriel';   Sur='Renard';    Ou=$ouCom;     Title='Commercial';                   Dept='Commercial' }
    @{ Sam='z.olivier';   Given='Zoe';       Sur='Olivier';   Ou=$ouCom;     Title='Assistante commerciale';       Dept='Commercial' }
)

foreach ($u in $users) {
    New-LabUser -SamAccountName $u.Sam -GivenName $u.Given -Surname $u.Sur `
        -OuPath $u.Ou -Title $u.Title -Department $u.Dept
}

Write-LabLog "$($users.Count) utilisateurs traites." -Level OK

# ---------------------------------------------------------------------------
# 3. Comptes de service
#
# Crees ici avec des mots de passe FORTS et sans SPN. Le script 2.1 leur
# attribuera des SPN et des mots de passe faibles : c'est la que nait le
# Kerberoasting.
# ---------------------------------------------------------------------------

Write-LabLog '--- Comptes de service ---'

$serviceAccounts = @(
    @{ Sam='svc_sql';     Given='Service'; Sur='SQL';     Title='Compte de service SQL Server';      Desc='Instance SQL de production' }
    @{ Sam='svc_web';     Given='Service'; Sur='Web';     Title='Compte de service IIS';             Desc='Portail intranet' }
    @{ Sam='svc_backup';  Given='Service'; Sur='Backup';  Title='Compte de service sauvegarde';      Desc='Agent de sauvegarde nocturne' }
    @{ Sam='svc_share';   Given='Service'; Sur='Share';   Title='Compte de service partage';         Desc='Partages de fichiers departementaux' }
)

foreach ($s in $serviceAccounts) {
    New-LabUser -SamAccountName $s.Sam -GivenName $s.Given -Surname $s.Sur `
        -OuPath $ouSvc -Title $s.Title -Department 'IT' -Description $s.Desc
}

# ---------------------------------------------------------------------------
# 4. Groupes de securite
# ---------------------------------------------------------------------------

Write-LabLog '--- Groupes ---'

$groups = @(
    @{ Name='GG_Direction';        Desc='Comite de direction' }
    @{ Name='GG_IT_Admins';        Desc='Administrateurs de l''infrastructure' }
    @{ Name='GG_IT_Support';       Desc='Support de niveau 1 et 2' }
    @{ Name='GG_Helpdesk';         Desc='Guichet unique, reinitialisation de mots de passe' }
    @{ Name='GG_Finance';          Desc='Acces aux donnees comptables' }
    @{ Name='GG_RH';               Desc='Acces aux dossiers du personnel' }
    @{ Name='GG_Commercial';       Desc='Acces au CRM' }
    @{ Name='GG_Backup_Operators'; Desc='Exploitation des sauvegardes' }
    @{ Name='GG_SQL_Admins';       Desc='Administration des bases de donnees' }
    @{ Name='GG_FileShare_RW';     Desc='Ecriture sur les partages departementaux' }
    @{ Name='GG_VPN_Users';        Desc='Acces distant' }
)

foreach ($g in $groups) {
    New-LabGroup -Name $g.Name -OuPath $ouGroups -Description $g.Desc
}

# ---------------------------------------------------------------------------
# 5. Appartenances
# ---------------------------------------------------------------------------

Write-LabLog '--- Appartenances ---'

Add-LabGroupMember -Group 'GG_Direction'        -Members @('p.lefevre','s.moreau')
Add-LabGroupMember -Group 'GG_IT_Admins'        -Members @('c.bernard','t.dubois')
Add-LabGroupMember -Group 'GG_IT_Support'       -Members @('j.martin','a.rousseau','l.fontaine')
Add-LabGroupMember -Group 'GG_Helpdesk'         -Members @('j.martin','a.rousseau')
Add-LabGroupMember -Group 'GG_Finance'          -Members @('m.leroy','f.girard','e.blanc','h.perrin')
Add-LabGroupMember -Group 'GG_RH'               -Members @('v.mercier','o.chevalier','i.lemaire')
Add-LabGroupMember -Group 'GG_Commercial'       -Members @('d.faure','k.robin','c.noel','b.masson','y.breton','r.gauthier','a.lambert','z.olivier')
Add-LabGroupMember -Group 'GG_SQL_Admins'       -Members @('n.garnier')
Add-LabGroupMember -Group 'GG_Backup_Operators' -Members @('svc_backup')
Add-LabGroupMember -Group 'GG_FileShare_RW'     -Members @('GG_Finance','GG_RH','GG_Commercial')
Add-LabGroupMember -Group 'GG_VPN_Users'        -Members @('GG_Commercial','GG_Direction','GG_IT_Admins')

# Un seul administrateur de domaine nominatif, en plus du compte Administrateur
# integre. C'est la bonne pratique : les faiblesses viendront de la phase 2.
Add-LabGroupMember -Group 'Domain Admins' -Members @('c.bernard')

# ---------------------------------------------------------------------------
# 6. Deplacement des comptes machine dans les bonnes OU
# ---------------------------------------------------------------------------

Write-LabLog '--- Comptes machine ---'

foreach ($pair in @(@{N='WS01';O=$ouWks}, @{N='WS02';O=$ouWks})) {
    $computer = Get-ADComputer -Filter "Name -eq '$($pair.N)'" -ErrorAction SilentlyContinue
    if (-not $computer) {
        Write-LabLog "$($pair.N) n'a pas encore rejoint le domaine." -Level WARN
        continue
    }
    if ($computer.DistinguishedName -like "*$($pair.O)") {
        Write-LabLog "$($pair.N) deja dans la bonne OU" -Level SKIP
        continue
    }
    Move-ADObject -Identity $computer.DistinguishedName -TargetPath $pair.O
    Write-LabLog "$($pair.N) deplace vers $($pair.O)" -Level OK
}

# ---------------------------------------------------------------------------
# Recapitulatif
# ---------------------------------------------------------------------------

Write-LabLog '--- Recapitulatif ---'
$countUsers  = (Get-ADUser  -Filter * -SearchBase $ouUsers).Count
$countSvc    = (Get-ADUser  -Filter * -SearchBase $ouSvc).Count
$countGroups = (Get-ADGroup -Filter * -SearchBase $ouGroups).Count

Write-LabLog "Utilisateurs nominatifs : $countUsers" -Level OK
Write-LabLog "Comptes de service      : $countSvc"   -Level OK
Write-LabLog "Groupes de securite     : $countGroups" -Level OK
Write-LabLog ''
Write-LabLog 'Phase 1 terminee. Le domaine est realiste et SAIN.' -Level OK
Write-LabLog 'Prends maintenant les AMI "10-lab-sain" avant de lancer la phase 2.' -Level WARN

Stop-Transcript | Out-Null
