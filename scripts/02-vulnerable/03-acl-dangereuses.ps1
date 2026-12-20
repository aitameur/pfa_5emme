<#
.SYNOPSIS
    Scenario 2.3 - Chaine d'ACL dangereuses : 4 sauts d'un alternant jusqu'a
    DCSync.

.DESCRIPTION
    C'est le coeur du sujet et le chapitre central du rapport. Aucune faille
    logicielle n'est exploitee : uniquement des droits delegues a tort, chacun
    paraissant anodin isole.

    Le chemin construit ici :

      l.fontaine                      (alternant, compte casse en AS-REP)
          |  GenericAll
          v
      GG_Helpdesk                     (il s'ajoute lui-meme au groupe)
          |  ForceChangePassword
          v
      t.dubois                        (admin reseau, il lui reinitialise son mot de passe)
          |  WriteDacl
          v
      GG_IT_Admins                    (il s'octroie GenericAll puis s'ajoute)
          |  DS-Replication-Get-Changes + ...-All
          v
      Objet domaine                   (DCSync : tous les hashs du domaine)

    Chaque saut utilise une primitive DIFFERENTE, pour que le rapport puisse
    les traiter une par une. BloodHound dessine ce chemin d'un bloc avec la
    requete "Shortest paths to Domain Admins".

    Pourquoi c'est realiste : le saut 4 correspond a un droit de replication
    accorde a l'equipe IT pour un outil de synchronisation d'annuaire, puis
    jamais retire. C'est exactement comme cela que naissent les chemins
    DCSync en entreprise.
#>

. "$PSScriptRoot\..\00-common.ps1"

$transcript = Start-LabTranscript -Name 'vuln-03-acl'
Assert-LabPrerequisites

Write-LabLog 'Scenario 2.3 : chaine d''ACL dangereuses' -Level VULN

# ---------------------------------------------------------------------------
# GUID des droits etendus et des attributs, definis par Microsoft.
# ---------------------------------------------------------------------------

$GUID = @{
    ForceChangePassword      = [guid]'00299570-246d-11d0-a768-00aa006e0529'
    DSReplicationGetChanges  = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    DSReplicationGetChangesAll = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    AllowedToActOnBehalfOf   = [guid]'3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'
    MemberAttribute          = [guid]'bf9679c0-0de6-11d0-a285-00aa003049e2'
}

# ---------------------------------------------------------------------------
# Helper : pose une ACE sur un objet AD, de maniere idempotente.
# ---------------------------------------------------------------------------

function Add-LabAce {
    param(
        [Parameter(Mandatory)][string]$TargetDN,
        [Parameter(Mandatory)][string]$TrusteeSam,
        [Parameter(Mandatory)][System.DirectoryServices.ActiveDirectoryRights]$Rights,
        [guid]$ObjectGuid = [guid]::Empty,
        [string]$Label = ''
    )

    # Le trustee peut etre un utilisateur ou un groupe.
    $trustee = Get-ADObject -Filter "SamAccountName -eq '$TrusteeSam'" -Properties objectSid
    if (-not $trustee) {
        Write-LabLog "Trustee introuvable : $TrusteeSam" -Level WARN
        return
    }
    $sid = New-Object System.Security.Principal.SecurityIdentifier($trustee.objectSid)

    $path = "AD:\$TargetDN"
    $acl  = Get-Acl -Path $path

    # Deja pose ?
    $existing = $acl.Access | Where-Object {
        $_.IdentityReference.Value -eq $trustee.objectSid.Value -or
        ($_.IdentityReference -is [System.Security.Principal.SecurityIdentifier] -and
         $_.IdentityReference.Value -eq $sid.Value)
    } | Where-Object {
        $_.ActiveDirectoryRights -band $Rights -and
        $_.ObjectType -eq $ObjectGuid -and
        $_.AccessControlType -eq 'Allow'
    }

    if ($existing) {
        Write-LabLog "ACE deja presente : $TrusteeSam -> $Label" -Level SKIP
        return
    }

    if ($ObjectGuid -eq [guid]::Empty) {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid,
            $Rights,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
    } else {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid,
            $Rights,
            [System.Security.AccessControl.AccessControlType]::Allow,
            $ObjectGuid
        )
    }

    $acl.AddAccessRule($ace)
    Set-Acl -Path $path -AclObject $acl
    Write-LabLog "ACE posee : $TrusteeSam -> $Label" -Level VULN
}

# ---------------------------------------------------------------------------
# Saut 1 : l.fontaine --GenericAll--> GG_Helpdesk
#
# GenericAll sur un groupe = controle total, donc la possibilite de s'y
# ajouter soi-meme. C'est le type de droit qu'un administrateur pose "pour
# depanner" et qu'il oublie.
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 1 : GenericAll sur GG_Helpdesk ---'

$helpdeskDN = (Get-ADGroup -Identity 'GG_Helpdesk').DistinguishedName
Add-LabAce -TargetDN $helpdeskDN -TrusteeSam 'l.fontaine' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericAll) `
    -Label 'GenericAll sur GG_Helpdesk'

# ---------------------------------------------------------------------------
# Saut 2 : GG_Helpdesk --ForceChangePassword--> t.dubois
#
# Droit etendu "User-Force-Change-Password" : reinitialiser le mot de passe
# d'un compte SANS connaitre l'ancien. Parfaitement legitime pour un guichet
# de support... sauf quand la cible est un administrateur reseau.
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 2 : ForceChangePassword sur t.dubois ---'

$duboisDN = (Get-ADUser -Identity 't.dubois').DistinguishedName
Add-LabAce -TargetDN $duboisDN -TrusteeSam 'GG_Helpdesk' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $GUID.ForceChangePassword `
    -Label 'ForceChangePassword sur t.dubois'

# ---------------------------------------------------------------------------
# Saut 3 : t.dubois --WriteDacl--> GG_IT_Admins
#
# WriteDacl ne donne pas l'acces : il donne le droit de SE DONNER l'acces.
# L'attaquant reecrit le descripteur de securite pour s'octroyer GenericAll,
# puis s'ajoute au groupe. Deux etapes, aucune alerte.
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 3 : WriteDacl sur GG_IT_Admins ---'

$itAdminsDN = (Get-ADGroup -Identity 'GG_IT_Admins').DistinguishedName
Add-LabAce -TargetDN $itAdminsDN -TrusteeSam 't.dubois' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteDacl) `
    -Label 'WriteDacl sur GG_IT_Admins'

# ---------------------------------------------------------------------------
# Saut 4 : GG_IT_Admins --DCSync--> objet domaine
#
# Les deux droits de replication reunis permettent de demander au DC de
# repliquer les secrets de n'importe quel compte, krbtgt compris. C'est
# exactement ce que fait un controleur de domaine legitime, donc le trafic
# est indiscernable d'une replication normale sans supervision dediee.
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 4 : droits de replication sur le domaine ---'

$domainDN = Get-LabDomainDN

Add-LabAce -TargetDN $domainDN -TrusteeSam 'GG_IT_Admins' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $GUID.DSReplicationGetChanges `
    -Label 'DS-Replication-Get-Changes sur le domaine'

Add-LabAce -TargetDN $domainDN -TrusteeSam 'GG_IT_Admins' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $GUID.DSReplicationGetChangesAll `
    -Label 'DS-Replication-Get-Changes-All sur le domaine'

# ---------------------------------------------------------------------------
# Chemin secondaire : GenericWrite pour du Kerberoasting cible
#
# GenericWrite sur un utilisateur permet d'ecrire son servicePrincipalName.
# On transforme donc n'importe quel compte en cible Kerberoastable a la
# demande, on recupere le ticket, puis on efface le SPN. Tres difficile a
# detecter apres coup.
# ---------------------------------------------------------------------------

Write-LabLog '--- Chemin secondaire : GenericWrite sur h.perrin ---'

$perrinDN = (Get-ADUser -Identity 'h.perrin').DistinguishedName
Add-LabAce -TargetDN $perrinDN -TrusteeSam 'GG_IT_Support' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite) `
    -Label 'GenericWrite sur h.perrin (Kerberoasting cible)'

# ---------------------------------------------------------------------------
# Chemin secondaire : WriteOwner sur un groupe privilegie
#
# Devenir proprietaire d'un objet, c'est pouvoir en reecrire les ACL. Meme
# resultat que WriteDacl, par un autre chemin -- utile pour montrer dans le
# rapport que corriger une seule primitive ne suffit pas.
# ---------------------------------------------------------------------------

Write-LabLog '--- Chemin secondaire : WriteOwner sur GG_Backup_Operators ---'

$backupGrpDN = (Get-ADGroup -Identity 'GG_Backup_Operators').DistinguishedName
Add-LabAce -TargetDN $backupGrpDN -TrusteeSam 'a.rousseau' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteOwner) `
    -Label 'WriteOwner sur GG_Backup_Operators'

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Chemin complet a cartographier avec BloodHound :' -Level VULN
Write-LabLog '  l.fontaine -> GG_Helpdesk -> t.dubois -> GG_IT_Admins -> DCSync'
Write-LabLog ''
Write-LabLog 'Collecte :  bloodhound-ce-python -u <user> -p <pass> -d pfa.local -ns 10.10.10.10 -c All'
Write-LabLog 'Requete  :  Shortest paths to Domain Admins'
Write-LabLog 'Abus     :  net rpc group addmem / Set-DomainObjectOwner / secretsdump.py'

Stop-Transcript | Out-Null
