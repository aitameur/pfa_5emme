<#
.SYNOPSIS
    Correctif 4.3 - Retrait de la chaine d'ACL et des droits de replication.

.DESCRIPTION
    Miroir de 02-vulnerable\03-acl-dangereuses.ps1.

    Chaque Add-LabAce de la phase 2 a ici son Remove-LabAce. Le script va
    cependant plus loin sur trois points, et ces trois points sont ce qui
    distingue une remediation d'un simple retour en arriere.

    1. LE SAUT 4 D'ABORD. L'ordre de retrait n'est pas l'ordre de pose. On
       retire les droits de replication en PREMIER, parce que c'est le seul
       saut qui donne la compromission totale. Si le script est interrompu au
       milieu, le domaine doit se retrouver dans l'etat le moins grave
       possible, pas dans l'etat le plus grave.

    2. LES RESIDUS DE LA CAMPAGNE. L'attaque de la phase 3 a elle-meme ecrit
       dans l'annuaire : appartenances ajoutees, mot de passe reinitialise,
       deux ACE posees en porte derobee sur le groupe d'administration. Ces
       traces ne font partie d'aucun scenario de la phase 2 : un script qui ne
       deferait que la phase 2 les laisserait en place. C'est exactement
       l'erreur que commet une equipe qui "corrige la vulnerabilite" sans
       traiter la compromission qui a suivi.

    3. LA PREUVE NEGATIVE. Le script se termine par un audit qui enumere les
       droits dangereux restant sur les objets sensibles. Un correctif qui ne
       produit pas sa propre preuve n'est pas verifiable.

    Ce qui n'est PAS fait ici, deliberement : la reinitialisation du compte
    krbtgt. Son condensat est compromis par les deux voies d'attaque, et tout
    ticket forge reste donc valable. La procedure correcte -- deux
    reinitialisations successives espacees de la duree de vie maximale d'un
    ticket -- est decrite dans 07-journalisation.ps1 et dans le rapport. Elle
    n'est pas automatisee ici parce qu'elle invalide toutes les sessions en
    cours et ne doit jamais partir d'un script non supervise.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-03-acl'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.3 : chaine d''ACL dangereuses' -Level FIX

$domainDN = Get-LabDomainDN

# ---------------------------------------------------------------------------
# Saut 4 EN PREMIER : les droits de replication sur l'objet domaine
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 4 : retrait des droits de replication (priorite absolue) ---'

Remove-LabAce -TargetDN $domainDN -TrusteeSam 'GG_IT_Admins' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $script:GUID.DSReplicationGetChanges `
    -Label 'DS-Replication-Get-Changes sur le domaine'

Remove-LabAce -TargetDN $domainDN -TrusteeSam 'GG_IT_Admins' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $script:GUID.DSReplicationGetChangesAll `
    -Label 'DS-Replication-Get-Changes-All sur le domaine'

# Le troisieme droit de replication, moins connu, permet la replication dans
# un jeu filtre. Il n'avait pas ete pose, on verifie tout de meme.
Remove-LabAce -TargetDN $domainDN -TrusteeSam 'GG_IT_Admins' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $script:GUID.DSReplicationGetChangesIn `
    -Label 'DS-Replication-Get-Changes-In-Filtered-Set sur le domaine'

# ---------------------------------------------------------------------------
# Saut 3 : WriteDacl sur le groupe d'administration
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 3 : retrait de WriteDacl sur GG_IT_Admins ---'

$itAdminsDN = (Get-ADGroup -Identity 'GG_IT_Admins').DistinguishedName

Remove-LabAce -TargetDN $itAdminsDN -TrusteeSam 't.dubois' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteDacl) `
    -Label 'WriteDacl sur GG_IT_Admins'

# ---------------------------------------------------------------------------
# Saut 2 : ForceChangePassword sur le compte d'administration reseau
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 2 : retrait de ForceChangePassword sur t.dubois ---'

$duboisDN = (Get-ADUser -Identity 't.dubois').DistinguishedName

Remove-LabAce -TargetDN $duboisDN -TrusteeSam 'GG_Helpdesk' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) `
    -ObjectGuid $script:GUID.ForceChangePassword `
    -Label 'ForceChangePassword sur t.dubois'

# ---------------------------------------------------------------------------
# Saut 1 : GenericAll sur le groupe de support
# ---------------------------------------------------------------------------

Write-LabLog '--- Saut 1 : retrait de GenericAll sur GG_Helpdesk ---'

$helpdeskDN = (Get-ADGroup -Identity 'GG_Helpdesk').DistinguishedName

Remove-LabAce -TargetDN $helpdeskDN -TrusteeSam 'l.fontaine' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericAll) `
    -Label 'GenericAll sur GG_Helpdesk'

# ---------------------------------------------------------------------------
# Chemins secondaires
# ---------------------------------------------------------------------------

Write-LabLog '--- Chemins secondaires ---'

$perrinDN = (Get-ADUser -Identity 'h.perrin').DistinguishedName
Remove-LabAce -TargetDN $perrinDN -TrusteeSam 'GG_IT_Support' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericWrite) `
    -Label 'GenericWrite sur h.perrin'

$backupGrpDN = (Get-ADGroup -Identity 'GG_Backup_Operators').DistinguishedName
Remove-LabAce -TargetDN $backupGrpDN -TrusteeSam 'a.rousseau' `
    -Rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteOwner) `
    -Label 'WriteOwner sur GG_Backup_Operators'

# ---------------------------------------------------------------------------
# Residus de la campagne d'attaque
#
# Ces modifications n'ont ete posees par AUCUN script : elles ont ete ecrites
# par l'attaque elle-meme, le 2026-12-22. Les laisser en place reviendrait a
# corriger la vulnerabilite sans traiter la compromission.
# ---------------------------------------------------------------------------

Write-LabLog '--- Residus de la campagne d''attaque ---'

# Les deux ACE posees en porte derobee pendant le saut 3. Elles survivent a la
# reinitialisation du mot de passe du compte compromis, et elles n'apparaissent
# dans aucun tableau de bord d'appartenances : c'est precisement ce qui les
# rend dangereuses.
foreach ($trustee in @('t.dubois', 'l.fontaine')) {
    Remove-LabAce -TargetDN $itAdminsDN -TrusteeSam $trustee `
        -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericAll) `
        -Label "GenericAll sur GG_IT_Admins (porte derobee $trustee)"
}

# Appartenances ajoutees pendant l'attaque.
foreach ($groupe in @('GG_Helpdesk', 'GG_IT_Admins')) {
    $membres = @(Get-ADGroupMember -Identity $groupe -ErrorAction SilentlyContinue)
    if ($membres | Where-Object { $_.SamAccountName -eq 'l.fontaine' }) {
        Remove-ADGroupMember -Identity $groupe -Members 'l.fontaine' -Confirm:$false
        Write-LabLog "l.fontaine retiree de $groupe (residu d'attaque)" -Level FIX
    } else {
        Write-LabLog "l.fontaine n'est pas membre de $groupe" -Level SKIP
    }
}

# Mot de passe reinitialise par l'attaque, donc connu de l'attaquant.
Write-LabLog 'Mot de passe de t.dubois reinitialise pendant l''attaque, donc compromis.'
Reset-LabAccountPassword -SamAccountName 't.dubois' | Out-Null

# ---------------------------------------------------------------------------
# Preuve negative : audit des droits restants
# ---------------------------------------------------------------------------

Write-LabLog ''
Write-LabLog '--- Audit : droits dangereux restants sur les objets sensibles ---'

$cibles = @(
    @{ DN = $domainDN;    Nom = 'Objet domaine' }
    @{ DN = $itAdminsDN;  Nom = 'GG_IT_Admins' }
    @{ DN = $helpdeskDN;  Nom = 'GG_Helpdesk' }
    @{ DN = $duboisDN;    Nom = 't.dubois' }
    @{ DN = $backupGrpDN; Nom = 'GG_Backup_Operators' }
    @{ DN = $perrinDN;    Nom = 'h.perrin' }
)

$restants = @()
foreach ($c in $cibles) {
    $trouve = @(Get-LabDangerousAce -TargetDN $c.DN | Where-Object { -not $_.Herite })
    if ($trouve.Count -eq 0) {
        Write-LabLog "$($c.Nom) : aucun droit dangereux non herite" -Level FIX
    } else {
        Write-LabLog "$($c.Nom) : $($trouve.Count) droit(s) a examiner" -Level WARN
        $trouve | ForEach-Object {
            Write-LabLog "    $($_.Trustee) -> $($_.Droits)" -Level WARN
        }
        $restants += $trouve
    }
}

Write-LabLog ''
if ($restants.Count -eq 0) {
    Write-LabLog 'La chaine d''ACL est entierement rompue.' -Level FIX
} else {
    Write-LabLog "$($restants.Count) droit(s) restant(s) a examiner a la main." -Level WARN
    Write-LabLog 'Certains peuvent etre legitimes : lire le tableau ci-dessus avant d''agir.' -Level WARN
}

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Rappel : le condensat de krbtgt reste compromis.' -Level WARN
Write-LabLog '  Tout ticket forge avant ce correctif demeure valable jusqu''a'
Write-LabLog '  la double reinitialisation du compte krbtgt. Voir le rapport,'
Write-LabLog '  chapitre Durcissement, section "la limite du correctif".'
Write-LabLog ''
Write-LabLog 'Resultat attendu de l''attaque rejouee :' -Level FIX
Write-LabLog '  bloodyAD get writable ne rend plus que les objets par defaut.'
Write-LabLog '  secretsdump.py echoue sur DRSUAPI avec un refus d''acces.'

Stop-Transcript | Out-Null
