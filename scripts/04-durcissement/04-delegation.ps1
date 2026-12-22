<#
.SYNOPSIS
    Correctif 4.4 - Delegations : retrait de la delegation non contrainte, de
    la transition de protocole, du droit d'ecriture RBCD, et fermeture du
    quota de comptes machine.

.DESCRIPTION
    Miroir de 02-vulnerable\04-delegation.ps1.

    Quatre corrections, de la plus grave a la moins grave.

    1. DELEGATION NON CONTRAINTE SUR WS01. C'est le defaut le plus grave du
       laboratoire. Un poste ainsi configure conserve en memoire le ticket
       d'octroi de tickets de TOUT compte qui s'y authentifie -- y compris un
       administrateur du domaine, y compris le compte machine du controleur
       si on l'y force. Le drapeau est retire purement et simplement : aucun
       poste de travail n'a de raison legitime de le porter.

    2. TRANSITION DE PROTOCOLE SUR svc_web. C'est elle qui transforme une
       delegation en usurpation : sans elle, svc_web ne peut deleguer que
       pour un utilisateur qui s'est reellement authentifie aupres de lui.
       Avec elle, il fabrique un ticket au nom de n'importe qui. On retire a
       la fois le drapeau et la liste des services cibles.

    3. DROIT D'ECRITURE RBCD SUR WS02. Pouvoir ecrire
       msDS-AllowedToActOnBehalfOfOtherIdentity sur un ordinateur, c'est
       pouvoir designer qui a le droit de s'y faire passer pour un
       administrateur. On retire l'ACE et on efface l'attribut, qui a ete
       effectivement ecrit pendant la campagne.

    4. QUOTA DE COMPTES MACHINE. ms-DS-MachineAccountQuota passe de 10 a 0.
       C'est le prerequis de l'attaque RBCD : sans compte machine sous son
       controle, l'attaquant n'a rien a inscrire dans l'attribut de
       delegation. Cette seule valeur casse la chaine a sa racine.

    Le script marque en outre tous les comptes a privileges comme non
    delegables. C'est la defense en profondeur : meme si une delegation
    reapparaissait un jour, ces comptes ne pourraient pas etre usurpes.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-04-delegation'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.4 : delegations' -Level FIX

$domainDN = Get-LabDomainDN

# ---------------------------------------------------------------------------
# 1. Delegation non contrainte : balayage complet
# ---------------------------------------------------------------------------

Write-LabLog '--- Delegation non contrainte ---'

# 524288 = 0x80000 = TRUSTED_FOR_DELEGATION. On interroge les ordinateurs ET
# les utilisateurs : le drapeau existe sur les deux types d'objets.
$filtreNonContrainte = '(userAccountControl:1.2.840.113556.1.4.803:=524288)'

$ordisNC = @(Get-ADComputer -LDAPFilter $filtreNonContrainte -Properties userAccountControl)
$usersNC = @(Get-ADUser     -LDAPFilter $filtreNonContrainte -Properties userAccountControl)

foreach ($o in $ordisNC) {
    # Le controleur de domaine porte legitimement ce drapeau : c'est ainsi
    # qu'Active Directory fonctionne. Le retirer casserait le domaine.
    $estDC = @(Get-ADDomainController -Filter * | ForEach-Object { $_.ComputerObjectDN }) -contains $o.DistinguishedName
    if ($estDC) {
        Write-LabLog "$($o.Name) : controleur de domaine, drapeau legitime, conserve" -Level SKIP
        continue
    }
    Set-ADAccountControl -Identity $o.DistinguishedName -TrustedForDelegation $false
    Write-LabLog "$($o.Name) : delegation non contrainte RETIREE" -Level FIX
}

foreach ($u in $usersNC) {
    Set-ADAccountControl -Identity $u.DistinguishedName -TrustedForDelegation $false
    Write-LabLog "$($u.SamAccountName) : delegation non contrainte RETIREE" -Level FIX
}

if ($ordisNC.Count -eq 0 -and $usersNC.Count -eq 0) {
    Write-LabLog 'Aucune delegation non contrainte trouvee.' -Level SKIP
}

# ---------------------------------------------------------------------------
# 2. Delegation contrainte avec transition de protocole
# ---------------------------------------------------------------------------

Write-LabLog '--- Delegation contrainte et transition de protocole ---'

# 16777216 = 0x1000000 = TRUSTED_TO_AUTH_FOR_DELEGATION.
$filtreTransition = '(userAccountControl:1.2.840.113556.1.4.803:=16777216)'

$avecTransition = @(Get-ADUser     -LDAPFilter $filtreTransition -Properties 'msDS-AllowedToDelegateTo') +
                  @(Get-ADComputer -LDAPFilter $filtreTransition -Properties 'msDS-AllowedToDelegateTo')

foreach ($o in $avecTransition) {
    Set-ADAccountControl -Identity $o.DistinguishedName -TrustedToAuthForDelegation $false
    Write-LabLog "$($o.SamAccountName) : transition de protocole retiree (S4U2Self neutralise)" -Level FIX
}

# La liste des services cibles elle-meme : on l'efface sur svc_web, qui n'a
# aucun besoin applicatif reel dans ce laboratoire.
$cibleDeleg = @(Get-ADUser -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties 'msDS-AllowedToDelegateTo')
foreach ($u in $cibleDeleg) {
    $services = @(Get-LabProperty $u 'msDS-AllowedToDelegateTo' -Default @())
    Set-ADUser -Identity $u.DistinguishedName -Clear 'msDS-AllowedToDelegateTo'
    Write-LabLog "$($u.SamAccountName) : liste de delegation effacee ($($services.Count) service(s))" -Level FIX
}

if ($avecTransition.Count -eq 0 -and $cibleDeleg.Count -eq 0) {
    Write-LabLog 'Aucune delegation contrainte trouvee.' -Level SKIP
}

# ---------------------------------------------------------------------------
# 3. RBCD : l'ACE et l'attribut
# ---------------------------------------------------------------------------

Write-LabLog '--- Delegation contrainte basee sur les ressources ---'

$ws02 = Get-ADComputer -Filter "Name -eq 'WS02'" -ErrorAction SilentlyContinue
if (-not $ws02) {
    Write-LabLog 'WS02 absent du domaine.' -Level WARN
} else {
    Remove-LabAce -TargetDN $ws02.DistinguishedName -TrusteeSam 'GG_IT_Support' `
        -Rights ([System.DirectoryServices.ActiveDirectoryRights]::WriteProperty) `
        -ObjectGuid $script:GUID.AllowedToActOnBehalfOf `
        -Label 'ecriture de msDS-AllowedToActOnBehalfOfOtherIdentity sur WS02'
}

# L'attribut lui-meme, ecrit par la campagne d'attaque sur WS02. Balayage
# complet : l'attaquant a pu en ecrire ailleurs.
$avecRbcd = @(Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' `
                  -Properties 'msDS-AllowedToActOnBehalfOfOtherIdentity')

foreach ($o in $avecRbcd) {
    Set-ADComputer -Identity $o.DistinguishedName -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    Write-LabLog "$($o.Name) : attribut RBCD efface" -Level FIX
}

if ($avecRbcd.Count -eq 0) {
    Write-LabLog 'Aucun ordinateur ne porte de delegation RBCD.' -Level SKIP
}

# ---------------------------------------------------------------------------
# 4. Quota de comptes machine
# ---------------------------------------------------------------------------

Write-LabLog '--- Quota de creation de comptes machine ---'

$quota = (Get-ADObject -Identity $domainDN -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'

if ($quota -eq 0) {
    Write-LabLog 'Quota deja a 0' -Level SKIP
} else {
    Set-ADObject -Identity $domainDN -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }
    Write-LabLog "Quota de comptes machine : $quota -> 0" -Level FIX
    Write-LabLog '  -> la jonction au domaine passe desormais par un compte delegue'
    Write-LabLog '  -> l''attaque RBCD perd son prerequis'
}

# ---------------------------------------------------------------------------
# 5. Comptes machine crees par l'attaquant
# ---------------------------------------------------------------------------

Write-LabLog '--- Comptes machine illegitimes ---'

# EVIL$ a ete cree pendant la campagne. On le supprime nommement, puis on
# signale tout autre ordinateur qui ne serait ni le DC ni les deux postes.
$legitimes = @('DC01', 'WS01', 'WS02')
$ordis = @(Get-ADComputer -Filter * -Properties whenCreated, 'ms-DS-CreatorSID')

foreach ($o in $ordis) {
    if ($legitimes -contains $o.Name) { continue }

    $creeLe = Get-LabProperty $o 'whenCreated' -Default 'date inconnue'
    Write-LabLog "Ordinateur non prevu : $($o.Name) (cree le $creeLe)" -Level WARN

    if ($o.Name -eq 'EVIL') {
        Remove-ADComputer -Identity $o.DistinguishedName -Confirm:$false
        Write-LabLog 'EVIL$ supprime (compte machine cree par l''attaquante)' -Level FIX
    } else {
        Write-LabLog "  Non supprime automatiquement. Verifier puis retirer a la main." -Level WARN
    }
}

# ---------------------------------------------------------------------------
# 6. Defense en profondeur : comptes a privileges non delegables
# ---------------------------------------------------------------------------

Write-LabLog '--- Comptes a privileges marques non delegables ---'

$groupesPrivilegies = @(
    (Get-ADGroup -Filter "SID -eq '$((Get-ADDomain).DomainSID.Value)-512'" -ErrorAction SilentlyContinue)  # Domain Admins
    (Get-ADGroup -Filter "SID -eq '$((Get-ADDomain).DomainSID.Value)-519'" -ErrorAction SilentlyContinue)  # Enterprise Admins
    (Get-ADGroup -Filter "Name -eq 'GG_IT_Admins'" -ErrorAction SilentlyContinue)
) | Where-Object { $_ }

$aProteger = @()
foreach ($g in $groupesPrivilegies) {
    $aProteger += @(Get-ADGroupMember -Identity $g -Recursive -ErrorAction SilentlyContinue |
                    Where-Object { $_.objectClass -eq 'user' })
}
$aProteger = @($aProteger | Sort-Object SamAccountName -Unique)

foreach ($u in $aProteger) {
    Set-ADAccountControl -Identity $u.distinguishedName -AccountNotDelegated $true
    Write-LabLog "$($u.SamAccountName) : marque sensible, ne peut plus etre delegue" -Level FIX
}

Write-LabLog "$($aProteger.Count) compte(s) a privileges proteges."

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Resultat attendu de l''attaque rejouee :' -Level FIX
Write-LabLog '  getST.py -impersonate Administrator echoue en S4U2Self :'
Write-LabLog '  KDC_ERR_BADOPTION. Le controleur refuse de fabriquer un ticket'
Write-LabLog '  au nom d''un tiers, parce que plus aucun compte n''y est autorise.'
Write-LabLog '  addcomputer.py echoue : quota atteint (0 compte autorise).'

Stop-Transcript | Out-Null
