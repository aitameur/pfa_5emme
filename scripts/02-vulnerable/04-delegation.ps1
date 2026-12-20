<#
.SYNOPSIS
    Scenario 2.4 - Les trois formes de delegation Kerberos mal configurees.

.DESCRIPTION
    La delegation permet a un service d'agir au nom d'un utilisateur. C'est
    indispensable pour une application web qui doit lire une base de donnees
    sous l'identite du visiteur. Mal cadree, c'est une usurpation d'identite
    generalisee.

    1. DELEGATION NON CONTRAINTE (WS01)
       Le serveur recoit une copie du TGT de tout utilisateur qui s'y
       authentifie, et la conserve en memoire. Si un administrateur du domaine
       s'y connecte, son TGT est recuperable. Pire : la coercition
       d'authentification (PetitPotam, PrinterBug) permet de FORCER le
       controleur de domaine a s'y authentifier, donc d'obtenir le TGT du DC
       lui-meme.
       Microsoft deconseille cette option depuis Windows 2003. On la trouve
       encore sur de vieux serveurs d'impression et de fichiers.

    2. DELEGATION CONTRAINTE AVEC TRANSITION DE PROTOCOLE (svc_web)
       TrustedToAuthForDelegation autorise le service a demander un ticket au
       nom de n'importe qui, SANS que la personne se soit authentifiee
       (S4U2Self puis S4U2Proxy). Compromettre svc_web revient alors a pouvoir
       se presenter comme Administrateur sur les services listes.

    3. DELEGATION CONTRAINTE BASEE SUR LES RESSOURCES (WS02)
       On ne pose pas la delegation : on donne le droit de l'ECRIRE. Un
       attaquant qui controle GG_IT_Support cree un compte machine (le quota
       par defaut en autorise 10 par utilisateur) puis le declare habilite a
       agir au nom d'autrui sur WS02.
#>

. "$PSScriptRoot\..\00-common.ps1"

$transcript = Start-LabTranscript -Name 'vuln-04-delegation'
Assert-LabPrerequisites

Write-LabLog 'Scenario 2.4 : delegations Kerberos' -Level VULN

# ---------------------------------------------------------------------------
# 1. Delegation non contrainte sur WS01
# ---------------------------------------------------------------------------

Write-LabLog '--- Delegation non contrainte sur WS01 ---'

$ws01 = Get-ADComputer -Filter "Name -eq 'WS01'" -Properties TrustedForDelegation -ErrorAction SilentlyContinue
if (-not $ws01) {
    Write-LabLog 'WS01 n''a pas encore rejoint le domaine.' -Level WARN
} elseif ($ws01.TrustedForDelegation) {
    Write-LabLog 'WS01 : delegation non contrainte deja active' -Level SKIP
} else {
    Set-ADAccountControl -Identity $ws01.DistinguishedName -TrustedForDelegation $true
    Write-LabLog 'WS01 : delegation non contrainte activee' -Level VULN
    Write-LabLog '        -> tout TGT presente a WS01 y reste en memoire'
}

# ---------------------------------------------------------------------------
# 2. Delegation contrainte avec transition de protocole sur svc_web
# ---------------------------------------------------------------------------

Write-LabLog '--- Delegation contrainte sur svc_web ---'

$svcWeb = Get-ADUser -Identity 'svc_web' -Properties 'msDS-AllowedToDelegateTo', TrustedToAuthForDelegation -ErrorAction SilentlyContinue

if (-not $svcWeb) {
    Write-LabLog 'svc_web introuvable.' -Level WARN
} else {
    $dcFqdn = "$env:COMPUTERNAME.$($script:Lab.DomainFqdn)"

    # Les services vers lesquels svc_web peut deleguer. CIFS sur le DC permet
    # de lire SYSVOL et les partages administratifs sous l'identite usurpee.
    $delegateTo = @(
        "cifs/$dcFqdn"
        "cifs/$env:COMPUTERNAME"
        "host/$dcFqdn"
        "ldap/$dcFqdn"
    )

    Set-ADUser -Identity 'svc_web' -Replace @{ 'msDS-AllowedToDelegateTo' = $delegateTo }
    Set-ADAccountControl -Identity 'svc_web' -TrustedToAuthForDelegation $true

    Write-LabLog "svc_web : delegation contrainte vers $($delegateTo -join ', ')" -Level VULN
    Write-LabLog '          transition de protocole activee -> S4U2Self utilisable'
}

# ---------------------------------------------------------------------------
# 3. RBCD : droit d'ecriture sur msDS-AllowedToActOnBehalfOfOtherIdentity
# ---------------------------------------------------------------------------

Write-LabLog '--- RBCD : droit d''ecriture sur WS02 ---'

$ws02 = Get-ADComputer -Filter "Name -eq 'WS02'" -ErrorAction SilentlyContinue
if (-not $ws02) {
    Write-LabLog 'WS02 n''a pas encore rejoint le domaine.' -Level WARN
} else {
    $trustee = Get-ADGroup -Identity 'GG_IT_Support' -Properties objectSid
    $sid = New-Object System.Security.Principal.SecurityIdentifier($trustee.objectSid)

    $path = "AD:\$($ws02.DistinguishedName)"
    $acl  = Get-Acl -Path $path

    $attrGuid = [guid]'3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'

    $already = $acl.Access | Where-Object {
        $_.IdentityReference.Value -eq $sid.Value -and $_.ObjectType -eq $attrGuid
    }

    if ($already) {
        Write-LabLog 'WS02 : droit RBCD deja delegue a GG_IT_Support' -Level SKIP
    } else {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid,
            [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
            [System.Security.AccessControl.AccessControlType]::Allow,
            $attrGuid
        )
        $acl.AddAccessRule($ace)
        Set-Acl -Path $path -AclObject $acl
        Write-LabLog 'WS02 : GG_IT_Support peut ecrire msDS-AllowedToActOnBehalfOfOtherIdentity' -Level VULN
    }
}

# ---------------------------------------------------------------------------
# Quota de comptes machine
#
# ms-DS-MachineAccountQuota vaut 10 par defaut : tout utilisateur du domaine
# peut creer 10 comptes machine. C'est le prerequis de l'attaque RBCD, et
# c'est une valeur par defaut que presque personne ne change.
# ---------------------------------------------------------------------------

$domainDN = Get-LabDomainDN
$quota = (Get-ADObject -Identity $domainDN -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
Write-LabLog "ms-DS-MachineAccountQuota = $quota (10 = valeur par defaut, prerequis du RBCD)" -Level VULN

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Attaques desormais possibles :' -Level VULN
Write-LabLog '  Non contrainte :  PetitPotam / printerbug.py puis krbrelayx en ecoute'
Write-LabLog '  Contrainte     :  getST.py -spn cifs/DC01.pfa.local -impersonate Administrator pfa.local/svc_web'
Write-LabLog '  RBCD           :  addcomputer.py puis rbcd.py -delegate-to WS02$ -action write'

Stop-Transcript | Out-Null
