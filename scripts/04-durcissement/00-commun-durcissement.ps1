<#
.SYNOPSIS
    Helpers specifiques au durcissement : generation de mots de passe,
    retrait d'ACE, retrait d'ACE d'audit.

.DESCRIPTION
    A sourcer APRES 00-common.ps1 :

        . "$PSScriptRoot\..\00-common.ps1"
        . "$PSScriptRoot\00-commun-durcissement.ps1"

    Ces fonctions sont le miroir exact de celles utilisees en phase 2. La
    symetrie est voulue : le jury doit pouvoir mettre les deux fichiers cote
    a cote et verifier que chaque Add-LabAce a bien son Remove-LabAce.
#>

Set-StrictMode -Version Latest

# ---------------------------------------------------------------------------
# Lecture sure sous Set-StrictMode -Version Latest
#
# Le mode strict est actif dans tout le projet (00-common.ps1). Il transforme
# trois lectures courantes en erreurs terminantes, verifiees sur la machine :
#
#   $null.Propriete                -> leve "property cannot be found"
#   $objet.AttributAbsent          -> leve, meme via $objet.$nomVariable
#   @().Propriete                  -> leve sur un TABLEAU VIDE
#
# Le troisieme est le plus traitre : il se declenche uniquement quand la
# requete ne rend rien, c'est-a-dire precisement dans le cas nominal d'un
# domaine durci. Un verificateur ecrit sans ces precautions planterait sur
# l'etat qu'il est cense valider, et passerait sur l'etat vulnerable.
#
# Les cmdlets Active Directory aggravent la situation : elles n'ajoutent un
# attribut a l'objet rendu que s'il porte une valeur, meme lorsqu'il a ete
# demande explicitement par -Properties. Lire msDS-SupportedEncryptionTypes
# sur un compte qui ne l'a jamais recu leve donc une exception.
# ---------------------------------------------------------------------------

function Get-LabProperty {
    <#
    .SYNOPSIS
        Lit une propriete sans jamais lever, quelle que soit son absence.

    .EXAMPLE
        $enc = Get-LabProperty $user 'msDS-SupportedEncryptionTypes' -Default 0
    #>
    param(
        $Object,
        [Parameter(Mandatory)][string]$Name,
        $Default = $null
    )

    if ($null -eq $Object) { return $Default }

    $prop = $Object.PSObject.Properties[$Name]
    if (-not $prop)             { return $Default }
    if ($null -eq $prop.Value)  { return $Default }

    return $prop.Value
}

function Get-LabValues {
    <#
    .SYNOPSIS
        Extrait une propriete de chaque element d'une collection, meme vide.

    .DESCRIPTION
        Remplace $collection.Propriete, qui leve sur un tableau vide sous le
        mode strict. Rend toujours un tableau, eventuellement vide.

    .EXAMPLE
        (Get-LabValues $ordinateurs 'Name') -join ', '
    #>
    param(
        $Collection,
        [Parameter(Mandatory)][string]$Name
    )

    if ($null -eq $Collection) { return @() }

    return @(@($Collection) | ForEach-Object { Get-LabProperty $_ $Name })
}

# ---------------------------------------------------------------------------
# GUID des droits etendus et des attributs, definis par Microsoft.
# Identiques a ceux de 02-vulnerable\03-acl-dangereuses.ps1.
# ---------------------------------------------------------------------------

$script:GUID = @{
    ForceChangePassword        = [guid]'00299570-246d-11d0-a768-00aa006e0529'
    DSReplicationGetChanges    = [guid]'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
    DSReplicationGetChangesAll = [guid]'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    DSReplicationGetChangesIn  = [guid]'89e95b76-444d-4c62-991a-0facbeda640c'
    AllowedToActOnBehalfOf     = [guid]'3f78c3e5-f79a-46bd-a0b8-9d18116ddc79'
    MemberAttribute            = [guid]'bf9679c0-0de6-11d0-a285-00aa003049e2'
}

# ---------------------------------------------------------------------------
# Mots de passe
# ---------------------------------------------------------------------------

function New-LabRandomPassword {
    <#
    .SYNOPSIS
        Genere un mot de passe aleatoire long.

    .DESCRIPTION
        32 caracteres tires d'un alphabet de 68 symboles, soit environ
        195 bits d'entropie. A ce niveau, aucune attaque par dictionnaire ni
        par masque n'aboutit : c'est precisement ce que doit demontrer la
        comparaison 20-vulnerable / 30-corrige.

        Les caracteres ambigus (0, O, 1, l, I) sont exclus pour qu'un mot de
        passe reste recopiable a la main depuis une console.
    #>
    param([int]$Length = 32)

    $charset = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#%&*-_=+?'
    $buffer  = New-Object char[] $Length

    # RNGCryptoServiceProvider plutot que Get-Random : ce dernier derive d'un
    # generateur pseudo-aleatoire predictible si la graine est connue.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 4
        for ($i = 0; $i -lt $Length; $i++) {
            $rng.GetBytes($bytes)
            $value = [System.BitConverter]::ToUInt32($bytes, 0)
            $buffer[$i] = $charset[[int]($value % $charset.Length)]
        }
    }
    finally {
        $rng.Dispose()
    }

    return (-join $buffer)
}

function Reset-LabAccountPassword {
    <#
    .SYNOPSIS
        Reinitialise un compte avec un mot de passe aleatoire et force le
        chiffrement AES.

    .DESCRIPTION
        Trois operations indissociables :
          1. msDS-SupportedEncryptionTypes = 24 (AES128 + AES256) AVANT la
             reinitialisation, pour que les cles AES soient derivees au moment
             ou le nouveau mot de passe est pose ;
          2. le mot de passe lui-meme ;
          3. le retrait de PasswordNeverExpires.

        L'ordre compte : poser l'attribut apres la reinitialisation laisserait
        le compte sans cle AES jusqu'au changement suivant.
    #>
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [switch]$KeepExpiryDisabled
    )

    $user = Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction SilentlyContinue
    if (-not $user) {
        Write-LabLog "$SamAccountName introuvable, on passe." -Level WARN
        return $null
    }

    # AES uniquement : 8 (AES128-CTS-HMAC-SHA1-96) + 16 (AES256-CTS-HMAC-SHA1-96).
    # RC4 (valeur 4) disparait, donc plus de hash $krb5tgs$23$ ni $krb5asrep$23$.
    Set-ADUser -Identity $SamAccountName -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }

    $password = New-LabRandomPassword -Length 32
    $secure   = ConvertTo-SecureString $password -AsPlainText -Force
    Set-ADAccountPassword -Identity $SamAccountName -NewPassword $secure -Reset

    if (-not $KeepExpiryDisabled) {
        Set-ADUser -Identity $SamAccountName -PasswordNeverExpires $false
    }

    Write-LabLog "$SamAccountName : mot de passe 32 caracteres + AES uniquement" -Level FIX
    Write-LabLog "  nouveau mot de passe : $password"

    return $password
}

# ---------------------------------------------------------------------------
# ACL
# ---------------------------------------------------------------------------

function ConvertTo-LabSidString {
    <#
    .SYNOPSIS
        Rend la valeur SID d'une IdentityReference, quelle que soit sa forme.

    .DESCRIPTION
        Get-Acl sur le fournisseur AD: rend tantot un NTAccount
        ("PFA\l.fontaine"), tantot un SecurityIdentifier brut quand le compte
        n'est plus resolvable. Comparer des chaines d'affichage est donc faux :
        on normalise systematiquement vers le SID.
    #>
    param($IdentityReference)

    try {
        if ($IdentityReference -is [System.Security.Principal.SecurityIdentifier]) {
            return $IdentityReference.Value
        }
        return $IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        return $null
    }
}

function Remove-LabAce {
    <#
    .SYNOPSIS
        Retire d'un objet AD toutes les ACE Allow correspondant a un trustee,
        un droit et eventuellement un GUID d'objet.

    .DESCRIPTION
        Miroir exact de Add-LabAce (02-vulnerable\03-acl-dangereuses.ps1).

        Le retrait passe par RemoveAccessRuleSpecific sur l'objet de regle lu
        dans l'ACL, et non par une regle reconstruite : une regle reconstruite
        ne correspond pas forcement bit pour bit (flags d'heritage, type
        d'heritage), et RemoveAccessRule retirerait alors trop, ou rien.

        Idempotent : sans ACE correspondante, la fonction ne fait rien.
    #>
    param(
        [Parameter(Mandatory)][string]$TargetDN,
        [Parameter(Mandatory)][string]$TrusteeSam,
        [System.DirectoryServices.ActiveDirectoryRights]$Rights,
        [guid]$ObjectGuid = [guid]::Empty,
        [string]$Label = '',
        # Sans -Rights, retire TOUTE ACE Allow du trustee sur l'objet.
        [switch]$AllRights
    )

    $trustee = Get-ADObject -Filter "SamAccountName -eq '$TrusteeSam'" -Properties objectSid -ErrorAction SilentlyContinue
    if (-not $trustee) {
        Write-LabLog "Trustee introuvable : $TrusteeSam (deja supprime ?)" -Level SKIP
        return
    }
    $sid = (New-Object System.Security.Principal.SecurityIdentifier($trustee.objectSid)).Value

    $path = "AD:\$TargetDN"
    $acl  = Get-Acl -Path $path

    $matching = @($acl.Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        (ConvertTo-LabSidString $_.IdentityReference) -eq $sid -and
        ($AllRights -or ($_.ActiveDirectoryRights -eq $Rights -and $_.ObjectType -eq $ObjectGuid))
    })

    if ($matching.Count -eq 0) {
        Write-LabLog "Aucune ACE a retirer : $TrusteeSam -> $Label" -Level SKIP
        return
    }

    foreach ($rule in $matching) {
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    Set-Acl -Path $path -AclObject $acl

    Write-LabLog "ACE retiree ($($matching.Count)) : $TrusteeSam -> $Label" -Level FIX
}

function Get-LabDangerousAce {
    <#
    .SYNOPSIS
        Enumere les ACE Allow dangereuses posees sur un objet au profit d'un
        principal non administrateur.

    .DESCRIPTION
        Sert de controle final : apres le durcissement, cette fonction ne doit
        plus rien rendre sur les objets sensibles. C'est la preuve negative
        que le chapitre 7 du rapport doit presenter.

        Les principaux legitimes (SYSTEM, Administrateurs du domaine,
        Administrateurs de l'entreprise, Controleurs de domaine, le compte
        lui-meme) sont filtres : leur presence est normale et attendue.
    #>
    param([Parameter(Mandatory)][string]$TargetDN)

    $dangerous = @(
        'GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner',
        'WriteProperty', 'ExtendedRight', 'Self'
    )

    # SID connus a ignorer : bien connus (S-1-5-*) et groupes d'administration
    # du domaine, identifies par leur RID.
    $domainSid = (Get-ADDomain).DomainSID.Value
    $ignored = @(
        'S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-9', 'S-1-5-10',
        'S-1-5-11', 'S-1-3-0', 'S-1-5-32-554',
        "$domainSid-512", "$domainSid-519", "$domainSid-516", "$domainSid-498",
        "$domainSid-520", "$domainSid-553"
    )

    $acl = Get-Acl -Path "AD:\$TargetDN"

    @($acl.Access | ForEach-Object {
        $ace = $_

        if ($ace.AccessControlType -ne 'Allow') { return }

        # ActiveDirectoryRights est un drapeau combine : on le rend en texte
        # ("GenericWrite, WriteDacl") puis on decoupe, plutot que de tester
        # bit a bit, pour que le libelle affiche reste lisible dans le rapport.
        $rights = @("$($ace.ActiveDirectoryRights)" -split ',\s*')
        $hit = @($rights | Where-Object { $dangerous -contains $_ })
        if ($hit.Count -eq 0) { return }

        $sid = ConvertTo-LabSidString $ace.IdentityReference
        if (-not $sid -or $ignored -contains $sid) { return }

        [pscustomobject]@{
            Objet     = ($TargetDN -split ',')[0]
            Trustee   = "$($ace.IdentityReference)"
            Sid       = $sid
            Droits    = "$($ace.ActiveDirectoryRights)"
            TypeObjet = if ($ace.ObjectType -eq [guid]::Empty) { '(tous)' } else { "$($ace.ObjectType)" }
            Herite    = $ace.IsInherited
        }
    })
}
