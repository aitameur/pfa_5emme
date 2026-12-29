<#
.SYNOPSIS
    Correctif 4.2 - AS-REP Roasting : retablissement de la pre-authentification
    Kerberos, mots de passe refaits, AES impose.

.DESCRIPTION
    Miroir de 02-vulnerable\02-asrep-roasting.ps1.

    Le correctif principal tient en un bit. L'attribut
    DONT_REQUIRE_PREAUTH (0x400000 dans userAccountControl) dispense le compte
    de prouver qu'il connait son mot de passe avant que le controleur ne lui
    reponde. Sans ce bit, le controleur exige d'abord un horodatage chiffre
    avec la cle du compte : un attaquant qui ne connait pas le mot de passe ne
    peut pas produire cet horodatage, donc n'obtient jamais de reponse a
    casser. L'attaque devient structurellement impossible, pas seulement
    difficile.

    Le script ne se contente pas de traiter les trois comptes connus : il
    balaye TOUT l'annuaire a la recherche du bit. C'est la difference entre
    corriger les defauts qu'on a poses et corriger les defauts qui existent --
    seul le second est un audit.

    Les deux mots de passe cassés (Football1, Welcome1) sont refaits : ils sont
    publiquement connus des l'instant ou ils apparaissent dans le rapport.
    o.chevalier, le temoin, garde le sien : il avait resiste, et le conserver
    permet de verifier que la comparaison avant/apres ne doit rien au hasard.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-02-asrep'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.2 : AS-REP Roasting' -Level FIX

# ---------------------------------------------------------------------------
# 1. Balayage : tout compte sans pre-authentification
# ---------------------------------------------------------------------------

Write-LabLog '--- Recherche des comptes sans pre-authentification ---'

# 1.2.840.113556.1.4.803 est la regle de correspondance "ET binaire" de LDAP.
# 4194304 = 0x400000 = DONT_REQUIRE_PREAUTH. Ce filtre est la requete d'audit
# de reference : elle trouve le defaut partout, y compris sur les comptes que
# le laboratoire n'a pas crees.
$filtre = '(userAccountControl:1.2.840.113556.1.4.803:=4194304)'
$sansPreauth = @(Get-ADUser -LDAPFilter $filtre -Properties userAccountControl, DoesNotRequirePreAuth)

if ($sansPreauth.Count -eq 0) {
    Write-LabLog 'Aucun compte sans pre-authentification. Rien a corriger.' -Level SKIP
} else {
    $noms = (Get-LabValues $sansPreauth 'SamAccountName') -join ', '
    Write-LabLog "$($sansPreauth.Count) compte(s) concerne(s) : $noms" -Level WARN
}

foreach ($u in $sansPreauth) {
    Set-ADAccountControl -Identity $u.DistinguishedName -DoesNotRequirePreAuth $false
    Write-LabLog "$($u.SamAccountName) : pre-authentification Kerberos retablie" -Level FIX
}

# ---------------------------------------------------------------------------
# 2. Mots de passe compromis
# ---------------------------------------------------------------------------

Write-LabLog '--- Mots de passe casses pendant la campagne ---'

# Ces deux mots de passe figurent en clair dans le rapport et dans les
# preuves. Ils sont compromis par definition.
foreach ($sam in @('l.fontaine', 'y.breton')) {
    Reset-LabAccountPassword -SamAccountName $sam | Out-Null
}

# Le temoin : chiffrement seulement. Son mot de passe avait resiste et doit
# continuer a resister, pour que la comparaison reste interpretable.
Write-LabLog '--- Temoin o.chevalier : AES seulement, mot de passe conserve ---'
if (Get-ADUser -Filter "SamAccountName -eq 'o.chevalier'" -ErrorAction SilentlyContinue) {
    Set-ADUser -Identity 'o.chevalier' -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
    Write-LabLog 'o.chevalier : AES128 + AES256' -Level FIX
}

# ---------------------------------------------------------------------------
# 3. Verification
# ---------------------------------------------------------------------------

Write-LabLog '--- Verification ---'

$restants = @(Get-ADUser -LDAPFilter $filtre)
if ($restants.Count -eq 0) {
    Write-LabLog 'Aucun compte sans pre-authentification dans le domaine.' -Level FIX
} else {
    Write-LabLog "ATTENTION : $($restants.Count) compte(s) encore concerne(s)." -Level WARN
    $restants | ForEach-Object { Write-LabLog "  $($_.SamAccountName)" -Level WARN }
}

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Resultat attendu de l''attaque rejouee :' -Level FIX
Write-LabLog '  GetNPUsers.py ne rend AUCUN condensat. Il ecarte chaque compte'
Write-LabLog '  lui-meme : "doesn''t have UF_DONT_REQUIRE_PREAUTH set". La sortie'
Write-LabLog '  ne contient donc PAS la chaine KDC_ERR_PREAUTH_REQUIRED, bien que'
Write-LabLog '  ce soit le code renvoye sur le fil : Impacket le reecrit. C''est'
Write-LabLog '  cette ligne-la qui se cite. Il n''y a plus rien a casser :'
Write-LabLog '  ce n''est pas un cassage qui echoue, c''est une attaque qui'
Write-LabLog '  n''a plus de matiere premiere.'

Stop-Transcript | Out-Null
