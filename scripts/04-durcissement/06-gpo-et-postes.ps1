<#
.SYNOPSIS
    Correctif 4.6 - Politique de mots de passe, chiffrement reversible,
    secrets dans les attributs, GPO des postes, administrateurs locaux.

.DESCRIPTION
    Miroir de 02-vulnerable\06-gpo-et-postes.ps1. C'est le correctif le plus
    large : il touche la politique du domaine, des attributs d'annuaire, une
    strategie de groupe et la configuration locale des deux postes.

    POLITIQUE DE MOTS DE PASSE. Le laboratoire imposait sept caracteres,
    aucune expiration, aucun verrouillage. Trois valeurs changent, mais une
    seule compte vraiment : le seuil de verrouillage. A zero, il autorisait
    un nombre illimite de tentatives, donc une attaque par essais successifs
    sans aucune contrainte de temps. A cinq, l'attaque en ligne devient
    impraticable.

    La longueur passe de 7 a 14. Ce choix suit la recommandation de l'ANSSI
    pour les comptes ordinaires. Il ne protege pas contre le cassage hors
    ligne d'un condensat RC4 -- rien n'y protege a part l'AES et la longueur
    reelle -- mais il elimine la totalite des mots de passe des dictionnaires
    publics, qui sont presque tous plus courts.

    L'expiration est portee a 365 jours et non a 42. L'expiration frequente
    est aujourd'hui deconseillee : elle pousse les utilisateurs a incrementer
    un chiffre, ce qui produit exactement les motifs qu'une attaque hybride
    exploite -- le laboratoire en a fait la demonstration avec svc_backup.

    CHIFFREMENT REVERSIBLE. Le nom est trompeur : ce n'est pas un chiffrement
    faible, c'est un stockage DECHIFFRABLE. Le mot de passe est conserve dans
    la base de l'annuaire sous une forme que le controleur sait defaire.
    Retirer le drapeau ne suffit pas : la copie dechiffrable reste en base
    jusqu'au prochain changement de mot de passe. Le script fait donc les
    deux, dans cet ordre.

    SECRETS DANS LES ATTRIBUTS. Les champs description et info sont lisibles
    par tout utilisateur authentifie, sans aucun privilege. Le script les
    nettoie, puis balaye l'annuaire entier a la recherche d'autres secrets
    oublies -- c'est la partie reutilisable.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-06-gpo'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.6 : politique, attributs, GPO et postes' -Level FIX

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    throw "Module GroupPolicy absent. Installe GPMC avant de relancer."
}
Import-Module GroupPolicy

# ---------------------------------------------------------------------------
# 1. Politique de mots de passe du domaine
# ---------------------------------------------------------------------------

Write-LabLog '--- Politique de mots de passe ---'

$avant = Get-ADDefaultDomainPasswordPolicy
Write-LabLog "Avant : longueur $($avant.MinPasswordLength), verrouillage $($avant.LockoutThreshold), expiration $($avant.MaxPasswordAge)"

Set-ADDefaultDomainPasswordPolicy `
    -Identity $script:Lab.DomainFqdn `
    -MinPasswordLength 14 `
    -ComplexityEnabled $true `
    -MaxPasswordAge (New-TimeSpan -Days 365) `
    -MinPasswordAge (New-TimeSpan -Days 1) `
    -PasswordHistoryCount 24 `
    -LockoutThreshold 5 `
    -LockoutDuration (New-TimeSpan -Minutes 15) `
    -LockoutObservationWindow (New-TimeSpan -Minutes 15) `
    -ReversibleEncryptionEnabled $false

$apres = Get-ADDefaultDomainPasswordPolicy
Write-LabLog "Longueur minimale  : $($avant.MinPasswordLength) -> $($apres.MinPasswordLength)" -Level FIX
Write-LabLog "Seuil verrouillage : $($avant.LockoutThreshold) -> $($apres.LockoutThreshold)" -Level FIX
Write-LabLog "Historique         : $($avant.PasswordHistoryCount) -> $($apres.PasswordHistoryCount)" -Level FIX
Write-LabLog "Expiration         : $($avant.MaxPasswordAge) -> $($apres.MaxPasswordAge)" -Level FIX
Write-LabLog "Chiffrement reversible au niveau du domaine : desactive" -Level FIX

# ---------------------------------------------------------------------------
# 2. Chiffrement reversible sur les comptes
# ---------------------------------------------------------------------------

Write-LabLog '--- Chiffrement reversible ---'

# 128 = 0x80 = ENCRYPTED_TEXT_PWD_ALLOWED.
$filtreReversible = '(userAccountControl:1.2.840.113556.1.4.803:=128)'
$reversibles = @(Get-ADUser -LDAPFilter $filtreReversible -Properties AllowReversiblePasswordEncryption)

if ($reversibles.Count -eq 0) {
    Write-LabLog 'Aucun compte en chiffrement reversible.' -Level SKIP
}

foreach ($u in $reversibles) {
    Set-ADUser -Identity $u.DistinguishedName -AllowReversiblePasswordEncryption $false
    Write-LabLog "$($u.SamAccountName) : drapeau de chiffrement reversible retire" -Level FIX

    # Indispensable : le drapeau retire, la copie dechiffrable deja ecrite
    # reste en base jusqu'au prochain changement de mot de passe.
    Reset-LabAccountPassword -SamAccountName $u.SamAccountName | Out-Null
    Write-LabLog "  copie dechiffrable purgee de NTDS.dit par le changement" -Level FIX
}

# ---------------------------------------------------------------------------
# 3. Secrets dans les attributs d'annuaire
# ---------------------------------------------------------------------------

Write-LabLog '--- Secrets dans les attributs ---'

# Nettoyage nomme des deux comptes de la phase 2.
if (Get-ADUser -Filter "SamAccountName -eq 'f.girard'" -ErrorAction SilentlyContinue) {
    Set-ADUser -Identity 'f.girard' -Description 'Comptable - service Finance'
    Write-LabLog 'f.girard : description assainie' -Level FIX
}

if (Get-ADUser -Filter "SamAccountName -eq 'z.olivier'" -ErrorAction SilentlyContinue) {
    Set-ADUser -Identity 'z.olivier' -Clear 'info'
    Write-LabLog 'z.olivier : attribut info efface' -Level FIX
}

# Balayage de l'annuaire entier. Les motifs sont volontairement larges :
# mieux vaut quelques faux positifs a lire qu'un secret manque.
Write-LabLog '--- Balayage des attributs de tous les comptes ---'

$motifs = @(
    '(?i)mot\s*de\s*passe'
    '(?i)password'
    '(?i)\bpwd\b'
    '(?i)identifiant'
    '(?i)\bpass\b'
    '[A-Za-z0-9]+[!@#$%^&*][A-Za-z0-9]*'   # motif typique d'un mot de passe ecrit
)

$suspects = @()
$tousComptes = @(Get-ADUser -Filter * -Properties Description, info, comment)

foreach ($u in $tousComptes) {
    foreach ($champ in @('Description', 'info', 'comment')) {
        # $u.$champ leverait sur un compte ou l'attribut est absent.
        $valeur = Get-LabProperty $u $champ
        if (-not $valeur) { continue }
        $texte = "$valeur"
        foreach ($m in $motifs) {
            if ($texte -match $m) {
                $suspects += [pscustomobject]@{
                    Compte = $u.SamAccountName
                    Champ  = $champ
                    Valeur = $texte
                }
                break
            }
        }
    }
}

if ($suspects.Count -eq 0) {
    Write-LabLog 'Aucun attribut suspect dans l''annuaire.' -Level FIX
} else {
    Write-LabLog "$($suspects.Count) attribut(s) a examiner :" -Level WARN
    $suspects | ForEach-Object {
        Write-LabLog "    $($_.Compte).$($_.Champ) = $($_.Valeur)" -Level WARN
    }
    Write-LabLog '  Non effaces automatiquement : un texte peut etre legitime.' -Level WARN
}

# ---------------------------------------------------------------------------
# 4. GPO des postes
# ---------------------------------------------------------------------------

Write-LabLog '--- GPO de configuration des postes ---'

$gpoName = 'PFA - Configuration des postes'
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue

if (-not $gpo) {
    Write-LabLog "GPO absente : $gpoName" -Level SKIP
} else {
    # --- WDigest : le plus important de cette section -------------------
    # A 1, le fournisseur WDigest conserve le mot de passe en CLAIR dans la
    # memoire du processus d'authentification. A 0, seuls des condensats y
    # figurent. C'est la difference entre un vol de mot de passe et un vol de
    # condensat, qui demande encore un cassage.
    Set-GPRegistryValue -Name $gpoName `
        -Key 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' `
        -ValueName 'UseLogonCredential' -Type DWord -Value 0 | Out-Null
    Write-LabLog 'WDigest UseLogonCredential = 0 : plus de mot de passe en clair en memoire' -Level FIX

    # --- Signature SMB exigee -------------------------------------------
    # Rend le relais d'authentification NTLM inoperant : un message signe ne
    # peut plus etre rejoue vers une autre machine.
    Set-GPRegistryValue -Name $gpoName `
        -Key 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' `
        -ValueName 'RequireSecuritySignature' -Type DWord -Value 1 | Out-Null
    Set-GPRegistryValue -Name $gpoName `
        -Key 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
        -ValueName 'RequireSecuritySignature' -Type DWord -Value 1 | Out-Null
    Write-LabLog 'Signature SMB exigee des deux cotes : relais NTLM neutralise' -Level FIX

    # --- Mise en cache des identifiants ---------------------------------
    # 25 permettait de retrouver hors ligne les condensats MSCache v2 des 25
    # derniers comptes connectes -- c'est ainsi que la campagne a obtenu un
    # membre du groupe d'administration depuis un simple poste.
    #
    # La valeur retenue est 2 et non 0. A 0, aucune ouverture de session
    # n'est possible si le controleur est injoignable, ce qui est inacceptable
    # pour un poste mobile. 2 conserve le strict necessaire.
    Set-GPRegistryValue -Name $gpoName `
        -Key 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' `
        -ValueName 'CachedLogonsCount' -Type String -Value '2' | Out-Null
    Write-LabLog 'CachedLogonsCount : 25 -> 2' -Level FIX

    # --- Exclusion Defender ---------------------------------------------
    foreach ($cle in @(
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
    )) {
        try {
            Remove-GPRegistryValue -Name $gpoName -Key $cle -ErrorAction Stop | Out-Null
            Write-LabLog "Exclusion Defender retiree : $cle" -Level FIX
        }
        catch {
            Write-LabLog "Pas d'exclusion a retirer sous $cle" -Level SKIP
        }
    }

    # --- NTLM : restreindre sans interdire -------------------------------
    # 1 = auditer les tentatives NTLM sortantes. On n'impose pas le blocage
    # (valeur 2) : il casserait l'acces par session managee, qui passe par
    # une adresse IP et ne peut donc pas utiliser Kerberos.
    Set-GPRegistryValue -Name $gpoName `
        -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' `
        -ValueName 'RestrictSendingNTLMTraffic' -Type DWord -Value 1 | Out-Null
    Write-LabLog 'Trafic NTLM sortant : audite' -Level FIX

    # --- LM et NTLMv1 refuses --------------------------------------------
    # 5 = n'envoyer que du NTLMv2, refuser LM et NTLMv1.
    Set-GPRegistryValue -Name $gpoName `
        -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' `
        -ValueName 'LmCompatibilityLevel' -Type DWord -Value 5 | Out-Null
    Write-LabLog 'LmCompatibilityLevel = 5 : LM et NTLMv1 refuses' -Level FIX
}

# ---------------------------------------------------------------------------
# 5. Configuration locale des postes
# ---------------------------------------------------------------------------

Write-LabLog '--- Configuration locale des postes ---'

foreach ($poste in @('WS01', 'WS02')) {

    if (-not (Get-ADComputer -Filter "Name -eq '$poste'" -ErrorAction SilentlyContinue)) {
        Write-LabLog "$poste absent du domaine, on passe." -Level WARN
        continue
    }

    try {
        Invoke-Command -ComputerName $poste -ErrorAction Stop -ScriptBlock {
            $sortie = @()

            # --- Groupe de support retire des administrateurs locaux ----
            $grp = Get-LocalGroup -Name 'Administrators' -ErrorAction SilentlyContinue
            if (-not $grp) { $grp = Get-LocalGroup -Name 'Administrateurs' -ErrorAction SilentlyContinue }

            if ($grp) {
                $membre = Get-LocalGroupMember -Group $grp -ErrorAction SilentlyContinue |
                          Where-Object { $_.Name -like '*GG_Helpdesk' }
                if ($membre) {
                    Remove-LocalGroupMember -Group $grp -Member 'PFA\GG_Helpdesk'
                    $sortie += 'GG_Helpdesk retire des administrateurs locaux'
                } else {
                    $sortie += 'GG_Helpdesk n''est pas administrateur local'
                }
            }

            # --- Tache planifiee privilegiee ----------------------------
            # Son mot de passe etait stocke dans les secrets LSA de la
            # machine, recuperable par tout administrateur local.
            $tache = 'PFA-Maintenance-Nocturne'
            if (Get-ScheduledTask -TaskName $tache -ErrorAction SilentlyContinue) {
                Unregister-ScheduledTask -TaskName $tache -Confirm:$false
                $sortie += "Tache $tache supprimee (son secret quittait les secrets LSA)"
            } else {
                $sortie += "Tache $tache absente"
            }

            # --- Dossier exclu de l'antivirus ---------------------------
            if (Test-Path 'C:\Tools') {
                Remove-Item -Path 'C:\Tools' -Recurse -Force -ErrorAction SilentlyContinue
                $sortie += 'C:\Tools supprime'
            } else {
                $sortie += 'C:\Tools absent'
            }

            # --- WDigest applique immediatement -------------------------
            # La GPO mettra du temps a redescendre ; on pose la valeur tout
            # de suite pour que la mesure avant/apres soit immediate.
            $cle = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
            if (Test-Path $cle) {
                Set-ItemProperty -Path $cle -Name 'UseLogonCredential' -Value 0 -Type DWord
                $sortie += 'WDigest desactive immediatement'
            }

            return $sortie
        } | ForEach-Object { Write-LabLog "  $poste : $_" -Level FIX }
    }
    catch {
        Write-LabLog "$poste : intervention a distance impossible - $($_.Exception.Message)" -Level WARN
        Write-LabLog "         Verifier WinRM : Test-WSMan $poste" -Level WARN
    }
}

# ---------------------------------------------------------------------------
# 6. Groupe des utilisateurs proteges
#
# L'appartenance a ce groupe interdit a un compte : RC4, NTLM, la delegation,
# et la mise en cache de ses identifiants. C'est la protection la plus forte
# qu'Active Directory offre a un compte humain.
#
# Le compte Administrateur integre en est DELIBEREMENT exclu. L'acces au
# controleur de domaine passe dans ce laboratoire par un transfert de port
# vers une adresse IP, situation ou Kerberos ne peut pas etre utilise et ou
# le client bascule sur NTLM. Y placer le compte Administrateur reviendrait a
# se fermer a soi-meme le seul acces d'administration disponible.
# ---------------------------------------------------------------------------

Write-LabLog '--- Groupe des utilisateurs proteges ---'

# S-1-5-21-<domaine>-525 : Protected Users.
$protectedUsers = Get-ADGroup -Filter "SID -eq '$((Get-ADDomain).DomainSID.Value)-525'" -ErrorAction SilentlyContinue

if (-not $protectedUsers) {
    Write-LabLog 'Groupe des utilisateurs proteges introuvable (niveau fonctionnel insuffisant ?).' -Level WARN
} else {
    foreach ($sam in @('t.dubois', 'c.bernard', 'a.rousseau')) {
        if (-not (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
            Write-LabLog "$sam introuvable." -Level WARN
            continue
        }
        $deja = @(Get-ADGroupMember -Identity $protectedUsers -ErrorAction SilentlyContinue |
                  Where-Object { $_.SamAccountName -eq $sam })
        if ($deja) {
            Write-LabLog "$sam deja dans les utilisateurs proteges" -Level SKIP
        } else {
            Add-ADGroupMember -Identity $protectedUsers -Members $sam
            Write-LabLog "$sam ajoute aux utilisateurs proteges (plus de RC4, NTLM, delegation ni cache)" -Level FIX
        }
    }
    Write-LabLog 'Le compte Administrateur integre reste volontairement hors du groupe.' -Level WARN
    Write-LabLog '  Raison : l''acces par transfert de port impose NTLM. Voir l''en-tete du script.' -Level WARN
}

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Appliquer les strategies : gpupdate /force sur WS01 et WS02.' -Level WARN
Write-LabLog ''
Write-LabLog 'Resultat attendu de l''attaque rejouee :' -Level FIX
Write-LabLog '  secretsdump.py ne rend plus aucune ligne CLEARTEXT.'
Write-LabLog '  La section LSA ne contient plus le secret de la tache planifiee.'
Write-LabLog '  Le cache MSCache v2 est reduit a deux entrees.'

Stop-Transcript | Out-Null
