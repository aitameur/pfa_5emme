<#
.SYNOPSIS
    Correctif 4.1 - Kerberoasting : mots de passe longs, AES uniquement,
    retrait des privileges excessifs, migration vers un gMSA.

.DESCRIPTION
    Miroir de 02-vulnerable\01-kerberoasting.ps1.

    Le SPN n'est PAS retire : un service a besoin de son SPN pour que
    l'authentification Kerberos fonctionne. Le retirer ne corrigerait rien,
    cela casserait le service. Ce que l'on corrige, c'est ce qui rend le
    ticket exploitable une fois obtenu :

      1. Le mot de passe. Un ticket chiffre avec une cle derivee de 32
         caracteres aleatoires n'est pas cassable : ni dictionnaire, ni
         masque, ni hybride. L'attaquant obtient toujours le hash -- c'est
         inevitable, tout utilisateur authentifie peut demander un ticket --
         mais il n'en tire rien. C'est le resultat que doit montrer la
         comparaison avec l'etat 20-vulnerable.

      2. Le type de chiffrement. msDS-SupportedEncryptionTypes passe de 4
         (RC4) a 24 (AES128 + AES256). La cle RC4 EST le hash NT du compte,
         ce qui rend le cassage trivial a accelerer sur GPU. AES256 impose
         4096 iterations de PBKDF2 : le debit de hashcat s'effondre de
         plusieurs ordres de grandeur, meme a mot de passe egal.

      3. Les privileges. svc_backup etait membre de Backup Operators, ce qui
         lui donnait SeBackupPrivilege sur le controleur de domaine, donc la
         copie de NTDS.dit. Un compte de service de sauvegarde n'a aucune
         raison d'etre administrateur du DC.

      4. La racine du probleme : un SPN sur un compte UTILISATEUR. La reponse
         structurelle est le gMSA, dont le mot de passe fait 240 octets
         aleatoires, est renouvele automatiquement tous les 30 jours et n'est
         jamais connu d'un humain. On en deploie un en demonstration.

    ATTENTION : ce script change les mots de passe des comptes de service.
    Ils sont ecrits dans le journal C:\lab\logs\ et affiches a l'ecran. Dans
    le laboratoire c'est voulu -- la politique de caviardage du projet laisse
    les identifiants pfa.local lisibles. En production, ils iraient dans un
    coffre.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-01-kerberoasting'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.1 : Kerberoasting' -Level FIX

# ---------------------------------------------------------------------------
# 1. Mots de passe et chiffrement des comptes de service
# ---------------------------------------------------------------------------

Write-LabLog '--- Mots de passe des comptes de service ---'

# svc_share n'est pas dans la liste : son mot de passe est deja de 32
# caracteres aleatoires, c'est le TEMOIN du laboratoire. Il recoit malgre
# tout le passage en AES, parce que RC4 restait autorise sur lui.
$comptes = @('svc_sql', 'svc_web', 'svc_backup')

foreach ($sam in $comptes) {
    Reset-LabAccountPassword -SamAccountName $sam | Out-Null
}

# Le temoin : chiffrement seulement, mot de passe inchange. Il doit continuer
# a resister a l'attaque rejouee, et la comparaison avant/apres reste valable
# sur lui puisque seul le type de chiffrement a bouge.
Write-LabLog '--- Temoin svc_share : AES seulement, mot de passe conserve ---'
if (Get-ADUser -Filter "SamAccountName -eq 'svc_share'" -ErrorAction SilentlyContinue) {
    Set-ADUser -Identity 'svc_share' -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
    Write-LabLog 'svc_share : AES128 + AES256, RC4 retire' -Level FIX
} else {
    Write-LabLog 'svc_share introuvable.' -Level WARN
}

# ---------------------------------------------------------------------------
# 2. Balayage : aucun compte du domaine ne doit plus accepter RC4
# ---------------------------------------------------------------------------

Write-LabLog '--- Balayage des types de chiffrement ---'

# Valeur 4 = RC4-HMAC seul ; 0 ou absent = heritage de la politique du
# domaine, qui autorise encore RC4 sur un Server 2022 par defaut. On force
# donc AES sur tout compte portant un SPN.
$avecSpn = @(Get-ADUser -LDAPFilter '(servicePrincipalName=*)' `
                -Properties servicePrincipalName, 'msDS-SupportedEncryptionTypes')

foreach ($u in $avecSpn) {
    # Get-LabProperty et non $u.'...' : l'attribut est absent de l'objet
    # rendu quand le compte ne l'a jamais recu, ce qui leve sous le mode strict.
    $enc = Get-LabProperty $u 'msDS-SupportedEncryptionTypes' -Default 0
    if ($enc -ne 24) {
        Set-ADUser -Identity $u.SamAccountName -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
        Write-LabLog "$($u.SamAccountName) : chiffrement $enc -> 24 (AES)" -Level FIX
    } else {
        Write-LabLog "$($u.SamAccountName) : deja en AES" -Level SKIP
    }
}

Write-LabLog "Comptes utilisateur portant un SPN : $($avecSpn.Count)"

# ---------------------------------------------------------------------------
# 3. Retrait des privileges excessifs
# ---------------------------------------------------------------------------

Write-LabLog '--- Privileges des comptes de service ---'

# Le nom du groupe integre depend de la langue du systeme : on le resout par
# son SID bien connu (S-1-5-32-551), ce qui fonctionne sur un Windows FR
# comme sur un Windows EN.
$backupOps = Get-ADGroup -Filter "SID -eq 'S-1-5-32-551'" -ErrorAction SilentlyContinue
if (-not $backupOps) {
    Write-LabLog 'Groupe Backup Operators introuvable.' -Level WARN
} else {
    $membres = @(Get-ADGroupMember -Identity $backupOps -ErrorAction SilentlyContinue)
    foreach ($m in $membres) {
        if ($m.SamAccountName -eq 'svc_backup') {
            Remove-ADGroupMember -Identity $backupOps -Members 'svc_backup' -Confirm:$false
            Write-LabLog 'svc_backup retire de Backup Operators' -Level FIX
            Write-LabLog '  -> plus de SeBackupPrivilege sur le DC, plus de copie de NTDS.dit'
        }
    }
    if (-not ($membres | Where-Object { $_.SamAccountName -eq 'svc_backup' })) {
        Write-LabLog 'svc_backup n''est pas membre de Backup Operators' -Level SKIP
    }
}

# Un compte de service ne doit jamais ouvrir de session interactive.
# LogonWorkstations vide = autorise partout ; on ne peut pas le restreindre
# finement ici sans casser le service, mais on marque le compte comme
# sensible pour qu'il ne soit jamais delegable (voir aussi 04-delegation.ps1).
foreach ($sam in @('svc_sql', 'svc_web', 'svc_backup', 'svc_share')) {
    if (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue) {
        Set-ADAccountControl -Identity $sam -AccountNotDelegated $true
        Write-LabLog "$sam : marque sensible, non delegable" -Level FIX
    }
}

# ---------------------------------------------------------------------------
# 4. Demonstration : migration vers un gMSA
#
# Non bloquant. Si le service de distribution de cles n'est pas disponible,
# on journalise et on continue : le reste du durcissement ne depend pas de
# cette etape.
# ---------------------------------------------------------------------------

Write-LabLog '--- Demonstration gMSA ---'

try {
    # La cle racine KDS devient utilisable 10 heures apres sa creation, le
    # temps qu'elle se replique sur tous les DC. En laboratoire mono-DC on
    # la date dans le passe : c'est la seule maniere de tester le jour meme.
    $kds = @(Get-KdsRootKey -ErrorAction SilentlyContinue)
    if ($kds.Count -eq 0) {
        Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
        Write-LabLog 'Cle racine KDS creee (antidatee de 10 h)' -Level FIX
    } else {
        Write-LabLog 'Cle racine KDS deja presente' -Level SKIP
    }

    $gmsaName = 'gmsa_sql'
    if (Get-ADServiceAccount -Filter "Name -eq '$gmsaName'" -ErrorAction SilentlyContinue) {
        Write-LabLog "$gmsaName deja present" -Level SKIP
    } else {
        New-ADServiceAccount -Name $gmsaName `
            -DNSHostName "gmsa-sql.$($script:Lab.DomainFqdn)" `
            -PrincipalsAllowedToRetrieveManagedPassword 'Domain Computers' `
            -KerberosEncryptionType AES128, AES256 `
            -ManagedPasswordIntervalInDays 30 | Out-Null

        Write-LabLog "$gmsaName cree" -Level FIX
        Write-LabLog '  mot de passe : 240 octets aleatoires, renouvele tous les 30 jours'
        Write-LabLog '  aucun humain ne le connait, aucun cassage n''est envisageable'
        Write-LabLog '  installation cote serveur : Install-ADServiceAccount gmsa_sql'
    }
}
catch {
    Write-LabLog "Demonstration gMSA impossible : $($_.Exception.Message)" -Level WARN
    Write-LabLog '  Le reste du durcissement n''en depend pas.' -Level WARN
}

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Resultat attendu de l''attaque rejouee :' -Level FIX
Write-LabLog '  GetUserSPNs.py rend toujours des tickets -- c''est normal et'
Write-LabLog '  inevitable, tout utilisateur authentifie peut en demander.'
Write-LabLog '  Mais ils sont en $krb5tgs$18$ (AES256) et non plus en $krb5tgs$23$,'
Write-LabLog '  et hashcat ne retrouve plus aucun mot de passe.'

Stop-Transcript | Out-Null
