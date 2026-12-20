<#
.SYNOPSIS
    Scenario 2.1 - Kerberoasting : comptes de service avec SPN, mots de passe
    faibles et chiffrement RC4.

.DESCRIPTION
    Tout compte utilisateur portant un servicePrincipalName peut se voir
    demander un ticket de service par n'importe quel utilisateur authentifie
    du domaine. Ce ticket est chiffre avec le hash du mot de passe du compte :
    il part donc en cassage hors ligne, sans aucune trace cote serveur.

    Trois leviers sont combines ici, et c'est leur cumul qui rend l'attaque
    rentable :
      1. un SPN sur un compte utilisateur plutot que sur un gMSA
      2. un mot de passe court, present dans les dictionnaires publics
      3. msDS-SupportedEncryptionTypes force a RC4, qui produit des hashs
         $krb5tgs$23$ -- bien plus rapides a casser que les $krb5tgs$18$ en AES

    svc_share recoit volontairement un mot de passe long : c'est le TEMOIN.
    Il prouve dans le rapport qu'un SPN n'est pas vulnerable en soi, c'est la
    faiblesse du mot de passe qui l'est.

    Chaine d'escalade attendue :
      svc_backup casse -> membre de Backup Operators -> SeBackupPrivilege sur
      le DC -> copie de NTDS.dit -> compromission totale du domaine.
#>

. "$PSScriptRoot\..\00-common.ps1"

$transcript = Start-LabTranscript -Name 'vuln-01-kerberoasting'
Assert-LabPrerequisites

Write-LabLog 'Scenario 2.1 : Kerberoasting' -Level VULN

# ---------------------------------------------------------------------------
# Comptes cibles
#
# Les mots de passe sont choisis pour couvrir trois niveaux de difficulte de
# cassage, afin que le rapport puisse comparer les temps obtenus.
# ---------------------------------------------------------------------------

$targets = @(
    @{
        Sam      = 'svc_sql'
        Password = 'Password1'
        Spns     = @('MSSQLSvc/dc01.pfa.local:1433', 'MSSQLSvc/dc01.pfa.local')
        Crack    = 'rockyou.txt direct, quelques secondes'
    }
    @{
        Sam      = 'svc_web'
        Password = 'Sunshine1'
        Spns     = @('HTTP/intranet.pfa.local', 'HTTP/intranet')
        Crack    = 'rockyou.txt + regle best64, quelques minutes'
    }
    @{
        Sam      = 'svc_backup'
        Password = 'Pfa2026!'
        Spns     = @('CIFS/backup.pfa.local')
        Crack    = 'attaque par masque, ?u?l?l?d?d?d?d?s'
    }
    @{
        # TEMOIN : 32 caracteres aleatoires. Doit resister.
        Sam      = 'svc_share'
        Password = 'k7Qr-9XmZ2vB!tLw4Np8sEjH6yGd3Fa5'
        Spns     = @('CIFS/files.pfa.local', 'HOST/files.pfa.local')
        Crack    = 'temoin - incassable, doit echouer'
    }
)

foreach ($t in $targets) {
    $user = Get-ADUser -Identity $t.Sam -Properties servicePrincipalName, msDS-SupportedEncryptionTypes `
            -ErrorAction SilentlyContinue

    if (-not $user) {
        Write-LabLog "$($t.Sam) introuvable. Lance d'abord 01-build-ad.ps1." -Level WARN
        continue
    }

    # --- 1. Mot de passe faible -------------------------------------------
    $secure = ConvertTo-SecureString $t.Password -AsPlainText -Force
    Set-ADAccountPassword -Identity $t.Sam -NewPassword $secure -Reset
    Set-ADUser -Identity $t.Sam -PasswordNeverExpires $true
    Write-LabLog "$($t.Sam) : mot de passe pose ($($t.Crack))" -Level VULN

    # --- 2. SPN -----------------------------------------------------------
    foreach ($spn in $t.Spns) {
        $existing = @($user.servicePrincipalName)
        if ($existing -contains $spn) {
            Write-LabLog "$($t.Sam) : SPN deja present $spn" -Level SKIP
            continue
        }
        Set-ADUser -Identity $t.Sam -Add @{ servicePrincipalName = $spn }
        Write-LabLog "$($t.Sam) : SPN ajoute $spn" -Level VULN
    }

    # --- 3. RC4 impose ----------------------------------------------------
    # 0x4 = RC4_HMAC_MD5 seul. Sans AES, le KDC emet un ticket RC4 et hashcat
    # travaille en mode 13100 au lieu de 19700, soit un ordre de grandeur de
    # difference sur la vitesse de cassage.
    Set-ADUser -Identity $t.Sam -Replace @{ 'msDS-SupportedEncryptionTypes' = 4 }
    Write-LabLog "$($t.Sam) : chiffrement limite a RC4" -Level VULN
}

# ---------------------------------------------------------------------------
# Escalade : svc_backup dans le groupe integre Backup Operators
#
# Backup Operators detient SeBackupPrivilege et SeRestorePrivilege SUR LE
# CONTROLEUR DE DOMAINE. Ce privilege contourne les ACL de fichiers : il
# permet de copier C:\Windows\NTDS\ntds.dit et la ruche SYSTEM, donc
# d'extraire tous les hashs du domaine hors ligne.
#
# C'est une erreur frequente en production : "le compte de sauvegarde a besoin
# de lire tous les fichiers", et on l'ajoute a Backup Operators sans mesurer
# que cela equivaut a un acces Domain Admin differe.
# ---------------------------------------------------------------------------

Write-LabLog '--- Escalade via Backup Operators ---'

$backupOps = Get-ADGroup -Identity 'Backup Operators'
$already = Get-ADGroupMember -Identity $backupOps -ErrorAction SilentlyContinue |
           Where-Object { $_.SamAccountName -eq 'svc_backup' }

if ($already) {
    Write-LabLog 'svc_backup deja membre de Backup Operators' -Level SKIP
} else {
    Add-ADGroupMember -Identity $backupOps -Members 'svc_backup'
    Write-LabLog 'svc_backup ajoute a Backup Operators -> SeBackupPrivilege sur le DC' -Level VULN
}

# Autoriser l'ouverture de session sur le DC, sinon le privilege est
# inexploitable a distance de maniere simple.
Add-LabGroupMember -Group 'Remote Desktop Users' -Members @('svc_backup')

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Attaques desormais possibles :' -Level VULN
Write-LabLog '  GetUserSPNs.py pfa.local/<user>:<pass> -dc-ip 10.10.10.10 -request'
Write-LabLog '  nxc ldap 10.10.10.10 -u <user> -p <pass> --kerberoasting roast.txt'
Write-LabLog '  hashcat -m 13100 roast.txt rockyou.txt -r best64.rule'
Write-LabLog ''
Write-LabLog 'Attendu : 3 comptes casses sur 4. svc_share doit resister.' -Level WARN

Stop-Transcript | Out-Null
