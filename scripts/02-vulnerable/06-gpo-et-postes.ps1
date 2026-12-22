<#
.SYNOPSIS
    Scenario 2.6 - Strategie de mots de passe affaiblie, GPO permissives et
    identifiants privilegies stockes sur les postes.

.DESCRIPTION
    Les scenarios precedents portaient sur des objets de l'annuaire. Celui-ci
    porte sur la CONFIGURATION du parc, et il fournit les deux derniers
    maillons du chemin d'attaque : l'acces administrateur local aux postes, et
    de quoi recolter des identifiants une fois dessus.

    Contenu :

    1. STRATEGIE DE MOTS DE PASSE
       7 caracteres minimum, expiration desactivee, verrouillage desactive.
       Le verrouillage a zero est doublement utile ici : c'est une vraie
       faiblesse de production, et cela evite que nos propres tests de
       password spraying bloquent les comptes du lab.

    2. WDIGEST
       UseLogonCredential a 1 force LSASS a conserver les mots de passe EN
       CLAIR en memoire. Microsoft l'a desactive par defaut a partir de
       Windows 8.1, mais le reglage revient regulierement par heritage de
       vieilles GPO destinees a des applications anciennes.

    3. EXCLUSION DEFENDER
       Un dossier exclu de l'analyse antivirus. C'est une mauvaise
       configuration tres repandue -- et, pour ce projet, la facon PROPRE de
       pouvoir executer les outils de test sans jamais traiter le
       contournement d'antivirus comme un sujet d'etude. La politique AWS
       classe le test d'antivirus dans les evenements simules soumis a
       formulaire : on n'y touche pas.

    4. SIGNATURE SMB
       Desactivee cote client et serveur. Prerequis du relais NTLM. A noter :
       cela n'est exploitable que dans le laboratoire VMware -- le VPC AWS ne
       transporte ni diffusion ni multidiffusion, donc Responder ne fonctionne
       pas, et sans coercition il n'y a rien a relayer.

    5. ADMINISTRATEURS LOCAUX
       GG_Helpdesk administrateur local de WS01 et WS02. C'est le pont entre
       la chaine d'ACL (scenario 2.3) et le mouvement lateral.

    6. TACHE PLANIFIEE SOUS UN COMPTE PRIVILEGIE
       Une tache nocturne s'execute sous c.bernard, administratrice du
       domaine. Windows stocke ce mot de passe dans les secrets LSA de la
       machine, en clair recuperable. C'est la demonstration la plus parlante
       du rapport : un mot de passe de 25 caracteres ne protege de rien quand
       il est entrepose sur un poste.
#>

. "$PSScriptRoot\..\00-common.ps1"

$transcript = Start-LabTranscript -Name 'vuln-06-gpo'
Assert-LabPrerequisites

Write-LabLog 'Scenario 2.6 : GPO faibles et postes mal configures' -Level VULN

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    Write-LabLog 'Module GroupPolicy absent. Installation de GPMC...' -Level WARN
    Install-WindowsFeature -Name GPMC | Out-Null
}
Import-Module GroupPolicy

# ---------------------------------------------------------------------------
# 1. Strategie de mots de passe du domaine
# ---------------------------------------------------------------------------

Write-LabLog '--- Strategie de mots de passe ---'

Set-ADDefaultDomainPasswordPolicy `
    -Identity $script:Lab.DomainFqdn `
    -MinPasswordLength 7 `
    -ComplexityEnabled $true `
    -MaxPasswordAge (New-TimeSpan -Days 0) `
    -MinPasswordAge (New-TimeSpan -Days 0) `
    -PasswordHistoryCount 2 `
    -LockoutThreshold 0

$pol = Get-ADDefaultDomainPasswordPolicy
Write-LabLog "Longueur minimale : $($pol.MinPasswordLength)" -Level VULN
Write-LabLog "Expiration        : $($pol.MaxPasswordAge) (00:00:00 = jamais)" -Level VULN
Write-LabLog "Verrouillage      : $($pol.LockoutThreshold) (0 = jamais)" -Level VULN

# ---------------------------------------------------------------------------
# 2. Chiffrement reversible sur quelques comptes
#
# Le mot de passe est alors stocke de maniere dechiffrable dans NTDS.dit :
# secretsdump le ressort en clair, sans aucun cassage.
# Le changement de mot de passe est obligatoire pour que la copie reversible
# soit effectivement ecrite.
# ---------------------------------------------------------------------------

Write-LabLog '--- Chiffrement reversible ---'

foreach ($sam in @('i.lemaire', 'svc_share')) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
        Write-LabLog "$sam introuvable." -Level WARN
        continue
    }
    Set-ADUser -Identity $sam -AllowReversiblePasswordEncryption $true
    $secure = ConvertTo-SecureString $script:Lab.StrongPassword -AsPlainText -Force
    Set-ADAccountPassword -Identity $sam -NewPassword $secure -Reset
    Write-LabLog "$sam : chiffrement reversible actif" -Level VULN
}

# ---------------------------------------------------------------------------
# 3. Mot de passe dans le champ description
#
# Le grand classique. Visible par TOUT utilisateur authentifie, via une
# simple requete LDAP, sans aucun privilege.
# ---------------------------------------------------------------------------

Write-LabLog '--- Identifiants dans les attributs ---'

Set-ADUser -Identity 'f.girard' -Description 'Compte temporaire creation 2024 - mot de passe initial Finance2024! - a modifier'
Write-LabLog 'f.girard : mot de passe ecrit dans description' -Level VULN

Set-ADUser -Identity 'z.olivier' -Replace @{ info = 'Acces CRM : crm_user / Crm-P@ss-2024' }
Write-LabLog 'z.olivier : identifiants ecrits dans l''attribut info' -Level VULN

# ---------------------------------------------------------------------------
# 4. GPO de configuration des postes
# ---------------------------------------------------------------------------

Write-LabLog '--- GPO des postes ---'

$gpoName = 'PFA - Configuration des postes'
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $gpoName -Comment 'Reglages historiques - compatibilite applications anciennes'
    Write-LabLog "GPO creee : $gpoName" -Level OK
} else {
    Write-LabLog "GPO deja presente : $gpoName" -Level SKIP
}

foreach ($ouName in @('Postes', 'Serveurs')) {
    $ou = Get-LabOuPath -Path $ouName
    # @() autour de GpoLinks : une OU sans aucune GPO liee rend une collection
    # vide, et sous Set-StrictMode -Version Latest lire .DisplayName dessus leve
    # une erreur terminante. Le passage par ForEach-Object est sur dans les deux cas.
    $linked = @(@((Get-GPInheritance -Target $ou).GpoLinks) | ForEach-Object { $_.DisplayName })
    if ($linked -notcontains $gpoName) {
        New-GPLink -Name $gpoName -Target $ou -ErrorAction SilentlyContinue | Out-Null
        Write-LabLog "GPO liee a OU=$ouName" -Level OK
    }
}

# --- WDigest : mots de passe en clair dans LSASS -------------------------
Set-GPRegistryValue -Name $gpoName `
    -Key 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' `
    -ValueName 'UseLogonCredential' -Type DWord -Value 1 | Out-Null
Write-LabLog 'WDigest UseLogonCredential = 1 -> mots de passe en clair dans LSASS' -Level VULN

# --- Exclusion Defender ---------------------------------------------------
Set-GPRegistryValue -Name $gpoName `
    -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions' `
    -ValueName 'Exclusions_Paths' -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Name $gpoName `
    -Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths' `
    -ValueName 'C:\Tools' -Type String -Value '0' | Out-Null
Write-LabLog 'Exclusion Defender sur C:\Tools' -Level VULN

# --- Signature SMB desactivee --------------------------------------------
Set-GPRegistryValue -Name $gpoName `
    -Key 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' `
    -ValueName 'RequireSecuritySignature' -Type DWord -Value 0 | Out-Null
Set-GPRegistryValue -Name $gpoName `
    -Key 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
    -ValueName 'RequireSecuritySignature' -Type DWord -Value 0 | Out-Null
Write-LabLog 'Signature SMB desactivee (relais NTLM - exploitable en VMware uniquement)' -Level VULN

# --- Mise en cache des identifiants de domaine ---------------------------
Set-GPRegistryValue -Name $gpoName `
    -Key 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' `
    -ValueName 'CachedLogonsCount' -Type String -Value '25' | Out-Null
Write-LabLog 'CachedLogonsCount = 25 -> 25 derniers comptes en cache (attaque sur les MSCache2)' -Level VULN

# ---------------------------------------------------------------------------
# 5. Administrateurs locaux et tache planifiee privilegiee
#
# Necessite la gestion a distance de Windows (WinRM) sur les postes. Elle est
# active par defaut sur Windows Server.
# ---------------------------------------------------------------------------

Write-LabLog '--- Configuration a distance des postes ---'

$daPassword = $script:Lab.StrongPassword

foreach ($target in @('WS01', 'WS02')) {

    if (-not (Get-ADComputer -Filter "Name -eq '$target'" -ErrorAction SilentlyContinue)) {
        Write-LabLog "$target n'a pas rejoint le domaine, on passe." -Level WARN
        continue
    }

    try {
        Invoke-Command -ComputerName $target -ErrorAction Stop -ArgumentList $daPassword -ScriptBlock {
            param($DaPassword)

            $out = @()

            # --- GG_Helpdesk administrateur local ------------------------
            $grp = Get-LocalGroup -Name 'Administrators' -ErrorAction SilentlyContinue
            if (-not $grp) { $grp = Get-LocalGroup -Name 'Administrateurs' }

            $already = Get-LocalGroupMember -Group $grp -ErrorAction SilentlyContinue |
                       Where-Object { $_.Name -like '*GG_Helpdesk' }
            if (-not $already) {
                Add-LocalGroupMember -Group $grp -Member 'PFA\GG_Helpdesk'
                $out += 'GG_Helpdesk ajoute aux administrateurs locaux'
            } else {
                $out += 'GG_Helpdesk deja administrateur local'
            }

            # --- Dossier exclu de Defender -------------------------------
            New-Item -ItemType Directory -Force -Path 'C:\Tools' | Out-Null
            $out += 'C:\Tools cree'

            # --- Tache planifiee sous un compte Domain Admin -------------
            # Le mot de passe part dans les secrets LSA de la machine.
            $taskName = 'PFA-Maintenance-Nocturne'
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            }

            $action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
                       -Argument '-NoProfile -Command "Get-Date | Out-File C:\Tools\maintenance.log -Append"'
            $trigger = New-ScheduledTaskTrigger -Daily -At 2am

            Register-ScheduledTask -TaskName $taskName `
                -Action $action -Trigger $trigger `
                -User 'PFA\c.bernard' -Password $DaPassword `
                -RunLevel Highest -Force | Out-Null

            $out += 'Tache PFA-Maintenance-Nocturne enregistree sous PFA\c.bernard'

            return $out
        } | ForEach-Object { Write-LabLog "  $target : $_" -Level VULN }
    }
    catch {
        Write-LabLog "$target : configuration a distance impossible - $($_.Exception.Message)" -Level WARN
        Write-LabLog "         Relance a la main sur $target, ou verifie WinRM : Test-WSMan $target" -Level WARN
    }
}

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Attaques desormais possibles :' -Level VULN
Write-LabLog '  Recon LDAP   :  nxc ldap 10.10.10.10 -u <u> -p <p> --users   (lit les descriptions)'
Write-LabLog '  Spraying     :  nxc smb 10.10.10.0/24 -u users.txt -p "Finance2024!" --continue-on-success'
Write-LabLog '  Secrets LSA  :  secretsdump.py PFA/<helpdesk>@10.10.10.20   (section LSA)'
Write-LabLog '  LSASS        :  nxc smb 10.10.10.20 -u <u> -p <p> -M lsassy'
Write-LabLog '  Reversible   :  secretsdump.py -just-dc-user i.lemaire   (CLEARTEXT)'
Write-LabLog ''
Write-LabLog 'Pense a forcer l''application : gpupdate /force sur WS01 et WS02.' -Level WARN

Stop-Transcript | Out-Null
