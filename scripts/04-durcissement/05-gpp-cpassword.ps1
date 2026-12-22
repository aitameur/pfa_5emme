<#
.SYNOPSIS
    Correctif 4.5 - Nettoyage de SYSVOL : suppression de la GPO porteuse du
    cpassword, du script de logon contenant un mot de passe en dur, et du
    compte local qu'ils deployaient.

.DESCRIPTION
    Miroir de 02-vulnerable\05-gpp-cpassword.ps1.

    Un point doit etre compris avant tout : ce defaut n'est pas une erreur de
    configuration, c'est une erreur de CONCEPTION de Microsoft, corrigee en
    2014 par le correctif MS14-025. La cle AES qui chiffre l'attribut
    cpassword a ete publiee par Microsoft dans sa propre documentation du
    protocole. Elle est identique sur toutes les installations de Windows au
    monde. Dechiffrer un cpassword n'est donc pas un cassage : c'est un
    simple dechiffrement, instantane, sans aucun calcul.

    Consequence directe sur la remediation : il ne suffit pas de supprimer le
    fichier. SYSVOL est lisible par TOUT utilisateur authentifie du domaine --
    c'est necessaire, les postes doivent pouvoir lire leurs strategies. Tout
    compte du domaine ayant existe pendant la presence du fichier a donc pu le
    lire. Le mot de passe qu'il contenait est compromis, definitivement, et il
    doit etre change partout ou il a servi.

    Le script effectue donc :
      1. la suppression de la GPO et de ses liaisons ;
      2. la suppression du script de logon ;
      3. un BALAYAGE COMPLET de SYSVOL a la recherche de tout autre cpassword
         ou mot de passe en dur -- c'est la partie qui transforme le script en
         outil d'audit reutilisable ;
      4. la suppression du compte local deploye sur les postes ;
      5. le changement du mot de passe du compte de service cite en clair
         dans le script de logon ;
      6. le deploiement de LAPS, qui est la reponse structurelle : un mot de
         passe d'administrateur local DIFFERENT sur chaque poste, aleatoire,
         renouvele automatiquement, stocke dans l'annuaire et lisible
         seulement par qui en a le droit.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-05-gpp'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.5 : cpassword et secrets dans SYSVOL' -Level FIX

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    throw "Module GroupPolicy absent. Installe GPMC avant de relancer."
}
Import-Module GroupPolicy

$sysvol = "\\$($script:Lab.DomainFqdn)\SYSVOL\$($script:Lab.DomainFqdn)"

# ---------------------------------------------------------------------------
# 1. Suppression de la GPO porteuse
# ---------------------------------------------------------------------------

Write-LabLog '--- GPO porteuse du cpassword ---'

$gpoName = 'PFA - Compte administrateur local (heritage)'
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue

if (-not $gpo) {
    Write-LabLog "GPO deja absente : $gpoName" -Level SKIP
} else {
    # Remove-GPO supprime l'objet, ses liaisons et son dossier SYSVOL.
    Remove-GPO -Name $gpoName -Confirm:$false
    Write-LabLog "GPO supprimee : $gpoName" -Level FIX
    Write-LabLog '  son dossier SYSVOL, donc Groups.xml, part avec elle'
}

# ---------------------------------------------------------------------------
# 2. Script de logon contenant un mot de passe en dur
# ---------------------------------------------------------------------------

Write-LabLog '--- Script de logon ---'

$script = Join-Path "$sysvol\scripts" 'mappage_lecteurs.bat'
if (Test-Path $script) {
    Remove-Item -Path $script -Force
    Write-LabLog 'mappage_lecteurs.bat supprime de SYSVOL\scripts' -Level FIX
} else {
    Write-LabLog 'mappage_lecteurs.bat deja absent' -Level SKIP
}

# ---------------------------------------------------------------------------
# 3. Balayage complet de SYSVOL
#
# C'est la partie reutilisable du script : elle ne depend d'aucune
# connaissance prealable des fichiers poses par la phase 2.
# ---------------------------------------------------------------------------

Write-LabLog '--- Balayage de SYSVOL ---'

$motifs = @(
    @{ Regex = 'cpassword\s*=\s*"[^"]+"'; Libelle = 'attribut cpassword (MS14-025)' }
    @{ Regex = '/user:\S+\s+\S+';         Libelle = 'identifiant en dur dans un net use' }
    @{ Regex = '(?i)password\s*[:=]\s*\S+'; Libelle = 'mot de passe en clair' }
    @{ Regex = '(?i)ConvertTo-SecureString\s+.*-AsPlainText'; Libelle = 'secret en clair dans un script' }
)

$extensions = @('*.xml', '*.bat', '*.cmd', '*.ps1', '*.vbs', '*.ini', '*.txt')

$trouvailles = @()
foreach ($ext in $extensions) {
    $fichiers = @(Get-ChildItem -Path $sysvol -Filter $ext -Recurse -File -ErrorAction SilentlyContinue)
    foreach ($f in $fichiers) {
        $contenu = Get-Content -Path $f.FullName -Raw -ErrorAction SilentlyContinue
        if (-not $contenu) { continue }
        foreach ($m in $motifs) {
            if ($contenu -match $m.Regex) {
                $trouvailles += [pscustomobject]@{
                    Fichier = $f.FullName.Replace($sysvol, 'SYSVOL')
                    Motif   = $m.Libelle
                }
            }
        }
    }
}

if ($trouvailles.Count -eq 0) {
    Write-LabLog 'SYSVOL : aucun secret detecte.' -Level FIX
} else {
    Write-LabLog "SYSVOL : $($trouvailles.Count) occurrence(s) a examiner" -Level WARN
    $trouvailles | ForEach-Object {
        Write-LabLog "    $($_.Motif) dans $($_.Fichier)" -Level WARN
    }
    Write-LabLog '  Ces fichiers ne sont PAS supprimes automatiquement :' -Level WARN
    Write-LabLog '  certains peuvent etre legitimes. Les examiner un par un.' -Level WARN
}

# ---------------------------------------------------------------------------
# 4. Mot de passe cite en clair dans le script de logon
# ---------------------------------------------------------------------------

Write-LabLog '--- Compte cite dans le script de logon ---'

Write-LabLog 'svc_share etait nomme en clair dans mappage_lecteurs.bat.'
Write-LabLog 'Tout compte du domaine a pu lire ce fichier : le secret est compromis.'
Reset-LabAccountPassword -SamAccountName 'svc_share' | Out-Null

# ---------------------------------------------------------------------------
# 5. Compte local deploye par la preference
# ---------------------------------------------------------------------------

Write-LabLog '--- Compte local Administrateur_Local sur les postes ---'

foreach ($poste in @('WS01', 'WS02')) {

    if (-not (Get-ADComputer -Filter "Name -eq '$poste'" -ErrorAction SilentlyContinue)) {
        Write-LabLog "$poste absent du domaine, on passe." -Level WARN
        continue
    }

    try {
        Invoke-Command -ComputerName $poste -ErrorAction Stop -ScriptBlock {
            $sortie = @()
            $compte = Get-LocalUser -Name 'Administrateur_Local' -ErrorAction SilentlyContinue
            if ($compte) {
                Remove-LocalUser -Name 'Administrateur_Local'
                $sortie += 'Administrateur_Local supprime'
            } else {
                $sortie += 'Administrateur_Local absent'
            }
            return $sortie
        } | ForEach-Object { Write-LabLog "  $poste : $_" -Level FIX }
    }
    catch {
        Write-LabLog "$poste : intervention a distance impossible - $($_.Exception.Message)" -Level WARN
        Write-LabLog "         A faire a la main : Remove-LocalUser Administrateur_Local" -Level WARN
    }
}

# ---------------------------------------------------------------------------
# 6. LAPS : la reponse structurelle
#
# Non bloquant. Le module Windows LAPS est integre a Windows Server 2022
# depuis la mise a jour d'avril 2023 ; s'il manque, on journalise et on
# continue.
# ---------------------------------------------------------------------------

Write-LabLog '--- Deploiement de LAPS ---'

try {
    Import-Module LAPS -ErrorAction Stop

    # Extension du schema : ajoute les attributs qui porteront les mots de
    # passe. Operation irreversible, mais sans risque : elle n'enleve rien.
    Update-LapsADSchema -Confirm:$false -ErrorAction Stop | Out-Null
    Write-LabLog 'Schema etendu pour LAPS' -Level FIX

    # Autorise chaque ordinateur a ecrire SON PROPRE mot de passe. C'est la
    # machine elle-meme qui le genere et le depose : aucun secret ne transite
    # par un administrateur.
    foreach ($ouNom in @('Postes', 'Serveurs')) {
        $ou = Get-LabOuPath -Path $ouNom
        Set-LapsADComputerSelfPermission -Identity $ou -ErrorAction Stop | Out-Null
        Write-LabLog "OU=$ouNom : les machines peuvent deposer leur mot de passe" -Level FIX
    }

    # Strategie de groupe qui active la fonctionnalite cote poste.
    $gpoLaps = 'PFA - LAPS'
    if (-not (Get-GPO -Name $gpoLaps -ErrorAction SilentlyContinue)) {
        New-GPO -Name $gpoLaps -Comment 'Mot de passe administrateur local unique par poste' | Out-Null
        Write-LabLog "GPO creee : $gpoLaps" -Level FIX
    }

    $cleLaps = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
    # 2 = sauvegarde dans Active Directory (1 = Entra ID).
    Set-GPRegistryValue -Name $gpoLaps -Key $cleLaps -ValueName 'BackupDirectory'  -Type DWord -Value 2 | Out-Null
    Set-GPRegistryValue -Name $gpoLaps -Key $cleLaps -ValueName 'PasswordLength'   -Type DWord -Value 20 | Out-Null
    Set-GPRegistryValue -Name $gpoLaps -Key $cleLaps -ValueName 'PasswordAgeDays'  -Type DWord -Value 30 | Out-Null
    # 4 = majuscules + minuscules + chiffres + caracteres speciaux.
    Set-GPRegistryValue -Name $gpoLaps -Key $cleLaps -ValueName 'PasswordComplexity' -Type DWord -Value 4 | Out-Null
    # 1 = le mot de passe est renouvele des qu'il a ete lu par un administrateur.
    Set-GPRegistryValue -Name $gpoLaps -Key $cleLaps -ValueName 'PostAuthenticationActions' -Type DWord -Value 1 | Out-Null

    foreach ($ouNom in @('Postes', 'Serveurs')) {
        $ou = Get-LabOuPath -Path $ouNom
        $liees = @(@((Get-GPInheritance -Target $ou).GpoLinks) | ForEach-Object { $_.DisplayName })
        if ($liees -notcontains $gpoLaps) {
            New-GPLink -Name $gpoLaps -Target $ou -ErrorAction SilentlyContinue | Out-Null
            Write-LabLog "$gpoLaps liee a OU=$ouNom" -Level FIX
        }
    }

    Write-LabLog 'LAPS actif : 20 caracteres aleatoires, differents sur chaque poste,' -Level FIX
    Write-LabLog '  renouveles tous les 30 jours et des chaque lecture.'
}
catch {
    Write-LabLog "Deploiement LAPS impossible : $($_.Exception.Message)" -Level WARN
    Write-LabLog '  Le reste du durcissement n''en depend pas.' -Level WARN
    Write-LabLog '  Sur un systeme anterieur a avril 2023, installer LAPS separement.' -Level WARN
}

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Resultat attendu de l''attaque rejouee :' -Level FIX
Write-LabLog '  nxc smb -M gpp_password ne trouve plus aucun Groups.xml.'
Write-LabLog '  La lecture de SYSVOL reste possible -- elle doit l''etre --'
Write-LabLog '  mais il n''y a plus rien a y lire.'

Stop-Transcript | Out-Null
