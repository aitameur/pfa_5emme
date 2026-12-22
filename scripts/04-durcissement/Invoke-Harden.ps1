<#
.SYNOPSIS
    Enchaine les sept correctifs dans l'ordre et produit l'etat 30-corrige.

.DESCRIPTION
    A executer SUR DC01, a partir d'un domaine restaure depuis l'etat
    20-vulnerable.

    L'ORDRE N'EST PAS ARBITRAIRE. Il va du plus grave au moins grave, pour
    qu'une interruption en cours de route laisse le domaine dans le meilleur
    etat atteignable et non dans le pire :

      1. Kerberoasting   -- les comptes de service donnaient Backup Operators
      2. AS-REP          -- le point d'entree initial de toute la campagne
      3. ACL             -- la chaine qui menait a DCSync
      4. Delegations     -- la seconde voie vers DCSync
      5. SYSVOL          -- les secrets lisibles par tous
      6. GPO et postes   -- la politique et les postes de travail
      7. Journalisation  -- rendre visible ce qui se reproduirait

    Le correctif 7 vient en dernier a dessein : activer l'audit avant les
    corrections remplirait le journal des modifications faites par les
    correctifs eux-memes, ce qui noierait toute observation ulterieure.

.PARAMETER Only
    Numeros des correctifs a executer. Par defaut : tous.

.PARAMETER Force
    Saute la demande de confirmation.

.PARAMETER SkipVerification
    N'execute pas Test-Durcissement.ps1 a la fin.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-Harden.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-Harden.ps1 -Only 3,4

    Ne rejoue que les correctifs sur les ACL et les delegations.
#>

[CmdletBinding()]
param(
    # [string[]] et non [int[]] : avec powershell.exe -File, l'argument
    # "-Only 3,4" arrive comme la chaine "3,4", que PowerShell convertit en
    # l'entier 34 parce qu'il lit la virgule comme un separateur de milliers.
    # On recoit donc du texte et on decoupe soi-meme.
    [string[]]$Only,
    [switch]$Force,
    [switch]$SkipVerification
)

$ErrorActionPreference = 'Stop'

# Cles CHAINES : avec des cles entieres, [ordered] produit un
# OrderedDictionary dont l'indexeur traite un entier comme une POSITION et
# non comme une cle. $correctifs[1] rendrait le deuxieme element.
$correctifs = [ordered]@{
    '1' = @{ File = '01-kerberoasting.ps1';   Name = 'Comptes de service : mots de passe longs, AES, privileges' }
    '2' = @{ File = '02-asrep-roasting.ps1';  Name = 'Pre-authentification Kerberos retablie' }
    '3' = @{ File = '03-acl-dangereuses.ps1'; Name = 'Chaine d''ACL rompue, droits de replication retires' }
    '4' = @{ File = '04-delegation.ps1';      Name = 'Delegations retirees, quota de comptes machine a 0' }
    '5' = @{ File = '05-gpp-cpassword.ps1';   Name = 'SYSVOL nettoye, LAPS deploye' }
    '6' = @{ File = '06-gpo-et-postes.ps1';   Name = 'Politique, GPO, postes, utilisateurs proteges' }
    '7' = @{ File = '07-journalisation.ps1';  Name = 'Audit avance et detection' }
}

$selected = if ($Only) {
    @($Only -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
} else {
    @($correctifs.Keys)
}

$inconnus = @($selected | Where-Object { -not $correctifs.Contains($_) })
if ($inconnus.Count -gt 0) {
    throw "Correctif(s) inconnu(s) : $($inconnus -join ', '). Valeurs acceptees : 1 a 7."
}

Write-Host ''
Write-Host '=============================================================' -ForegroundColor Cyan
Write-Host '  DURCISSEMENT DU DOMAINE pfa.local' -ForegroundColor Cyan
Write-Host '=============================================================' -ForegroundColor Cyan
Write-Host ''
Write-Host 'Correctifs a appliquer :' -ForegroundColor Yellow
foreach ($k in $selected) {
    Write-Host ("  {0}. {1}" -f $k, $correctifs[$k].Name)
}
Write-Host ''
Write-Host 'Ces correctifs CHANGENT DES MOTS DE PASSE de comptes du domaine.' -ForegroundColor Yellow
Write-Host 'Les nouveaux sont ecrits dans C:\lab\logs\ et affiches a l''ecran.' -ForegroundColor Yellow
Write-Host ''
Write-Host 'Prerequis : le domaine doit etre dans l''etat 20-vulnerable.' -ForegroundColor Yellow
Write-Host 'Partir d''un annuaire deja modifie par une campagne d''attaque' -ForegroundColor Yellow
Write-Host 'reste possible -- les correctifs traitent aussi les residus --' -ForegroundColor Yellow
Write-Host 'mais la comparaison avant/apres perd alors sa rigueur.' -ForegroundColor Yellow
Write-Host ''

if (-not $Force) {
    $answer = Read-Host 'Continuer ? (oui/non)'
    if ($answer -notin @('oui', 'o', 'yes', 'y')) {
        Write-Host 'Abandon.' -ForegroundColor Cyan
        return
    }
}

$results = @()
$start = Get-Date

foreach ($k in $selected) {
    $file = Join-Path $PSScriptRoot $correctifs[$k].File
    Write-Host ''
    Write-Host ("=== Correctif {0} : {1} ===" -f $k, $correctifs[$k].Name) -ForegroundColor Magenta

    if (-not (Test-Path $file)) {
        Write-Host "Fichier introuvable : $file" -ForegroundColor Red
        $results += [pscustomobject]@{ Correctif = $k; Nom = $correctifs[$k].Name; Etat = 'ABSENT' }
        continue
    }

    try {
        & $file
        $results += [pscustomobject]@{ Correctif = $k; Nom = $correctifs[$k].Name; Etat = 'OK' }
    }
    catch {
        Write-Host "ECHEC : $($_.Exception.Message)" -ForegroundColor Red
        $results += [pscustomobject]@{ Correctif = $k; Nom = $correctifs[$k].Name; Etat = 'ECHEC' }
    }
}

$duration = (Get-Date) - $start

Write-Host ''
Write-Host '=============================================================' -ForegroundColor Cyan
Write-Host '  RECAPITULATIF' -ForegroundColor Cyan
Write-Host '=============================================================' -ForegroundColor Cyan
$results | Format-Table -AutoSize
Write-Host ("Duree : {0:mm\:ss}" -f $duration)
Write-Host ''

if ($results.Etat -contains 'ECHEC') {
    Write-Host 'Des correctifs ont echoue. Consulte C:\lab\logs\ avant de continuer.' -ForegroundColor Yellow
    Write-Host 'NE PAS creer l''AMI 30-corrige tant que tout n''est pas vert.' -ForegroundColor Yellow
    return
}

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

if (-not $SkipVerification) {
    $verif = Join-Path $PSScriptRoot 'Test-Durcissement.ps1'
    if (Test-Path $verif) {
        Write-Host ''
        Write-Host '=== Verification ===' -ForegroundColor Magenta

        # Test-Durcissement.ps1 se termine par exit 1 si un controle echoue.
        # Invoque avec &, il rend la main et renseigne $LASTEXITCODE : sans ce
        # test, le script annoncerait l'etat 30-corrige alors qu'un controle
        # a echoue, et l'AMI serait prise sur un domaine incomplet.
        & $verif
        $codeVerif = $LASTEXITCODE

        if ($codeVerif -ne 0) {
            Write-Host ''
            Write-Host 'La verification a releve des ecarts. Les corriger avant' -ForegroundColor Red
            Write-Host 'de creer l''AMI 30-corrige et de rejouer la campagne.' -ForegroundColor Red
            return
        }
    }
}

Write-Host ''
Write-Host 'Domaine en etat 30-corrige.' -ForegroundColor Green
Write-Host ''
Write-Host 'Etapes suivantes :' -ForegroundColor Cyan
Write-Host '  1. gpupdate /force sur WS01 et WS02'
Write-Host '  2. Arreter les 4 instances'
Write-Host '  3. Creer les AMI "pfa-<machine>-30-corrige"'
Write-Host '  4. Rejouer la campagne depuis KALI01 :'
Write-Host '       scripts/03-attaques/*.sh'
Write-Host '     Les memes commandes, dans le meme ordre, avec les memes'
Write-Host '     options. C''est l''egalite stricte des commandes qui donne'
Write-Host '     sa valeur a la comparaison, pas la demonstration.'
Write-Host '  5. Remplir le tableau comparatif du chapitre Durcissement'
Write-Host ''
Write-Host 'Rappel : le condensat de krbtgt reste compromis tant qu''il' -ForegroundColor Yellow
Write-Host 'n''a pas ete reinitialise DEUX FOIS, a 10 h d''intervalle.' -ForegroundColor Yellow
