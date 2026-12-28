<#
.SYNOPSIS
    Compile le rapport LaTeX en PDF.

.DESCRIPTION
    latexmk n'est PAS utilisable sur ce poste : MiKTeX le fournit sous forme
    de script Perl, et Perl n'est pas installe. On enchaine donc pdflatex
    manuellement.

    Trois passes sont necessaires :
      1. genere le .aux et le .toc
      2. resout la table des matieres, les figures et les tableaux
      3. stabilise les numeros de page apres insertion de la TDM

.PARAMETER Clean
    Supprime les fichiers intermediaires avant de compiler.

.PARAMETER Quick
    Une seule passe. Pour une relecture rapide ; la TDM sera fausse.

.EXAMPLE
    .\build.ps1
    .\build.ps1 -Clean
#>

[CmdletBinding()]
param(
    [switch]$Clean,
    [switch]$Quick
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# --- Localisation de pdflatex -------------------------------------------
$pdflatex = (Get-Command pdflatex -ErrorAction SilentlyContinue).Source
if (-not $pdflatex) {
    $candidats = @(
        "$env:LOCALAPPDATA\Programs\MiKTeX\miktex\bin\x64\pdflatex.exe",
        "C:\Program Files\MiKTeX\miktex\bin\x64\pdflatex.exe",
        "C:\texlive\2025\bin\windows\pdflatex.exe"
    )
    $pdflatex = $candidats | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $pdflatex) {
    throw "pdflatex introuvable. Installe MiKTeX ou ajoute-le au PATH."
}
Write-Host "pdflatex : $pdflatex" -ForegroundColor DarkGray

# --- Nettoyage optionnel -------------------------------------------------
$intermediaires = @('*.aux','*.log','*.toc','*.lof','*.lot','*.out','*.fls',
                    '*.fdb_latexmk','*.synctex.gz','chapitres\*.aux')
if ($Clean) {
    Write-Host "Nettoyage des fichiers intermediaires..." -ForegroundColor DarkGray
    foreach ($motif in $intermediaires) {
        Get-ChildItem -Path $motif -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

# --- Compilation ---------------------------------------------------------
$passes = if ($Quick) { 1 } else { 3 }

# MiKTeX ecrit des avertissements ("you have not checked for updates") sur la
# sortie d'erreur. En mode Stop, PowerShell les transforme en erreur bloquante
# alors que la compilation a parfaitement reussi. On neutralise pendant l'appel.
$ancienneAction = $ErrorActionPreference
$ErrorActionPreference = 'Continue'

for ($i = 1; $i -le $passes; $i++) {
    Write-Host "Passe $i sur $passes..." -ForegroundColor Cyan
    & $pdflatex -interaction=nonstopmode -file-line-error main.tex 2>$null | Out-Null

    # pdflatex rend un code non nul sur de simples avertissements ;
    # le seul critere fiable est la presence du PDF et l'absence d'erreur "!".
    if (-not (Test-Path 'main.pdf')) {
        $ErrorActionPreference = $ancienneAction
        Write-Host "`nEchec : aucun PDF produit. Erreurs relevees :" -ForegroundColor Red
        Select-String -Path 'main.log' -Pattern '^!|^.*:\d+: ' |
            Select-Object -First 15 | ForEach-Object { Write-Host "  $($_.Line)" }
        throw "Compilation interrompue."
    }
}

$ErrorActionPreference = $ancienneAction

# --- Rapport final -------------------------------------------------------
# -file-line-error prefixe les erreurs par  fichier.tex:ligne:  au lieu
# de  !  : un filtre sur ^! seul n'en voit aucune. Les deux formes coexistent
# selon le paquet qui parle, il faut donc chercher les deux.
$motifErreur = '^!|^[^ ]+\.(tex|sty|cls):[0-9]+: '
$erreurs = Select-String -Path 'main.log' -Pattern $motifErreur -ErrorAction SilentlyContinue
if ($erreurs) {
    Write-Host "`nErreurs LaTeX relevees :" -ForegroundColor Yellow
    $erreurs | Select-Object -First 10 | ForEach-Object { Write-Host "  $($_.Line)" }
}

$refsManquantes = Select-String -Path 'main.log' -Pattern 'Reference .* undefined' -ErrorAction SilentlyContinue
if ($refsManquantes) {
    Write-Host "`nReferences non resolues : $($refsManquantes.Count)" -ForegroundColor Yellow
}

$sortie = Select-String -Path 'main.log' -Pattern 'Output written on' |
          Select-Object -Last 1
Write-Host ""
if ($sortie) {
    Write-Host $sortie.Line.Trim() -ForegroundColor Green
}
Write-Host "PDF : $(Resolve-Path main.pdf)" -ForegroundColor Green
