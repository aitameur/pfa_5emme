# Construit outils-attaque.pdf.
#
# Deux passes : la seconde resout la table des matieres et les renvois.
#
# JAMAIS latexmk : MiKTeX le livre sous forme de script Perl, et Perl n'est
# pas installe sur cette machine -- l'erreur rendue est
# « could not find the script engine 'perl' », qui ne nomme pas la cause.
#
# MiKTeX ecrit ses avertissements sur stderr (« you have not checked for
# MiKTeX updates »). Sous $ErrorActionPreference = 'Stop', PowerShell en fait
# un NativeCommandError terminant alors meme que le PDF a ete produit. On
# bascule donc la preference autour de l'appel natif, et on juge le succes
# sur la PRESENCE du PDF et l'absence d'erreur dans le journal -- le code de
# sortie de pdflatex n'etant pas un signal fiable.

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$pdflatex = (Get-Command pdflatex -ErrorAction SilentlyContinue).Source
if (-not $pdflatex) {
    Write-Output 'pdflatex introuvable. Installer MiKTeX, ou ouvrir un nouveau terminal si il vient de l etre.'
    exit 1
}
Write-Output "pdflatex : $pdflatex"

if (Test-Path 'outils-attaque.pdf') { Remove-Item 'outils-attaque.pdf' -Force }

foreach ($passe in 1..2) {
    Write-Output "Passe $passe sur 2..."
    $ErrorActionPreference = 'Continue'
    & $pdflatex -interaction=nonstopmode -halt-on-error -file-line-error 'outils-attaque.tex' | Out-Null
    $ErrorActionPreference = 'Stop'
}

if (-not (Test-Path 'outils-attaque.pdf')) {
    Write-Output ''
    Write-Output 'ECHEC : aucun PDF produit. Dernieres erreurs du journal :'
    if (Test-Path 'outils-attaque.log') {
        Select-String -Path 'outils-attaque.log' -Pattern '^!|^[^ ]+\.(tex|sty|cls):[0-9]+: ' |
            Select-Object -First 15 | ForEach-Object { Write-Output "  $($_.Line)" }
    }
    exit 1
}

# -file-line-error prefixe les erreurs par « fichier.tex:ligne: » au lieu de
# « ! » : un filtre sur ^! seul n'en verrait aucune.
$motifErreur = '^!|^[^ ]+\.(tex|sty|cls):[0-9]+: '
$erreurs = Select-String -Path 'outils-attaque.log' -Pattern $motifErreur -ErrorAction SilentlyContinue
if ($erreurs) {
    Write-Output ''
    Write-Output "ATTENTION : $($erreurs.Count) erreur(s) dans le journal, PDF produit malgre tout :"
    $erreurs | Select-Object -First 10 | ForEach-Object { Write-Output "  $($_.Line)" }
}

$debordements = Select-String -Path 'outils-attaque.log' -Pattern 'Overfull \\[hv]box' -ErrorAction SilentlyContinue
if ($debordements) {
    Write-Output "Debordements : $($debordements.Count)"
}

$pages = (Select-String -Path 'outils-attaque.log' -Pattern 'Output written on .* \((\d+) pages' -ErrorAction SilentlyContinue |
          Select-Object -Last 1).Matches.Groups[1].Value
Write-Output ''
Write-Output "PDF : $(Join-Path $PSScriptRoot 'outils-attaque.pdf')  ($pages pages)"
