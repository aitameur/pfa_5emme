<#
.SYNOPSIS
    Reactive la synchronisation horaire de Windows sur le poste de travail.

.DESCRIPTION
    AWS signe chaque requete API avec l'horodatage du client (SigV4) et rejette
    toute requete dont l'heure s'ecarte de plus de 5 minutes de l'heure reelle.
    Symptome : "AuthFailure: AWS was not able to validate the provided access
    credentials" sur les appels EC2, alors que
    "aws sts get-caller-identity" reussit (cet appel ne requiert aucune
    permission et tolere un ecart plus large) -- un faux positif trompeur.

    Sur ce poste, le service w32time etait Disabled / NoSync : l'horloge
    derivait librement (+481 s mesurees le 2026-12-22).

.NOTES
    DOIT etre lance depuis une console PowerShell "en tant qu'administrateur".
    Projet PFA - Sujet 2 : Advanced Active Directory Penetration Testing
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Write-Step($Message, $Level = 'INFO') {
    $color = switch ($Level) {
        'OK'   { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        default { 'Cyan' }
    }
    Write-Host ("[{0,-4}] {1}" -f $Level, $Message) -ForegroundColor $color
}

# --- 1. Verification des privileges -----------------------------------------
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Step "Console non elevee." 'FAIL'
    Write-Host ""
    Write-Host "  Ouvre PowerShell en tant qu'administrateur :" -ForegroundColor Yellow
    Write-Host "    Touche Windows -> tape 'powershell' -> clic droit -> 'Executer en tant qu'administrateur'"
    Write-Host "  puis relance :"
    Write-Host "    powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -ForegroundColor White
    exit 1
}
Write-Step "Console elevee." 'OK'

# --- 2. Etat avant -----------------------------------------------------------
Write-Host ""
Write-Step "Etat actuel du service de temps"
$svc = Get-Service w32time -ErrorAction SilentlyContinue
$cim = Get-CimInstance Win32_Service -Filter "Name='w32time'" -ErrorAction SilentlyContinue
Write-Host ("        Etat      : {0}" -f $(if ($svc) { $svc.Status } else { 'absent' }))
Write-Host ("        Demarrage : {0}" -f $(if ($cim) { $cim.StartMode } else { 'absent' }))

# --- 3. Reactivation ---------------------------------------------------------
Write-Host ""
Write-Step "Reactivation du service w32time (demarrage automatique)"
Set-Service -Name w32time -StartupType Automatic
if ((Get-Service w32time).Status -ne 'Running') {
    Start-Service w32time
}
Write-Step "Service demarre." 'OK'

Write-Step "Configuration des serveurs NTP"
# 0x9 = SpecialInterval | Client : interroge a l'intervalle configure
$peers = 'time.windows.com,0x9 time.google.com,0x9 pool.ntp.org,0x9'
& w32tm /config /syncfromflags:manual /manualpeerlist:$peers /reliable:no /update | Out-Null
Restart-Service w32time
Start-Sleep -Seconds 3

Write-Step "Resynchronisation forcee"
$resync = & w32tm /resync /force 2>&1
$resync | ForEach-Object { Write-Host "        $_" }

# --- 4. Verification du resultat --------------------------------------------
Write-Host ""
Write-Step "Mesure de l'ecart residuel contre l'endpoint AWS"
$local = (Get-Date).ToUniversalTime()
$ref = $null
try {
    $resp = Invoke-WebRequest -Uri 'https://sts.us-east-1.amazonaws.com/' -Method Head `
                              -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
    $ref = [datetime]::Parse($resp.Headers['Date']).ToUniversalTime()
} catch {
    if ($_.Exception.Response) {
        try { $ref = [datetime]::Parse($_.Exception.Response.Headers['Date']).ToUniversalTime() } catch {}
    }
}

if ($ref) {
    $skew = [math]::Round(($local - $ref).TotalSeconds, 1)
    Write-Host ("        Horloge locale  : {0:yyyy-MM-dd HH:mm:ss} UTC" -f $local)
    Write-Host ("        Reference AWS   : {0:yyyy-MM-dd HH:mm:ss} UTC" -f $ref)
    Write-Host ("        Ecart           : {0} s" -f $skew)
    Write-Host ""
    if ([math]::Abs($skew) -lt 60) {
        Write-Step "Horloge synchronisee. Les appels AWS vont passer." 'OK'
    } elseif ([math]::Abs($skew) -lt 240) {
        Write-Step "Ecart encore notable mais sous la tolerance SigV4 (5 min)." 'WARN'
    } else {
        Write-Step "Ecart toujours superieur a 4 min : AuthFailure persistera." 'FAIL'
        Write-Host "        Verifie manuellement : Parametres > Heure et langue > Date et heure"
        Write-Host "        -> active 'Regler l'heure automatiquement' puis 'Synchroniser maintenant'"
    }
} else {
    Write-Step "Heure de reference indisponible (reseau)." 'WARN'
}

Write-Host ""
Write-Step "Source de temps retenue par Windows"
& w32tm /query /source 2>&1 | ForEach-Object { Write-Host "        $_" }
