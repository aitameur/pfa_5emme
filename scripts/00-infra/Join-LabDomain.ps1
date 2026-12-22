<#
.SYNOPSIS
    Joint un poste Windows au domaine pfa.local.

.DESCRIPTION
    Equivalent scripte de la manipulation GUI :
        Parametres > Systeme > Informations systeme
          > Parametres avances / Renommer ce PC (avance)
          > onglet Nom de l'ordinateur > Modifier
          > Membre d'un : Domaine -> pfa.local
          > identifiants PFA\Administrator
        (ou sysdm.cpl, meme boite)

    Le script est IDEMPOTENT et fait, dans l'ordre, ce que la boite de dialogue
    ne fait PAS pour toi et qui est la cause de 9 echecs de jonction sur 10 :

        1. force le DNS de la carte sur la seule IP du DC,
        2. verifie que LDAP 389 repond sur le DC,
        3. verifie que les enregistrements SRV Kerberos sont publies,
        4. verifie l'ecart d'horloge avec le DC (Kerberos refuse > 5 min),
        5. renomme la machine si besoin,
        6. joint le domaine.

.PARAMETER DomainName
    FQDN du domaine. Defaut : pfa.local

.PARAMETER DcIpAddress
    IP du controleur de domaine, qui est aussi le serveur DNS. Defaut : 10.10.10.10

.PARAMETER ComputerName
    Nom attendu de la machine. S'il differe, le script renomme et demande un
    redemarrage avant de joindre.

.PARAMETER Credential
    Compte autorise a joindre au domaine. Demande si absent.
    Format attendu du nom d'utilisateur : PFA\Administrator

.PARAMETER WaitMinutes
    Duree maximale d'attente du controleur de domaine. Defaut : 15 minutes.

.EXAMPLE
    .\Join-LabDomain.ps1

.EXAMPLE
    .\Join-LabDomain.ps1 -ComputerName WS01 -DcIpAddress 10.10.10.10

.NOTES
    A lancer en tant qu'administrateur LOCAL du poste.
    Projet PFA - Sujet 2 : Advanced Active Directory Penetration Testing
#>

[CmdletBinding()]
param(
    [string]$DomainName  = 'pfa.local',
    [string]$DcIpAddress = '10.10.10.10',
    [string]$ComputerName,
    [pscredential]$Credential,
    [int]$WaitMinutes = 15
)

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) {
        'OK'   { 'Green' }   'WARN' { 'Yellow' }
        'FAIL' { 'Red' }     'STEP' { 'Magenta' }
        default { 'Cyan' }
    }
    Write-Host ("[{0,-4}] {1}" -f $Level, $Message) -ForegroundColor $color
}

$principal = New-Object Security.Principal.WindowsPrincipal(
                [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Ce script exige une session PowerShell elevee (administrateur)."
}

New-Item -ItemType Directory -Force -Path C:\lab\logs | Out-Null
Start-Transcript -Path "C:\lab\logs\Join-LabDomain.log" -Append | Out-Null

try {
    Write-Host ""
    Write-Step "Jonction au domaine $DomainName" 'STEP'
    Write-Host ""

    $cs = Get-CimInstance Win32_ComputerSystem
    Write-Step "Machine : $($cs.Name)"
    Write-Step "Deja dans un domaine : $($cs.PartOfDomain)  ($($cs.Domain))"
    Write-Host ""

    # --- Deja membre ? --------------------------------------------------------
    if ($cs.PartOfDomain -and $cs.Domain -eq $DomainName) {
        Write-Step "DEJA MEMBRE de $DomainName. Rien a faire." 'OK'
        Write-Host ""
        Write-Step "Verification du canal securise avec le DC :"
        $sc = Test-ComputerSecureChannel -Verbose:$false
        Write-Step ("Test-ComputerSecureChannel = {0}" -f $sc) $(if ($sc) { 'OK' } else { 'FAIL' })
        nltest /dsgetdc:$DomainName 2>&1 | ForEach-Object { Write-Host "        $_" }
        return
    }
    if ($cs.PartOfDomain) {
        throw "La machine est deja membre de '$($cs.Domain)', pas de '$DomainName'. Sors-la du domaine d'abord."
    }

    # --- 1. DNS ---------------------------------------------------------------
    # LA regle du lab : un seul serveur DNS, celui du DC. Pas de 8.8.8.8 en
    # secondaire. Des que Windows bascule sur un resolveur public, la requete
    # _ldap._tcp.dc._msdcs.<domaine> echoue et la jonction meurt sur une erreur
    # qui ne parle pas de DNS du tout.
    Write-Step "1/6  DNS de la carte -> $DcIpAddress uniquement" 'STEP'
    $before = (Get-DnsClientServerAddress -AddressFamily IPv4 |
               Where-Object { $_.ServerAddresses }).ServerAddresses -join ', '
    Write-Host "        Avant : $before"
    Get-NetAdapter -Physical | Where-Object Status -eq 'Up' |
        Set-DnsClientServerAddress -ServerAddresses $DcIpAddress
    Clear-DnsClientCache
    $after = (Get-DnsClientServerAddress -AddressFamily IPv4 |
              Where-Object { $_.ServerAddresses }).ServerAddresses -join ', '
    Write-Host "        Apres : $after"
    Write-Host ""

    # --- 2 et 3. Attente du DC -------------------------------------------------
    Write-Step "2/6  Attente de LDAP 389 sur $DcIpAddress" 'STEP'
    Write-Step "3/6  Attente des enregistrements SRV Kerberos" 'STEP'
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    $ready    = $false
    $attempt  = 0

    while ((Get-Date) -lt $deadline) {
        $attempt++
        $ldap = Test-NetConnection -ComputerName $DcIpAddress -Port 389 `
                    -WarningAction SilentlyContinue -InformationLevel Quiet

        if ($ldap) {
            Clear-DnsClientCache
            # L'enregistrement qui compte vraiment : c'est lui que le client
            # interroge pour trouver un DC. Si le DNS repond mais que ce SRV
            # manque, c'est que la promotion n'est pas terminee.
            $srv = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$DomainName" `
                        -Type SRV -Server $DcIpAddress -ErrorAction SilentlyContinue
            if ($srv) {
                $ready = $true
                Write-Step "Tentative $attempt : LDAP ouvert et SRV publies." 'OK'
                $srv | Where-Object { $_.Type -eq 'SRV' } | ForEach-Object {
                    Write-Host "        SRV -> $($_.NameTarget):$($_.Port)"
                }
                break
            }
            Write-Host ("        Tentative {0} : LDAP repond, SRV pas encore publies (promotion en cours)" -f $attempt)
        } else {
            Write-Host ("        Tentative {0} : {1}:389 ne repond pas encore" -f $attempt, $DcIpAddress)
        }
        Start-Sleep -Seconds 20
    }

    if (-not $ready) {
        Write-Host ""
        Write-Step "Le controleur de domaine n'a pas repondu en $WaitMinutes minutes." 'FAIL'
        Write-Host "        A verifier dans l'ordre :"
        Write-Host "          - sur le DC : Get-Service NTDS, ADWS, DNS"
        Write-Host "          - sur le DC : C:\lab\logs\stage2.log"
        Write-Host "          - reseau    : Test-NetConnection $DcIpAddress -Port 389"
        throw "Jonction abandonnee : le DC n'est pas joignable."
    }
    Write-Host ""

    # --- 4. Horloge -----------------------------------------------------------
    # Kerberos rejette tout ecart superieur a 5 minutes, avec KRB_AP_ERR_SKEW.
    Write-Step "4/6  Ecart d'horloge avec le DC (Kerberos refuse au-dela de 5 min)" 'STEP'
    $skewOk = $true
    try {
        $out = & w32tm /stripchart /computer:$DcIpAddress /samples:2 /dataonly 2>&1
        $out | ForEach-Object { Write-Host "        $_" }
        $m = $out | Select-String -Pattern '([+-]?\d+\.\d+)s' | Select-Object -Last 1
        if ($m) {
            $skew = [double]$m.Matches[0].Groups[1].Value
            if ([math]::Abs($skew) -gt 240) {
                Write-Step "Ecart de $skew s : trop grand, Kerberos va refuser." 'FAIL'
                $skewOk = $false
            } else {
                Write-Step "Ecart de $skew s : acceptable." 'OK'
            }
        }
    } catch {
        Write-Step "Mesure impossible ($($_.Exception.Message)). On continue." 'WARN'
    }
    if (-not $skewOk) {
        Write-Step "Sur ce poste : w32tm /config /syncfromflags:domhier /update ; Restart-Service w32time" 'WARN'
    }
    Write-Host ""

    # --- 5. Renommage ----------------------------------------------------------
    if ($ComputerName -and $cs.Name -ne $ComputerName) {
        Write-Step "5/6  Renommage de '$($cs.Name)' en '$ComputerName'" 'STEP'
        Rename-Computer -NewName $ComputerName -Force
        Write-Host ""
        Write-Step "Redemarre, puis relance ce script pour joindre le domaine." 'OK'
        Write-Host "        Restart-Computer -Force" -ForegroundColor White
        return
    }
    Write-Step "5/6  Nom de machine deja correct : $($cs.Name)" 'OK'
    Write-Host ""

    # --- 6. Jonction ------------------------------------------------------------
    if (-not $Credential) {
        $netbios = ($DomainName -split '\.')[0].ToUpper()
        Write-Step "Identifiants d'un compte autorise a joindre le domaine." 'WARN'
        Write-Step "Par defaut : $netbios\Administrator" 'WARN'
        $Credential = Get-Credential -UserName "$netbios\Administrator" `
                        -Message "Compte de jonction au domaine $DomainName"
    }

    Write-Step "6/6  Add-Computer -DomainName $DomainName" 'STEP'
    Add-Computer -DomainName $DomainName -Credential $Credential -Force
    Write-Host ""
    Write-Step "JONCTION REUSSIE. Redemarrage necessaire pour l'appliquer." 'OK'
    Write-Host "        Restart-Computer -Force" -ForegroundColor White
    Write-Host ""
    Write-Step "Apres redemarrage, verifie avec :" 'INFO'
    Write-Host "        nltest /dsgetdc:$DomainName"
    Write-Host "        Test-ComputerSecureChannel"
    Write-Host "        (Get-CimInstance Win32_ComputerSystem).Domain"
}
finally {
    Stop-Transcript | Out-Null
}
