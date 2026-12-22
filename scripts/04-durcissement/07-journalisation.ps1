<#
.SYNOPSIS
    Correctif 4.7 - Journalisation et detection : strategie d'audit avancee,
    liste d'audit systeme sur l'objet domaine, dimensionnement du journal.

.DESCRIPTION
    Les six scripts precedents EMPECHENT les attaques du laboratoire. Celui-ci
    repond a une autre question, qui est celle que pose reellement un jury :
    si une attaque equivalente survenait demain, par un chemin qu'on n'a pas
    prevu, est-ce qu'on la verrait ?

    Sans ce script, la reponse est non. Par defaut, Windows Server ne
    journalise ni les acces aux objets de l'annuaire, ni les modifications
    d'attributs. Toute la campagne du chapitre 5 -- y compris la replication
    des secrets du domaine -- se deroulerait sans produire une seule ligne
    exploitable.

    Trois mesures.

    1. STRATEGIE D'AUDIT AVANCEE. On active les sous-categories qui couvrent
       exactement les techniques demontrees. Chaque ligne du tableau ci-dessous
       correspond a une etape de la campagne.

    2. LISTE D'AUDIT SYSTEME SUR L'OBJET DOMAINE. C'est la mesure la plus
       importante, et la moins connue. Activer la categorie d'audit ne suffit
       pas : il faut encore poser une liste d'audit sur l'objet a surveiller.
       Sans elle, DCSync ne produit AUCUN evenement. Avec elle, chaque
       replication genere un 4662 nommant l'appelant et le droit exerce.

    3. DIMENSIONNEMENT DU JOURNAL. Un journal de securite de 20 Mo, taille
       par defaut, se remplit en quelques heures sur un controleur actif.
       Les evenements de l'attaque seraient ecrases avant d'etre lus.

    CE QUE CE SCRIPT NE FAIT PAS. Il n'installe aucun collecteur ni aucune
    correlation : il rend les evenements DISPONIBLES. Les faire remonter vers
    un puits de journaux et ecrire les regles de correlation est la suite
    logique, hors du perimetre du sujet. Les regles proposees figurent dans
    le rapport, chapitre Durcissement.
#>

. "$PSScriptRoot\..\00-common.ps1"
. "$PSScriptRoot\00-commun-durcissement.ps1"

$transcript = Start-LabTranscript -Name 'fix-07-journalisation'
Assert-LabPrerequisites

Write-LabLog 'Correctif 4.7 : journalisation et detection' -Level FIX

# ---------------------------------------------------------------------------
# 1. Strategie d'audit avancee
#
# auditpol pilote les sous-categories par leur GUID, ce qui evite le probleme
# de langue : les noms affiches sont traduits, les GUID ne le sont pas. Un
# script qui passe par les noms fonctionne sur un Windows anglais et echoue
# silencieusement sur un Windows francais.
# ---------------------------------------------------------------------------

Write-LabLog '--- Strategie d''audit avancee ---'

$sousCategories = @(
    @{
        Guid    = '{0CCE923F-69AE-11D9-BED3-505054503030}'
        Nom     = 'Acces au service d''annuaire'
        Evenements = '4662'
        Couvre  = 'DCSync, lecture de msDS-KeyCredentialLink, acces aux objets sensibles'
    }
    @{
        Guid    = '{0CCE923C-69AE-11D9-BED3-505054503030}'
        Nom     = 'Modifications du service d''annuaire'
        Evenements = '5136, 5137, 5141'
        Couvre  = 'ecriture de SPN, de msDS-AllowedToActOnBehalfOfOtherIdentity, d''une ACL'
    }
    @{
        Guid    = '{0CCE9240-69AE-11D9-BED3-505054503030}'
        Nom     = 'Operations de ticket de service Kerberos'
        Evenements = '4769'
        Couvre  = 'Kerberoasting -- la rafale de demandes en RC4 est la signature'
    }
    @{
        Guid    = '{0CCE9242-69AE-11D9-BED3-505054503030}'
        Nom     = 'Service d''authentification Kerberos'
        Evenements = '4768, 4771'
        Couvre  = 'AS-REP Roasting -- un 4768 sans 4771 prealable est anormal'
    }
    @{
        Guid    = '{0CCE9237-69AE-11D9-BED3-505054503030}'
        Nom     = 'Gestion des groupes de securite'
        Evenements = '4728, 4729, 4732, 4733, 4756'
        Couvre  = 'saut 1 et saut 3 de la chaine d''ACL'
    }
    @{
        Guid    = '{0CCE9235-69AE-11D9-BED3-505054503030}'
        Nom     = 'Gestion des comptes d''utilisateur'
        Evenements = '4720, 4722, 4724, 4738'
        Couvre  = 'saut 2 -- reinitialisation forcee de mot de passe'
    }
    @{
        Guid    = '{0CCE9236-69AE-11D9-BED3-505054503030}'
        Nom     = 'Gestion des comptes d''ordinateur'
        Evenements = '4741, 4742'
        Couvre  = 'creation du compte machine qui amorce l''attaque RBCD'
    }
    @{
        Guid    = '{0CCE9217-69AE-11D9-BED3-505054503030}'
        Nom     = 'Validation des informations d''identification'
        Evenements = '4776'
        Couvre  = 'attaques par essais successifs sur NTLM'
    }
    @{
        Guid    = '{0CCE9215-69AE-11D9-BED3-505054503030}'
        Nom     = 'Fermeture de session'
        Evenements = '4634'
        Couvre  = 'correlation des sessions'
    }
    @{
        Guid    = '{0CCE9216-69AE-11D9-BED3-505054503030}'
        Nom     = 'Ouverture de session'
        Evenements = '4624, 4625'
        Couvre  = 'mouvement lateral, type d''ouverture 3 depuis un poste inhabituel'
    }
)

# auditpol, wevtutil et les autres executables natifs ecrivent parfois sur
# la sortie d'erreur alors qu'ils ont reussi. Sous $ErrorActionPreference a
# 'Stop', herite de 00-common.ps1, PowerShell 5.1 transforme chacune de ces
# lignes en erreur terminante. Pire, rediriger avec 2>&1 DECLENCHE le
# probleme au lieu de l'eviter : chaque ligne est alors emballee dans un
# NativeCommandError et $? passe a $false meme sur un code de retour nul.
# On neutralise donc la preference autour des appels natifs, et on juge du
# resultat sur $LASTEXITCODE uniquement.
$preferenceInitiale = $ErrorActionPreference
$ErrorActionPreference = 'Continue'

foreach ($sc in $sousCategories) {
    # /success:enable /failure:enable -- les echecs comptent autant que les
    # reussites : une attaque qui tatonne produit d'abord des echecs.
    $null = & auditpol.exe /set /subcategory:"$($sc.Guid)" /success:enable /failure:enable

    if ($LASTEXITCODE -eq 0) {
        Write-LabLog "$($sc.Nom) : active (evenements $($sc.Evenements))" -Level FIX
        Write-LabLog "    couvre : $($sc.Couvre)"
    } else {
        Write-LabLog "$($sc.Nom) : echec de l'activation (code $LASTEXITCODE)" -Level WARN
    }
}

$ErrorActionPreference = $preferenceInitiale

# ---------------------------------------------------------------------------
# 2. Liste d'audit systeme sur l'objet domaine
#
# SANS CETTE SECTION, DCSync NE GENERE AUCUN EVENEMENT. C'est le point que
# la plupart des guides omettent.
# ---------------------------------------------------------------------------

Write-LabLog '--- Liste d''audit sur l''objet domaine ---'

$domainDN = Get-LabDomainDN

try {
    $chemin = "AD:\$domainDN"

    # -Audit demande explicitement la liste d'audit systeme, qui n'est pas
    # lue par defaut et exige le privilege correspondant.
    $acl = Get-Acl -Path $chemin -Audit

    # S-1-1-0 = Tout le monde. On audite l'exercice du droit par QUICONQUE,
    # y compris les administrateurs : un compte d'administration compromis
    # est precisement le scenario a detecter.
    $tousSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')

    $droits = @(
        @{ Guid = $script:GUID.DSReplicationGetChanges;    Nom = 'DS-Replication-Get-Changes' }
        @{ Guid = $script:GUID.DSReplicationGetChangesAll; Nom = 'DS-Replication-Get-Changes-All' }
        @{ Guid = $script:GUID.DSReplicationGetChangesIn;  Nom = 'DS-Replication-Get-Changes-In-Filtered-Set' }
    )

    $ajoutees = 0
    foreach ($d in $droits) {

        $deja = @($acl.Audit | Where-Object {
            $_.ObjectType -eq $d.Guid -and
            $_.ActiveDirectoryRights -eq [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight
        })

        if ($deja.Count -gt 0) {
            Write-LabLog "$($d.Nom) : deja audite" -Level SKIP
            continue
        }

        $regle = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
            $tousSid,
            [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
            [System.Security.AccessControl.AuditFlags]::Success,
            $d.Guid
        )
        $acl.AddAuditRule($regle)
        $ajoutees++
        Write-LabLog "$($d.Nom) : audit ajoute" -Level FIX
    }

    if ($ajoutees -gt 0) {
        Set-Acl -Path $chemin -AclObject $acl
        Write-LabLog "Liste d'audit ecrite sur l'objet domaine ($ajoutees regle(s))" -Level FIX
        Write-LabLog '  -> toute replication genere desormais un evenement 4662'
        Write-LabLog '  -> nommant l''appelant, son adresse et le droit exerce'
    }
}
catch {
    Write-LabLog "Ecriture de la liste d'audit impossible : $($_.Exception.Message)" -Level WARN
    Write-LabLog '  Verifier que la console s''execute avec les privileges d''administration.' -Level WARN
}

# ---------------------------------------------------------------------------
# 3. Dimensionnement du journal de securite
# ---------------------------------------------------------------------------

Write-LabLog '--- Journal de securite ---'

$preferenceInitiale = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $avant = @(& wevtutil.exe gl Security | Select-String 'maxSize')
    Write-LabLog "Taille avant : $($avant -join ' ')"

    # 1 Go. Sur un controleur de laboratoire, cela represente plusieurs
    # semaines ; sur un controleur de production, quelques jours -- d'ou la
    # necessite d'une remontee vers un puits de journaux externe.
    & wevtutil.exe sl Security /ms:1073741824

    # Retention : ne jamais ecraser automatiquement serait dangereux (le
    # journal plein peut bloquer les ouvertures de session). On garde
    # l'ecrasement circulaire, mais sur un volume suffisant.
    & wevtutil.exe sl Security /rt:false

    $apres = @(& wevtutil.exe gl Security | Select-String 'maxSize')
    Write-LabLog "Taille apres : $($apres -join ' ')" -Level FIX
}
catch {
    Write-LabLog "Dimensionnement du journal impossible : $($_.Exception.Message)" -Level WARN
}

# ---------------------------------------------------------------------------
# 4. Verification
# ---------------------------------------------------------------------------

Write-LabLog ''
Write-LabLog '--- Verification de la strategie appliquee ---'

$etat = @(& auditpol.exe /get /category:*)
$actives = @($etat | Where-Object { $_ -match 'Succ|Success|Reussite' })
$ErrorActionPreference = $preferenceInitiale
Write-LabLog "$($actives.Count) sous-categorie(s) avec audit des reussites."

# ---------------------------------------------------------------------------
Write-LabLog ''
Write-LabLog 'Evenements a surveiller en priorite :' -Level FIX
Write-LabLog '  4662 + GUID 1131f6ad  -> DCSync. Hors controleur de domaine,'
Write-LabLog '                           c''est une compromission, pas une alerte.'
Write-LabLog '  4769 en rafale, RC4   -> Kerberoasting en cours.'
Write-LabLog '  4768 sans 4771        -> AS-REP Roasting.'
Write-LabLog '  5136 sur nTSecurityDescriptor d''un groupe privilegie -> abus de WriteDacl.'
Write-LabLog '  4741 par un compte non administrateur -> amorce d''une attaque RBCD.'
Write-LabLog '  4728 sur un groupe privilegie -> saut d''une chaine d''ACL.'
Write-LabLog ''
Write-LabLog 'A faire a la main, hors script :' -Level WARN
Write-LabLog '  Reinitialiser krbtgt DEUX FOIS, en espaçant les deux operations'
Write-LabLog '  de la duree de vie maximale d''un ticket (10 h par defaut).'
Write-LabLog '  Une seule reinitialisation ne suffit pas : le controleur accepte'
Write-LabLog '  encore les tickets signes avec la cle precedente.'
Write-LabLog '  Cette operation invalide toutes les sessions en cours : elle ne'
Write-LabLog '  doit jamais partir d''un script non supervise.'

Stop-Transcript | Out-Null
