#!/usr/bin/env bash
#
# Phase 3.1 - Reconnaissance du domaine pfa.local depuis KALI01.
#
# Ce script ne casse rien et ne modifie rien dans l'annuaire : il ne fait que
# lire. Il est donc rejouable autant de fois que voulu, et c'est le premier
# chapitre du rapport cote attaque.
#
# Deux postures, volontairement separees dans les preuves :
#   A. sans aucun identifiant  -> ce que voit un inconnu sur le reseau
#   B. avec un compte standard -> ce que voit un employe lambda, ou un
#      attaquant apres un hameconnage reussi
#
# L'ecart entre A et B est en lui-meme un resultat : il montre qu'un simple
# compte utilisateur, sans le moindre privilege, suffit a cartographier
# l'integralite du domaine. C'est l'argument central du chapitre.
#
# Usage :
#   ./01-reconnaissance.sh
#   ETAT_LAB=30-corrige ./01-reconnaissance.sh      # apres durcissement
#
cd "$(dirname "$0")" || exit 1
source ./00-commun.sh

BASE_DN="DC=pfa,DC=local"

log ''
log "=== Phase 3.1 : reconnaissance de $DOMAINE_FQDN (etat $ETAT_LAB) ==="
log ''

preuves_init '02-reconnaissance' || exit 1

# --------------------------------------------------------------------------
# Prealables
# --------------------------------------------------------------------------
verifier_horloge || exit 1
verifier_outils nmap ldapsearch || log 'Certaines etapes seront sautees.' WARN

A_NXC=0;      command -v nxc        >/dev/null 2>&1 && A_NXC=1
A_KERBRUTE=0; command -v kerbrute   >/dev/null 2>&1 && A_KERBRUTE=1
A_SMBCLIENT=0;command -v smbclient  >/dev/null 2>&1 && A_SMBCLIENT=1

# --------------------------------------------------------------------------
# A. Sans identifiants
# --------------------------------------------------------------------------
log ''
log '--- A. Posture anonyme, aucun identifiant ---'

# La resolution DNS est le premier point de rupture d'un lab AD : si Kali
# n'interroge pas le DC, _ldap._tcp.dc._msdcs.pfa.local echoue et tout le
# reste part en erreurs trompeuses. On en garde la preuve.
trace 'A1-dns-srv-kerberos' \
    dig +noall +answer @"$DC_IP" _kerberos._tcp.dc._msdcs."$DOMAINE_FQDN" SRV

trace 'A2-dns-srv-ldap' \
    dig +noall +answer @"$DC_IP" _ldap._tcp.dc._msdcs."$DOMAINE_FQDN" SRV

# Balayage de services. Pas de categorie "dos" : interdite par la politique
# AWS et par le perimetre du projet. -Pn parce que le pare-feu Windows
# ne repond pas au ping, ce qui ferait conclure a tort que l'hote est eteint.
# Les scripts NSE ajoutent une quarantaine de lignes au resultat : a
# l'ecran on ne garde que les ports ouverts, le fichier garde tout.
ECRAN_FILTRE=filtre_ports
ECRAN_LIGNES=6   # 281 lignes brutes mesurees
trace 'A3-nmap-services' \
    nmap -sV -Pn -p 53,88,135,139,389,445,464,636,3268,3269,3389,5985,9389 \
         --script "smb2-security-mode,smb2-time,ldap-rootdse" \
         $CIBLES

# rootDSE est lisible sans authentification par conception : c'est ainsi
# qu'un client decouvre le domaine. Il revele le nom du domaine, le niveau
# fonctionnel et le nom du DC.
trace 'A4-ldap-rootdse-anonyme' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" -s base -b '' \
        namingContexts defaultNamingContext dnsHostName \
        domainFunctionality forestFunctionality supportedSASLMechanisms

# Un bind anonyme qui ENUMERE les objets serait une faute de configuration.
# Sur un annuaire sain il echoue : on garde la preuve du refus, qui sert de
# point de comparaison avec la posture B.
ECRAN_CLE=1   # etape cle de la video : le refus anonyme
trace 'A5-ldap-enumeration-anonyme' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" -b "$BASE_DN" \
        '(objectClass=user)' sAMAccountName

if [ $A_SMBCLIENT -eq 1 ]; then
    # Session nulle : meme logique, on documente le refus ou l'acces.
    trace 'A6-smb-session-nulle' \
        smbclient -L "//$DC_IP" -N
fi

if [ $A_KERBRUTE -eq 1 ]; then
    # Enumeration d'utilisateurs par Kerberos : le KDC distingue
    # "utilisateur inconnu" (KDC_ERR_C_PRINCIPAL_UNKNOWN) de "mot de passe
    # requis". Aucun identifiant n'est necessaire et rien n'est verrouille,
    # puisqu'aucun mot de passe n'est tente.
    cat > /tmp/pfa-noms-probables.txt <<'NOMS'
administrator
guest
krbtgt
j.martin
c.bernard
t.dubois
svc_sql
svc_web
svc_backup
nexistepas.du.tout
NOMS
    ECRAN_FILTRE=filtre_kerbrute
    ECRAN_LIGNES=3   # 20 lignes brutes mesurees
    trace 'A7-kerbrute-enumeration' \
        kerbrute userenum --dc "$DC_IP" -d "$DOMAINE_FQDN" /tmp/pfa-noms-probables.txt
else
    log 'kerbrute absent, etape A7 sautee (voir README.md)' WARN
fi

# --------------------------------------------------------------------------
# B. Avec un compte standard
# --------------------------------------------------------------------------
log ''
log "--- B. Posture authentifiee, compte $USER_BAS (aucun privilege) ---"

# Validation de l'identifiant avant tout le reste : inutile d'enchainer dix
# commandes si le mot de passe a change.
if ! ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" \
        -s base -b "$BASE_DN" dn >/dev/null 2>&1; then
    log "Echec de l'authentification de $USER_BAS." ERR
    log "Retrouve le mot de passe dans C:\\lab\\logs\\ sur DC01," ERR
    log "ou dans scripts/00-common.ps1 (\$Lab.StrongPassword)." ERR
    exit 1
fi
log "Identifiant $USER_BAS valide" OK

# Le LDIF complet fait plusieurs centaines de lignes. A l'ecran, seuls
# les noms de comptes importent : c'est le contraste avec le refus
# anonyme de A5 qui fait le resultat du chapitre, pas le detail des
# attributs -- lesquels restent dans le fichier de preuve.
ECRAN_FILTRE=filtre_ldif
ECRAN_LIGNES=8   # 186 lignes brutes mesurees
ECRAN_CLE=1   # etape cle de la video : la liste complete avec un simple identifiant
trace 'B1-ldap-utilisateurs' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" -b "$BASE_DN" \
        '(&(objectCategory=person)(objectClass=user))' \
        sAMAccountName displayName title department userAccountControl

ECRAN_FILTRE=filtre_groupes
ECRAN_LIGNES=6   # 346 lignes brutes mesurees
trace 'B2-ldap-groupes' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" -b "$BASE_DN" \
        '(objectCategory=group)' sAMAccountName description member

ECRAN_FILTRE=filtre_ldif
ECRAN_LIGNES=5   # 28 lignes brutes mesurees
trace 'B3-ldap-ordinateurs' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" -b "$BASE_DN" \
        '(objectCategory=computer)' \
        sAMAccountName operatingSystem dNSHostName userAccountControl

# Les trois requetes qui designent directement les cibles des phases
# suivantes. Elles appartiennent encore a la reconnaissance : on identifie,
# on n'exploite pas.
ECRAN_FILTRE=filtre_ldif
ECRAN_LIGNES=6   # 34 lignes brutes mesurees
trace 'B4-ldap-comptes-avec-spn' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" -b "$BASE_DN" \
        '(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))' \
        sAMAccountName servicePrincipalName msDS-SupportedEncryptionTypes

# UF_DONT_REQUIRE_PREAUTH = 0x400000 = 4194304
ECRAN_LIGNES=6   # 18 lignes brutes mesurees
trace 'B5-ldap-sans-preauthentification' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" -b "$BASE_DN" \
        '(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
        sAMAccountName userAccountControl

# UF_TRUSTED_FOR_DELEGATION = 0x80000 = 524288 (delegation non contrainte)
trace 'B6-ldap-delegations' \
    ldapsearch -x -LLL -H ldap://"$DC_IP" \
        -D "$USER_BAS@$DOMAINE_FQDN" -w "$PASS_BAS" -b "$BASE_DN" \
        '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))' \
        sAMAccountName userAccountControl msDS-AllowedToDelegateTo

if [ $A_NXC -eq 1 ]; then
    trace 'B7-nxc-politique-mots-de-passe' \
        nxc smb "$DC_IP" -u "$USER_BAS" -p "$PASS_BAS" -d "$DOMAINE_FQDN" --pass-pol

    ECRAN_LIGNES=3   # 27 lignes brutes mesurees
    trace 'B8-nxc-partages' \
        nxc smb $CIBLES -u "$USER_BAS" -p "$PASS_BAS" -d "$DOMAINE_FQDN" --shares

    # ms-DS-MachineAccountQuota : un quota non nul permet a tout utilisateur
    # de creer un compte machine, prerequis de l'attaque RBCD.
    trace 'B9-nxc-quota-comptes-machine' \
        nxc ldap "$DC_IP" -u "$USER_BAS" -p "$PASS_BAS" -d "$DOMAINE_FQDN" -M maq
else
    log 'nxc absent, etapes B7 a B9 sautees (voir README.md)' WARN
fi

# --------------------------------------------------------------------------
# Liste d'utilisateurs, matiere premiere des phases suivantes
# --------------------------------------------------------------------------
LISTE="$DOSSIER_PREUVES/utilisateurs.txt"
grep -i '^sAMAccountName:' "$DOSSIER_PREUVES/B1-ldap-utilisateurs.txt" 2>/dev/null \
    | awk '{print $2}' | sort -u > "$LISTE"
NB=$(wc -l < "$LISTE")
if [ "$NB" -gt 0 ]; then
    log "Liste de $NB comptes extraite -> utilisateurs.txt" OK
else
    log 'Aucun compte extrait : verifie B1-ldap-utilisateurs.txt' WARN
fi

# --------------------------------------------------------------------------
log ''
log '--- Bilan ---'
log "Fichiers produits : $(find "$DOSSIER_PREUVES" -name '*.txt' | wc -l)"
log "Dossier           : $DOSSIER_PREUVES"
log ''
log 'A rapatrier dans le depot :' INFO
log "  evidence/02-reconnaissance/" INFO
log ''
log 'Lis A5 et B1 cote a cote : le refus anonyme puis la liste complete des' INFO
log "comptes avec un simple identifiant. C'est le resultat du chapitre." INFO
