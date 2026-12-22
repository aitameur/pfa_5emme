#!/usr/bin/env bash
#
# Bibliotheque commune aux scripts d'attaque. A SOURCER, pas a executer :
#   source "$(dirname "$0")/00-commun.sh"
#
# Role : fixer les cibles en un seul endroit et, surtout, fournir la fonction
# trace() qui enregistre chaque commande au format exige par le rapport :
# commande exacte, sortie brute non editee, horodatage, etat du lab.
#
# Pas de "set -e" : une enumeration qui echoue sur une cible ne doit pas
# interrompre la campagne. On veut la trace de l'echec, c'est une preuve aussi.
set -o pipefail

# --------------------------------------------------------------------------
# Cibles
# --------------------------------------------------------------------------
DOMAINE_FQDN='pfa.local'
DOMAINE_NB='PFA'
DC_IP='10.10.10.10'
DC_FQDN='dc01.pfa.local'
WS01_IP='10.10.10.20'
WS02_IP='10.10.10.21'
CIBLES="$DC_IP $WS01_IP $WS02_IP"

# Point d'entree de l'attaquant : un utilisateur standard, sans aucun
# privilege. Tout le scenario consiste a partir de la et a finir Domain Admin.
# Mot de passe defini dans scripts/00-common.ps1 ($Lab.StrongPassword) : tous
# les comptes humains le partagent. C'est une facilite de lab, pas une faille
# du scenario -- l'hypothese de depart est "un compte utilisateur est compromis
# par hameconnage", ce qui est le cas le plus courant en intrusion reelle.
USER_BAS='j.martin'
PASS_BAS='Str0ng-Lab-P@ssw0rd-2026!'

# Etat de la chaine de restauration depuis lequel tourne la campagne.
# Surchargeable : ETAT_LAB=30-corrige ./01-reconnaissance.sh
ETAT_LAB="${ETAT_LAB:-20-vulnerable}"
RACINE_PREUVES="${RACINE_PREUVES:-$HOME/evidence}"

# --------------------------------------------------------------------------
# Journalisation
# --------------------------------------------------------------------------
_c_ok=$'\033[32m'; _c_warn=$'\033[33m'; _c_err=$'\033[31m'
_c_info=$'\033[36m'; _c_vuln=$'\033[35m'; _c_off=$'\033[0m'

log() {
    local niveau="${2:-INFO}" couleur="$_c_info"
    case "$niveau" in
        OK)   couleur="$_c_ok"   ;;
        WARN) couleur="$_c_warn" ;;
        ERR)  couleur="$_c_err"  ;;
        VULN) couleur="$_c_vuln" ;;
    esac
    printf '%s[%-4s]%s %s\n' "$couleur" "$niveau" "$_c_off" "$1"
}

# --------------------------------------------------------------------------
# Preuves
# --------------------------------------------------------------------------

# preuves_init <nom-du-chapitre>
# Cree le dossier et pose un fichier de contexte. Le nom doit correspondre a un
# dossier de evidence/ dans le depot, pour que la recopie soit triviale.
preuves_init() {
    DOSSIER_PREUVES="$RACINE_PREUVES/$1"
    mkdir -p "$DOSSIER_PREUVES" || return 1
    {
        echo "Chapitre     : $1"
        echo "Etat du lab  : $ETAT_LAB"
        echo "Ouvert le    : $(date -u '+%Y-%m-%dT%H:%M:%SZ') (UTC)"
        echo "Attaquant    : $(hostname) / $(hostname -I 2>/dev/null | awk '{print $1}')"
        echo "Compte       : $USER_BAS@$DOMAINE_FQDN"
        echo "Cibles       : $CIBLES"
    } > "$DOSSIER_PREUVES/00-contexte.txt"
    log "Preuves ecrites dans $DOSSIER_PREUVES" OK
}

# trace <nom-du-fichier> <commande> [arguments...]
# Execute la commande et conserve tout : l'en-tete de tracabilite puis la
# sortie brute, stdout et stderr melanges dans l'ordre reel.
# Le code de retour de la commande est propage a l'appelant.
trace() {
    local nom="$1"; shift
    local fichier="$DOSSIER_PREUVES/${nom}.txt"

    {
        echo "# Preuve      : $nom"
        echo "# Date (UTC)  : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        echo "# Etat du lab : $ETAT_LAB"
        echo "# Machine     : $(hostname) / $(hostname -I 2>/dev/null | awk '{print $1}')"
        echo "# Commande    : $*"
        echo "# --- debut de la sortie brute, non editee ---"
    } > "$fichier"

    "$@" >> "$fichier" 2>&1
    local code=$?

    {
        echo "# --- fin de la sortie brute ---"
        echo "# Code de retour : $code"
    } >> "$fichier"

    if [ $code -eq 0 ]; then
        log "$nom -> $(basename "$fichier")" OK
    else
        log "$nom -> $(basename "$fichier") (code $code, conserve)" WARN
    fi
    return $code
}

# --------------------------------------------------------------------------
# Verifications prealables
# --------------------------------------------------------------------------

# Kerberos refuse un ecart superieur a 5 minutes. Sans ce controle, le
# Kerberoasting renvoie KRB_AP_ERR_SKEW et on cherche la panne ailleurs
# pendant une heure. On s'arrete a 120 s, moitie de la marge reelle.
verifier_horloge() {
    local sortie date_dc epoch_dc ecart abs
    sortie=$(nmap -Pn -p445 --script smb2-time "$DC_IP" 2>/dev/null)
    date_dc=$(printf '%s' "$sortie" | sed -n 's/.*date: \([0-9T:-]*\).*/\1/p' | head -1)

    if [ -z "$date_dc" ]; then
        log "Horloge du DC illisible (445 ferme ou nmap absent)." WARN
        log "Verifie a la main : chronyc tracking ; puis sudo chronyc -a makestep" WARN
        return 0
    fi

    # nmap rend la date en UTC, au format ISO 8601 sans fuseau.
    epoch_dc=$(date -u -d "$date_dc" +%s 2>/dev/null) || {
        log "Date du DC illisible : $date_dc" WARN
        return 0
    }
    ecart=$(( epoch_dc - $(date -u +%s) ))
    abs=${ecart#-}

    if [ "$abs" -gt 120 ]; then
        log "Ecart de ${ecart}s avec le DC ($date_dc UTC). Kerberos cassera." ERR
        log "Corrige d'abord :  sudo chronyc -a makestep" ERR
        return 1
    fi
    log "Horloge synchronisee avec le DC (ecart ${ecart}s)" OK
    return 0
}

# Signale les outils absents sans bloquer : chaque script decide si l'outil
# manquant lui est indispensable.
verifier_outils() {
    local manquants=()
    for o in "$@"; do
        command -v "$o" >/dev/null 2>&1 || manquants+=("$o")
    done
    if [ ${#manquants[@]} -gt 0 ]; then
        log "Outils absents : ${manquants[*]}" WARN
        log "Installation : voir scripts/03-attaques/README.md" WARN
        return 1
    fi
    return 0
}
