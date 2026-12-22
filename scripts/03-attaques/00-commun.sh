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

    # En mode demo la sortie defile aussi a l'ecran, sinon elle ne va que
    # dans le fichier. PIPESTATUS[0] et non $? : avec un tee en aval, $?
    # rendrait le code de tee, qui vaut toujours 0, et tout echec passerait
    # pour un succes dans la trace.
    local code
    if [ "$MODE_DEMO" = '1' ]; then
        printf '%s$%s %s\n' "$_c_info" "$_c_off" "$*"
        "$@" 2>&1 | tee -a "$fichier"
        code=${PIPESTATUS[0]}
    else
        "$@" >> "$fichier" 2>&1
        code=$?
    fi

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

# --------------------------------------------------------------------------
# Butin : ce qu'une phase obtient et que les suivantes consomment
#
# Chaque phase ECRIT ce qu'elle a reellement arrache a l'annuaire, et les
# phases suivantes LISENT ce fichier au lieu de porter les identifiants en
# dur. C'est ce qui rend la campagne rejouable telle quelle sur 30-corrige.
#
# Sans ce mecanisme, une phase 2 qui echoue serait suivie d'une phase 3 qui
# echoue a l'authentification, avec un message trompeur. Avec lui, la phase 3
# annonce "la chaine est rompue en amont" et nomme le maillon manquant : la
# cascade d'arrets devient elle-meme le resultat a montrer dans le rapport.
#
# Le fichier contient des identifiants du domaine de laboratoire. C'est
# conforme a la politique de caviardage du projet : seuls l'adresse publique
# personnelle et l'identifiant de compte AWS sont masques.
# --------------------------------------------------------------------------
BUTIN="${BUTIN:-$RACINE_PREUVES/butin-$ETAT_LAB.env}"

butin_init() {
    mkdir -p "$(dirname "$BUTIN")" || return 1
    if [ ! -f "$BUTIN" ]; then
        {
            echo "# Butin de la campagne - etat $ETAT_LAB"
            echo "# Ouvert le $(date -u '+%Y-%m-%dT%H:%M:%SZ') UTC"
        } > "$BUTIN"
        chmod 600 "$BUTIN"
    fi
}

# butin_ecrire <CLE> <valeur>
butin_ecrire() {
    butin_init || return 1
    local cle="$1" valeur="$2"
    # Une cle reecrite remplace l'ancienne : la campagne reste idempotente.
    sed -i "/^${cle}=/d" "$BUTIN" 2>/dev/null
    printf '%s=%q\n' "$cle" "$valeur" >> "$BUTIN"
    log "butin : $cle enregistre" OK
}

# butin_lire <CLE> -> ecrit la valeur sur stdout, rien si absente
#
# Le fichier est SOURCE dans un sous-shell, puis la valeur est relue par
# expansion indirecte. C'est le seul moyen fiable de defaire le quoting de
# printf %q : un eval sur la valeur entre guillemets rendrait les antislashs
# d'echappement tels quels -- un mot de passe comme Pfa2026! ressortirait en
# Pfa2026\! et toutes les authentifications suivantes echoueraient, avec un
# message qui ne designerait jamais la vraie cause.
#
# Le sous-shell isole le sourcing : aucune variable du butin ne fuit dans
# l'environnement de l'appelant.
butin_lire() {
    [ -f "$BUTIN" ] || return 1
    grep -q "^${1}=" "$BUTIN" 2>/dev/null || return 1
    (
        # shellcheck disable=SC1090
        source "$BUTIN" >/dev/null 2>&1
        printf '%s' "${!1:-}"
    )
}

butin_charger() {
    [ -f "$BUTIN" ] || return 1
    # shellcheck disable=SC1090
    source "$BUTIN"
    return 0
}

# exiger_butin <CLE> [CLE...]
# Rend 0 si tout est present. Sinon journalise le maillon manquant et rend 2,
# code reserve a "chaine rompue en amont" -- a distinguer d'un echec technique.
exiger_butin() {
    local manquantes=() cle
    for cle in "$@"; do
        [ -n "$(butin_lire "$cle")" ] || manquantes+=("$cle")
    done

    if [ ${#manquantes[@]} -eq 0 ]; then
        return 0
    fi

    log '' 
    log "CHAINE ROMPUE EN AMONT : ${manquantes[*]} introuvable(s) dans le butin." VULN
    log "Fichier consulte : $BUTIN" INFO
    log '' 
    if [ "$ETAT_LAB" = '20-vulnerable' ]; then
        log "Sur 20-vulnerable, c'est anormal : relance la phase qui produit" WARN
        log 'ces valeurs avant celle-ci.' WARN
    else
        log "Sur $ETAT_LAB, C'EST LE RESULTAT ATTENDU." OK
        log 'Le correctif a prive cette phase de son prerequis : elle ne peut' OK
        log "meme pas demarrer. C'est cela qu'il faut porter au tableau" OK
        log 'comparatif du rapport, et non un echec de commande.' OK
    fi
    log '' 
    return 2
}

# --------------------------------------------------------------------------
# Mode demonstration
#
# MODE_DEMO=1 affiche la commande, laisse defiler la sortie a l'ecran en plus
# du fichier de preuve, et marque une pause entre les etapes. C'est le mode
# a utiliser pour l'enregistrement de la video ; par defaut tout reste muet
# et rapide, ce qui convient au rejeu comparatif.
#
#   MODE_DEMO=1 ./campagne-complete.sh
#   MODE_DEMO=1 PAUSE_DEMO=0 ./campagne-complete.sh   # sans pause, pour un
#                                                     # enregistrement continu
# --------------------------------------------------------------------------
MODE_DEMO="${MODE_DEMO:-0}"
PAUSE_DEMO="${PAUSE_DEMO:-1}"

banniere() {
    [ "$MODE_DEMO" = '1' ] || { log "=== $1 ==="; return; }
    local titre="$1" ligne
    ligne=$(printf '%.0s=' $(seq 1 72))
    printf '\n%s%s%s\n' "$_c_vuln" "$ligne" "$_c_off"
    printf '%s  %s%s\n'  "$_c_vuln" "$titre" "$_c_off"
    printf '%s%s%s\n\n'  "$_c_vuln" "$ligne" "$_c_off"
}

# ce_que_ca_prouve <texte...>
# En mode demo, affiche l'interpretation du resultat : c'est ce qui transforme
# un defilement de sortie brute en demonstration comprehensible a l'ecran.
ce_que_ca_prouve() {
    [ "$MODE_DEMO" = '1' ] || return 0
    printf '\n%s  -> %s%s\n' "$_c_ok" "$*" "$_c_off"
}

pause_demo() {
    [ "$MODE_DEMO" = '1' ] && [ "$PAUSE_DEMO" = '1' ] || return 0
    printf '\n%s  [Entree pour continuer]%s ' "$_c_info" "$_c_off"
    read -r _
    printf '\n'
}
