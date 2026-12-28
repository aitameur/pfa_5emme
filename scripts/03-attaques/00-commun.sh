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

# File d'attente des etapes muettes du mode video. Une etape qui n'affiche
# rien n'a pas besoin d'une ligne a elle : elle s'accumule ici, et le prochain
# affichage reel vide la file en UNE ligne. Declaree avant log(), qui la vide.
_muettes=''
_muettes_n=0

# _vider_muettes -- n'utilise jamais log(), qui l'appelle : recursion.
_vider_muettes() {
    [ "$_muettes_n" -eq 0 ] && return 0
    local texte="  ${_muettes_n} etapes tracees :${_muettes}"
    local l="${LARGEUR_ECRAN:-118}"
    [ "${#texte}" -gt "$l" ] && texte="${texte:0:$((l - 3))}..."
    printf '%s%s%s\n' "$_c_info" "$texte" "$_c_off"
    _muettes=''
    _muettes_n=0
}

log() {
    _vider_muettes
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
# Ce qui part a l'ecran, en mode demonstration
#
# LE FICHIER DE PREUVE RECOIT TOUJOURS LA SORTIE ENTIERE, BRUTE, NON EDITEE.
# Ce qui suit ne reduit QUE l'affichage. Le rapport cite le fichier, la video
# montre l'ecran : les deux n'ont pas les memes besoins, et c'est la seule
# raison d'etre de ce filtrage.
#
# Deux problemes distincts, deux reponses :
#
#   1. LE VOLUME. nmap -sV sur trois hotes rend une centaine de lignes,
#      ldapsearch sur tous les utilisateurs plusieurs centaines. Le terminal
#      enregistre fait 32 lignes : la ligne decisive sort de l'ecran avant
#      que l'oeil l'ait vue. Pire, le montage comprime chaque segment sur son
#      budget de secondes -- un defilement de 300 lignes y devient une
#      bouillie illisible, et c'est du temps de video depense pour rien.
#      -> LIGNES_ECRAN coupe apres N lignes et annonce combien il en reste.
#
#   2. LA LARGEUR. Un hachage $krb5tgs$23$ fait environ 1800 caracteres, soit
#      quinze lignes de terminal a lui tout seul, pour UN seul compte roti.
#      -> chaque ligne est tronquee a la largeur du terminal. CELA VAUT AUSSI
#      POUR LA COMMANDE AFFICHEE : un ldapsearch avec son filtre LDAP et sa
#      liste d'attributs fait 300 caracteres, soit trois lignes repliees pour
#      la seule annonce de l'etape.
#
#   3. LE NOMBRE D'ETAPES. Les deux bornes ci-dessus valent PAR COMMANDE. La
#      phase 1 en compte seize : a douze lignes chacune, plus l'annonce et le
#      bilan, elle rend environ 240 lignes a l'ecran pour un plan de quinze
#      secondes. Borner chaque commande ne sert a rien si la phase en enchaine
#      seize.
#      -> MODE_VIDEO=1 n'affiche la sortie QUE des etapes marquees ECRAN_CLE=1.
#      Les autres se reduisent a leur ligne de bilan. Le fichier de preuve,
#      lui, est strictement identique dans les deux modes.
#
# ECRAN_FILTRE sert quand la ligne decisive n'est pas dans les premieres : on
# le pose juste avant l'appel a trace, qui le consomme puis le remet a zero.
# Sa valeur est un NOM DE FONCTION, pas une commande evaluee. ECRAN_CLE suit
# la meme convention : pose avant l'appel, consomme par lui.
# --------------------------------------------------------------------------
LIGNES_ECRAN="${LIGNES_ECRAN:-12}"
LARGEUR_ECRAN="${LARGEUR_ECRAN:-${COLS:-118}}"
ECRAN_FILTRE=''

# MODE_VIDEO : l'etape muette par defaut, parlante sur demande. C'est
# l'inverse de MODE_DEMO, ou toute etape parle.
MODE_VIDEO="${MODE_VIDEO:-0}"
LIGNES_VIDEO="${LIGNES_VIDEO:-4}"
ECRAN_CLE=''
ECRAN_LIGNES=''

# _tronquer <largeur> -- replie rien, coupe et marque la coupe.
_tronquer() {
    local l="$1" t="$2"
    if [ "${#t}" -gt "$l" ]; then
        printf '%s...' "${t:0:$((l - 3))}"
    else
        printf '%s' "$t"
    fi
}

# Filtres reutilisables. Ecrits en fonctions et non en chaines : trace les
# appelle par leur nom dans un tube, sans eval, donc sans la cascade
# d'echappements qu'imposerait un awk cite dans une variable.
filtre_ports()   { grep -E '^(Nmap scan report|[0-9]+/(tcp|udp))'; }
filtre_ldif()    { grep -E '^(sAMAccountName|servicePrincipalName|userAccountControl|operatingSystem|msDS-|description):'; }
filtre_hashcat() { grep -E '^(Session|Status|Hash\.Mode|Recovered|Progress|Candidates)'; }

# Mesure du 2026-12-28 sur les preuves reelles : B2 rend 59 groupes, dont 11
# seulement appartiennent au labo. Les 48 autres sont les groupes integres de
# Windows, identiques sur tout domaine : du bruit, et 346 lignes pour 11 utiles.
filtre_groupes() { grep -E '^(sAMAccountName|member): .*(GG_|GL_|GU_)'; }

# kerbrute ouvre sur sept lignes d'art ASCII et une ligne de version. La
# premiere ligne utile est la dixieme.
filtre_kerbrute() { grep -E '(VALID USERNAME|Using KDC|Done!|[0-9]+ valid)'; }

# Le mot de passe casse est en FIN de ligne, derriere un hachage de 1800
# caracteres : une troncature a la largeur du terminal supprimerait justement
# lui, c'est-a-dire le seul element que la video doit montrer. On garde donc
# la tete ET la queue.
filtre_motdepasse() { awk -F: '{ print substr($0,1,42) "  [...]  " $NF }'; }

# _ecran <fichier-de-preuve> [limite]   -- lit stdin, n'ecrit qu'a l'ecran
# La limite est passee par trace : LIGNES_ECRAN en mode demo, LIGNES_CLE pour
# une etape marquee en mode video.
_ecran() {
    local fichier="$1" n=0 ligne
    local LIGNES_ECRAN="${2:-$LIGNES_ECRAN}"
    while IFS= read -r ligne || [ -n "$ligne" ]; do
        n=$((n + 1))
        if [ "$n" -le "$LIGNES_ECRAN" ]; then
            if [ "${#ligne}" -gt "$LARGEUR_ECRAN" ]; then
                printf '%s...\n' "${ligne:0:$((LARGEUR_ECRAN - 3))}"
            else
                printf '%s\n' "$ligne"
            fi
        fi
    done
    if [ "$n" -eq 0 ]; then
        printf '%s  [rien a l ecran -- voir %s]%s\n' \
            "$_c_info" "$(basename "$fichier")" "$_c_off"
    elif [ "$n" -gt "$LIGNES_ECRAN" ]; then
        printf '%s  [... %d lignes de plus dans %s]%s\n' \
            "$_c_info" "$((n - LIGNES_ECRAN))" "$(basename "$fichier")" "$_c_off"
    fi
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

    # En mode demo la sortie part AUSSI a l'ecran, via _ecran qui la reduit a
    # ce qui s'y lit ; sinon elle ne va que dans le fichier. Dans les deux
    # cas le fichier recoit tout : _ecran est en AVAL du tee, jamais en amont.
    # Voir la section « Ce qui part a l'ecran ».
    #
    # PIPESTATUS[0] et non $? : avec un tube en aval, $? rendrait le code du
    # dernier maillon -- celui d'un grep qui ne trouve rien, par exemple --
    # et un echec passerait pour un succes, ou l'inverse.
    # CHAQUE COMMANDE RESTE VISIBLE ; SEUL SON VOLUME EST REGLE.
    # Rendre une etape entierement muette supprimait nmap de la video, c'est-a-
    # dire la commande la plus reconnaissable de toute la reconnaissance. Le
    # bon reglage n'est pas « quelles etapes montrer » mais « combien de lignes
    # chacune merite ». Mesure du 2026-12-28 sur les preuves reelles : trois
    # commandes sur seize produisent 813 des 1018 lignes de la phase 1.
    #   B2-ldap-groupes   346    A3-nmap-services  281    B1-ldap-utilisateurs 186
    # Ce sont celles-la qu'on bride, pas les treize autres.
    #
    # ECRAN_LIGNES=N pose le budget de l'etape suivante ; 0 la rend muette et
    # elle rejoint alors la file groupee. ECRAN_CLE ne regle plus le volume :
    # il ne marque que l'etape apres laquelle on s'arrete.
    local cle="$ECRAN_CLE" budget
    if [ "$MODE_DEMO" != '1' ]; then
        budget=0                      # mode rejeu : rien a l'ecran
    elif [ -n "$ECRAN_LIGNES" ]; then
        budget="$ECRAN_LIGNES"        # budget explicite de cette etape
    elif [ "$MODE_VIDEO" = '1' ]; then
        budget="$LIGNES_VIDEO"        # defaut video, serre
    else
        budget="$LIGNES_ECRAN"        # defaut demo, large
    fi

    local code
    if [ "$budget" -gt 0 ]; then
        # La commande est tronquee elle aussi : un ldapsearch avec son filtre
        # et ses attributs depasse 300 caracteres, soit trois lignes repliees
        # pour la seule annonce. Voir le point 2 de la section « ecran ».
        # La file d'attente se vide AVANT l'annonce, sinon le groupe des etapes
        # muettes s'affiche apres la commande qu'elles precedent.
        _vider_muettes
        printf '%s$%s %s\n' "$_c_info" "$_c_off" "$(_tronquer "$LARGEUR_ECRAN" "$*")"
        if [ -n "$ECRAN_FILTRE" ]; then
            "$@" 2>&1 | tee -a "$fichier" | $ECRAN_FILTRE | _ecran "$fichier" "$budget"
        else
            "$@" 2>&1 | tee -a "$fichier" | _ecran "$fichier" "$budget"
        fi
        code=${PIPESTATUS[0]}
    else
        "$@" >> "$fichier" 2>&1
        code=$?
    fi
    ECRAN_FILTRE=''   # un filtre ne vaut que pour l'appel qui le precede
    ECRAN_CLE=''      # idem : marque une etape, pas toutes celles qui suivent
    ECRAN_LIGNES=''   # idem : un budget vaut pour une etape

    {
        echo "# --- fin de la sortie brute ---"
        echo "# Code de retour : $code"
    } >> "$fichier"

    # Le fichier de preuve s'appelle TOUJOURS <nom>.txt. L'afficher repetait
    # le nom de l'etape une seconde fois dans la meme ligne, pour une
    # trentaine de caracteres de bruit, seize fois par phase. En mode video on
    # ne l'affiche plus : le dossier du chapitre est annonce une fois au debut.
    if [ "$MODE_VIDEO" = '1' ]; then
        if [ "$budget" -gt 0 ] && [ "$code" -eq 0 ]; then
            # Rien a dire : la commande ET sa sortie viennent de s'afficher, et
            # la ligne « [... N lignes de plus dans X.txt] » nomme deja le
            # fichier quand il y a eu troncature. Seize lignes de bilan par
            # phase pour reaffirmer seize succes deja visibles, c'est une demi
            # hauteur d'ecran. Un ECHEC, lui, garde sa ligne : il ne doit
            # jamais passer inapercu.
            :
        elif [ "$budget" -le 0 ]; then
            # Etape muette : elle ne prend pas une ligne, elle rejoint la file
            # que le prochain affichage reel videra en une seule ligne.
            local tag="${nom%%-*}"
            if [ "$code" -ne 0 ]; then tag="${tag}!"; fi
            _muettes="$_muettes $tag"
            _muettes_n=$((_muettes_n + 1))
        elif [ $code -eq 0 ]; then
            log "$nom" OK
        else
            log "$nom (code $code, conserve)" WARN
        fi
    elif [ $code -eq 0 ]; then
        log "$nom -> $(basename "$fichier")" OK
    else
        log "$nom -> $(basename "$fichier") (code $code, conserve)" WARN
    fi

    # La phase 1 n'a aucune pause interne : ses seize etapes defilent d'un
    # bloc, et pendant un enregistrement a la main on ne peut pas reprendre la
    # main pour laisser lire la ligne qui compte. Le marqueur sert donc deux
    # fois : il designe l'etape dont la sortie s'affiche, ET celle apres
    # laquelle on s'arrete. Les deux notions coincident toujours, et PAUSE_DEMO
    # la neutralise pour un enregistrement automatique.
    if [ "$MODE_VIDEO" = '1' ] && [ "$cle" = '1' ]; then
        pause_demo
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
    _vider_muettes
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
    _vider_muettes
    [ "$MODE_DEMO" = '1' ] || return 0
    printf '\n%s  -> %s%s\n' "$_c_ok" "$*" "$_c_off"
}

pause_demo() {
    _vider_muettes
    [ "$MODE_DEMO" = '1' ] && [ "$PAUSE_DEMO" = '1' ] || return 0
    printf '\n%s  [Entree pour continuer]%s ' "$_c_info" "$_c_off"
    read -r _
    printf '\n'
}
