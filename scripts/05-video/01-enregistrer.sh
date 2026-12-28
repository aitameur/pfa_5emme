#!/usr/bin/env bash
#
# Enregistre la campagne, un fichier .cast par phase. A lancer sur KALI01.
#
# UN FICHIER PAR PHASE, ET NON UN SEUL ENREGISTREMENT.
# Le montage doit couper : deux minutes pour huit phases. Decouper un
# enregistrement unique obligerait a retrouver des horodatages a la main, ce
# qui se refait mal et se defend mal. Un fichier par phase rend chaque plan
# independant : on en rejoue un sans toucher aux autres.
#
# LE BUTIN DOIT SURVIVRE ENTRE LES PHASES.
# Chaque phase est une invocation distincte de l'orchestrateur, qui archive le
# butin a chaque demarrage. Sans GARDER_BUTIN=1 a partir de la phase 2, la
# chaine serait rompue a chaque plan et tout s'arreterait sur la phase 2.
# Seule la phase 1 part de zero -- c'est elle qui ouvre la campagne.
#
# UNE PRISE D ENSEMBLE, EN PLUS DES PRISES PAR PHASE.
# Le dernier plan du montage montre le TABLEAU RECAPITULATIF : la cascade de
# ROMPUE sur les huit phases, qui est la chute de la demonstration. Or
# l orchestrateur n imprime le recapitulatif que des phases qu on lui demande :
# invoque phase par phase, il ne rend qu une ligne. L option --complet
# enregistre donc la campagne entiere en une seule prise, et c est elle qu il
# faut utiliser sur 30-corrige.
#
# CE QUI TIENT A L ECRAN EST UN REGLAGE, PAS UNE FATALITE.
# Le terminal enregistre fait 32 lignes. nmap -sV sur trois hotes en rend
# une centaine, ldapsearch sur tous les comptes plusieurs centaines : la
# ligne decisive defile hors de l ecran, et le montage, qui comprime chaque
# segment sur son budget de secondes, en fait une bouillie. LIGNES_ECRAN et
# LARGEUR_ECRAN, definis dans 00-commun.sh, bornent CE QUI S AFFICHE -- le
# fichier de preuve, lui, recoit toujours la sortie entiere. On les passe
# ici explicitement pour que la largeur suive la geometrie de la prise.
#
# Usage :
#   ./01-enregistrer.sh                        # les 8 phases, une prise chacune
#   ./01-enregistrer.sh 2 3 5                  # seulement ces phases
#   ./01-enregistrer.sh --complet              # la campagne entiere, une prise
#   ETAT_LAB=30-corrige ./01-enregistrer.sh --complet   # la prise "apres"
#   LIGNES_ECRAN=20 ./01-enregistrer.sh 3      # plus de sortie a l ecran
#
set -u

RACINE="$(cd "$(dirname "$0")" && pwd)"
CAMPAGNE="$RACINE/../03-attaques"
source "$CAMPAGNE/00-commun.sh" 2>/dev/null || {
    echo "00-commun.sh introuvable" >&2; exit 1; }

RUSHES="${RUSHES:-$HOME/video/rushes}"

# Geometrie fixe. Sans cela chaque prise adopte la taille de la fenetre
# courante et les segments ne se raccordent pas au montage.
COLS="${COLS:-120}"
LIGNES="${LIGNES:-32}"

# Bornes d affichage transmises aux phases. La largeur suit celle de la
# prise : une ligne tronquee a 118 caracteres dans un terminal de 120 ne
# se replie pas, et un hachage krb5tgs de 1800 caracteres cesse d occuper
# quinze lignes a lui seul.
LARGEUR_ECRAN="${LARGEUR_ECRAN:-$((COLS - 2))}"
LIGNES_ECRAN="${LIGNES_ECRAN:-12}"

TITRES=(
    ""                                        # index 0 inutilise
    "Reconnaissance"
    "AS-REP Roasting"
    "Kerberoasting"
    "Delegation contrainte"
    "Chaine d ACL vers DCSync"
    "Golden Ticket"
    "Mouvement lateral RBCD"
    "Cartographie BloodHound"
)

COMPLET=0
SELECTION=()
for a in "$@"; do
    case "$a" in
        --complet) COMPLET=1 ;;
        *)         SELECTION+=("$a") ;;
    esac
done
[ ${#SELECTION[@]} -eq 0 ] && SELECTION=(1 2 3 4 5 6 7 8)

banniere "ENREGISTREMENT -- etat $ETAT_LAB -- ${COLS}x${LIGNES}"

command -v asciinema >/dev/null 2>&1 || {
    log 'asciinema absent. Lancer ./00-preparer.sh' ERR; exit 1; }

mkdir -p "$RUSHES"

# --------------------------------------------------------------------------
# Prise d ensemble : la campagne entiere, recapitulatif compris.
# --------------------------------------------------------------------------
if [ "$COMPLET" = '1' ]; then
    sortie="$RUSHES/00-campagne-complete-$ETAT_LAB.cast"
    log ''
    log "--- Campagne entiere, une seule prise ($ETAT_LAB) ---"
    if asciinema rec \
            --overwrite \
            --cols "$COLS" --rows "$LIGNES" \
            --title "PFA -- campagne complete -- $ETAT_LAB" \
            --command "cd '$CAMPAGNE' && MODE_DEMO=1 MODE_VIDEO=1 PAUSE_DEMO=0 ETAT_LAB='$ETAT_LAB' LARGEUR_ECRAN=$LARGEUR_ECRAN LIGNES_ECRAN=$LIGNES_ECRAN ./campagne-complete.sh" \
            "$sortie" >/dev/null 2>&1; then
        log "  -> $(basename "$sortie")  ($(du -h "$sortie" | cut -f1))" OK
        log ''
        log 'Enchainer avec ./02-monter.sh' OK
        exit 0
    fi
    log '  -> echec de l enregistrement de la campagne complete' ERR
    exit 1
fi

log ''
log "Rushes : $RUSHES"
log "Phases : ${SELECTION[*]}"
log ''

ECHECS=0
for n in "${SELECTION[@]}"; do
    titre="${TITRES[$n]:-phase $n}"
    sortie="$RUSHES/$(printf '%02d' "$n")-phase-$ETAT_LAB.cast"

    # Seule la phase 1 vide le butin. Voir l en-tete.
    if [ "$n" = '1' ]; then
        garder=0
    else
        garder=1
    fi

    log "--- Phase $n : $titre ---"

    # MODE_DEMO=1 affiche la commande et son interpretation ; PAUSE_DEMO=0
    # supprime les attentes de touche, qui bloqueraient un enregistrement
    # non interactif.
    #
    # asciinema alloue lui-meme un pseudo-terminal avec -c, ce qui permet
    # d enregistrer sans TTY -- donc depuis une commande SSM.
    if asciinema rec \
            --overwrite \
            --cols "$COLS" --rows "$LIGNES" \
            --title "PFA -- $titre -- $ETAT_LAB" \
            --command "cd '$CAMPAGNE' && MODE_DEMO=1 MODE_VIDEO=1 PAUSE_DEMO=0 GARDER_BUTIN=$garder ETAT_LAB='$ETAT_LAB' LARGEUR_ECRAN=$LARGEUR_ECRAN LIGNES_ECRAN=$LIGNES_ECRAN ./campagne-complete.sh $n" \
            "$sortie" >/dev/null 2>&1; then
        taille=$(du -h "$sortie" 2>/dev/null | cut -f1)
        log "  -> $(basename "$sortie")  ($taille)" OK
    else
        log "  -> echec de l enregistrement de la phase $n" ERR
        ECHECS=$((ECHECS + 1))
    fi
done

log ''
log '--- Prises disponibles ---'
ls -1sh "$RUSHES"/*.cast 2>/dev/null || log 'aucune' WARN

log ''
if [ "$ECHECS" -gt 0 ]; then
    log "$ECHECS phase(s) non enregistree(s)." ERR
    exit 1
fi
log 'Enchainer avec ./02-monter.sh' OK
