#!/usr/bin/env bash
#
# Monte les deux minutes a partir des .cast. A lancer sur KALI01.
#
# COMMENT LES DEUX MINUTES SONT GARANTIES.
# Le sujet impose 2 minutes. Chaque plan recoit un budget en secondes
# (table PLANS ci-dessous, somme = 120). Le script mesure la duree reelle du
# segment rendu, puis applique un facteur setpts qui la ramene EXACTEMENT au
# budget. Le total ne peut donc pas deriver, quelle que soit la duree des
# enregistrements -- une campagne qui prend 2 min 35 ou 5 min donne le meme
# montage. C'est ce qui rend le livrable reproductible.
#
# Consequence assumee : les plans sont acceleres, typiquement 2x a 4x. Sur une
# sortie de terminal c'est lisible et c'est l'usage courant en demonstration.
# Le plan 4, coeur de la demonstration, recoit le plus gros budget et donc la
# plus faible acceleration.
#
# Usage :
#   ./02-monter.sh                   # montage complet
#   ./02-monter.sh --segments-seuls  # rend les segments, sans concatener
#
set -u

RACINE="$(cd "$(dirname "$0")" && pwd)"
source "$RACINE/../03-attaques/00-commun.sh" 2>/dev/null || {
    echo "00-commun.sh introuvable" >&2; exit 1; }

RUSHES="${RUSHES:-$HOME/video/rushes}"
SEGMENTS="${SEGMENTS:-$HOME/video/segments}"
FINAL="${FINAL:-$HOME/video/montage-2min.mp4}"
POLICE='/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf'

# Plan | fichier .cast                       | secondes | titre incruste
#
# La somme des budgets fait 120. Modifier un budget impose d en reprendre un
# autre, sinon le livrable depasse les deux minutes demandees.
PLANS=(
    "01-phase-20-vulnerable.cast|15|1. Reconnaissance -- aucun identifiant"
    "02-phase-20-vulnerable.cast|20|2. AS-REP Roasting -- deux mots de passe"
    "03-phase-20-vulnerable.cast|20|3. Kerberoasting -- attaque hybride"
    "05-phase-20-vulnerable.cast|25|4. Deux voies, le meme secret krbtgt"
    "06-phase-20-vulnerable.cast|20|5. Golden Ticket -- compte inexistant"
    "00-campagne-complete-30-corrige.cast|20|6. Apres durcissement -- chaine ROMPUE"
)

SEGMENTS_SEULS=0
[ "${1:-}" = '--segments-seuls' ] && SEGMENTS_SEULS=1

banniere 'MONTAGE -- 2 minutes'

for o in agg ffmpeg ffprobe; do
    command -v "$o" >/dev/null 2>&1 || {
        log "$o absent. Lancer ./00-preparer.sh" ERR; exit 1; }
done
[ -f "$POLICE" ] || {
    log "Police absente : $POLICE" ERR
    log 'sudo apt-get install -y fonts-dejavu-core' ERR
    exit 1; }

mkdir -p "$SEGMENTS"

TOTAL=0
for p in "${PLANS[@]}"; do
    TOTAL=$(( TOTAL + $(printf '%s' "$p" | cut -d'|' -f2) ))
done
log ''
log "Budget total : ${TOTAL}s"
[ "$TOTAL" -ne 120 ] && log "ATTENTION : la somme des plans ne fait pas 120s." WARN

# --------------------------------------------------------------------------
# Rendu de chaque plan
# --------------------------------------------------------------------------
LISTE="$SEGMENTS/liste-concat.txt"
: > "$LISTE"
ABSENTS=0
i=0

for plan in "${PLANS[@]}"; do
    i=$((i + 1))
    cast="$RUSHES/$(printf '%s' "$plan" | cut -d'|' -f1)"
    budget=$(printf '%s' "$plan" | cut -d'|' -f2)
    titre=$(printf  '%s' "$plan" | cut -d'|' -f3)
    base="$SEGMENTS/$(printf 'plan%02d' "$i")"

    log ''
    log "--- Plan $i (${budget}s) : $titre ---"

    if [ ! -f "$cast" ]; then
        log "  .cast absent : $(basename "$cast")" ERR
        log '  Enregistrer cette phase avec ./01-enregistrer.sh' ERR
        ABSENTS=$((ABSENTS + 1))
        continue
    fi

    # 1. .cast -> GIF. --font-size force une police lisible apres
    #    recompression ; c'est ici que se joue la lisibilite finale.
    if ! agg --font-size 20 --theme asciinema --speed 1 \
             "$cast" "$base.gif" >/dev/null 2>&1; then
        log '  agg a echoue sur ce .cast' ERR
        ABSENTS=$((ABSENTS + 1))
        continue
    fi

    # 2. GIF -> MP4 brut, pour pouvoir mesurer sa duree.
    ffmpeg -y -loglevel error -i "$base.gif" \
        -vf 'pad=ceil(iw/2)*2:ceil(ih/2)*2' \
        -c:v libx264 -pix_fmt yuv420p "$base-brut.mp4" 2>/dev/null

    reelle=$(ffprobe -v error -show_entries format=duration \
                     -of default=nw=1:nk=1 "$base-brut.mp4" 2>/dev/null)
    [ -z "$reelle" ] && { log '  duree illisible' ERR; ABSENTS=$((ABSENTS+1)); continue; }

    # 3. Recalage temporel exact sur le budget, puis titre incruste.
    facteur=$(awk -v b="$budget" -v r="$reelle" 'BEGIN{printf "%.6f", b/r}')
    acc=$(awk -v f="$facteur" 'BEGIN{printf "%.2f", 1/f}')
    log "  duree reelle ${reelle}s -> ${budget}s (acceleration ${acc}x)"

    ffmpeg -y -loglevel error -i "$base-brut.mp4" \
        -vf "setpts=${facteur}*PTS,drawtext=fontfile=${POLICE}:text='${titre}':fontcolor=white:fontsize=22:box=1:boxcolor=black@0.65:boxborderw=10:x=20:y=h-th-20:enable='lt(t,4)'" \
        -an -r 24 -c:v libx264 -pix_fmt yuv420p -preset medium -crf 22 \
        "$base.mp4" 2>/dev/null

    if [ -s "$base.mp4" ]; then
        printf "file '%s'\n" "$base.mp4" >> "$LISTE"
        log "  -> $(basename "$base.mp4")" OK
        rm -f "$base.gif" "$base-brut.mp4"
    else
        log '  ffmpeg n a rien produit' ERR
        ABSENTS=$((ABSENTS + 1))
    fi
done

# --------------------------------------------------------------------------
# Concatenation
# --------------------------------------------------------------------------
log ''
if [ "$ABSENTS" -gt 0 ]; then
    log "$ABSENTS plan(s) manquant(s) : montage partiel." WARN
fi

if [ "$SEGMENTS_SEULS" = '1' ]; then
    log 'Segments rendus, concatenation non demandee.' OK
    exit 0
fi

if [ ! -s "$LISTE" ]; then
    log 'Aucun segment : rien a monter.' ERR
    exit 1
fi

log '--- Concatenation ---'
ffmpeg -y -loglevel error -f concat -safe 0 -i "$LISTE" -c copy "$FINAL" 2>/dev/null

if [ -s "$FINAL" ]; then
    duree=$(ffprobe -v error -show_entries format=duration \
                    -of default=nw=1:nk=1 "$FINAL" 2>/dev/null)
    log ''
    log "Montage : $FINAL" OK
    log "Duree   : $(awk -v d="$duree" 'BEGIN{printf "%.1f", d}')s" OK
    log "Taille  : $(du -h "$FINAL" | cut -f1)" OK
    log ''
    log 'Rapatrier sur le poste, par le tunnel de session managee :'
    log "  scp -P 2222 -i ~/.ssh/pfa_lab_rsa ubuntu@127.0.0.1:$FINAL video/"
else
    log 'La concatenation a echoue.' ERR
    exit 1
fi
