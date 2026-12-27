#!/usr/bin/env bash
#
# Prepare KALI01 pour l'enregistrement video. A lancer une fois par session.
#
# POURQUOI ENREGISTRER LE TERMINAL ET NON L'ECRAN.
# La capture d'ecran de Windows pose trois problemes qui coutent une prise :
# la selection rapide de la console fige la sortie des qu'on clique, la police
# du terminal est trop petite pour etre lisible apres recompression, et la
# resolution depend de la fenetre. asciinema enregistre le FLUX du terminal,
# pas des pixels : la police est choisie au rendu, le texte reste net a
# n'importe quelle taille, et le fichier .cast est lui-meme une preuve brute
# horodatee, citable dans le rapport au meme titre qu'un fichier de trace.
#
# Usage : ./00-preparer.sh
#
set -u

RACINE="$(cd "$(dirname "$0")" && pwd)"
source "$RACINE/../03-attaques/00-commun.sh" 2>/dev/null || {
    echo "00-commun.sh introuvable : lancer depuis scripts/05-video/ sur KALI01" >&2
    exit 1
}

VERSION_AGG='1.4.3'
BIN_AGG='/usr/local/bin/agg'

banniere 'PREPARATION DE L ENREGISTREMENT VIDEO'

# --------------------------------------------------------------------------
# 1. Paquets systeme
# --------------------------------------------------------------------------
log ''
log '--- 1. Paquets systeme ---'

MANQUANTS=''
for p in ffmpeg fonts-dejavu-core; do
    dpkg -s "$p" >/dev/null 2>&1 || MANQUANTS="$MANQUANTS $p"
done

if [ -n "$MANQUANTS" ]; then
    log "Installation :$MANQUANTS"
    sudo apt-get update -qq               || { log 'apt-get update a echoue' ERR; exit 1; }
    sudo apt-get install -y -qq $MANQUANTS || { log 'apt-get install a echoue' ERR; exit 1; }
fi
log "ffmpeg  : $(ffmpeg -version 2>/dev/null | head -1 | cut -d' ' -f1-3)" OK

# --------------------------------------------------------------------------
# 2. asciinema
# --------------------------------------------------------------------------
log ''
log '--- 2. asciinema ---'

if ! command -v asciinema >/dev/null 2>&1; then
    log 'Installation par pipx, avec les deux variables qui exposent le binaire.'
    # Sans PIPX_HOME / PIPX_BIN_DIR, pipx installe sous /root/.local et le
    # binaire reste invisible depuis le shell ubuntu. Piege deja rencontre
    # sur ce labo avec impacket et bloodyAD.
    sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin \
        pipx install asciinema || { log 'pipx install asciinema a echoue' ERR; exit 1; }
fi
log "asciinema : $(asciinema --version 2>&1 | head -1)" OK

# --------------------------------------------------------------------------
# 3. agg -- rend un .cast en GIF
# --------------------------------------------------------------------------
log ''
log '--- 3. agg (rendu du .cast) ---'

if [ ! -x "$BIN_AGG" ]; then
    URL="https://github.com/asciinema/agg/releases/download/v${VERSION_AGG}/agg-x86_64-unknown-linux-gnu"
    log "Telechargement de agg v$VERSION_AGG"
    TMP="$(mktemp)"
    if curl -fsSL --retry 3 -o "$TMP" "$URL"; then
        sudo install -m 0755 "$TMP" "$BIN_AGG"
        rm -f "$TMP"
    else
        rm -f "$TMP"
        log 'Telechargement de agg impossible.' ERR
        log 'Sans agg, 02-monter.sh ne peut pas produire de MP4.' ERR
        log "Recuperer a la main : $URL" ERR
        exit 1
    fi
fi
log "agg : $("$BIN_AGG" --version 2>&1 | head -1)" OK

# --------------------------------------------------------------------------
# 4. Dossiers
# --------------------------------------------------------------------------
log ''
log '--- 4. Dossiers ---'
mkdir -p "$HOME/video/rushes" "$HOME/video/segments"
log "Rushes   : $HOME/video/rushes"   OK
log "Segments : $HOME/video/segments" OK

# --------------------------------------------------------------------------
# 5. Le labo repond-il
# --------------------------------------------------------------------------
log ''
log '--- 5. Etat du labo ---'
verifier_horloge || { log 'Ecart d horloge : Kerberos refusera tout.' ERR; exit 1; }

if ldapsearch -x -H "ldap://$DC_IP" -s base namingcontexts 2>/dev/null \
     | grep -qi 'DC=pfa,DC=local'; then
    log "Annuaire joignable sur $DC_IP" OK
else
    log "L annuaire ne repond pas sur $DC_IP." ERR
    log 'Restaurer DC01 et attendre le demarrage avant d enregistrer.' ERR
    exit 1
fi

log ''
log 'Pret. Enchainer avec ./01-enregistrer.sh' OK
