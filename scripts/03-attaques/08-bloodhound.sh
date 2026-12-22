#!/usr/bin/env bash
#
# Phase 3.8 - Cartographie automatique de l'annuaire.
#
# Ce que cet outil demontre reellement n'est PAS de trouver les chemins : ils
# etaient connus, puisqu'ils ont ete poses deliberement par les scripts de la
# phase 2. Sa force est de montrer qu'un OUTIL STANDARD les trouve
# instantanement, la ou un administrateur ne les voit pas en lisant les
# listes de controle d'acces une par une.
#
# C'est l'argument defensif du rapport : ce que l'attaquant cartographie en
# une seconde, le defenseur doit pouvoir l'auditer de meme.
#
# La collecte se fait avec le compte sans privilege obtenu en AS-REP. C'est
# un resultat en soi : aucun droit particulier n'est necessaire pour
# cartographier l'integralite du domaine.
#
# Usage :
#   ./08-bloodhound.sh
#
cd "$(dirname "$0")" || exit 1
source ./00-commun.sh

banniere "Phase 3.8 : cartographie BloodHound (etat $ETAT_LAB)"

preuves_init '03-bloodhound' || exit 1
verifier_horloge || exit 1

COLLECTEUR=''
for c in bloodhound-ce-python bloodhound-python; do
    command -v "$c" >/dev/null 2>&1 && { COLLECTEUR="$c"; break; }
done

if [ -z "$COLLECTEUR" ]; then
    log 'Aucun collecteur BloodHound trouve.' ERR
    log 'Installation : sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin \' ERR
    log '               pipx install bloodhound-ce' ERR
    exit 1
fi
log "Collecteur : $COLLECTEUR"

butin_charger
UTILISATEUR="$(butin_lire 'PIVOT_USER')"
MOTDEPASSE="$(butin_lire 'PIVOT_PASS')"

if [ -z "$UTILISATEUR" ]; then
    log 'Aucun compte dans le butin, repli sur le compte standard.' WARN
    UTILISATEUR="$USER_BAS"
    MOTDEPASSE="$PASS_BAS"
fi
log "Compte de collecte : $UTILISATEUR (aucun privilege)"

cd "$DOSSIER_PREUVES" || exit 1

# --------------------------------------------------------------------------
# Collecte
# --------------------------------------------------------------------------
log ''
log "--- Collecte complete de l'annuaire ---"

# -ns 10.10.10.10 : le controleur est le SEUL serveur de noms du segment.
#   Laisser le resolveur par defaut ferait echouer la resolution des
#   enregistrements _msdcs et la collecte partirait en erreurs trompeuses.
# -c All : toutes les methodes, y compris les sessions et les groupes locaux.
# --zip  : produit l'archive directement exploitable par l'interface.
trace '01-collecte' \
    "$COLLECTEUR" \
        -u "$UTILISATEUR" -p "$MOTDEPASSE" \
        -d "$DOMAINE_FQDN" \
        -ns "$DC_IP" \
        -c All \
        --zip

ARCHIVE=$(ls -1t ./*bloodhound*.zip 2>/dev/null | head -1)

if [ -z "$ARCHIVE" ] || [ ! -s "$ARCHIVE" ]; then
    log 'Aucune archive produite.' ERR
    log 'Lis 01-collecte.txt : authentification, horloge, resolution DNS.' ERR
    exit 1
fi

# Un nom stable, pour que la recopie dans le depot soit reproductible.
NOM_FINAL="40-bloodhound-$ETAT_LAB.zip"
mv -f "$ARCHIVE" "$NOM_FINAL"

log ''
log "Archive : $NOM_FINAL ($(du -h "$NOM_FINAL" | cut -f1))"

if command -v unzip >/dev/null 2>&1; then
    trace '02-contenu-archive' unzip -l "$NOM_FINAL"
    NB_JSON=$(unzip -l "$NOM_FINAL" 2>/dev/null | grep -c '\.json' || echo 0)
    log "Fichiers JSON dans l'archive : $NB_JSON"
fi

butin_ecrire 'BLOODHOUND_ZIP' "$DOSSIER_PREUVES/$NOM_FINAL"
ce_que_ca_prouve "L'annuaire entier cartographie en une seconde, sans aucun privilege."

# --------------------------------------------------------------------------
log ''
log "--- Suite, dans l'interface ---"
log ''
log "La collecte est automatisable, pas l'analyse : les captures de graphes"
log "se font a la main dans l'interface."
log ''
log '  1. Demarrer la pile  : docker compose -f tools/bloodhound/docker-compose.yml up -d'
log '  2. Ouvrir            : http://localhost:8080'
log '  3. Importer          : Quick Upload, deposer le ZIP'
log '  4. Marquer possedes  : clic droit > Mark as Owned sur les comptes casses'
log '  5. Capturer          : Shortest paths to Domain Admins'
log ''
log 'Marquer les comptes comme possedes est ce qui fait apparaitre les'
log "chemins REELLEMENT empruntables depuis ce qu'on controle deja, au lieu"
log 'de tous les chemins theoriques du domaine.'
log ''
log "Preuves : $DOSSIER_PREUVES"
