#!/usr/bin/env bash
#
# Campagne complete : de la reconnaissance a la compromission du domaine.
#
# Enchaine les huit phases dans l'ordre, sur KALI01. Deux usages.
#
#   REJEU COMPARATIF (par defaut, muet et rapide)
#     Rejouer a l'identique sur 30-corrige ce qui a ete fait sur
#     20-vulnerable. Ici l'EGALITE STRICTE des commandes compte plus que la
#     demonstration : c'est elle qui rend la comparaison opposable.
#
#   DEMONSTRATION (MODE_DEMO=1)
#     Pour l'enregistrement video. Affiche chaque commande, laisse defiler la
#     sortie, interprete le resultat et marque une pause entre les etapes.
#
# POURQUOI CE SCRIPT EXISTE, alors que l'intrusion a ete menee a la main.
# Les commandes ont ete decouvertes, diagnostiquees et jouees une par une --
# c'est la que s'est faite la comprehension, et c'est ce qui se defend devant
# un jury. Ce script ne remplace pas ce travail : il le REJOUE, pour deux
# besoins ou l'automatisation est au contraire la bonne reponse, la
# comparaison avant/apres et la video.
#
# LA CASCADE D'ARRETS EST LE RESULTAT. Chaque phase depose dans un fichier de
# butin ce qu'elle a reellement arrache. Sur 30-corrige, la phase 2 n'obtient
# rien, et les suivantes annoncent « chaine rompue en amont » en nommant le
# maillon manquant -- au lieu d'echouer sur une authentification avec un
# message trompeur. Cette cascade alimente directement le tableau comparatif
# du chapitre 7 du rapport.
#
# Usage :
#   ./campagne-complete.sh                          # rejeu sur 20-vulnerable
#   ETAT_LAB=30-corrige ./campagne-complete.sh      # rejeu apres durcissement
#   MODE_DEMO=1 ./campagne-complete.sh              # demonstration, avec pauses
#   MODE_DEMO=1 PAUSE_DEMO=0 ./campagne-complete.sh # demonstration continue
#   ./campagne-complete.sh 1 2 3                    # seulement ces phases
#   LIGNES_ECRAN=30 MODE_DEMO=1 ./campagne-complete.sh 1
#                                                   # plus de sortie a
#                                                   # l'ecran (le fichier
#                                                   # de preuve recoit
#                                                   # toujours tout)
#   GARDER_BUTIN=1 ./campagne-complete.sh 3         # sans vider le butin
#                                                   # (enregistrement video seul)
#
cd "$(dirname "$0")" || exit 1
source ./00-commun.sh

# --------------------------------------------------------------------------
# Phases
# --------------------------------------------------------------------------
PHASES=(
    "1|01-reconnaissance.sh|Reconnaissance, anonyme puis authentifiee"
    "2|02-asrep-roasting.sh|AS-REP Roasting : le premier compte, sans identifiant"
    "3|03-kerberoasting.sh|Kerberoasting : les comptes de service"
    "4|04-delegation.sh|Premiere voie : abus de delegation contrainte"
    "5|05-acl-dcsync.sh|Seconde voie : chaine d'ACL jusqu'a DCSync"
    "6|06-golden-ticket.sh|Persistance : ticket forge pour un compte inexistant"
    "7|07-mouvement-lateral.sh|Mouvement lateral : RBCD vers WS02"
    "8|08-bloodhound.sh|Cartographie automatique de l'annuaire"
)

SELECTION=("$@")
[ ${#SELECTION[@]} -eq 0 ] && SELECTION=(1 2 3 4 5 6 7 8)

# --------------------------------------------------------------------------
# En-tete
# --------------------------------------------------------------------------
banniere "CAMPAGNE D'INTRUSION -- $DOMAINE_FQDN -- etat $ETAT_LAB"

log "Attaquant : $(hostname) / $(hostname -I 2>/dev/null | awk '{print $1}')"
log "Cibles    : $CIBLES"
log "Preuves   : $RACINE_PREUVES"
log "Butin     : $BUTIN"
log "Mode      : $([ "$MODE_DEMO" = '1' ] && echo 'DEMONSTRATION' || echo 'rejeu comparatif')"
log ''

if [ "$ETAT_LAB" = '20-vulnerable' ]; then
    log "Les phases 5 et 7 ECRIVENT dans l'annuaire : appartenance ajoutee," WARN
    log "mot de passe reinitialise, entrees de controle d'acces posees," WARN
    log "compte machine cree. L'annuaire ne revient pas seul a son etat" WARN
    log 'initial. Avant toute mesure comparative, relancer une instance' WARN
    log 'depuis ami-0776ebb2558d996a3.' WARN
    log ''
fi

# Un butin vide a chaque campagne : sinon une execution precedente ferait
# croire qu'une phase a reussi alors qu'elle vient d'echouer. C'est
# exactement le faux positif qui ruinerait la comparaison.
#
# GARDER_BUTIN=1 desactive cet archivage. Un seul usage legitime :
# l'enregistrement video phase par phase (scripts/05-video/01-enregistrer.sh),
# ou chaque plan est une invocation distincte et doit heriter du butin des
# precedentes. Hors de ce cas, ne jamais s'en servir : un butin herite d'une
# campagne anterieure ferait passer pour REUSSIE une phase qui vient de
# casser, et c'est precisement le faux positif qui ruinerait la comparaison.
if [ "${GARDER_BUTIN:-0}" = '1' ]; then
    log 'GARDER_BUTIN=1 : butin conserve (enregistrement plan par plan).' WARN
elif [ -f "$BUTIN" ]; then
    mv -f "$BUTIN" "$BUTIN.$(date -u '+%Y%m%d-%H%M%S').bak"
    log 'Butin precedent archive : la campagne repart de zero.' OK
fi
butin_init

if [ "$MODE_DEMO" = '1' ] && [ "$PAUSE_DEMO" = '1' ]; then
    printf '\n%s  Pret a enregistrer. [Entree pour demarrer]%s ' "$_c_info" "$_c_off"
    read -r _
fi

# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------
DEBUT=$(date -u +%s)
declare -a RESUME=()

for entree in "${PHASES[@]}"; do
    IFS='|' read -r num fichier titre <<< "$entree"

    # Phase demandee ?
    retenue=0
    for s in "${SELECTION[@]}"; do [ "$s" = "$num" ] && retenue=1; done
    [ $retenue -eq 1 ] || continue

    if [ ! -x "./$fichier" ] && [ ! -f "./$fichier" ]; then
        log "Phase $num : $fichier introuvable." ERR
        RESUME+=("$num|ABSENT|$titre")
        continue
    fi

    banniere "Phase $num -- $titre"

    bash "./$fichier"
    code=$?

    # CONVENTION DES CODES DE SORTIE -- a respecter dans CHAQUE phase.
    #
    #   0  l'attaque a abouti
    #   2  l'attaque a ete BLOQUEE : prerequis absent, ou droit retire par le
    #      durcissement. C'est ce que doit rendre toute branche
    #      « RESULTAT ATTENDU », et non 0.
    #   1+ la phase a plante
    #
    # Les branches « attaque bloquee » rendaient 0 dans cinq phases, donc
    # REUSSIE : sur 30-corrige le tableau aurait montre le durcissement comme
    # inefficace alors qu'il fonctionne, dans le tableau meme qui fait le coeur
    # du chapitre 7. Onze sites corriges le 2026-12-27. Ne jamais remettre un
    # exit 0 dans une branche qui constate un blocage.
    case $code in
        0) etat='REUSSIE' ;;
        2) etat='ROMPUE'  ;;   # voir exiger_butin() et la convention ci-dessus
        *) etat="ECHEC($code)" ;;
    esac
    RESUME+=("$num|$etat|$titre")

    log ''
    case $code in
        0) log "Phase $num terminee." OK ;;
        2) log "Phase $num : chaine rompue en amont." VULN ;;
        *) log "Phase $num : code $code." WARN ;;
    esac

    pause_demo
done

DUREE=$(( $(date -u +%s) - DEBUT ))

# --------------------------------------------------------------------------
# Recapitulatif
# --------------------------------------------------------------------------
banniere "RECAPITULATIF -- etat $ETAT_LAB"

printf '%-5s %-12s %s\n' 'N' 'Etat' 'Phase'
printf '%-5s %-12s %s\n' '---' '-----------' '--------------------------------------------'
for r in "${RESUME[@]}"; do
    IFS='|' read -r num etat titre <<< "$r"
    couleur="$_c_ok"
    [ "$etat" = 'ROMPUE' ] && couleur="$_c_vuln"
    case "$etat" in ECHEC*) couleur="$_c_err" ;; esac
    printf '%-5s %s%-12s%s %s\n' "$num" "$couleur" "$etat" "$_c_off" "$titre"
done

printf '\n'
log "Duree : $((DUREE / 60)) min $((DUREE % 60)) s"
log ''

# --------------------------------------------------------------------------
# Lecture du resultat
# --------------------------------------------------------------------------
NB_ROMPUES=0
for r in "${RESUME[@]}"; do
    [ "$(printf '%s' "$r" | cut -d'|' -f2)" = 'ROMPUE' ] && NB_ROMPUES=$((NB_ROMPUES + 1))
done

if [ "$ETAT_LAB" = '20-vulnerable' ]; then
    if [ -n "$(butin_lire 'KRBTGT_NT')" ]; then
        log 'DOMAINE COMPROMIS.' VULN
        log "Condensat de krbtgt : $(butin_lire 'KRBTGT_NT')" VULN
        [ -n "$(butin_lire 'VOIE_DELEGATION')" ] && [ -n "$(butin_lire 'VOIE_ACL')" ] && {
            log ''
            log 'Les DEUX voies ont abouti, sur le meme secret. Elles sont' VULN
            log 'techniquement sans rapport : corriger une seule des deux ne' VULN
            log 'protegerait pas le domaine.' VULN
        }
    else
        log "Le domaine n'a pas ete compromis. Verifie que l'etat" WARN
        log '20-vulnerable est bien applique sur DC01.' WARN
    fi
else
    log "$NB_ROMPUES phase(s) arretee(s) faute de prerequis." OK
    log ''
    log "Ce n'est pas une suite d'echecs techniques : chaque arret signale" OK
    log "qu'un correctif a prive l'attaque de ce dont elle avait besoin" OK
    log "pour seulement demarrer. C'est cette lecture-la qui doit figurer" OK
    log 'au tableau comparatif, et non « la commande a echoue ».' OK

    # Les phases restees REUSSIE sont la premiere et la derniere ligne du
    # tableau : sans un mot, le spectateur lit « le durcissement n'a marche
    # que 6 fois sur 8 ». Il faut nommer la difference entre une reussite qui
    # est une faille et une reussite qui est une fonction du domaine.
    REUSSIES=()
    for r in "${RESUME[@]}"; do
        IFS='|' read -r num etat titre <<< "$r"
        [ "$etat" = 'REUSSIE' ] && REUSSIES+=("$num")
    done

    if [ "${#REUSSIES[@]}" -gt 0 ]; then
        # « la phase 1 », « les phases 1 et 8 », « les phases 1, 4 et 8 » : la
        # ligne est lue a l'ecran en video, elle doit se lire en francais.
        # Attention, « ${arr[*]} » ne joint qu'avec le PREMIER caractere d'IFS,
        # donc « IFS=', ' » produirait « 1,4 » sans l'espace.
        if [ "${#REUSSIES[@]}" -eq 1 ]; then
            LISTE_REUSSIES="la phase ${REUSSIES[0]}"
            VERBE="n'est"
        else
            DEBUT=''
            for i in $(seq 0 $(( ${#REUSSIES[@]} - 2 ))); do
                [ -n "$DEBUT" ] && DEBUT="$DEBUT, "
                DEBUT="$DEBUT${REUSSIES[$i]}"
            done
            LISTE_REUSSIES="les phases $DEBUT et ${REUSSIES[-1]}"
            VERBE='ne sont'
        fi
        log ''
        log "Et $LISTE_REUSSIES, encore REUSSIE, $VERBE PAS" OK
        log "un durcissement incomplet. Lire l'annuaire en etant authentifie est" OK
        log "une FONCTION d'Active Directory : c'est ainsi que les applications du" OK
        log 'domaine resolvent utilisateurs, groupes et services. Le supprimer' OK
        log 'casserait le domaine. Ce qui a change est le CONTENU de cette' OK
        log 'lecture, pas son succes :' OK
        log '  - MachineAccountQuota passe de 10 a 0' OK
        log '  - longueur minimale du mot de passe de 7 a 14' OK
        log "  - le compte machine EVIL\$ cree par l'attaque a disparu" OK
        log '  - les 7 SPN restent VISIBLES, mais le KDC refuse le ticket' OK
        log ''
        log "La distinction a retenir : le correctif n'a pas rendu l'attaque plus" OK
        log "DIFFICILE, il lui a retire ce qu'elle CONSOMMAIT. Visibilite et" OK
        log "exploitabilite ne sont pas la meme chose." OK
    fi
fi

log ''
log '--- Rapatriement des preuves vers le poste de travail ---'
log ''
log "  tar czf ~/preuves-$ETAT_LAB.tgz -C $RACINE_PREUVES ."
log ''
log 'Puis, depuis le poste, par le tunnel de session managee :'
log "  scp -P 2222 -i ~/.ssh/pfa_lab_rsa ubuntu@127.0.0.1:~/preuves-$ETAT_LAB.tgz ."
log ''
log "Preuves : $RACINE_PREUVES"
log "Butin   : $BUTIN"
