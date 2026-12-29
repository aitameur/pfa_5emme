# Plan de captures d'écran et de preuves

Liste de prises de vue à cocher **au fil des tests**. Rejouer une attaque pour refaire une capture oubliée impose un retour de snapshot et une reconstruction de l'état : il est beaucoup moins cher de capturer trop que pas assez.

---

> **Tu es en train de deployer ?** Ce document classe les captures **par chapitre du rapport**.
> Pour la liste dans l ordre ou tu dois les prendre pendant la construction du lab, voir
> [05-sequence-captures-deploiement.md](05-sequence-captures-deploiement.md).

## 1. La règle qui décide de tout : capture d'écran ou texte brut ?

C'est la question la plus importante de ce document, et elle se tranche simplement.

| Nature de la preuve | Format | Pourquoi |
|---|---|---|
| Interface graphique (`dsa.msc`, GPMC, BloodHound, Observateur d'événements) | **capture PNG** | L'information *est* visuelle : arborescence, graphe, case cochée |
| Sortie de ligne de commande (nmap, Impacket, ldapsearch, `nxc`) | **bloc de texte verbatim** | Une capture de terminal est illisible à l'impression et non copiable |
| hashcat en cours de cassage | **capture PNG** | Le tableau de bord (vitesse, progression, récupérés) est une mise en page |
| Graphe de chemin d'attaque | **capture PNG** | Irremplaçable |
| Hash, ticket, dump de secrets | **bloc de texte tronqué** | Doit être lisible et vérifiable, pas joli |

**La faute classique** : coller une capture d'écran d'un terminal de 200 lignes. En PDF A4 le texte devient illisible, le correcteur ne peut rien vérifier, et la preuve ne vaut plus rien. En LaTeX, un `lstlisting` ou un `verbatim` est **toujours** supérieur pour du texte.

Pour capturer du texte brut proprement depuis Kali :

```bash
# Tout ce qui s'affiche part aussi dans un fichier horodaté
mkdir -p ~/evidence/04-kerberoasting
script -q -c "GetUserSPNs.py pfa.local/l.fontaine:Football1 -dc-ip 10.10.10.10 -request" \
       ~/evidence/04-kerberoasting/$(date +%Y%m%d-%H%M%S)-getuserspns.txt
```

---

## 2. Conditions de prise de vue

Ces réglages déterminent si tes captures sont exploitables en PDF.

- **RDP en 1280×800**, jamais en plein écran sur un écran 4K. Une capture 3840 px réduite à la largeur d'une page A4 rend tout texte illisible.
- **Police du terminal à 14-16 pt** avant de capturer. Par défaut Kali est à 11 pt, trop petit une fois réduit.
- **PNG uniquement.** Le JPEG crée des artefacts autour du texte.
- **Horloge et nom de machine visibles.** La barre des tâches Windows et le prompt `user@KALI01` servent de preuve d'horodatage et de provenance. Ne les recadre pas.
- **Ne jamais retoucher ni annoter l'image elle-même.** Les flèches et encadrés vont dans la légende LaTeX ou dans un `\tikz` par-dessus, pour que l'original reste une preuve intacte.
- `Win + Maj + S` sur Windows, `Maj + Impr. écran` sur Kali.

---

## 3. Organisation des fichiers

```
evidence/
  01-architecture/
  02-reconnaissance/
  03-bloodhound/
  04-kerberoasting/
  05-asrep/
  06-acl/
  07-lateral/
  08-durcissement/
  09-comparaison/
  10-detection/
```

Convention de nommage : `NN-description-courte.png`, numérotée dans l'ordre du chapitre.

```
evidence/06-acl/01-ace-genericall-helpdesk.png
evidence/06-acl/02-ajout-au-groupe.png
evidence/06-acl/03-dcsync-krbtgt.png
```

Chaque dossier contient un `notes.md` indiquant, pour chaque pièce : la commande exacte, le snapshot de départ, la date et la machine. Sans cette traçabilité, une preuve n'est pas reproductible — et la reproductibilité est le livrable 3.

---

## 4. Les captures, chapitre par chapitre

Les ★ marquent celles sans lesquelles le rapport perd sa démonstration.

### Chapitre 1 — Architecture et déploiement

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 1.1 | Console EC2 : les 4 instances en *running* avec leurs IP privées | L'infrastructure existe et correspond au schéma |
| ☐ 1.2 | `terraform apply` terminé + sortie des outputs | Le déploiement est automatisé (livrable 3) |
| ☐ 1.3 | Gestionnaire de serveur sur DC01 : rôles AD DS et DNS installés | Le DC est un vrai DC |
| ☐ 1.4 ★ | `dsa.msc` : arborescence complète des OU, OU dépliées | La phase 1 a produit une organisation réaliste |
| ☐ 1.5 | Gestionnaire DNS : les enregistrements SRV sous `_msdcs.pfa.local` | Le DNS du domaine est fonctionnel |
| ☐ 1.6 | `dsa.msc` : liste des 24 utilisateurs avec fonctions et services | Le volume et le réalisme de l'annuaire |
| ☐ 1.7 ★ | Console VPC > **Jeux d'options DHCP** : `domain-name-servers = 10.10.10.10` seul | Le choix d'architecture le plus structurant du lab, et celui qui casse tout s'il est raté |
| ☐ 1.8 | Console VPC > **Carte des ressources** : VPC, sous-réseau, passerelle, 4 instances | Le schéma d'architecture généré par AWS lui-même, à mettre en regard de ton propre schéma |
| ☐ 1.9 | Console EC2 > **Groupes de sécurité** : `pfa-lab-internal` et `pfa-lab-kali-admin` | Le lab est cloisonné : une seule porte d'entrée, depuis une seule IP. **Masque le CIDR de ton IP** |
| ☐ 1.10 | Sur WS01 : `sysdm.cpl` onglet *Nom de l'ordinateur* — **Domaine : pfa.local** | La jonction au domaine a réussi, côté poste |

> **Captures 1.1, 1.2 et 1.8 sont périssables.** Elles montrent l'état du déploiement
> au moment où il se produit. Après un `terraform destroy` de fin de projet, ou
> après la fin d'une session Learner Lab, tu ne pourras plus les refaire à
> l'identique (les identifiants d'instance et l'IP publique changent).
> Prends-les pendant que l'infrastructure tourne.

### Chapitre 2 — Reconnaissance et énumération

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 2.1 | *(texte)* nmap des ports du DC | Les services du domaine sont identifiables à distance |
| ☐ 2.2 | *(texte)* `ldapsearch -s base namingcontexts` en bind anonyme | Le domaine se nomme sans authentification |
| ☐ 2.3 | *(texte)* `nxc smb 10.10.10.0/24` : les 3 machines | Le périmètre du domaine est cartographié |
| ☐ 2.4 ★ | `dsa.msc` → onglet Général de `f.girard` : le mot de passe dans la description | **La cause**, visible dans l'outil d'administration |
| ☐ 2.5 | *(texte)* `nxc ldap --users` qui ressort cette description | La fuite est exploitable par n'importe quel compte |

### Chapitre 3 — Cartographie BloodHound

Le chapitre le plus riche en captures, et celui qui portera la soutenance.

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 3.1 ★★ | Graphe *Shortest paths to Domain Admins* : la chaîne des 4 sauts | **La capture la plus importante du rapport** |
| ☐ 3.2 ★ | Panneau de détail de l'arête `ForceChangePassword` | BloodHound nomme la primitive et explique l'abus |
| ☐ 3.3 ★ | Requête *Kerberoastable users* : les 4 comptes de service | La surface d'attaque Kerberos |
| ☐ 3.4 | Requête *AS-REP roastable users* | Les comptes sans pré-authentification |
| ☐ 3.5 | Détail de `GG_IT_Admins` montrant les droits de réplication | L'origine du DCSync |
| ☐ 3.6 | Requête des machines en délégation non contrainte | WS01 apparaît |
| ☐ 3.7 | Statistiques de la collecte (nombre d'objets, de relations) | L'exhaustivité de l'énumération |

### Chapitre 4 — Kerberoasting

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 4.1 ★ | `dsa.msc` → Éditeur d'attributs de `svc_sql` : `servicePrincipalName` et `msDS-SupportedEncryptionTypes` à 4 | **La cause** : SPN sur un compte utilisateur, RC4 imposé |
| ☐ 4.2 | *(texte)* `GetUserSPNs.py -request`, hash tronqué à 3 lignes | Le ticket est obtenu par un simple compte du domaine |
| ☐ 4.3 ★★ | hashcat en fin de session : 3 mots de passe récupérés sur 4 | L'exploitation réussit |
| ☐ 4.4 ★★ | La ligne de `svc_share` **non cassée** dans la sortie hashcat | **Le témoin** : un SPN n'est pas vulnérable en soi |
| ☐ 4.5 | `whoami /groups` de `svc_backup` montrant Backup Operators | Le chemin d'escalade vers NTDS.dit |

La capture 4.4 est celle que les autres groupes n'auront pas. Elle transforme ta conclusion de « supprimer les SPN » — qui est faux — en « la faiblesse du mot de passe rend le SPN exploitable » — qui est juste.

### Chapitre 5 — AS-REP Roasting

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 5.1 ★ | `dsa.msc` → onglet Compte de `l.fontaine` : case *« L'authentification Kerberos préalable n'est pas nécessaire »* cochée | **La cause**, en un seul regard |
| ☐ 5.2 ★ | *(texte)* `GetNPUsers.py` **sans aucun identifiant** | L'attaque fonctionne en pré-authentification nulle |
| ☐ 5.3 | hashcat mode 18200 : mots de passe récupérés | L'exploitation |
| ☐ 5.4 | `o.chevalier` non cassé | Le second témoin |

### Chapitre 6 — Abus d'ACL et compromission du domaine

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 6.1 ★ | `dsa.msc` → Sécurité → Avancé sur `GG_Helpdesk` : l'ACE *Contrôle total* pour `l.fontaine` | **La cause** dans l'interface Microsoft |
| ☐ 6.2 | Membres de `GG_Helpdesk` **avant** l'abus | État initial |
| ☐ 6.3 ★ | Membres de `GG_Helpdesk` **après** : `l.fontaine` s'y est ajouté | Saut 1 franchi |
| ☐ 6.4 | *(texte)* Réinitialisation du mot de passe de `t.dubois` | Saut 2 |
| ☐ 6.5 ★ | Avant/après de l'ACL de `GG_IT_Admins` réécrite via WriteDacl | Saut 3 — l'attaquant s'octroie ses propres droits |
| ☐ 6.6 ★★ | *(texte)* `secretsdump.py` : le hash de `krbtgt` | **Le domaine est compromis** |
| ☐ 6.7 | Nombre total de comptes extraits | L'ampleur de la compromission |

### Chapitre 7 — Mouvement latéral et récolte d'identifiants

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 7.1 | Groupe Administrateurs local de WS01 contenant `GG_Helpdesk` | La cause du pivot |
| ☐ 7.2 | *(texte)* `psexec.py` ou `wmiexec.py` sur WS01 → `whoami` = `nt authority\system` | Exécution de code obtenue |
| ☐ 7.3 ★★ | *(texte)* `secretsdump.py`, section **LSA Secrets** : le mot de passe **en clair** de `c.bernard` | **La démonstration la plus parlante du rapport** |
| ☐ 7.4 | Propriétés de la tâche `PFA-Maintenance-Nocturne` : exécutée sous `PFA\c.bernard` | La cause de 7.3 |
| ☐ 7.5 | Pivot de WS01 vers WS02 | Le mouvement latéral est effectif |
| ☐ 7.6 | *(texte)* `secretsdump -just-dc-user i.lemaire` → mention `CLEARTEXT` | Le chiffrement réversible |

La paire 7.3 + 7.4 est ton meilleur argument : le mot de passe de `c.bernard` fait 25 caractères et résiste à tout cassage. Il tombe quand même, parce qu'il est **entreposé** sur un poste. C'est la leçon que le jury retiendra.

### Chapitre 8 — Durcissement

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 8.1 | `Get-ADServiceAccount` : le gMSA créé | Correction du Kerberoasting |
| ☐ 8.2 | Éditeur d'attributs : `msDS-SupportedEncryptionTypes` passé à AES | RC4 éliminé |
| ☐ 8.3 | `dsa.msc` : case de pré-authentification **décochée** | Correction de l'AS-REP |
| ☐ 8.4 ★ | ACL de `GG_Helpdesk` **nettoyée** — même vue que 6.1 | La chaîne est rompue à la racine |
| ☐ 8.5 | GPMC : la GPO corrigée, WDigest supprimé | Correction du dump en clair |
| ☐ 8.6 | SYSVOL : `Groups.xml` supprimé | Correction du cpassword |
| ☐ 8.7 | Groupe `Protected Users` peuplé | Défense en profondeur |

### Chapitre 9 — Comparaison avant / après

C'est le chapitre qui répond à la problématique. Il ne contient **que des paires**, cadrées à l'identique.

| # | Paire | Avant | Après |
|---|---|---|---|
| ☐ 9.1 ★★ | BloodHound *Shortest paths to Domain Admins* | la chaîne complète | **aucun résultat** |
| ☐ 9.2 ★ | hashcat sur les comptes à SPN | 3 cassés sur 4 | 0 cassé |
| ☐ 9.3 | `GetNPUsers.py` | hashs obtenus | `doesn't have UF_DONT_REQUIRE_PREAUTH set` (libellé réécrit par Impacket ; le code `KDC_ERR_PREAUTH_REQUIRED` n'apparaît pas dans la sortie) |
| ☐ 9.4 | `nxc -M gpp_password` | mot de passe déchiffré | rien à lire |
| ☐ 9.5 ★ | `secretsdump` des secrets LSA | mot de passe DA en clair | plus de compte privilégié stocké |

**Cadre les deux captures d'une paire exactement pareil** : même fenêtre, même taille, même zone. Une paire mal cadrée se compare mal et perd sa force démonstrative.

### Chapitre 10 — Détectabilité (bonus qui distingue)

Le sujet demande d'évaluer l'efficacité des corrections. Montrer que les attaques **laissent des traces** ajoute une dimension défensive que peu de groupes traitent.

| # | Capture | Ce qu'elle prouve |
|---|---|---|
| ☐ 10.1 | Observateur d'événements : rafale d'**ID 4769** pendant le Kerberoasting | L'attaque est détectable |
| ☐ 10.2 | **ID 4768** avec type de chiffrement RC4 (0x17) | Signal d'alerte exploitable |
| ☐ 10.3 ★ | **ID 4662** pendant le DCSync | La détection de référence du DCSync |
| ☐ 10.4 | **ID 4625** en rafale pendant le password spraying | Détection du spraying |
| ☐ 10.5 | **ID 4728 / 4732** : ajout au groupe pendant l'abus d'ACL | Traçabilité de l'élévation |

---

## 5. Rédiger les légendes

Une légende dit ce que la figure **prouve**, pas ce qu'elle montre.

> ✗ *Figure 12 — Sortie de hashcat.*
>
> ✓ *Figure 12 — Trois des quatre comptes de service sont cassés en 4 min 12 s avec `rockyou.txt` et la règle `best64`. `svc_share`, doté d'un mot de passe aléatoire de 32 caractères, résiste : le SPN n'est pas la vulnérabilité, la faiblesse du mot de passe l'est.*

En LaTeX, la convention à tenir pour tout le rapport :

```latex
\begin{figure}[htbp]
  \centering
  \includegraphics[width=0.9\textwidth]{evidence/03-bloodhound/01-shortest-path-da.png}
  \caption[Chemin d'attaque vers Domain Admins]{%
    BloodHound reconstitue un chemin de quatre sauts depuis \texttt{l.fontaine},
    compte d'alternant sans privilège, jusqu'aux droits de réplication du
    domaine. Chaque arête correspond à une délégation légitime prise isolément.}
  \label{fig:bloodhound-chemin}
\end{figure}
```

L'argument optionnel de `\caption` alimente la liste des figures : garde-le court. **Toute figure doit être appelée dans le texte** par son `\ref{}` — une figure jamais citée est une figure que le correcteur considérera comme du remplissage.

---

## 6. Ce qu'il ne faut pas capturer

- **Le bureau Windows avec ta session personnelle**, tes onglets de navigateur, tes notifications. Recadre, ou utilise une session propre.
- **Tes identifiants AWS**, l'ID de ton compte, tes clés d'accès. L'ID de compte apparaît en haut à droite de la console EC2 : masque-le sur la capture 1.1.
- **Ton adresse IP publique** dans les sorties `terraform output` ou les règles de security group.
- **Des sorties de 200 lignes.** Tronque à ce qui démontre, et indique la troncature par `[...]`.

Les mots de passe et hashs du domaine `pfa.local` n'ont pas besoin d'être masqués : le domaine est fictif, isolé, et détruit après la soutenance. Précise-le une fois en introduction du chapitre de preuves — ça évite au correcteur de se demander si tu as diffusé de vrais secrets.

---

## 7. Récapitulatif minimal

Si le temps manque, ces **neuf** captures portent à elles seules la démonstration :

1. `dsa.msc` — l'arborescence des OU *(l'environnement est réaliste)*
2. BloodHound — le chemin vers Domain Admins *(le problème)*
3. `dsa.msc` — le SPN et RC4 sur `svc_sql` *(la cause)*
4. hashcat — 3 cassés sur 4 *(l'exploitation)*
5. hashcat — `svc_share` résiste *(la nuance)*
6. `secretsdump` — le hash de `krbtgt` *(la compromission)*
7. `secretsdump` — le mot de passe en clair de la Domain Admin *(la leçon)*
8. BloodHound après durcissement — aucun chemin *(la correction)*
9. Observateur d'événements — ID 4662 *(la détection)*
