# Séquence chronologique des captures — phase de déploiement

Ce document complète [02-plan-captures.md](02-plan-captures.md), qui classe les captures **par chapitre du rapport**. Ici elles sont classées **par ordre d'exécution** : c'est la liste à cocher pendant que tu construis le lab.

La distinction compte, parce qu'une bonne partie de ces captures sont **périssables**. Après un `terraform destroy`, ou après la fin d'une session AWS Academy, tu ne peux plus les refaire à l'identique : les identifiants d'instance changent, l'IP publique change, et l'état « déploiement en cours » n'existe plus.

> **Convention rappelée.** Interface graphique → **PNG**. Sortie de terminal → **bloc de texte verbatim**, jamais une image. Une capture d'un terminal de 200 lignes est illisible en PDF A4 et le correcteur ne peut rien vérifier.

---

## Avant toute chose : trois réflexes

| Réflexe | Pourquoi |
|---|---|
| **Masquer l'ID de compte AWS** (en haut à droite de la console, et colonne *Owner* des tableaux) | Donnée sensible. Astuce : plutôt que de flouter, clique sur l'**engrenage** du tableau et décoche la colonne *Owner* |
| **Masquer ton IP publique** (règles de security group, `terraform output`) | Donnée personnelle |
| **Filtrer sur ton VPC** avant toute capture dans la console VPC | Sinon le VPC par défaut d'AWS pollue la vue et brouille la démonstration |

### Et surtout : ce qui doit rester **lisible**

Masquer par réflexe est une erreur aussi grave que ne rien masquer. Un rapport crибlé de rectangles noirs ne prouve plus rien.

| Élément | Reste visible, parce que… |
|---|---|
| **Les adresses IP privées** `10.10.10.0/24` | C'est l'objet même des figures : elles prouvent que le déploiement correspond au schéma |
| **Ton nom et ton identifiant AWS Academy** | Le rapport porte ton nom en couverture |
| **Les identifiants de ressources** (`vpc-`, `sg-`, `i-`, `dopt-`…) | Inexploitables hors du compte, et ils permettent au correcteur de recouper les figures |
| **L'IP publique de la machine attaquante** | Éphémère : elle change à chaque redémarrage et disparaît au `terraform destroy` |
| **Les mots de passe et condensats de `pfa.local`** | Domaine fictif, isolé, détruit après la soutenance. Précise-le une fois en introduction du chapitre de preuves |

Les deux seuls éléments qui justifient vraiment un caviardage sont **ton adresse IP publique personnelle** (elle désigne ta connexion Internet, pas le lab) et **l'identifiant de compte AWS** (réflexe professionnel ; risque faible sur un compte Learner Lab jetable).

---

## Étape A — L'infrastructure AWS existe

*À faire pendant que les instances tournent. Périssable.*

### A1 — Console EC2, les 4 instances ☐

**Où** : EC2 → Instances
**Avant de capturer** : clique sur **Clear filters**. Le filtre `Instance state = running` donnerait l'impression d'un tri arrangé.
**Doit montrer** : les 4 noms (DC01, WS01, WS02, KALI01), l'état *Running*, le type d'instance, et surtout **les IP privées** `10.10.10.10 / .20 / .21 / .100`.
**À masquer** : ID de compte.

> *Figure — Les quatre instances du laboratoire, avec les adresses privées fixes définies dans le code Terraform. Seule KALI01 dispose d'une adresse publique : elle est l'unique point d'entrée du laboratoire.*

### A2 — Jeu d'options DHCP ☐ ★

**Où** : VPC → *Virtual private cloud* → **DHCP option sets** → clique sur `pfa-lab-dhcp` pour ouvrir le **panneau de détail**.
**Attention** : dans la vue liste, la valeur est tronquée en `10.10...` — ça ne prouve rien. Il faut le détail.
**Doit montrer** :

```
domain-name          pfa.local
domain-name-servers  10.10.10.10
```

**Prends aussi la vue liste**, qui affiche ton jeu d'options **à côté de celui par défaut d'AWS** (`ec2.internal`, AmazonProvidedDNS). Le contraste montre que tu as délibérément remplacé le comportement par défaut.

C'est la capture la plus importante de l'étape A. Un seul serveur DNS, celui du contrôleur de domaine, sans résolveur public en secondaire. Si tu avais ajouté `8.8.8.8`, Windows basculerait dessus à la moindre lenteur du DC, la requête `_ldap._tcp.dc._msdcs.pfa.local` échouerait, et la jonction au domaine mourrait sur un message d'erreur qui ne parle jamais de DNS.

> *Figure — Le jeu d'options DHCP du VPC n'annonce qu'un seul serveur DNS : le contrôleur de domaine lui-même. Cette contrainte est indispensable à la résolution des enregistrements SRV Kerberos. Elle impose en contrepartie une configuration DNS scindée sur la machine attaquante, qui doit joindre Internet sans passer par le domaine.*

### A3 — Carte des ressources du VPC ☐

**Où** : VPC → **Your VPCs** → clique sur ton VPC → onglet **Resource map**.
**Attention** : *Resource map* n'est pas un service, la recherche globale ne le trouvera pas. C'est un onglet.
**Doit montrer** : le VPC `10.10.10.0/24`, le sous-réseau `us-east-1a`, la table de routage, la passerelle Internet, les 4 instances.

À mettre **en regard de ton propre schéma d'architecture** dans le rapport : ça prouve que le déploiement réel correspond à ce que tu as décrit.

### A4 — Groupes de sécurité ☐

**Où** : VPC → **Security groups**. Filtre d'abord sur ton VPC.
**Deux captures** :

1. La liste : `pfa-lab-internal` et `pfa-lab-kali-admin`.
2. Clique sur `pfa-lab-kali-admin` → onglet **Inbound rules** : une règle unique, SSH/22 depuis un `/32`.

**À masquer** : le CIDR source (ton IP), la colonne *Owner*.

> *Figure — Le laboratoire est cloisonné : le groupe interne autorise tout protocole entre ses membres, et une seule règle entrante expose SSH vers la machine attaquante, depuis une seule adresse. Les machines Windows n'ont aucune adresse publique et ne sont joignables que par tunnel.*

### A5 — La sortie de Terraform ☐ (texte, pas image)

**Format** : bloc verbatim, pas une capture.
**Ce qu'il faut garder** :

```
Plan: 17 to add, 0 to change, 0 to destroy.
...
Apply complete! Resources: 7 added, 0 changed, 1 destroyed.
```

Et la sortie de `terraform output`, **avec l'IP publique masquée**.

C'est la preuve du **livrable 3** : l'infrastructure est reproductible par code, pas cliquée à la main.

---

## Étape B — Le contrôleur de domaine est un vrai DC

*Depuis une session RDP sur DC01, via tunnel SSH.*

### B1 — Gestionnaire de serveur ☐

**Où** : Server Manager, page d'accueil.
**Doit montrer** : les rôles **AD DS** et **DNS** présents dans le volet de gauche, et le nom de machine `DC01`.

### B2 — Gestionnaire DNS, les enregistrements SRV ☐

**Où** : `dnsmgmt.msc` → DC01 → Zones de recherche directe → `pfa.local` → `_msdcs` → `dc` → `_tcp`
**Doit montrer** : les enregistrements `_ldap` et `_kerberos` pointant sur `dc01.pfa.local`.

C'est le mécanisme que tout le reste utilise : sans ces enregistrements, aucun client ne trouve de contrôleur de domaine.

### B3 — Vérification depuis Kali ☐ (texte)

```bash
dig +short SRV _ldap._tcp.dc._msdcs.pfa.local
dig +short SRV _kerberos._tcp.pfa.local
nmap -sV -p 53,88,135,139,389,445,464,636,3268 10.10.10.10
```

Garde la sortie brute. Elle montre la surface d'attaque réelle d'un contrôleur de domaine.

---

## Étape C — Les postes sont membres du domaine

### C1 — Vu du poste ☐

**Où** : sur WS01, `sysdm.cpl` → onglet **Nom de l'ordinateur**
**Doit montrer** : `Nom complet de l'ordinateur : WS01.pfa.local` et `Domaine : pfa.local`

### C2 — Vu du domaine ☐

**Où** : sur DC01, `dsa.msc` → conteneur **Computers**
**Doit montrer** : les comptes machine `WS01` et `WS02`.

Les deux captures ensemble prouvent la jonction des deux côtés : le poste se croit membre, **et** l'annuaire le confirme.

### C3 — Ouverture des flux d'administration ☐

Après `Set-MemberFirewall.ps1`, capture la **GPO** dans la console GPMC (`gpmc.msc`) : *PFA — Administration des postes*, onglet **Paramètres**.

Précise dans la légende que **ce n'est pas une vulnérabilité volontaire** : c'est la configuration d'un parc administré normal. Sans elle, SMB est fermé sur les postes membres et aucun mouvement latéral n'est possible — ce qui ne reflète pas la réalité d'une entreprise.

---

## Étape D — L'annuaire est réaliste

*Après `01-build-ad.ps1`. C'est l'état `10-lab-sain`.*

### D1 — L'arborescence des OU ☐ ★

**Où** : `dsa.msc`, **toutes les OU dépliées**
C'est la capture qui, en une image, montre que tu n'as pas fait un lab à trois comptes. Elle ouvre le chapitre.

### D2 — La liste des utilisateurs ☐

**Où** : `dsa.msc`, une OU métier ouverte, colonnes **Fonction** et **Service** visibles
**Doit montrer** : des utilisateurs avec des intitulés de poste cohérents.

Pour afficher ces colonnes : *Affichage → Ajouter/Supprimer des colonnes*.

### D3 — Les groupes et leur imbrication ☐

**Où** : `dsa.msc` → un groupe → onglet **Membres**
**Doit montrer** : qu'un groupe contient un autre groupe. L'imbrication est ce qui rend les chemins d'attaque non évidents.

---

## Étape E — Les vulnérabilités sont en place

*Après `Invoke-MakeVulnerable.ps1`. C'est l'état `20-vulnerable`, le point de départ de chaque série de tests.*

### E1 — Un SPN sur un compte utilisateur ☐ ★

**Où** : `dsa.msc` → `svc_sql` → onglet **Éditeur d'attributs** → `servicePrincipalName`
**Doit montrer** : la valeur du SPN, et si possible `msDS-SupportedEncryptionTypes = 4` (RC4).

> *Figure — Le compte de service `svc_sql` porte un SPN, ce qui le rend « kerberoastable » par tout utilisateur authentifié du domaine. Le SPN n'est pas la vulnérabilité : c'est le fonctionnement normal de Kerberos. La vulnérabilité est la faiblesse du mot de passe qui protège la clé de chiffrement du ticket.*

### E2 — Un compte sans pré-authentification ☐

**Où** : `dsa.msc` → `l.fontaine` → onglet **Compte** → case **La pré-authentification Kerberos n'est pas nécessaire** cochée.

### E3 — Une ACL dangereuse ☐ ★

**Où** : `dsa.msc` → *Affichage → Fonctionnalités avancées* (sinon l'onglet est caché) → un objet → onglet **Sécurité** → **Avancé**
**Doit montrer** : `l.fontaine` avec **Contrôle total** sur `GG_Helpdesk`.

C'est la capture la plus parlante du rapport : elle montre une délégation qui, prise isolément, paraît anodine.

### E4 — La politique de mot de passe affaiblie ☐

**Où** : `gpmc.msc` → *Default Domain Policy* → **Paramètres**
**Doit montrer** : longueur minimale 7, **seuil de verrouillage 0**, pas d'expiration.

Le seuil de verrouillage à 0 est ce qui rend le password spraying possible sans bloquer les comptes. À commenter explicitement.

---

## Étape F et au-delà — les attaques

À partir d'ici, reprends [02-plan-captures.md](02-plan-captures.md), chapitres 2 à 10. La règle change de nature : **la plupart des preuves d'attaque sont du texte**, pas des images.

Les seules captures PNG qui comptent vraiment dans la phase offensive :

| Capture | Pourquoi une image |
|---|---|
| Le graphe BloodHound du chemin vers Domain Admins | Irremplaçable : c'est un graphe |
| Le tableau de bord hashcat en cours | La mise en page porte l'information (vitesse, progression, récupérés) |
| L'Observateur d'événements, ID 4662 pendant le DCSync | C'est une interface |
| BloodHound après durcissement, aucun chemin | Le pendant visuel de la première |

Tout le reste — `nxc`, `GetUserSPNs.py`, `GetNPUsers.py`, `secretsdump.py`, `ldapsearch` — se capture en texte :

```bash
mkdir -p ~/evidence/04-kerberoasting
script -q -c "GetUserSPNs.py pfa.local/l.fontaine:Football1 -dc-ip 10.10.10.10 -request" \
       ~/evidence/04-kerberoasting/$(date +%Y%m%d-%H%M%S)-getuserspns.txt
```

Chaque preuve enregistrée porte : **la commande exacte, la sortie brute non éditée, l'horodatage, et le snapshot depuis lequel elle a été produite**.

---

## Récapitulatif — ce qui est périssable

Prends-les **pendant que l'infrastructure tourne**. Elles ne se refont pas.

- ☐ A1 — les 4 instances en *running*
- ☐ A2 — le jeu d'options DHCP, vue détail **et** vue liste
- ☐ A3 — la carte des ressources du VPC
- ☐ A4 — les règles entrantes du security group
- ☐ A5 — la sortie de `terraform apply` et de `terraform output`
