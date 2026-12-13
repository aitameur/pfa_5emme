Sujet 2 : Advanced Active Directory Penetration Testing — Attaques et 
élévation de privilèges dans un domaine Windows
Problématique
Active Directory constitue un composant central de l'infrastructure informatique des entreprises. Les 
mauvaises configurations des permissions, des comptes de service et des mécanismes 
d'authentification peuvent permettre des compromissions importantes.
Comment identifier et exploiter les faiblesses de configuration d'un environnement Active 
Directory afin d'évaluer les risques d'élévation de privilèges et de compromission du domaine ?
Objectifs
• Déployer un environnement Active Directory réaliste.
• Identifier les services et mécanismes d'authentification du domaine.
• Énumérer les utilisateurs, groupes, permissions et relations de confiance.
• Analyser les faiblesses de configuration Kerberos.
• Identifier les chemins d'élévation de privilèges.
• Simuler des attaques Active Directory dans un laboratoire contrôlé.
• Proposer des corrections et évaluer leur efficacité.
Méthodologie
• Déploiement de Windows Server avec AD DS, DNS et plusieurs postes Windows.
• Création de comptes, groupes, GPO et comptes de service avec des erreurs de configuration 
intentionnelles.
• Reconnaissance et énumération avec Nmap, ldapsearch et NetExec.
• Cartographie des relations et des permissions avec BloodHound.
• Réalisation de tests contrôlés portant sur Kerberoasting, AS-REP Roasting et les ACL mal 
configurées.
• Analyse des possibilités de Privilege Escalation et de Lateral Movement.
• Identification des chemins d'attaque menant à des privilèges élevés.
• Correction des configurations vulnérables et comparaison avant/après.
Mots-clés
Active Directory, Kerberos, BloodHound, LDAP, Privilege Escalation, Windows Pentesting, Lateral 
Movement.
Livrables :
1. Rapport écrit en LaTeX (PDF).
2. Documentation technique (architecture, captures d'écran, traces et preuves des tests).
3. Code source, scripts et configurations nécessaires à la reproduction du laboratoire.
4. Présentation PowerPoint ou équivalent.
5. Démonstration en vidéo de 2 minutes.
Groupe : Maximum 3 personnes.