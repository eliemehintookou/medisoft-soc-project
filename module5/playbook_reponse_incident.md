# Playbook de réponse à incident — MediSoft SOC

> Procédure opérationnelle de traitement des incidents de sécurité pour le SOC MediSoft.
> Basé sur le cycle **SANS Incident Response** (6 étapes) et aligné sur le **NIST SP 800-61**.

---

## 1. Objet & périmètre
Ce playbook décrit, étape par étape, comment un analyste du SOC MediSoft traite une alerte de sécurité remontée par le SIEM (Elastic Security), depuis sa qualification jusqu'au retour d'expérience. Il vise à garantir une réponse **rapide, reproductible et traçable**, indépendamment de l'analyste de permanence.

Périmètre : alertes générées par les règles de détection MediSoft (MS-DET-001 à MS-DET-007) sur le périmètre Windows (contrôleur de domaine `DC-MEDISOFT-01` et serveurs applicatifs).

---

## 2. Rôles & responsabilités

| Rôle | Responsabilités |
|---|---|
| **Analyste N1** | Surveillance de la file d'alertes, triage initial, qualification (vrai/faux positif), ouverture du Case, escalade si besoin |
| **Analyste N2** | Investigation approfondie, reconstruction de la timeline, décision de confinement, coordination de l'éradication |
| **RSSI / Responsable SOC** | Validation des actions impactantes (isolement, coupure de compte métier), communication, arbitrage |
| **Équipe IT / Sysadmin** | Exécution des actions techniques sur les systèmes (isolement réseau, réinitialisation de comptes, restauration) |

---

## 3. Classification de la sévérité

La sévérité oriente le délai de prise en charge (SLA) et le niveau d'escalade.

| Sévérité | Critères | SLA de prise en charge | Escalade |
|---|---|---|---|
| **Critique** | Compromission confirmée, données de santé menacées, ransomware, accès admin illégitime | Immédiat | N2 + RSSI sans délai |
| **Haute** | Attaque probable en cours (brute-force réussi, exécution suspecte), impact limité | < 30 min | N2 |
| **Moyenne** | Activité suspecte isolée, pas de preuve d'impact | < 4 h | N1, escalade si confirmation |
| **Basse** | Comportement anormal mineur, forte probabilité de faux positif | < 24 h | N1 |

> Règle d'or : en cas de doute, on **surclasse** plutôt que de sous-estimer.

---

## 4. Le cycle de réponse en 6 phases (SANS)

### Phase 1 — Préparation
*Objectif : être prêt avant l'incident.*
- SIEM opérationnel (Elastic Security), règles de détection actives et tunées.
- Comptes à moindre privilège en place (`elastic`, `svc_ingest`, `analyste.n1`).
- Playbooks et modèles de rapport disponibles.
- Contacts d'escalade à jour (N2, RSSI, IT).

☑️ *Livrable des modules 1 à 4 du projet.*

### Phase 2 — Identification (détection & analyse)
*Objectif : confirmer qu'il s'agit d'un vrai incident et le qualifier.*
1. Ouvrir la page **Alerts** dans Elastic Security (`analyste.n1`).
2. Sélectionner l'alerte et lire le champ **Reason** + les détails (host, user, process, MITRE ATT&CK).
3. Vérifier le contexte : action légitime connue ? (consulter les exceptions / le playbook de tuning du module 4).
4. **Qualifier** : vrai positif / faux positif.
5. Si vrai positif → **ouvrir un Case** dans Elastic (Security → Cases → *Create case*), y attacher l'alerte, définir la sévérité.
6. Noter l'heure de détection (pour le calcul du **MTTD**).

☑️ *À documenter : qui, quoi, quand, où, quelle règle, quel score de risque.*

### Phase 3 — Confinement (containment)
*Objectif : empêcher l'attaque de s'étendre, préserver les preuves.*
- **Containment court terme** (immédiat) : isoler la machine du réseau, désactiver le compte compromis, bloquer l'IP source.
- **Containment long terme** : appliquer un correctif temporaire pour maintenir le service pendant l'éradication.
- ⚠️ Toute action impactant la production (couper un compte métier, isoler un serveur applicatif) est **validée par le RSSI**.
- Préserver les preuves **avant** d'agir (exporter les événements, noter les artefacts).

➡️ Voir le tableau des actions de confinement en section 5.

### Phase 4 — Éradication
*Objectif : supprimer la cause racine.*
- Supprimer les comptes/sessions illégitimes, les mécanismes de persistance (tâches planifiées, services, clés de registre).
- Supprimer les binaires malveillants.
- Corriger la vulnérabilité exploitée (mot de passe faible, service exposé, correctif manquant).
- Vérifier qu'aucun autre hôte n'est touché (recherche de l'IoC dans le SIEM).

### Phase 5 — Rétablissement (recovery)
*Objectif : revenir en production proprement.*
- Restaurer les systèmes/comptes depuis une source saine.
- Réinitialiser les identifiants concernés.
- **Surveillance renforcée** de l'hôte/compte pendant une période définie (guetter la rechute).
- Confirmer le retour à la normale avec l'équipe IT / métier.

### Phase 6 — Leçons apprises (lessons learned)
*Objectif : améliorer le dispositif.*
- Réunion post-incident sous 5 jours ouvrés.
- Chronologie complète de l'incident et de la réponse.
- Ce qui a bien/mal fonctionné (détection, délais, communication).
- **Actions d'amélioration** : nouvelle règle de détection, durcissement, mise à jour du playbook.
- Calcul des métriques **MTTD / MTTR**.

---

## 5. Actions de confinement par type d'attaque

| Type d'attaque (règle) | Confinement court terme | Éradication |
|---|---|---|
| **Brute-force réussi** (MS-DET-007) | Désactiver le compte visé, bloquer l'IP source | Réinitialiser le mot de passe, imposer MFA, vérifier les actions post-connexion |
| **Suppression de shadow copies** (MS-DET-006) | Isoler l'hôte (signe fort de pré-ransomware) | Identifier le processus parent, supprimer la persistance, restaurer depuis sauvegarde saine |
| **Accès mémoire LSASS** (MS-DET-001) | Isoler l'hôte, invalider les sessions | Réinitialiser les identifiants potentiellement volés, rechercher le mouvement latéral |
| **PowerShell suspect / script** (MS-DET-002/003) | Tuer le processus, isoler si confirmé | Analyser le script, supprimer la source, durcir la politique d'exécution |
| **Tâche planifiée illégitime** (MS-DET-004) | Désactiver la tâche | Supprimer la tâche, identifier le créateur, vérifier la persistance |

---

## 6. Modèles

### 6.1 Modèle de Case (Elastic Security)
```
Titre : [SÉVÉRITÉ] <type d'attaque> sur <host> — <date>
Alerte(s) liée(s) : MS-DET-xxx
Hôte : DC-MEDISOFT-01
Compte concerné : <user>
Technique MITRE : Txxxx
Analyste : <nom>
Statut : Open / In progress / Closed
```

### 6.2 Modèle de rapport d'incident
```
1. Résumé exécutif (2-3 lignes, compréhensible par un non-technique)
2. Chronologie des faits (horodatée)
3. Analyse technique (preuves : logs, process, IP, comptes)
4. Impact (systèmes/données touchés)
5. Actions de réponse (confinement, éradication, rétablissement)
6. Recommandations (amélioration de la détection et du durcissement)
7. Métriques (MTTD, MTTR)
```

---

## 7. Métriques clés du SOC

| Métrique | Définition |
|---|---|
| **MTTD** (Mean Time To Detect) | Temps écoulé entre le début de l'attaque et sa détection |
| **MTTR** (Mean Time To Respond) | Temps écoulé entre la détection et la résolution |

Ces métriques sont suivies au module 7 (amélioration continue du service).

---

## 8. Stack & références
Elastic Security 8.19 · Cases · Timelines · MITRE ATT&CK
Référentiels : SANS Incident Handler's Handbook · NIST SP 800-61r2
