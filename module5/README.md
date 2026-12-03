# Module 5 — Réponse à incident & investigations

## 🎯 Objectif
Passer de la **détection** (modules 2 à 4) à la **réponse** : formaliser une procédure de traitement des incidents, puis la mettre en pratique sur deux incidents réels du SIEM MediSoft, de la qualification jusqu'au dossier d'incident documenté.

## 📄 Livrable 1 — Playbook de réponse à incident
Procédure opérationnelle réutilisable (`playbook_reponse_incident.md`), basée sur le cycle **SANS Incident Response** (6 phases) et aligné **NIST SP 800-61** : rôles & responsabilités, grille de sévérité, les 6 phases adaptées à MediSoft + Elastic, actions de confinement par type d'attaque, modèles de Case et de rapport.

## 🔎 Livrable 2 — Deux investigations complètes
Chaque investigation suit le playbook : **Identification → reconstruction (Timeline) → dossier (Case) → preuves**, le tout dans Elastic Security avec le compte analyste à moindre privilège (`analyste.n1`).

### Investigation 1 — Brute-force réussi (INV-001)
| Élément | Valeur |
|---|---|
| Alerte | MS-DET-007 (règle de corrélation EQL) |
| Technique | TA0006 Credential Access → **T1110 Brute Force** |
| Cible | Compte `jdupont` sur `DC-MEDISOFT-01` (contrôleur de domaine) |
| Source | `185.23.44.101` — machine `KALI` (poste non MediSoft) |
| Sévérité | Haute → surclassée Critique |

**Analyse :** reconstruction dans une Timeline d'une rafale d'échecs d'authentification (EventID 4625) **espacés de quelques millisecondes** — preuve d'un outil automatisé — immédiatement suivie d'une connexion réussie (EventID 4624). Le nom de machine `KALI` et la cadence machine confirment une attaque, pas un oubli de mot de passe.

### Investigation 2 — Suppression des shadow copies (INV-002)
| Élément | Valeur |
|---|---|
| Alerte | MS-DET-006 |
| Technique | TA0040 Impact → **T1490 Inhibit System Recovery** |
| Commande | `vssadmin.exe delete shadows /all /quiet` |
| Processus parent | `cmd.exe` (≠ sauvegarde légitime `wbengine.exe`) |
| Compte / Hôte | `Administrator` sur `DC-MEDISOFT-01` |
| Sévérité | **Critique** (signal de pré-ransomware) |

**Analyse :** l'enjeu méthodologique était d'**isoler l'aiguille dans la botte de foin**. Une recherche large (`process.name : vssadmin.exe`) remontait **67 événements**, en grande majorité des sauvegardes légitimes. Par filtrages successifs — ajout du parent `cmd.exe` (67 → 10), puis de l'action `delete` (10 → **3**) — on isole les 3 vraies suppressions malveillantes. La suppression silencieuse de **toutes** les sauvegardes est une technique caractéristique d'un ransomware avant chiffrement.

### 🔗 Corrélation entre les deux incidents
Les deux incidents visent le **même contrôleur de domaine `DC-MEDISOFT-01`**. Hypothèse d'enchaînement d'attaque :
**intrusion par brute-force (jdupont) → obtention de privilèges `Administrator` → destruction des sauvegardes (pré-ransomware)**.
Savoir relier des alertes isolées en un scénario d'attaque est au cœur du métier d'analyste.

## 🧰 Méthode & outils
- **Qualification** d'alerte (vrai/faux positif), lecture des champs ECS et MITRE ATT&CK.
- **Elastic Timelines** pour la reconstruction chronologique et le filtrage itératif.
- **Elastic Cases** pour le dossier d'incident : description structurée, alerte et timeline rattachées, sévérité, tags.
- Rappel du **tuning (module 4)** : le processus parent (`cmd.exe` vs `wbengine.exe`) comme discriminateur entre action malveillante et activité légitime.

## 🗂️ Captures
| Fichier | Contenu |
|---|---|
| `captures/inv1_timeline_bruteforce.png` | Timeline : rafale d'échecs → connexion réussie (jdupont) |
| `captures/inv1_case.png` | Dossier d'incident brute-force (alerte + timeline) |
| `captures/inv2_timeline_shadow.png` | Timeline : suppressions de shadow copies isolées |
| `captures/inv2_case.png` | Dossier d'incident shadow copies (Critique) |

## 🧠 Compétences démontrées
- Application d'un **processus de réponse à incident** normé (SANS / NIST)
- **Investigation** : qualification, reconstruction de timeline, filtrage itératif pour isoler le malveillant
- **Documentation** d'incident (Cases) : traçabilité, preuves, sévérité, IoC
- **Corrélation** d'alertes en un scénario d'attaque cohérent
- Cartographie **MITRE ATT&CK** (T1110, T1490)

## 🛠️ Stack
Elastic Security 8.19 · Timelines · Cases · MITRE ATT&CK · SANS IR · NIST SP 800-61
