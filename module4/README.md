# Module 4 — Tuning & gestion des faux positifs

## 🎯 Objectif
Réduire le bruit (*alert fatigue*) en éliminant les faux positifs récurrents, **sans dégrader** la capacité de détection des vraies attaques. Une file d'alertes propre permet à l'analyste N1 de se concentrer sur les vraies menaces.

## 🧩 Contexte
Après le déploiement des règles (modules 2 & 3), deux actions **légitimes et récurrentes** de l'environnement MediSoft déclenchaient des alertes à tort :

| Règle | Action légitime | Pourquoi ça alertait |
|---|---|---|
| **MS-DET-004** (tâche planifiée) | Tâche de maintenance `MediSoft-Maintenance` (script `maintenance.ps1`, lancée par `MediSoftSetup.exe`) | La règle détecte toute création de tâche planifiée via `schtasks` |
| **MS-DET-005** (préparation vol de données) | Sauvegarde Windows créant un cliché via `vssadmin` (parent `wbengine.exe`, compte `SYSTEM`) | La règle détecte l'usage de `vssadmin` sur les shadow copies |

## 🔧 Approche : l'exception plutôt que la modification de règle
Plutôt que désactiver ou réécrire la logique des règles (ce qui créerait des angles morts), j'ai utilisé les **exceptions Elastic Security**. Avantages :
- la règle reste **active** et détecte toujours les vraies attaques ;
- on ne retire que le cas légitime précis, identifié par un champ stable ;
- l'exception est traçable (date, auteur, condition).

### Exceptions créées
- **MS-DET-004** → `process.command_line MATCHES *MediSoft-Maintenance*.ps1*`
- **MS-DET-005** → `process.parent.name IS wbengine.exe`

## ⚠️ Piège rencontré (et corrigé)
Ma **première** exception sur MS-DET-004 utilisait `*MediSoft\maintenance.ps1*`. Elle ne filtrait rien : les alertes continuaient (cf. captures 02 et 03).
**Cause racine :** dans les wildcards Elastic, le backslash `\` est un **caractère d'échappement** — il « consomme » le caractère suivant, donc le motif ne correspondait jamais au chemin réel.
**Correction :** suppression du backslash, en s'appuyant sur le **nom de la tâche** (`MediSoft-Maintenance`), valeur stable et sans caractère spécial → `*MediSoft-Maintenance*.ps1*`.
**Leçon :** toujours **re-tester** une exception après création, et éviter les backslashes dans les wildcards.

## ✅ Validation (avant / après)
- **Avant :** MS-DET-004 et MS-DET-005 remontaient les actions légitimes → faux positifs récurrents (capture 01).
- **Après :** les règles s'exécutent (`Last response: succeeded`, capture 06), voient les événements légitimes, mais **ne génèrent plus aucune alerte** (capture 05).
- **Non-régression :** les vraies attaques (tâche planifiée malveillante, suppression de shadow copies hors sauvegarde) **restent détectées** — l'exception ne cible que le cas légitime précis.

> Astuce de test : les règles ne regardent en arrière que `interval + additional look-back`. En phase de test, élargir le look-back (ex. 1 h) évite de « rater » les événements à cause du temps qui passe.

## 📊 Impact
Suppression de **2 sources de faux positifs récurrents** → moins de bruit dans la file N1, moins de fatigue d'alerte, meilleure concentration sur les vraies menaces.

## 🗂️ Captures
| Fichier | Contenu |
|---|---|
| `captures/01_faux_positifs.png` | Les 2 faux positifs avant tuning |
| `captures/02_exception_backslash_ko.png` | 1re exception (backslash) qui échoue |
| `captures/03_fp_persistants.png` | Preuve que l'exception ne filtrait pas |
| `captures/04_exception_corrigee.png` | Exception corrigée (`*MediSoft-Maintenance*.ps1*`) |
| `captures/05_tuning_valide.png` | File d'alertes vide = faux positifs éliminés |
| `captures/06_rules_succeeded.png` | Règles exécutées (succeeded) sans alerte → exceptions actives |

## 🧠 Compétences démontrées
- Gestion du cycle de vie des détections : **tuning** et réduction des faux positifs
- Maîtrise des **exceptions** Elastic Security (opérateurs `MATCHES`, `IS`, wildcards)
- Diagnostic d'un problème d'échappement de caractères dans les wildcards
- Séparation des rôles **moindre privilège** (`elastic` crée/modifie, `analyste.n1` consulte)
- Démarche d'analyste : documenter l'avant/après et prouver la non-régression

## 🛠️ Stack
Elastic Security 8.19 · Detection Engine · Exceptions · ECS
