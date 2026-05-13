# Archi-Analyzer — v2 (langage ADL)

Outil **offline** d'analyse d'architectures conformes à
**ArchitectureDescriptionLanguage v1** (ADL).

## Modes d'entrée

L'application accepte **quatre sources** pour construire un modèle ADL :

1. **📋 YAML existant** — chargement direct d'un fichier conforme au langage ADL
2. **📐 Schéma draw.io** — parser XML qui reconstruit la hiérarchie de containment depuis les `parent` mxCell
3. **🧠 Image (vision)** — extracteur en 3 passes via modèle de vision local (Ollama) ou endpoint distant (OpenAI-compatible)
4. **🎬 Échantillon IBM Cloud** — chargement immédiat du modèle de démonstration

Les modes 2 et 3 produisent toujours un modèle **structurellement valide** (toutes les sections obligatoires sont présentes), avec des **placeholders explicites** pour les éléments non extraits (Application, Hosting par défaut, etc.). Un onglet "Édition" permet de les compléter avant audit définitif.

## Modèle d'entrée

Un fichier YAML structuré selon le langage ADL :
- `schema` + `application` (singletons)
- `localisations`, `hostings`, `vpcs`, `networkZones` (infrastructure)
- `containers`, `frameworkMiddlewares`, `components` (charge applicative)
- `serviceZones`, `services` (services Group/Managed)
- `externalApplications`, `flows`

Voir `examples/ibm_cloud_pivot.yaml` pour un échantillon réaliste.

## Fonctionnalités

- 🔎 **Validation du modèle** contre toutes les contraintes du langage
  (énumérations, références croisées, contraintes conditionnelles
  comme `drp = 'Yes' if continuitylevel ∈ {Important, Critical}`)
- ⚠️ **Audit automatique** par règles YAML modifiables (chiffrement,
  segmentation, résilience, conformité, **règles métier composables**)
- 🗺️ **Diagramme Mermaid hiérarchique** : Localisation > Hosting > VPC >
  NetworkZone > Container > Framework > Component, conforme au bloc Design
  du langage (couleurs par tier, par zone réseau, par sévérité de finding)
- 📝 **Description en langage naturel** (Markdown)
- 📈 **Exports** : Markdown, CSV (séparateur `;` + BOM), Excel (6 feuilles)
- ✏️ **Édition** du modèle YAML directement dans l'app, avec revalidation
- ⚙️ **Gestion complète des règles** : consulter, modifier, dupliquer,
  tester sur le modèle courant, supprimer

## Installation

```bash
pip install -r requirements.txt
streamlit run app.py
```

L'app s'ouvre sur http://localhost:8501.

## Sensibilité d'un composant

Le langage ADL pose la confidentialité au niveau de l'`Application`.
Pour les cas où **un composant a une classification différente** de celle
de l'Application qui le porte, le langage est étendu par un champ optionnel :

```yaml
components:
  - id: CMP-DB2-CORE
    name: Tables DB2 — données métier
    frameworkMiddleware: FW-DB2
    # Pas de dataClassification : hérite de application.confidentiality

  - id: CMP-DB2-LOGS
    name: Tables DB2 — logs techniques
    frameworkMiddleware: FW-DB2
    dataClassification: Internal     # Override
```

La **classification effective** d'un composant est calculée :
`component.dataClassification` si défini, sinon `application.confidentiality`.
La règle `CONF-002` utilise cette classification effective pour vérifier
que tout flux concernant une donnée Confidential/Secret est sécurisé.

## Règles métier composables

Le check `composite_constraint` permet d'exprimer des règles métier
**sans coder**. Exemple :

```yaml
id: BIZ-002
title: Flux Internet entrant doit transiter par Apigee Internet ou Anti-DDoS
severity: high
category: business
check:
  type: composite_constraint
  applies_to:
    flows:
      source_kind_in: [external]
      target_kind_in: [container, framework, component]
  require:
    through_name_contains_any: [Apigee, Anti-DDoS, WAF]
  message: "Le flux {flow} depuis Internet n'est pas filtré."
```

Sélecteurs et contraintes disponibles : voir le module
`audit/engine.py` (`CHECK_PARAM_SCHEMAS`).

## Structure du projet

```
archi-analyzer/
├── app.py                       # Interface Streamlit (6 onglets)
├── model/
│   └── model_io.py              # Chargement, sauvegarde, validation v2
├── audit/
│   ├── engine.py                # Moteur d'audit + règles composables
│   ├── nl_generator.py          # Description en langage naturel
│   ├── mermaid_generator.py     # Diagramme Mermaid hiérarchique
│   ├── mermaid_renderer.py      # Rendu Streamlit (offline/CDN)
│   └── exporter.py              # Export Excel (6 feuilles) et CSV
├── vision/                      # (en cours d'adaptation pour v2)
├── rules/                       # Une règle = un fichier YAML
└── examples/
    └── ibm_cloud_pivot.yaml     # Échantillon réaliste IBM Cloud
```

## État des composants (cette version)

| Composant | État |
|---|---|
| Validation modèle ADL v1 | ✅ |
| Moteur d'audit (8 règles built-in + 3 BIZ composables) | ✅ |
| Description en langage naturel | ✅ |
| Diagramme Mermaid hiérarchique | ✅ |
| Exports Markdown / CSV / Excel | ✅ |
| Édition YAML dans l'app + revalidation | ✅ |
| Gestion complète des règles dans l'app | ✅ |
| Règles métier composables | ✅ |
| Parser draw.io → ADL v2 | ✅ |
| Extracteur vision (image) → ADL v2 | ✅ |

## Représentations SVG paramétrées

L'application produit un rendu SVG vectoriel des modèles ADL, **entièrement configurable** par l'utilisateur. Pour chaque type d'objet ADL (Container, Service, NetworkZone, etc.), un fragment SVG paramétré décrit son apparence :

```yaml
container:
  svg: |
    <g class="adl-container">
      <rect x="{_left}" y="{_top}" width="{_width}" height="{_height}"
            rx="8" fill="{_tier_color}" stroke="{_tier_stroke}"/>
      <text x="{_left}" y="{_top}" dx="10" dy="18"
            font-weight="bold">{name}</text>
      <text x="{_right}" y="{_top}" dx="-10" dy="18" text-anchor="end"
            font-size="10">×{occurrence}</text>
    </g>
  derived:
    _tier_color:
      when_tier_P: "#CFE2F3"
      when_tier_A: "#D4EDDA"
      default: "#FFFFFF"
```

**Variables disponibles dans le SVG :**
- Attributs de l'objet : `{name}`, `{tier}`, `{type}`, `{occurrence}`, etc.
- Variables géométriques (calculées par le layout) : `{_width}`, `{_height}`, `{_left}`, `{_top}`, `{_right}`, `{_bottom}`, `{_center_x}`, `{_center_y}`, `{_w_half}`, `{_h_half}`
- Variables dérivées (conditionnelles) déclarées dans `derived`

**Fichier unique** : toutes les représentations sont dans `render/representations.yaml`.

**Éditeur intégré** : l'onglet "🎨 Représentations" de l'app permet de modifier les fragments SVG et les variables dérivées avec aperçu temps réel sur un objet exemple et sur le modèle complet.

## Rendu Mermaid offline

Pour que l'aperçu graphique fonctionne sans réseau :

```bash
cd assets
curl -L -o mermaid.min.js https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js
```
