"""
Onglet "🎨 Représentations" — Éditeur de templates SVG paramétrés.

L'utilisateur choisit un type ADL, édite directement le code SVG et les
variables dérivées. Aperçu temps réel sur un objet exemple.
"""

from __future__ import annotations
from copy import deepcopy
from pathlib import Path

import streamlit as st
import yaml

from render import (
    load_representations, save_representations,
    render_single_object, render_model_to_svg,
    Representation, RepresentationSet, DerivedVariable, LayoutSpec,
    REPR_FILE, GEOM_VARS,
)
from render.templates import _parse_derived, _dump_derived  # type: ignore


# Types ADL avec leurs étiquettes UI
ADL_TYPES = [
    ("container", "🧊 Container"),
    ("frameworkMiddleware", "📦 FrameworkMiddleware"),
    ("component", "⚙️ Component"),
    ("service", "🛠 Service"),
    ("serviceZone", "🛠 ServiceZone"),
    ("networkZone", "🌐 NetworkZone"),
    ("vpc", "🌐 VPC"),
    ("hosting", "🏛 Hosting"),
    ("localisation", "📍 Localisation"),
    ("externalApplication", "🌍 ExternalApplication"),
]

# Attributs typiques par type (pour proposer la liste à l'utilisateur)
TYPICAL_ATTRIBUTES = {
    "container": ["id", "name", "type", "tier", "occurrence",
                  "deployment", "resilienceType"],
    "frameworkMiddleware": ["id", "name", "isInCatalog"],
    "component": ["id", "name", "dataClassification"],
    "service": ["id", "name", "type", "code"],
    "serviceZone": ["id", "name"],
    "networkZone": ["id", "name"],
    "vpc": ["id", "name", "type"],
    "hosting": ["id", "name", "cloud_type"],
    "localisation": ["id", "name"],
    "externalApplication": ["id", "name", "code"],
}

# Exemples d'objets pour l'aperçu quand le modèle n'en contient pas
SYNTHETIC = {
    "container": {"id": "DEMO", "name": "POD Demo", "type": "POD",
                  "tier": "P", "occurrence": 2, "deployment": "Multi-AZ",
                  "resilienceType": "Active-Active"},
    "frameworkMiddleware": {"id": "DEMO", "name": "Demo Middleware",
                            "isInCatalog": "Yes"},
    "component": {"id": "DEMO", "name": "Demo Component"},
    "service": {"id": "DEMO", "name": "Demo Service", "type": "Managed"},
    "serviceZone": {"id": "DEMO", "name": "Managed Services"},
    "networkZone": {"id": "DEMO", "name": "Kubernetes Namespace"},
    "vpc": {"id": "DEMO", "name": "Demo VPC", "type": "Restricted"},
    "hosting": {"id": "DEMO", "name": "FSCloud", "cloud_type": 3},
    "localisation": {"id": "DEMO", "name": "Datacenters"},
    "externalApplication": {"id": "DEMO", "name": "Demo External",
                             "code": "EXT-001"},
}


def render_representations_tab(model: dict | None):
    st.subheader("🎨 Éditeur de représentations SVG")
    st.caption(
        "Pour chaque type d'objet ADL, l'**utilisateur fournit du SVG paramétré**. "
        "Les variables `{name}`, `{tier}`, `{_width}`, etc. sont substituées par "
        "les valeurs de l'objet. Les variables dérivées (couleur selon tier, etc.) "
        "se déclarent à part."
    )

    # Bouton pour forcer le rechargement
    cversion = st.session_state.setdefault("_repr_cache_version", 0)
    rs = load_representations()

    # Sélecteur de type ADL
    type_labels = {t: lbl for t, lbl in ADL_TYPES}
    types_present = [t for t, _ in ADL_TYPES if t in rs.representations]
    types_missing = [t for t, _ in ADL_TYPES if t not in rs.representations]

    col_sel, col_act = st.columns([3, 1])
    with col_sel:
        sel_type = st.selectbox(
            "Type ADL à éditer",
            options=types_present + types_missing,
            format_func=lambda t: type_labels.get(t, t) + (
                "  •  (à créer)" if t in types_missing else ""
            ),
            key="repr_sel_type",
        )
    with col_act:
        st.write("")
        if st.button("🔄 Recharger fichier", key="repr_reload"):
            st.session_state._repr_cache_version += 1
            # Vide tous les drafts
            for k in list(st.session_state.keys()):
                if k.startswith("_repr_draft_"):
                    del st.session_state[k]
            st.rerun()

    if sel_type in types_missing:
        st.info(f"Pas encore de représentation pour `{sel_type}`.")
        if st.button("➕ Créer avec un template vide", type="primary"):
            rs.representations[sel_type] = Representation(
                adl_type=sel_type,
                svg_template=(
                    "<g>\n"
                    '  <rect x="{_left}" y="{_top}" '
                    'width="{_width}" height="{_height}"\n'
                    '        fill="#FFFFFF" stroke="#666666"/>\n'
                    '  <text x="{_center_x}" y="{_center_y}" '
                    'text-anchor="middle" font-size="11">{name}</text>\n'
                    "</g>"
                ),
            )
            if sel_type not in rs.layouts:
                rs.layouts[sel_type] = LayoutSpec()
            save_representations(rs)
            st.session_state._repr_cache_version += 1
            st.rerun()
        return

    rep = rs.representations[sel_type]
    layout = rs.layouts.get(sel_type) or LayoutSpec()

    # Draft en session_state
    draft_key = f"_repr_draft_{sel_type}_{cversion}"
    if draft_key not in st.session_state:
        st.session_state[draft_key] = {
            "svg": rep.svg_template,
            "derived": _dump_derived(rep.derived),
        }
    draft = st.session_state[draft_key]

    # Layout : édition à gauche (large), aperçu à droite
    col_edit, col_preview = st.columns([3, 2])

    with col_edit:
        _render_editor(draft, sel_type, layout)

    with col_preview:
        _render_preview(draft, sel_type, model, rs)

    st.divider()

    # Boutons d'action
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        if st.button("💾 Sauvegarder", type="primary", key="repr_save"):
            try:
                # Reconstruction de la représentation depuis le draft
                rs.representations[sel_type] = Representation(
                    adl_type=sel_type,
                    svg_template=draft["svg"],
                    derived=_parse_derived(draft.get("derived") or {}),
                )
                save_representations(rs)
                st.session_state._repr_cache_version += 1
                if draft_key in st.session_state:
                    del st.session_state[draft_key]
                st.success(f"Représentation `{sel_type}` sauvegardée.")
                st.rerun()
            except Exception as e:
                st.error(f"Erreur : {e}")
    with c2:
        if st.button("♻️ Annuler", key="repr_discard"):
            if draft_key in st.session_state:
                del st.session_state[draft_key]
            st.rerun()
    with c3:
        # Export YAML du type courant
        export_dict = {
            "svg": draft["svg"],
        }
        if draft.get("derived"):
            export_dict["derived"] = draft["derived"]
        yaml_text = yaml.dump({sel_type: export_dict}, sort_keys=False,
                                allow_unicode=True, default_flow_style=False)
        st.download_button(
            "💾 Export type",
            yaml_text,
            file_name=f"{sel_type}.yaml",
            mime="application/x-yaml",
        )
    with c4:
        # Export du fichier complet
        if REPR_FILE.exists():
            st.download_button(
                "💾 Export complet",
                REPR_FILE.read_text(encoding="utf-8"),
                file_name="representations.yaml",
                mime="application/x-yaml",
            )


# =============================================================================
# Éditeur (panneau gauche)
# =============================================================================

def _render_editor(draft: dict, adl_type: str, layout: LayoutSpec):
    # Variables disponibles : aide
    attrs = TYPICAL_ATTRIBUTES.get(adl_type, ["id", "name"])
    with st.expander("📖 Variables disponibles dans le SVG", expanded=False):
        st.markdown(
            "**Attributs de l'objet** (substitués automatiquement) :  \n"
            + ", ".join(f"`{{{a}}}`" for a in attrs)
        )
        st.markdown(
            "**Variables géométriques** (calculées par le layout) :  \n"
            + ", ".join(f"`{{{v}}}`" for v in GEOM_VARS)
        )
        derived_keys = list((draft.get("derived") or {}).keys())
        if derived_keys:
            st.markdown(
                "**Variables dérivées** (déclarées ci-dessous) :  \n"
                + ", ".join(f"`{{{k}}}`" for k in derived_keys)
            )

    # Édition du SVG
    st.markdown("#### Code SVG du fragment")
    st.caption(
        "Insérez votre SVG. Les variables `{nom}` seront remplacées par "
        "leur valeur au rendu. Inutile de mettre la balise `<svg>` racine — "
        "fournissez juste le contenu (généralement un `<g>...</g>`)."
    )
    draft["svg"] = st.text_area(
        "Fragment SVG",
        value=draft["svg"],
        height=300,
        key=f"svg_edit_{adl_type}",
    )

    # Édition des variables dérivées
    st.markdown("#### Variables dérivées")
    st.caption(
        "Format : `nom: { when_attr_valeur: résultat, ..., default: ... }`. "
        "Exemple : `_tier_color: { when_tier_P: '#CFE2F3', default: '#FFFFFF' }`."
    )
    derived_yaml = yaml.dump(
        draft.get("derived") or {},
        sort_keys=False, allow_unicode=True, default_flow_style=False,
    ) if draft.get("derived") else ""
    new_derived = st.text_area(
        "Variables dérivées (YAML)",
        value=derived_yaml,
        height=200,
        key=f"derived_edit_{adl_type}",
    )
    try:
        parsed = yaml.safe_load(new_derived) or {}
        if isinstance(parsed, dict):
            draft["derived"] = parsed
        else:
            st.warning("Les variables dérivées doivent être un dict YAML.")
    except Exception as e:
        st.warning(f"YAML invalide : {e}")

    # Aide : layout (lecture seule pour l'instant — on ne le rend pas
    # éditable, la consigne était que l'utilisateur ne contrôle pas le layout)
    with st.expander("🏗️ Paramètres de layout (lecture seule)", expanded=False):
        st.markdown(
            f"- **width** : {layout.width} (min: {layout.min_width})  \n"
            f"- **height** : {layout.height} (min: {layout.min_height})  \n"
            f"- **resize** : `{layout.resize}`  \n"
            f"- **contains** : {layout.contains or '(aucun enfant)'}  \n"
            f"- **children_layout** : `{layout.children_layout}`  \n"
            f"- **padding** : {layout.padding}  \n"
            f"- **spacing** : {layout.spacing}"
        )
        st.caption(
            "Ces paramètres définissent la taille de la forme et "
            "comment ses enfants y sont disposés. Ils sont fixés pour "
            "préserver la cohérence du rendu global."
        )


# =============================================================================
# Aperçu (panneau droit)
# =============================================================================

def _render_preview(draft: dict, adl_type: str,
                     model: dict | None, rs: RepresentationSet):
    st.markdown("#### 👀 Aperçu temps réel")

    # Reconstruire la Representation depuis le draft
    try:
        preview_rep = Representation(
            adl_type=adl_type,
            svg_template=draft["svg"],
            derived=_parse_derived(draft.get("derived") or {}),
        )
    except Exception as e:
        st.error(f"Représentation invalide : {e}")
        return

    # Trouver un objet exemple
    section_for_type = {
        "container": "containers",
        "frameworkMiddleware": "frameworkMiddlewares",
        "component": "components",
        "service": "services",
        "serviceZone": "serviceZones",
        "networkZone": "networkZones",
        "vpc": "vpcs",
        "hosting": "hostings",
        "localisation": "localisations",
        "externalApplication": "externalApplications",
    }
    example = None
    if model:
        sec = section_for_type.get(adl_type)
        if sec:
            items = model.get(sec) or []
            if items and isinstance(items[0], dict):
                example = items[0]

    if example is None:
        example = SYNTHETIC.get(adl_type, {"id": "DEMO", "name": "Demo"})
        st.caption("ℹ️ Aperçu sur un objet synthétique (pas d'objet de ce type dans le modèle).")
    else:
        st.caption(
            f"Aperçu sur **{example.get('name', example.get('id'))}**"
        )

    # Possibilité de modifier les attributs pour tester les dérivations
    attrs = TYPICAL_ATTRIBUTES.get(adl_type, [])
    if attrs:
        with st.expander("🧪 Modifier les attributs (test des dérivations)",
                          expanded=False):
            obj_for_preview = dict(example)
            for attr in attrs:
                cur = obj_for_preview.get(attr, "")
                new_val = st.text_input(
                    f"{attr}", value=str(cur) if cur is not None else "",
                    key=f"preview_attr_{adl_type}_{attr}",
                )
                # Conversion entier si possible
                try:
                    obj_for_preview[attr] = int(new_val)
                except ValueError:
                    obj_for_preview[attr] = new_val
            example = obj_for_preview

    try:
        svg = render_single_object(preview_rep, example)
        st.markdown(
            f'<div style="background:#FFF;border:1px solid #DDD;'
            f'border-radius:6px;padding:10px;text-align:center;overflow:auto;">'
            f'{svg}</div>',
            unsafe_allow_html=True,
        )

        # Vérification : variables non résolues
        import re
        unresolved = re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", svg)
        if unresolved:
            st.warning(
                "⚠️ Variables non résolues : "
                + ", ".join(f"`{{{v}}}`" for v in set(unresolved))
            )
    except Exception as e:
        st.error(f"Aperçu impossible : {e}")

    # Bouton : tester sur le modèle complet
    if model and st.button("🖼️ Tester sur le modèle complet",
                              key="preview_full"):
        try:
            test_rs = RepresentationSet(
                representations=dict(rs.representations),
                layouts=dict(rs.layouts),
            )
            test_rs.representations[adl_type] = preview_rep
            full_svg = render_model_to_svg(model, representations=test_rs)
            st.markdown(
                f'<div style="overflow:auto;max-height:500px;'
                f'border:1px solid #DDD;border-radius:6px;padding:6px;">'
                f'{full_svg}</div>',
                unsafe_allow_html=True,
            )
        except Exception as e:
            st.error(f"Rendu complet impossible : {e}")
