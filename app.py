"""
Archi-Analyzer — Interface Streamlit conforme à
ArchitectureDescriptionLanguage v1 (langage v2).

Onglets :
  1. 📝 Description & Audit
  2. 🗺️ Diagramme
  3. 📋 Modèle YAML
  4. ✏️ Édition du modèle
  5. ⚙️ Règles d'audit
  6. 🔬 Inventaire détaillé
"""

from pathlib import Path

import streamlit as st
import yaml

from model import (
    load_model, validate_model, has_errors, split_issues,
)
from audit import (
    Rule, run_audit, load_rules, save_rule, delete_rule,
    CHECK_FUNCTIONS, VALID_SEVERITIES,
    CHECK_PARAM_SCHEMAS, get_check_param_schema,
    generate_description, format_findings_nl,
    model_to_mermaid, render_mermaid, _has_local_mermaid,
    build_excel_report, findings_to_csv,
)
from vision import (
    load_config as load_vision_config,
    save_config as save_vision_config,
    discover_available_providers,
    build_provider,
    VisionConfig,
)


RULES_DIR = Path(__file__).parent / "rules"


st.set_page_config(
    page_title="Archi-Analyzer",
    page_icon="🏛️",
    layout="wide",
)


# =============================================================================
# Session state
# =============================================================================
for key, default in [
    ("current_model", None),
    ("source_name", None),
    ("validation_issues", []),
    ("editing_rule", None),
    ("rule_template", None),
]:
    if key not in st.session_state:
        st.session_state[key] = default


# =============================================================================
# Détection vision (au démarrage)
# =============================================================================

def _refresh_vision_status():
    saved = load_vision_config()
    st.session_state.vision_config = saved
    statuses = discover_available_providers(quick=False)
    st.session_state.vision_local_statuses = statuses
    effective = None
    if saved.is_configured():
        try:
            probe = build_provider(saved)
            if probe.is_alive():
                effective = saved
        except Exception:
            effective = None
    if effective is None:
        for s in statuses:
            if s.has_vision():
                effective = VisionConfig(
                    provider_type=s.provider_type,
                    endpoint=s.endpoint,
                    model=s.vision_models[0],
                )
                break
    st.session_state.vision_effective = effective


if "vision_effective" not in st.session_state:
    _refresh_vision_status()

vision_effective = st.session_state.vision_effective
vision_available = vision_effective is not None


# =============================================================================
# Helpers UI
# =============================================================================

def _load_yaml_into_state(content_bytes_or_str, source_name):
    """Charge un YAML dans le state. Valide. Retourne True si OK."""
    try:
        if isinstance(content_bytes_or_str, bytes):
            content = content_bytes_or_str.decode("utf-8")
        else:
            content = content_bytes_or_str
        model = yaml.safe_load(content)
        if not isinstance(model, dict):
            st.error("Le YAML doit contenir un dictionnaire racine.")
            return False
        issues = validate_model(model)
        st.session_state.current_model = model
        st.session_state.source_name = source_name
        st.session_state.validation_issues = issues
        return True
    except Exception as e:
        st.error(f"Erreur de chargement : {e}")
        return False


# =============================================================================
# SIDEBAR
# =============================================================================

with st.sidebar:
    st.title("🏛️ Archi-Analyzer")
    st.caption("Langage ADL v1 — analyse offline")
    st.divider()

    if vision_available:
        st.success(f"🧠 Vision : `{vision_effective.model}`")
    else:
        st.caption("🧠 Vision non configurée — formats `.drawio`/`.svg`/`.yaml` disponibles.")

    with st.expander("⚙️ Configuration du modèle vision",
                     expanded=False):
        statuses = st.session_state.vision_local_statuses
        st.caption("**Détection locale**")
        for s in statuses:
            icon = "✅" if s.has_vision() else "⚪"
            st.caption(f"{icon} `{s.endpoint}`")
        if st.button("🔄 Re-détecter", key="redetect_vision"):
            _refresh_vision_status()
            st.rerun()

        st.divider()
        cfg = st.session_state.vision_config
        new_type = st.selectbox(
            "Type de provider", ["none", "ollama", "openai_compatible"],
            index=["none", "ollama", "openai_compatible"].index(
                cfg.provider_type if cfg.provider_type in
                ("none", "ollama", "openai_compatible") else "none"),
            key="cfg_type",
        )
        new_endpoint = st.text_input("Endpoint", value=cfg.endpoint, key="cfg_endpoint")
        new_model_name = st.text_input("Modèle", value=cfg.model, key="cfg_model")
        new_api_key = st.text_input("Clé API", value=cfg.api_key,
                                     type="password", key="cfg_apikey")
        new_timeout = st.number_input("Timeout (s)", min_value=10, max_value=1800,
                                       value=int(cfg.timeout_seconds), step=30,
                                       key="cfg_timeout")

        c1, c2, c3 = st.columns(3)
        with c1:
            if st.button("🔌 Tester", key="cfg_test"):
                trial = VisionConfig(
                    provider_type=new_type, endpoint=new_endpoint,
                    model=new_model_name, api_key=new_api_key,
                    timeout_seconds=int(new_timeout),
                )
                if not trial.is_configured():
                    st.error("Endpoint et modèle requis.")
                else:
                    try:
                        probe = build_provider(trial)
                        if probe.is_alive():
                            st.success("Endpoint joignable ✅")
                        else:
                            st.error("Pas de réponse.")
                    except Exception as e:
                        st.error(f"Erreur : {e}")
        with c2:
            if st.button("💾 Sauver", key="cfg_save"):
                trial = VisionConfig(
                    provider_type=new_type, endpoint=new_endpoint,
                    model=new_model_name, api_key=new_api_key,
                    timeout_seconds=int(new_timeout),
                )
                save_vision_config(trial)
                st.success("Configuration enregistrée.")
                _refresh_vision_status()
                st.rerun()
        with c3:
            if st.button("🗑️ Effacer", key="cfg_clear"):
                from vision.config import clear_config
                clear_config()
                _refresh_vision_status()
                st.rerun()

    st.divider()

    # --- Source du modèle ---
    st.subheader("Source du modèle")
    source_options = [
        "📋 Modèle YAML existant",
        "📐 Schéma draw.io",
        "🎬 Échantillon IBM Cloud",
    ]
    if vision_available:
        source_options.insert(2, "🧠 Image (extraction vision)")
    source_mode = st.radio(
        " ", source_options, label_visibility="collapsed",
    )

    if source_mode == "📋 Modèle YAML existant":
        uploaded = st.file_uploader(
            "Fichier YAML", type=["yaml", "yml"], key="src_yaml",
        )
        if uploaded is not None and st.button("📥 Charger", type="primary",
                                                 key="src_load_yaml"):
            if _load_yaml_into_state(uploaded.read(), uploaded.name):
                st.rerun()

    elif source_mode == "📐 Schéma draw.io":
        uploaded = st.file_uploader(
            "Fichier .drawio / .xml", type=["drawio", "xml"], key="src_drawio",
        )
        if uploaded is not None and st.button("🔍 Parser le schéma",
                                                 type="primary",
                                                 key="src_load_drawio"):
            try:
                from parsers import parse_drawio_to_adl
                model = parse_drawio_to_adl(uploaded.read())
                issues = validate_model(model)
                st.session_state.current_model = model
                st.session_state.source_name = uploaded.name
                st.session_state.validation_issues = issues
                warnings_extr = model.pop("_extraction_warnings", [])
                if warnings_extr:
                    for w in warnings_extr:
                        st.warning(f"⚠️ {w}")
                st.success(
                    f"✅ Modèle extrait : {len(model.get('containers') or [])} containers, "
                    f"{len(model.get('flows') or [])} flux. "
                    "Pensez à compléter Application et les placeholders."
                )
                st.rerun()
            except Exception as e:
                st.error(f"Erreur de parsing : {e}")

    elif source_mode == "🧠 Image (extraction vision)":
        if not vision_available:
            st.error("Provider vision non configuré.")
        else:
            uploaded = st.file_uploader(
                "Image du schéma", type=["png", "jpg", "jpeg", "webp"],
                key="src_image",
            )
            st.caption(
                f"Provider : `{vision_effective.provider_type}` · "
                f"modèle : `{vision_effective.model}`"
            )
            if uploaded is not None and st.button(
                    "🧠 Extraire", type="primary", key="src_load_vision"):
                try:
                    from vision.extractor import extract_from_image
                    image_bytes = uploaded.read()
                    progress_bar = st.progress(0.0, text="Initialisation…")
                    def _on_progress(step, ratio):
                        progress_bar.progress(min(max(ratio, 0.0), 1.0),
                                               text=step)
                    provider = build_provider(vision_effective)
                    model = extract_from_image(
                        image_bytes, provider,
                        progress_callback=_on_progress,
                        max_image_dim=vision_effective.max_image_dim,
                    )
                    issues = validate_model(model)
                    st.session_state.current_model = model
                    st.session_state.source_name = uploaded.name
                    st.session_state.validation_issues = issues
                    warnings_extr = model.pop("_extraction_warnings", [])
                    if warnings_extr:
                        for w in warnings_extr:
                            st.warning(f"⚠️ {w}")
                    st.success("✅ Extraction terminée — vérifiez le résultat.")
                    st.rerun()
                except Exception as e:
                    st.error(f"Erreur d'extraction : {e}")

    else:  # Échantillon
        if st.button("🎬 Charger l'échantillon", type="primary",
                     key="src_load_sample"):
            sample = Path(__file__).parent / "examples" / "ibm_cloud_pivot.yaml"
            if sample.exists():
                if _load_yaml_into_state(sample.read_bytes(),
                                          "ibm_cloud_pivot.yaml"):
                    st.rerun()
            else:
                st.warning("Échantillon manquant dans examples/")

    st.divider()
    st.subheader("Filtres d'audit")
    severity_filter = st.multiselect(
        "Sévérités",
        options=["critical", "high", "medium", "low", "info"],
        default=["critical", "high", "medium", "low", "info"],
    )


# =============================================================================
# PAGE D'ACCUEIL
# =============================================================================

if st.session_state.current_model is None:
    st.title("Archi-Analyzer 🏛️")
    st.markdown(
        "**Outil d'analyse d'architecture conforme au langage ADL v1.**\n\n"
        "👈 Chargez un YAML dans la barre latérale, ou utilisez l'échantillon "
        "IBM Cloud fourni.\n\n"
        "Cet outil :\n"
        "- Valide votre modèle YAML contre les contraintes du langage\n"
        "- Exécute des règles d'audit (chiffrement, segmentation, résilience, "
        "conformité, métier)\n"
        "- Génère un diagramme Mermaid hiérarchique\n"
        "- Produit des rapports (Markdown, CSV, Excel)\n"
        "- Permet d'éditer le modèle et les règles depuis l'interface"
    )
    st.stop()


# =============================================================================
# MODÈLE CHARGÉ — calcul des findings
# =============================================================================

model = st.session_state.current_model
issues = st.session_state.validation_issues
errors, warnings = split_issues(issues)

# Bandeau de validation
if errors:
    st.error(
        f"⚠️ Modèle invalide : **{len(errors)} erreur(s)** de conformité au langage. "
        f"L'audit s'exécute, mais les résultats peuvent être incomplets."
    )
    with st.expander(f"📋 Voir les {len(errors)} erreur(s)"):
        for e in errors[:50]:
            st.markdown(f"- `{e.path}` → {e.message}")
        if len(errors) > 50:
            st.caption(f"… et {len(errors) - 50} autre(s) erreur(s)")
elif warnings:
    st.warning(f"{len(warnings)} avertissement(s) de validation. Modèle valide.")
else:
    st.success("✅ Modèle conforme au langage ADL.")

rules = load_rules(RULES_DIR)
findings = run_audit(model, rules)
filtered_findings = [f for f in findings if f.severity in severity_filter]


# =============================================================================
# HEADER
# =============================================================================

app = model.get("application") or {}
schema = model.get("schema") or {}
st.title(f"📊 {app.get('name', 'Architecture')}")
st.caption(
    f"Source : {st.session_state.source_name or '?'} | "
    f"Code : `{app.get('code', '?')}` | "
    f"Version : {schema.get('currentVersion', '?')} ({schema.get('currentStatus', '?')})"
)

c1, c2, c3, c4, c5 = st.columns(5)
with c1:
    st.metric("Containers", len(model.get("containers") or []))
with c2:
    st.metric("Components", len(model.get("components") or []))
with c3:
    st.metric("Services", len(model.get("services") or []))
with c4:
    st.metric("Flows", len(model.get("flows") or []))
with c5:
    crit = sum(1 for f in findings if f.severity in ("critical", "high"))
    st.metric("⚠️ Critiques/Élevés", crit)

st.divider()


# =============================================================================
# ONGLETS
# =============================================================================

tab1, tab2, tab_svg, tab_repr, tab3, tab4, tab5, tab6 = st.tabs([
    "📝 Description & Audit",
    "🗺️ Mermaid",
    "🖼️ SVG",
    "🎨 Représentations",
    "📋 Modèle YAML",
    "✏️ Édition du modèle",
    "⚙️ Règles d'audit",
    "🔬 Inventaire",
])


# --- Tab 1 : Description & Audit -------------------------------------------
with tab1:
    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("📝 Description")
        st.markdown(generate_description(model))

    with col_right:
        st.subheader("⚠️ Audit")
        st.markdown(format_findings_nl(filtered_findings))

    st.divider()
    st.subheader("Exports")
    base_name = Path(st.session_state.source_name or 'archi').stem
    e1, e2, e3, e4 = st.columns(4)
    with e1:
        st.download_button(
            "📄 Description (MD)",
            generate_description(model),
            file_name=f"{base_name}_description.md",
            mime="text/markdown",
        )
    with e2:
        st.download_button(
            "📄 Audit (MD)",
            format_findings_nl(findings),
            file_name=f"{base_name}_audit.md",
            mime="text/markdown",
        )
    with e3:
        st.download_button(
            "📊 Findings (CSV)",
            findings_to_csv(findings, model),
            file_name=f"{base_name}_findings.csv",
            mime="text/csv",
        )
    with e4:
        try:
            xlsx = build_excel_report(
                model, findings,
                source_name=st.session_state.source_name or "",
                rules=rules,
            )
            st.download_button(
                "📈 Rapport complet (XLSX)",
                xlsx,
                file_name=f"{base_name}_audit.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        except Exception as e:
            st.warning(f"Excel indisponible : {e}")


# --- Tab 2 : Diagramme -----------------------------------------------------
with tab2:
    st.subheader("🗺️ Diagramme de l'architecture")
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        direction = st.selectbox(
            "Sens", ["LR", "TB", "RL", "BT"],
            format_func=lambda x: {
                "LR": "Gauche → Droite", "TB": "Haut → Bas",
                "RL": "Droite → Gauche", "BT": "Bas → Haut",
            }[x], index=0, key="diag_direction",
        )
    with c2:
        detail = st.selectbox(
            "Niveau de détail",
            ["container", "framework", "component"],
            index=1, key="diag_detail",
            help="container : seulement les containers. framework : + les middlewares. "
                 "component : + les components.",
        )
    with c3:
        show_findings = st.checkbox("Colorer findings", value=True, key="diag_findings")
    with c4:
        cdn_fallback = st.checkbox("CDN si lib absente", value=False, key="diag_cdn")

    mmd = model_to_mermaid(
        model,
        findings=findings if show_findings else None,
        direction=direction,
        detail_level=detail,
    )

    if _has_local_mermaid():
        st.success("✅ Rendu Mermaid offline.")
    elif cdn_fallback:
        st.info("ℹ️ Rendu via CDN activé.")
    else:
        st.info("🖼️ Téléchargez `mermaid.min.js` dans `assets/` pour le rendu offline.")

    st.markdown("#### Aperçu")
    render_mermaid(mmd, height=700, allow_cdn_fallback=cdn_fallback)

    st.markdown("#### Code source")
    st.code(mmd, language="mermaid")
    d1, d2 = st.columns(2)
    base_name = Path(st.session_state.source_name or 'archi').stem
    with d1:
        st.download_button(
            "💾 .mmd", mmd,
            file_name=f"{base_name}_diagram.mmd", mime="text/plain",
        )
    with d2:
        md = f"# Diagramme : {app.get('name', 'Architecture')}\n\n```mermaid\n{mmd}\n```\n"
        st.download_button(
            "💾 Markdown", md,
            file_name=f"{base_name}_diagram.md", mime="text/markdown",
        )


# --- Tab 3 : Modèle YAML ---------------------------------------------------
with tab_svg:
    st.subheader("🖼️ Rendu SVG")
    st.caption(
        "Rendu vectoriel basé sur les fichiers de représentation "
        "`render/representations/*.yaml`. Hiérarchie Localisation > Hosting > "
        "VPC > NetworkZone > Container > Framework, plus ServiceZones, "
        "ExternalApplications et flux."
    )

    from render import render_model_to_svg, load_representations

    c1, c2 = st.columns([1, 3])
    with c1:
        show_findings_svg = st.checkbox(
            "Colorer findings", value=True, key="svg_findings",
        )
        max_width_svg = st.number_input(
            "Largeur max (px)", min_value=800, max_value=3600,
            value=1600, step=100, key="svg_maxw",
        )

    representations = load_representations()
    if not representations:
        st.warning(
            "Aucune représentation chargée. Vérifiez `render/representations/`."
        )
    else:
        try:
            svg = render_model_to_svg(
                model,
                representations=representations,
                findings=findings if show_findings_svg else None,
                max_width=max_width_svg,
            )
            # Affichage inline
            st.markdown(
                f'<div style="overflow:auto;max-height:800px;'
                f'border:1px solid #DDD;border-radius:6px;padding:6px;'
                f'background:#FFF">{svg}</div>',
                unsafe_allow_html=True,
            )
            # Téléchargement
            base_name = Path(st.session_state.source_name or 'archi').stem
            st.download_button(
                "💾 Télécharger SVG", svg,
                file_name=f"{base_name}_diagram.svg",
                mime="image/svg+xml",
            )
        except Exception as e:
            st.error(f"Erreur de rendu : {e}")
            import traceback
            st.code(traceback.format_exc())


with tab_repr:
    from app_modules.representations_editor import render_representations_tab
    render_representations_tab(model)


with tab3:
    st.subheader("📋 Modèle YAML")
    yaml_text = yaml.dump(model, sort_keys=False, allow_unicode=True,
                          default_flow_style=False)
    st.code(yaml_text, language="yaml")
    st.download_button(
        "💾 Télécharger YAML",
        yaml_text,
        file_name=f"{Path(st.session_state.source_name or 'archi').stem}_model.yaml",
        mime="application/x-yaml",
    )


# --- Tab 4 : Édition du modèle ---------------------------------------------
with tab4:
    st.subheader("✏️ Édition du modèle (YAML direct)")
    st.caption(
        "Modifiez le YAML ci-dessous puis cliquez sur Appliquer. "
        "La validation contre le langage est exécutée automatiquement."
    )
    new_yaml = st.text_area(
        "Modèle YAML",
        value=yaml.dump(model, sort_keys=False, allow_unicode=True,
                        default_flow_style=False),
        height=600, key="edit_yaml",
    )
    if st.button("✅ Appliquer", type="primary", key="apply_yaml"):
        try:
            new_model = yaml.safe_load(new_yaml)
            if not isinstance(new_model, dict):
                st.error("Le YAML doit contenir un dict racine.")
            else:
                new_issues = validate_model(new_model)
                new_errors, _ = split_issues(new_issues)
                if new_errors:
                    st.error(f"{len(new_errors)} erreur(s) de validation. "
                              f"Modèle quand même chargé (vous pouvez corriger).")
                else:
                    st.success("Modèle valide et appliqué.")
                st.session_state.current_model = new_model
                st.session_state.validation_issues = new_issues
                st.rerun()
        except Exception as e:
            st.error(f"YAML invalide : {e}")


# --- Tab 5 : Règles ---------------------------------------------------------

def _render_rule_card(rule):
    sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡",
                "low": "🔵", "info": "ℹ️"}.get(rule.severity, "•")
    enabled = "✅" if rule.enabled else "⚪"
    with st.expander(f"{enabled} {sev_icon} **{rule.id}** — {rule.title}"):
        col_meta, col_act = st.columns([3, 1])
        with col_meta:
            st.markdown(
                f"**Catégorie** : `{rule.category}` | "
                f"**Sévérité** : `{rule.severity}` | "
                f"**Check** : `{rule.check_type}`"
            )
            st.markdown(f"**Description** : {rule.description}")
            if rule.rationale:
                st.markdown(f"**Rationale** : {rule.rationale}")
            if rule.remediation:
                st.markdown(f"**Remédiation** : {rule.remediation}")
            if rule.tags:
                st.markdown("**Tags** : " + ", ".join(f"`{t}`" for t in rule.tags))
            if rule.check_params:
                st.code(
                    yaml.dump(rule.check_params, allow_unicode=True,
                              default_flow_style=False),
                    language="yaml",
                )
        with col_act:
            if st.button("✏️ Modifier", key=f"edit_{rule.id}"):
                st.session_state.editing_rule = rule.id
                st.session_state.rule_template = None
                st.rerun()
            if st.button("📋 Dupliquer", key=f"dup_{rule.id}"):
                dup = Rule(
                    id=f"{rule.id}-COPY", title=f"{rule.title} (copie)",
                    severity=rule.severity, description=rule.description,
                    enabled=False, check_type=rule.check_type,
                    check_params=dict(rule.check_params),
                    category=rule.category, rationale=rule.rationale,
                    remediation=rule.remediation, tags=list(rule.tags),
                    source_path=None,
                )
                st.session_state.editing_rule = "_new_"
                st.session_state.rule_template = dup
                st.rerun()
            if st.button("▶️ Tester", key=f"test_{rule.id}"):
                test_findings = run_audit(model, [rule])
                if not test_findings:
                    st.success("Aucun finding.")
                else:
                    st.info(f"{len(test_findings)} finding(s) :")
                    for f in test_findings[:5]:
                        st.markdown(f"- {f.description[:150]}")
            if st.button("🗑️ Supprimer", key=f"del_{rule.id}"):
                if delete_rule(rule):
                    st.rerun()
            new_en = st.toggle("Activée", value=rule.enabled, key=f"toggle_{rule.id}")
            if new_en != rule.enabled:
                rule.enabled = new_en
                save_rule(rule, RULES_DIR)
                st.rerun()


def _render_rule_editor(rule):
    is_new = (st.session_state.editing_rule == "_new_")
    with st.container(border=True):
        st.subheader("➕ Création" if is_new else f"✏️ Édition : {rule.id}")
        c1, c2, c3 = st.columns(3)
        with c1:
            new_id = st.text_input("ID", rule.id, key="ed_id")
        with c2:
            sev_order = ["critical", "high", "medium", "low", "info"]
            new_sev = st.selectbox("Sévérité", sev_order,
                                    index=sev_order.index(rule.severity),
                                    key="ed_sev")
        with c3:
            new_cat = st.text_input("Catégorie", rule.category, key="ed_cat")

        new_title = st.text_input("Titre", rule.title, key="ed_title")
        new_desc = st.text_area("Description", rule.description, key="ed_desc",
                                 height=80)
        new_rat = st.text_area("Rationale", rule.rationale, key="ed_rat", height=60)
        new_rem = st.text_area("Remédiation", rule.remediation, key="ed_rem",
                                height=60)
        new_tags = st.text_input("Tags (séparés par ,)",
                                  ", ".join(rule.tags), key="ed_tags")
        new_en = st.checkbox("Activée", rule.enabled, key="ed_en")

        st.markdown("---")
        check_types = sorted(CHECK_FUNCTIONS.keys())
        try:
            ct_idx = check_types.index(rule.check_type)
        except ValueError:
            ct_idx = 0
        new_ct = st.selectbox("Type de check", check_types,
                               index=ct_idx, key="ed_ct")

        schema = get_check_param_schema(new_ct)
        if schema:
            with st.expander("📖 Paramètres acceptés", expanded=True):
                for name, spec in schema.items():
                    req = " *(requis)*" if spec.get("required") else ""
                    default = (f" (défaut : `{spec['default']}`)"
                               if "default" in spec and spec["default"] is not None
                               else "")
                    st.markdown(
                        f"- **`{name}`** *({spec.get('type', '?')})*{req}{default}\n  "
                        f"{spec.get('description', '')}"
                    )

        new_params = st.text_area(
            "Paramètres (YAML)",
            yaml.dump(rule.check_params, allow_unicode=True,
                      default_flow_style=False) if rule.check_params else "",
            height=160, key="ed_params",
        )

        st.markdown("---")
        c1, c2, c3 = st.columns(3)
        with c1:
            if st.button("▶️ Tester", key="ed_test"):
                try:
                    params = yaml.safe_load(new_params) or {}
                    candidate = Rule(
                        id=new_id, title=new_title, severity=new_sev,
                        description=new_desc, enabled=True,
                        check_type=new_ct, check_params=params,
                        category=new_cat or "general",
                    )
                    fs = run_audit(model, [candidate])
                    if not fs:
                        st.success("Aucun finding.")
                    else:
                        st.info(f"{len(fs)} finding(s) :")
                        for f in fs[:5]:
                            st.markdown(f"- {f.description[:200]}")
                except Exception as e:
                    st.error(f"Erreur : {e}")

        with c2:
            if st.button("💾 Sauvegarder", type="primary", key="ed_save"):
                try:
                    params = yaml.safe_load(new_params) or {}
                    if not isinstance(params, dict):
                        raise ValueError("Les paramètres doivent être un dict.")
                    new_rule = Rule(
                        id=new_id.strip(), title=new_title.strip(),
                        severity=new_sev, description=new_desc.strip(),
                        enabled=new_en, check_type=new_ct,
                        check_params=params,
                        category=new_cat.strip() or "general",
                        rationale=new_rat.strip(),
                        remediation=new_rem.strip(),
                        tags=[t.strip() for t in new_tags.split(",") if t.strip()],
                        source_path=(None if is_new else rule.source_path),
                    )
                    save_rule(new_rule, RULES_DIR)
                    st.session_state.editing_rule = None
                    st.success(f"Règle {new_rule.id} sauvegardée.")
                    st.rerun()
                except Exception as e:
                    st.error(f"Erreur : {e}")
        with c3:
            if st.button("Annuler", key="ed_cancel"):
                st.session_state.editing_rule = None
                st.rerun()


with tab5:
    rules_list = load_rules(RULES_DIR)
    c1, c2, c3 = st.columns([2, 1, 1])
    with c1:
        st.subheader(f"📚 {len(rules_list)} règle(s)")
    with c2:
        if st.button("➕ Nouvelle", key="new_rule"):
            st.session_state.editing_rule = "_new_"
            st.session_state.rule_template = None
            st.rerun()
    with c3:
        if st.button("🔄 Recharger", key="reload_rules"):
            st.rerun()

    editing = st.session_state.editing_rule
    if editing:
        if editing == "_new_":
            tpl = st.session_state.rule_template
            if tpl is not None:
                rule_to_edit = tpl
            else:
                rule_to_edit = Rule(
                    id="NEW-001", title="Nouvelle règle",
                    severity="medium", description="",
                    enabled=True,
                    check_type=list(CHECK_FUNCTIONS.keys())[0],
                    check_params={}, category="general",
                )
        else:
            rule_to_edit = next((r for r in rules_list if r.id == editing), None)
        if rule_to_edit:
            _render_rule_editor(rule_to_edit)

    if rules_list:
        cats = sorted({r.category for r in rules_list})
        cat_f = st.multiselect("Catégorie", cats, default=cats, key="rcat")
        sev_f = st.multiselect("Sévérité", sorted(VALID_SEVERITIES),
                                default=sorted(VALID_SEVERITIES), key="rsev")
        filtered = [r for r in rules_list
                    if r.category in cat_f and r.severity in sev_f]
        st.markdown(f"### {len(filtered)} affichée(s)")
        for r in filtered:
            _render_rule_card(r)


# --- Tab 6 : Inventaire ----------------------------------------------------
with tab6:
    st.subheader("🔬 Inventaire détaillé")
    sub1, sub2, sub3, sub4, sub5, sub6 = st.tabs([
        "Containers", "Components", "Services", "Flows",
        "Zones réseau", "Hostings",
    ])

    with sub1:
        containers = model.get("containers") or []
        if containers:
            nz_idx = {z["id"]: z.get("name") for z in (model.get("networkZones") or [])
                      if isinstance(z, dict)}
            st.dataframe(
                [{
                    "id": c.get("id"), "name": c.get("name"),
                    "type": c.get("type"), "tier": c.get("tier"),
                    "zone": nz_idx.get(c.get("zone"), c.get("zone")),
                    "occurrence": c.get("occurrence"),
                    "deployment": c.get("deployment"),
                    "resilience": c.get("resilienceType"),
                } for c in containers if isinstance(c, dict)],
                use_container_width=True,
            )

    with sub2:
        from model.model_io import effective_data_classification
        components = model.get("components") or []
        if components:
            fw_idx = {fw["id"]: fw.get("name") for fw in (model.get("frameworkMiddlewares") or [])
                      if isinstance(fw, dict)}
            st.dataframe(
                [{
                    "id": c.get("id"), "name": c.get("name"),
                    "framework": fw_idx.get(c.get("frameworkMiddleware"),
                                             c.get("frameworkMiddleware")),
                    "dataClassification (override)": c.get("dataClassification", ""),
                    "Classification effective":
                        effective_data_classification(c, app),
                } for c in components if isinstance(c, dict)],
                use_container_width=True,
            )

    with sub3:
        services = model.get("services") or []
        if services:
            sz_idx = {sz["id"]: sz.get("name") for sz in (model.get("serviceZones") or [])
                      if isinstance(sz, dict)}
            st.dataframe(
                [{
                    "id": s.get("id"), "name": s.get("name"),
                    "type": s.get("type"),
                    "zone": sz_idx.get(s.get("zone"), s.get("zone")),
                    "code": s.get("code", ""),
                } for s in services if isinstance(s, dict)],
                use_container_width=True,
            )

    with sub4:
        flows = model.get("flows") or []
        if flows:
            all_idx = {}
            for sec in ("containers", "frameworkMiddlewares", "components",
                        "services", "externalApplications"):
                for it in model.get(sec) or []:
                    if isinstance(it, dict) and it.get("id"):
                        all_idx[it["id"]] = it.get("name", it["id"])
            st.dataframe(
                [{
                    "id": f.get("id"), "protocol": f.get("protocol"),
                    "ports": ", ".join(map(str, f.get("ports") or [])),
                    "isSecured": f.get("isSecured"),
                    "from": all_idx.get(f.get("from"), f.get("from")),
                    "to": all_idx.get(f.get("to"), f.get("to")),
                    "through": all_idx.get(f.get("through"), f.get("through")) if f.get("through") else "",
                } for f in flows if isinstance(f, dict)],
                use_container_width=True,
            )

    with sub5:
        nzs = model.get("networkZones") or []
        if nzs:
            host_idx = {h["id"]: h.get("name") for h in (model.get("hostings") or [])
                        if isinstance(h, dict)}
            vpc_idx = {v["id"]: v.get("name") for v in (model.get("vpcs") or [])
                       if isinstance(v, dict)}
            st.dataframe(
                [{
                    "id": z.get("id"), "name": z.get("name"),
                    "hosting": host_idx.get(z.get("hosting"), z.get("hosting")),
                    "vpc": vpc_idx.get(z.get("vpc"), z.get("vpc")),
                } for z in nzs if isinstance(z, dict)],
                use_container_width=True,
            )

    with sub6:
        hosts = model.get("hostings") or []
        if hosts:
            loc_idx = {l["id"]: l.get("name") for l in (model.get("localisations") or [])
                       if isinstance(l, dict)}
            st.dataframe(
                [{
                    "id": h.get("id"), "name": h.get("name"),
                    "cloud_type": h.get("cloud_type"),
                    "localisation": loc_idx.get(h.get("localisation"),
                                                  h.get("localisation")),
                } for h in hosts if isinstance(h, dict)],
                use_container_width=True,
            )
