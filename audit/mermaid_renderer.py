"""
Helper de rendu Mermaid dans Streamlit.

Trois modes de rendu :
  1) Mermaid JS embarqué localement (assets/mermaid.min.js si présent)
     → 100% offline.
  2) Mermaid via CDN (jsdelivr) : nécessite internet, mais ne demande
     aucune installation. Désactivé par défaut pour respecter la
     contrainte offline.
  3) Code source brut + bouton de copie : toujours disponible.

Pour activer le mode 1 :
  - Téléchargez https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js
  - Placez le fichier dans archi-analyzer/assets/mermaid.min.js
"""

from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components


_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
_MERMAID_LOCAL = _ASSETS_DIR / "mermaid.min.js"


def _has_local_mermaid() -> bool:
    return _MERMAID_LOCAL.exists() and _MERMAID_LOCAL.stat().st_size > 1000


def render_mermaid(
    mermaid_code: str,
    height: int = 600,
    allow_cdn_fallback: bool = False,
) -> None:
    """
    Rend un diagramme Mermaid dans Streamlit.

    Args:
        mermaid_code: code source Mermaid
        height: hauteur du composant en pixels
        allow_cdn_fallback: si True, charge Mermaid depuis le CDN si la
            lib locale est absente (BRISE LE MODE 100% OFFLINE).
    """
    has_local = _has_local_mermaid()

    if has_local:
        # Lecture du fichier JS local
        try:
            js_content = _MERMAID_LOCAL.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            st.error(f"Erreur lecture mermaid.min.js : {e}")
            _render_code_only(mermaid_code)
            return
        html = _build_html_with_inline_js(mermaid_code, js_content, height)
        components.html(html, height=height + 30, scrolling=True)
        return

    if allow_cdn_fallback:
        st.warning(
            "ℹ️ Rendu Mermaid via CDN (jsdelivr.net). "
            "Pour rester 100% offline, téléchargez `mermaid.min.js` "
            "dans `assets/` (voir l'aide en bas de page)."
        )
        html = _build_html_with_cdn(mermaid_code, height)
        components.html(html, height=height + 30, scrolling=True)
        return

    # Mode dégradé : code seul
    _render_code_only(mermaid_code)


def _render_code_only(mermaid_code: str):
    """Affiche le code Mermaid sans rendu graphique."""
    st.warning(
        "🖼️ **Aperçu graphique non disponible** — la bibliothèque Mermaid n'est "
        "pas embarquée localement. Le code source est affiché ci-dessous : "
        "vous pouvez le copier dans n'importe quel outil supportant Mermaid "
        "(GitHub, GitLab, Confluence, https://mermaid.live, etc.) pour le visualiser."
    )
    st.code(mermaid_code, language="mermaid")
    with st.expander("💡 Comment activer le rendu graphique offline ?"):
        st.markdown("""
1. Téléchargez la bibliothèque Mermaid (≈2 Mo) depuis :
   `https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js`
2. Placez le fichier dans `archi-analyzer/assets/mermaid.min.js`
3. Relancez l'application.

Une fois en place, le rendu graphique sera affiché automatiquement,
sans aucune dépendance réseau.
        """)


def _build_html_with_inline_js(mermaid_code: str, js_content: str, height: int) -> str:
    """HTML avec le JS Mermaid inliné (mode offline strict)."""
    safe_code = (
        mermaid_code
        .replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("</script>", "<\\/script>")
    )
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
  body {{ margin:0; padding:8px; font-family: sans-serif; background: white; }}
  .mermaid-container {{
    width: 100%; min-height: {height-30}px;
    overflow: auto; border: 1px solid #eee; border-radius: 6px;
    padding: 8px; background: white;
  }}
  .mermaid {{ text-align: center; }}
</style>
</head>
<body>
<div class="mermaid-container">
  <pre class="mermaid" id="mermaid-target">{_html_escape(mermaid_code)}</pre>
</div>
<script>
{js_content}
</script>
<script>
  if (window.mermaid) {{
    window.mermaid.initialize({{ startOnLoad: false, theme: 'default', securityLevel: 'loose' }});
    window.mermaid.run({{ querySelector: '.mermaid' }}).catch(err => {{
      document.getElementById('mermaid-target').innerHTML =
        '<div style="color:#cc0000;padding:20px;">Erreur de rendu Mermaid : ' +
        (err && err.message ? err.message : err) + '</div>';
    }});
  }}
</script>
</body>
</html>"""


def _build_html_with_cdn(mermaid_code: str, height: int) -> str:
    """HTML avec Mermaid chargé depuis jsdelivr (mode CDN)."""
    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
  body {{ margin:0; padding:8px; font-family: sans-serif; background: white; }}
  .mermaid-container {{
    width: 100%; min-height: {height-30}px;
    overflow: auto; border: 1px solid #eee; border-radius: 6px;
    padding: 8px; background: white;
  }}
  .mermaid {{ text-align: center; }}
</style>
<script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
</head>
<body>
<div class="mermaid-container">
  <pre class="mermaid">{_html_escape(mermaid_code)}</pre>
</div>
<script>
  mermaid.initialize({{ startOnLoad: true, theme: 'default', securityLevel: 'loose' }});
</script>
</body>
</html>"""


def _html_escape(s: str) -> str:
    return (
        s.replace("&", "&amp;")
         .replace("<", "&lt;")
         .replace(">", "&gt;")
    )
