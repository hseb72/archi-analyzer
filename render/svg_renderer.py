"""
Génération SVG d'un modèle ADL à partir de templates paramétrés.

Pour chaque LayoutNode :
  1. On récupère le template SVG du type ADL
  2. On évalue les variables dérivées sur l'objet
  3. On construit le dict de variables (attributs + géométrie + dérivées)
  4. On substitue {var} → valeur dans le template

Les findings sont matérialisés par un cadre coloré autour du fragment.
"""

from __future__ import annotations

from .templates import (
    RepresentationSet, load_representations, substitute, build_geom_vars,
)
from .layout import (
    LayoutNode, layout_model, build_flow_segments, FlowSegment,
)


_PROTO_COLORS = {
    "https": "#8a2be2", "http": "#8a2be2", "api": "#8a2be2",
    "mq": "#ff8c00",
    "cft": "#1f7a3a",
    "smtp": "#888888", "smtps": "#888888",
    "sftp": "#8b0000", "ftps": "#8b0000",
    "jdbc": "#555555", "tcp": "#555555", "udp": "#555555",
}

_SEV_FRAME = {
    "critical": {"color": "#cc0000", "width": 3.0},
    "high":     {"color": "#cc6600", "width": 2.5},
    "medium":   {"color": "#999900", "width": 2.0},
    "low":      {"color": "#3366cc", "width": 1.5},
    "info":     {"color": "#888888", "width": 1.5},
}


def render_model_to_svg(model: dict, *,
                         representations: RepresentationSet | None = None,
                         findings: list | None = None,
                         max_width: float = 1800) -> str:
    """Rendu complet d'un modèle ADL en SVG."""
    if representations is None:
        representations = load_representations()

    top_nodes, total_w, total_h = layout_model(model, representations,
                                                  max_width=max_width)

    # Sévérités par id
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    item_sev: dict[str, str] = {}
    if findings:
        for f in findings:
            sev = getattr(f, "severity", None)
            if sev not in sev_order:
                continue
            for nid in getattr(f, "affected", []) or []:
                cur = item_sev.get(nid)
                if cur is None or sev_order[sev] < sev_order[cur]:
                    item_sev[nid] = sev

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'viewBox="0 0 {total_w:.0f} {total_h:.0f}" '
        f'width="{total_w:.0f}" height="{total_h:.0f}" '
        f'font-family="-apple-system, Segoe UI, sans-serif">',
        _defs(),
        f'<rect x="0" y="0" width="{total_w:.0f}" height="{total_h:.0f}" '
        f'fill="#FAFBFC"/>',
    ]

    for node in top_nodes:
        parts.append(_render_node(node, model, representations, item_sev))

    segments = build_flow_segments(model, top_nodes)
    for seg in segments:
        parts.append(_render_flow(seg, item_sev))

    parts.append("</svg>")
    return "\n".join(parts)


def _defs() -> str:
    return """<defs>
  <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5"
          markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 0 L 10 5 L 0 10 z" fill="context-stroke"/>
  </marker>
</defs>"""


def _render_node(node: LayoutNode, model: dict,
                  rs: RepresentationSet, item_sev: dict[str, str]) -> str:
    rep = rs.get(node.adl_type)
    if rep is None:
        # Fallback : rectangle bleu de debug
        return (
            f'<rect x="{node.x:.1f}" y="{node.y:.1f}" '
            f'width="{node.width:.1f}" height="{node.height:.1f}" '
            f'fill="#EEEEFF" stroke="#3333AA"/>'
            f'<text x="{node.x + 6:.1f}" y="{node.y + 14:.1f}" '
            f'font-size="9" fill="#3333AA">{node.adl_type}: '
            f'{node.obj.get("name", node.obj.get("id", "?"))}</text>'
        )

    # 1. Variables géométriques
    geom = build_geom_vars(node.x, node.y, node.width, node.height)

    # 2. Variables dérivées
    derived = rep.evaluate_derived(node.obj)

    # 3. Attributs de l'objet (en string)
    obj_vars = {k: ("" if v is None else v) for k, v in node.obj.items()}

    # 4. Si application présente, on peut aussi exposer app.*
    application = model.get("application") or {}
    for k, v in application.items():
        obj_vars[f"app_{k}"] = "" if v is None else v

    # 5. Fusion finale
    variables = {**obj_vars, **geom, **derived}

    parts = [substitute(rep.svg_template, variables)]

    # 6. Highlight finding (cadre superposé)
    sev = item_sev.get(node.obj.get("id", ""))
    if sev and sev in _SEV_FRAME:
        f = _SEV_FRAME[sev]
        parts.append(
            f'<rect x="{node.x - 3:.1f}" y="{node.y - 3:.1f}" '
            f'width="{node.width + 6:.1f}" height="{node.height + 6:.1f}" '
            f'rx="10" fill="none" stroke="{f["color"]}" '
            f'stroke-width="{f["width"]}" opacity="0.85"/>'
        )

    # 7. Enfants
    for child in node.children:
        parts.append(_render_node(child, model, rs, item_sev))

    return "\n".join(parts)


def _render_flow(seg: FlowSegment, item_sev: dict[str, str]) -> str:
    if seg.src_node is None or seg.dst_node is None:
        return f"<!-- flow {seg.flow.get('id', '?')} : endpoint(s) introuvable(s) -->"

    f = seg.flow
    proto = (f.get("protocol") or "").lower()
    color = _PROTO_COLORS.get(proto, "#666666")
    secured = f.get("isSecured") in (True, "Yes")

    flow_sev = None
    for nid in (f.get("from"), f.get("to")):
        if nid in item_sev:
            flow_sev = item_sev[nid]
            break
    if flow_sev:
        color = _SEV_FRAME[flow_sev]["color"]

    dash = "" if secured else ' stroke-dasharray="6 3"'
    sw = 2.0

    src_anchor = _attach_point(seg.src_node, seg.dst_node)
    dst_anchor = _attach_point(seg.dst_node, seg.src_node)

    paths = []
    label_pos = None
    if seg.through_node:
        thru = seg.through_node
        thru_in = _attach_point(thru, seg.src_node)
        thru_out = _attach_point(thru, seg.dst_node)
        paths.append(
            f'<path d="M {src_anchor[0]:.1f},{src_anchor[1]:.1f} '
            f'L {thru_in[0]:.1f},{thru_in[1]:.1f}" '
            f'fill="none" stroke="{color}" stroke-width="{sw}" '
            f'stroke-dasharray="3 3" marker-end="url(#arrow)"/>'
        )
        paths.append(
            f'<path d="M {thru_out[0]:.1f},{thru_out[1]:.1f} '
            f'L {dst_anchor[0]:.1f},{dst_anchor[1]:.1f}" '
            f'fill="none" stroke="{color}" stroke-width="{sw}"{dash} '
            f'marker-end="url(#arrow)"/>'
        )
        label_pos = (
            (src_anchor[0] + dst_anchor[0]) / 2,
            (src_anchor[1] + dst_anchor[1]) / 2,
        )
    else:
        paths.append(
            f'<path d="M {src_anchor[0]:.1f},{src_anchor[1]:.1f} '
            f'L {dst_anchor[0]:.1f},{dst_anchor[1]:.1f}" '
            f'fill="none" stroke="{color}" stroke-width="{sw}"{dash} '
            f'marker-end="url(#arrow)"/>'
        )
        label_pos = (
            (src_anchor[0] + dst_anchor[0]) / 2,
            (src_anchor[1] + dst_anchor[1]) / 2,
        )

    ports = f.get("ports") or []
    port_str = ":" + ",".join(map(str, ports)) if ports else ""
    icon = " 🔒" if secured else ""
    label = f"{proto}{port_str}{icon}"
    if label_pos and label.strip():
        paths.append(
            f'<rect x="{label_pos[0] - 32:.1f}" y="{label_pos[1] - 8:.1f}" '
            f'width="64" height="14" rx="3" fill="#FFFFFF" opacity="0.85" '
            f'stroke="{color}" stroke-width="0.5"/>'
            f'<text x="{label_pos[0]:.1f}" y="{label_pos[1] + 3:.1f}" '
            f'font-size="9" fill="{color}" text-anchor="middle">'
            f'{label}</text>'
        )

    return "\n".join(paths)


def _attach_point(node: LayoutNode, target: LayoutNode) -> tuple[float, float]:
    sx, sy = node.cx, node.cy
    tx, ty = target.cx, target.cy
    dx, dy = tx - sx, ty - sy
    if dx == 0 and dy == 0:
        return (sx, sy)
    hw = node.width / 2
    hh = node.height / 2
    if abs(dx) < 1e-6:
        return (sx, sy + (hh if dy > 0 else -hh))
    if abs(dy) < 1e-6:
        return (sx + (hw if dx > 0 else -hw), sy)
    t = min(hw / abs(dx), hh / abs(dy))
    return (sx + t * dx, sy + t * dy)


def render_single_object(rep, obj: dict, *, margin: float = 20) -> str:
    """
    Rendu d'un seul objet (utilisé par l'éditeur pour l'aperçu temps réel).
    rep : Representation
    obj : dict de l'objet ADL
    """
    from .templates import LayoutSpec  # import paresseux
    ls = LayoutSpec(width=240, height=140, min_width=200, min_height=100)

    w = max(ls.width, ls.min_width)
    h = max(ls.height, ls.min_height)
    total_w = w + 2 * margin
    total_h = h + 2 * margin

    geom = build_geom_vars(margin, margin, w, h)
    derived = rep.evaluate_derived(obj)
    obj_vars = {k: ("" if v is None else v) for k, v in obj.items()}
    variables = {**obj_vars, **geom, **derived}

    fragment = substitute(rep.svg_template, variables)

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'viewBox="0 0 {total_w:.0f} {total_h:.0f}" '
        f'width="{total_w:.0f}" height="{total_h:.0f}" '
        f'font-family="-apple-system, Segoe UI, sans-serif">'
        f'<rect x="0" y="0" width="{total_w:.0f}" height="{total_h:.0f}" '
        f'fill="#F5F6F8"/>'
        f'{fragment}'
        f'</svg>'
    )
