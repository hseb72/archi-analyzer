"""
Layout hiérarchique pour le rendu SVG d'un modèle ADL.

Parcourt l'arbre de containment :
  Localisation > Hosting > VPC > NetworkZone > Container > Framework > Component
  Hosting > ServiceZone > Service

Utilise `LayoutSpec` (de templates.py) pour les tailles et les règles
d'imbrication. Produit un arbre de LayoutNode portant chacun sa position
absolue et sa taille finale.
"""

from __future__ import annotations
from dataclasses import dataclass, field

from .templates import LayoutSpec, RepresentationSet


@dataclass
class LayoutNode:
    obj: dict
    adl_type: str
    layout_spec: LayoutSpec
    x: float = 0
    y: float = 0
    width: float = 0
    height: float = 0
    children: list["LayoutNode"] = field(default_factory=list)

    @property
    def cx(self): return self.x + self.width / 2

    @property
    def cy(self): return self.y + self.height / 2


def _children_of(obj: dict, adl_type: str, model: dict) -> list[tuple[dict, str]]:
    """Renvoie la liste (objet_enfant, type_adl_enfant) imbriqués directement."""
    out = []
    obj_id = obj.get("id")

    if adl_type == "localisation":
        for h in model.get("hostings") or []:
            if isinstance(h, dict) and h.get("localisation") == obj_id:
                out.append((h, "hosting"))

    elif adl_type == "hosting":
        for v in model.get("vpcs") or []:
            referenced = any(
                isinstance(nz, dict) and nz.get("vpc") == v.get("id")
                and nz.get("hosting") == obj_id
                for nz in (model.get("networkZones") or [])
            )
            if referenced:
                out.append((v, "vpc"))
        for sz in model.get("serviceZones") or []:
            if isinstance(sz, dict) and sz.get("hosting") == obj_id:
                out.append((sz, "serviceZone"))

    elif adl_type == "vpc":
        for nz in model.get("networkZones") or []:
            if isinstance(nz, dict) and nz.get("vpc") == obj_id:
                out.append((nz, "networkZone"))

    elif adl_type == "networkZone":
        for c in model.get("containers") or []:
            if isinstance(c, dict) and c.get("zone") == obj_id:
                out.append((c, "container"))

    elif adl_type == "serviceZone":
        for s in model.get("services") or []:
            if isinstance(s, dict) and s.get("zone") == obj_id:
                out.append((s, "service"))

    elif adl_type == "container":
        for fw in model.get("frameworkMiddlewares") or []:
            if isinstance(fw, dict) and fw.get("container") == obj_id:
                out.append((fw, "frameworkMiddleware"))

    elif adl_type == "frameworkMiddleware":
        for cmp in model.get("components") or []:
            if isinstance(cmp, dict) and cmp.get("frameworkMiddleware") == obj_id:
                out.append((cmp, "component"))

    out.sort(key=lambda t: (
        t[0].get("order", 999),
        (t[0].get("name") or "").lower(),
    ))
    return out


def layout_model(model: dict, rs: RepresentationSet, *,
                  max_width: float = 1800) -> tuple[list[LayoutNode], float, float]:
    """Calcule le layout complet du modèle."""
    top_nodes: list[LayoutNode] = []

    for loc in model.get("localisations") or []:
        if not isinstance(loc, dict):
            continue
        node = _build_subtree(loc, "localisation", model, rs)
        top_nodes.append(node)

    ext_nodes: list[LayoutNode] = []
    for ext in model.get("externalApplications") or []:
        if not isinstance(ext, dict):
            continue
        ls = rs.layout_for("externalApplication")
        n = LayoutNode(
            obj=ext, adl_type="externalApplication", layout_spec=ls,
            width=max(ls.width, ls.min_width),
            height=max(ls.height, ls.min_height),
        )
        ext_nodes.append(n)

    # Disposition top-level
    margin = 24
    spacing = 28
    row_x = margin
    row_y = margin
    row_max_h = 0
    rows_max_x = margin

    for n in top_nodes:
        if n.width + row_x > max_width and row_x > margin:
            row_y += row_max_h + spacing
            row_x = margin
            row_max_h = 0
        n.x = row_x
        n.y = row_y
        row_x += n.width + spacing
        row_max_h = max(row_max_h, n.height)
        rows_max_x = max(rows_max_x, n.x + n.width)
    locs_bottom = row_y + row_max_h

    for n in top_nodes:
        _apply_position(n)

    # Externals en bas
    ext_y = locs_bottom + spacing if top_nodes else margin
    ext_x = margin
    ext_row_h = 0
    ext_max_x = margin
    for n in ext_nodes:
        if n.width + ext_x > max_width and ext_x > margin:
            ext_y += ext_row_h + 8
            ext_x = margin
            ext_row_h = 0
        n.x = ext_x
        n.y = ext_y
        ext_x += n.width + 12
        ext_row_h = max(ext_row_h, n.height)
        ext_max_x = max(ext_max_x, n.x + n.width)

    total_width = max(rows_max_x, ext_max_x) + margin
    total_height = (ext_y + ext_row_h if ext_nodes else locs_bottom) + margin

    return top_nodes + ext_nodes, total_width, total_height


def _build_subtree(obj: dict, adl_type: str, model: dict,
                    rs: RepresentationSet) -> LayoutNode:
    ls = rs.layout_for(adl_type)
    children = [
        _build_subtree(child_obj, child_type, model, rs)
        for child_obj, child_type in _children_of(obj, adl_type, model)
    ]
    node = LayoutNode(obj=obj, adl_type=adl_type,
                       layout_spec=ls, children=children)
    _layout_children(node)
    return node


def _layout_children(node: LayoutNode) -> None:
    ls = node.layout_spec

    if not node.children:
        node.width = max(ls.width, ls.min_width)
        node.height = max(ls.height, ls.min_height)
        return

    padding = ls.padding
    pad_top = padding.get("top", 8)
    pad_right = padding.get("right", 8)
    pad_bottom = padding.get("bottom", 8)
    pad_left = padding.get("left", 8)
    spacing = ls.spacing

    inner_x = pad_left
    inner_y = pad_top

    layout = ls.children_layout

    if layout == "vertical":
        cur_y = inner_y
        max_child_w = 0
        for child in node.children:
            child.x = inner_x
            child.y = cur_y
            cur_y += child.height + spacing
            max_child_w = max(max_child_w, child.width)
        inner_w = max_child_w
        inner_h = cur_y - spacing - inner_y if node.children else 0

    elif layout == "horizontal":
        cur_x = inner_x
        max_child_h = 0
        for child in node.children:
            child.x = cur_x
            child.y = inner_y
            cur_x += child.width + spacing
            max_child_h = max(max_child_h, child.height)
        inner_w = cur_x - spacing - inner_x if node.children else 0
        inner_h = max_child_h

    elif layout == "grid":
        columns = ls.columns or max(1, int((ls.width - pad_left - pad_right) / 170))
        max_child_w = max((c.width for c in node.children), default=0)
        max_child_h = max((c.height for c in node.children), default=0)
        for i, child in enumerate(node.children):
            row, col = divmod(i, columns)
            child.x = inner_x + col * (max_child_w + spacing)
            child.y = inner_y + row * (max_child_h + spacing)
        rows = (len(node.children) + columns - 1) // columns
        inner_w = columns * max_child_w + (columns - 1) * spacing
        inner_h = rows * max_child_h + (rows - 1) * spacing

    else:
        cur_y = inner_y
        max_child_w = 0
        for child in node.children:
            child.x = inner_x
            child.y = cur_y
            cur_y += child.height + spacing
            max_child_w = max(max_child_w, child.width)
        inner_w = max_child_w
        inner_h = cur_y - spacing - inner_y if node.children else 0

    if ls.resize == "fixed":
        node.width = ls.width
        node.height = ls.height
    elif ls.resize == "min_w_min_h":
        node.width = max(ls.min_width, inner_w + pad_left + pad_right)
        node.height = max(ls.min_height, inner_h + pad_top + pad_bottom)
    else:  # fit_children
        node.width = max(ls.min_width, inner_w + pad_left + pad_right)
        node.height = max(ls.min_height, inner_h + pad_top + pad_bottom)


def _apply_position(node: LayoutNode) -> None:
    base_x, base_y = node.x, node.y
    for child in node.children:
        child.x += base_x
        child.y += base_y
        _apply_position(child)


@dataclass
class FlowSegment:
    flow: dict
    src_node: LayoutNode | None
    dst_node: LayoutNode | None
    through_node: LayoutNode | None = None


def find_node_for_id(nodes: list[LayoutNode], obj_id: str) -> LayoutNode | None:
    for n in nodes:
        if n.obj.get("id") == obj_id:
            return n
        sub = find_node_for_id(n.children, obj_id)
        if sub is not None:
            return sub
    return None


def build_flow_segments(model: dict, nodes: list[LayoutNode]) -> list[FlowSegment]:
    segments = []
    for f in model.get("flows") or []:
        if not isinstance(f, dict):
            continue
        src = find_node_for_id(nodes, f.get("from"))
        dst = find_node_for_id(nodes, f.get("to"))
        through = None
        if f.get("through"):
            through = find_node_for_id(nodes, f["through"])
        segments.append(FlowSegment(
            flow=f, src_node=src, dst_node=dst, through_node=through,
        ))
    return segments
