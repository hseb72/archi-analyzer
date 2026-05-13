"""
Templates SVG pour le rendu des objets ADL.

Une représentation est un **fragment SVG paramétré** (généralement un `<g>...</g>`)
dans lequel des variables `{name}` sont substituées par les attributs de l'objet
ADL plus quelques variables géométriques calculées par le layout.

Stockage : `render/representations.yaml`, un fichier unique avec une section
par type ADL :

```yaml
container:
  svg: |
    <g class="container">
      <rect width="{_width}" height="{_height}" rx="8"
            fill="{_tier_color}" stroke="#2C5AA0" stroke-width="1.5"/>
      <text x="{_center_x}" y="20" text-anchor="middle"
            font-weight="bold" font-size="12">{name}</text>
    </g>
  derived:
    _tier_color:
      when_tier_P: "#CFE2F3"
      when_tier_A: "#D4EDDA"
      default: "#FFFFFF"

_layout:
  container:
    width: 200
    height: 130
    contains: frameworkMiddleware
    children_layout: vertical
    padding: {top: 36, right: 10, bottom: 10, left: 10}
    spacing: 4
```

Variables disponibles dans le SVG :
  - Attributs de l'objet : {id}, {name}, {tier}, {type}, ...
  - Géométrie : {_width}, {_height}, {_center_x}, {_center_y},
    {_right}, {_bottom}, {_left}, {_top}, {_w_half}, {_h_half}
  - Variables dérivées (déclarées dans `derived`) : {_tier_color}, etc.
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml


REPR_FILE = Path(__file__).resolve().parent / "representations.yaml"


# =============================================================================
# Modèle de données
# =============================================================================

@dataclass
class DerivedVariable:
    """Une variable dérivée avec ses règles conditionnelles."""
    name: str                              # ex: "_tier_color"
    conditions: list[tuple[str, object, str]] = field(default_factory=list)
    #   liste de (attribut, valeur_attendue, valeur_renvoyée)
    default: str = ""

    def evaluate(self, obj: dict) -> str:
        for attr, expected, result in self.conditions:
            if obj.get(attr) == expected:
                return result
        return self.default


@dataclass
class LayoutSpec:
    """Spécification de layout pour un type ADL (taille, imbrication)."""
    width: float = 160
    height: float = 100
    min_width: float = 100
    min_height: float = 60
    resize: str = "fit_children"     # fit_children | fixed | min_w_min_h
    contains: list[str] = field(default_factory=list)
    children_layout: str = "vertical"   # vertical | horizontal | grid
    padding: dict = field(default_factory=lambda: {
        "top": 8, "right": 8, "bottom": 8, "left": 8,
    })
    spacing: float = 6
    columns: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "LayoutSpec":
        if not isinstance(d, dict):
            return cls()
        contains = d.get("contains")
        if isinstance(contains, str):
            contains = [contains]
        elif not contains:
            contains = []
        return cls(
            width=float(d.get("width", 160)),
            height=float(d.get("height", 100)),
            min_width=float(d.get("min_width", d.get("width", 100))),
            min_height=float(d.get("min_height", d.get("height", 60))),
            resize=d.get("resize", "fit_children"),
            contains=list(contains),
            children_layout=d.get("children_layout", "vertical"),
            padding=dict(d.get("padding") or
                          {"top": 8, "right": 8, "bottom": 8, "left": 8}),
            spacing=float(d.get("spacing", 6)),
            columns=int(d.get("columns", 0)),
        )


@dataclass
class Representation:
    """Représentation graphique d'un type ADL."""
    adl_type: str
    svg_template: str = ""
    derived: list[DerivedVariable] = field(default_factory=list)

    def evaluate_derived(self, obj: dict) -> dict[str, str]:
        return {dv.name: dv.evaluate(obj) for dv in self.derived}


@dataclass
class RepresentationSet:
    """Collection de représentations + layouts."""
    representations: dict[str, Representation] = field(default_factory=dict)
    layouts: dict[str, LayoutSpec] = field(default_factory=dict)

    def get(self, adl_type: str) -> Representation | None:
        return self.representations.get(adl_type)

    def layout_for(self, adl_type: str) -> LayoutSpec:
        return self.layouts.get(adl_type) or LayoutSpec()


# =============================================================================
# Chargement / sauvegarde
# =============================================================================

def _parse_derived(spec: dict) -> list[DerivedVariable]:
    """
    Parse les variables dérivées. Format :
        derived:
          _tier_color:
            when_tier_P: "#CFE2F3"
            when_tier_A: "#D4EDDA"
            default: "#FFFFFF"
    """
    out = []
    for name, body in (spec or {}).items():
        if not isinstance(body, dict):
            continue
        conditions = []
        default = ""
        for key, value in body.items():
            if key == "default":
                default = str(value)
                continue
            # Format attendu : when_<attr>_<value>
            if key.startswith("when_"):
                rest = key[len("when_"):]
                # On split au premier '_' : attribut + valeur
                if "_" in rest:
                    attr, expected = rest.split("_", 1)
                else:
                    attr, expected = rest, ""
                # Conversion : si la "valeur" ressemble à un nombre, on convertit
                try:
                    expected_typed: object = int(expected)
                except ValueError:
                    try:
                        expected_typed = float(expected)
                    except ValueError:
                        expected_typed = expected
                conditions.append((attr, expected_typed, str(value)))
        out.append(DerivedVariable(name=name, conditions=conditions,
                                     default=default))
    return out


def _dump_derived(derived: list[DerivedVariable]) -> dict:
    out = {}
    for dv in derived:
        body = {}
        for attr, expected, result in dv.conditions:
            body[f"when_{attr}_{expected}"] = result
        if dv.default:
            body["default"] = dv.default
        out[dv.name] = body
    return out


def load_representations(repr_file: Path | str = REPR_FILE) -> RepresentationSet:
    """Charge le fichier unique. Si absent, renvoie un set vide."""
    repr_file = Path(repr_file)
    rs = RepresentationSet()
    if not repr_file.exists():
        return rs
    with open(repr_file, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    layouts_raw = data.pop("_layout", {})
    for t, spec in (layouts_raw or {}).items():
        rs.layouts[t] = LayoutSpec.from_dict(spec)

    for adl_type, body in data.items():
        if not isinstance(body, dict):
            continue
        rs.representations[adl_type] = Representation(
            adl_type=adl_type,
            svg_template=body.get("svg", ""),
            derived=_parse_derived(body.get("derived", {})),
        )
    return rs


def save_representations(rs: RepresentationSet,
                          repr_file: Path | str = REPR_FILE) -> Path:
    repr_file = Path(repr_file)
    repr_file.parent.mkdir(parents=True, exist_ok=True)
    out = {}
    for t, rep in rs.representations.items():
        entry = {"svg": rep.svg_template}
        if rep.derived:
            entry["derived"] = _dump_derived(rep.derived)
        out[t] = entry
    out["_layout"] = {
        t: {
            "width": ls.width, "height": ls.height,
            "min_width": ls.min_width, "min_height": ls.min_height,
            "resize": ls.resize,
            "contains": ls.contains if len(ls.contains) > 1 else (
                ls.contains[0] if ls.contains else []
            ),
            "children_layout": ls.children_layout,
            "padding": dict(ls.padding),
            "spacing": ls.spacing,
            "columns": ls.columns,
        }
        for t, ls in rs.layouts.items()
    }
    with open(repr_file, "w", encoding="utf-8") as f:
        yaml.dump(out, f, sort_keys=False, allow_unicode=True,
                  default_flow_style=False)
    return repr_file


# =============================================================================
# Substitution
# =============================================================================

# Variables géométriques calculées par le layout (l'utilisateur les reçoit)
GEOM_VARS = (
    "_width", "_height", "_center_x", "_center_y",
    "_w_half", "_h_half", "_left", "_top", "_right", "_bottom",
)


def build_geom_vars(x: float, y: float,
                     width: float, height: float) -> dict[str, float]:
    """Retourne le dict des variables géométriques (en coordonnées absolues)."""
    return {
        "_width": width,
        "_height": height,
        "_left": x,
        "_top": y,
        "_right": x + width,
        "_bottom": y + height,
        "_center_x": x + width / 2,
        "_center_y": y + height / 2,
        "_w_half": width / 2,
        "_h_half": height / 2,
    }


def substitute(template: str, variables: dict) -> str:
    """
    Remplace les expressions entre `{...}` dans le template par leur valeur.

    Trois formes acceptées :
      - {var}              substitution simple
      - {var op N}         arithmétique avec un littéral numérique
      - {var op var2}      arithmétique entre deux variables

    Opérateurs : + - * /
    Espaces optionnels autour de l'opérateur.

    - Les valeurs numériques sont formatées en X.X (1 décimale)
      sauf si elles sont entières → pas de décimale
    - Une expression invalide reste telle quelle (avec ses accolades)
      pour aider au debug
    """
    if not template:
        return ""

    def _fmt(value):
        if isinstance(value, (int, float)):
            if isinstance(value, float) and value == int(value):
                return str(int(value))
            if isinstance(value, float):
                return f"{value:.1f}"
            return str(value)
        if value is None:
            return ""
        return str(value)

    def _to_number(token, variables):
        """Tente de convertir un token en flottant : variable ou littéral.
        Retourne None si non convertible."""
        token = token.strip()
        if not token:
            return None
        # 1) Variable connue ?
        if token in variables:
            v = variables[token]
            if isinstance(v, (int, float)):
                return float(v)
            # Sinon, on essaie le parse comme nombre
            try:
                return float(v)
            except (TypeError, ValueError):
                return None
        # 2) Littéral numérique ?
        try:
            return float(token)
        except ValueError:
            return None

    def _eval_expr(expr, variables):
        """Évalue une expression simple. Retourne (value, ok)."""
        expr = expr.strip()
        # Cas 1 : variable simple
        if expr in variables:
            return variables[expr], True

        # Cas 2 : expression binaire — on cherche le premier opérateur
        # PAS au début (pour ne pas confondre avec un nombre négatif)
        for i, ch in enumerate(expr):
            if i == 0:
                continue
            if ch in "+-*/":
                # Vérifier qu'il n'est pas précédé d'un autre opérateur ou 'e'
                # (notation scientifique : 1e-5)
                prev = expr[i - 1]
                if prev in "eE" and ch in "+-":
                    continue
                left = expr[:i]
                right = expr[i + 1:]
                lv = _to_number(left, variables)
                rv = _to_number(right, variables)
                if lv is None or rv is None:
                    continue  # essayer un autre op plus loin
                try:
                    if ch == "+":
                        return lv + rv, True
                    if ch == "-":
                        return lv - rv, True
                    if ch == "*":
                        return lv * rv, True
                    if ch == "/":
                        if rv == 0:
                            return None, False
                        return lv / rv, True
                except (TypeError, ValueError, ZeroDivisionError):
                    return None, False
        return None, False

    def _replace(m):
        expr = m.group(1)
        value, ok = _eval_expr(expr, variables)
        if ok:
            return _fmt(value)
        return m.group(0)  # garde {expr} si non évaluable

    # Regex : on capture tout ce qui est entre {...} sauf {}.
    # On accepte les espaces, lettres, chiffres, _, + - * / et .
    return re.sub(r"\{([^{}]+)\}", _replace, template)