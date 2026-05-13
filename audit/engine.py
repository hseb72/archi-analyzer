"""
Moteur d'audit — version 2, conforme à ArchitectureDescriptionLanguage v1.

Structure :
- Chaque règle (fichier YAML dans rules/) référence un `check_type`
- Le `check_type` est une fonction Python enregistrée via @register_check
- Le check reçoit (model, params, context) et retourne une liste de Finding

Le modèle est plat (localisations, hostings, vpcs, networkZones, containers,
frameworkMiddlewares, components, serviceZones, services, externalApplications,
flows). Les checks utilisent l'index id->objet construit une fois.
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable

import yaml

from model.model_io import (
    build_index, effective_data_classification, SECURED_PROTOCOLS,
)


DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
VALID_SEVERITIES = set(SEVERITY_ORDER.keys())


# =============================================================================
# Structures
# =============================================================================

@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    description: str
    affected: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    description: str
    enabled: bool
    check_type: str
    check_params: dict
    category: str = "general"
    rationale: str = ""
    remediation: str = ""
    tags: list[str] = field(default_factory=list)
    source_path: str | None = None

    def to_yaml_dict(self) -> dict:
        d = {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "enabled": self.enabled,
            "description": self.description,
        }
        if self.rationale:
            d["rationale"] = self.rationale
        if self.remediation:
            d["remediation"] = self.remediation
        if self.tags:
            d["tags"] = self.tags
        d["check"] = {"type": self.check_type, **self.check_params}
        return d


# =============================================================================
# Chargement / sauvegarde des règles
# =============================================================================

def load_rules(rules_dir: Path | str = DEFAULT_RULES_DIR) -> list[Rule]:
    rules_dir = Path(rules_dir)
    if not rules_dir.exists():
        return []
    rules = []
    for path in sorted(rules_dir.glob("*.yaml")) + sorted(rules_dir.glob("*.yml")):
        if path.name.startswith("_"):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            rule = _validate_and_build_rule(data, source_path=str(path))
            rules.append(rule)
        except Exception as e:
            rules.append(Rule(
                id=path.stem,
                title=f"⚠️ Règle invalide : {path.name}",
                severity="info",
                description=f"Erreur de chargement : {e}",
                enabled=False,
                check_type="_invalid",
                check_params={},
                category="error",
                source_path=str(path),
            ))
    return rules


def save_rule(rule: Rule, rules_dir: Path | str = DEFAULT_RULES_DIR) -> Path:
    rules_dir = Path(rules_dir)
    rules_dir.mkdir(parents=True, exist_ok=True)
    target = Path(rule.source_path) if rule.source_path else rules_dir / f"{rule.id}.yaml"
    with open(target, "w", encoding="utf-8") as f:
        yaml.dump(rule.to_yaml_dict(), f,
                  sort_keys=False, allow_unicode=True, default_flow_style=False)
    rule.source_path = str(target)
    return target


def delete_rule(rule: Rule) -> bool:
    if not rule.source_path:
        return False
    p = Path(rule.source_path)
    if p.exists():
        p.unlink()
        return True
    return False


def _validate_and_build_rule(data: dict, source_path: str | None = None) -> Rule:
    if not isinstance(data, dict):
        raise ValueError("Le fichier doit contenir un dict YAML.")
    for required in ("id", "title", "severity", "description", "check"):
        if required not in data:
            raise ValueError(f"Champ requis manquant : '{required}'")
    severity = data["severity"]
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"severity invalide : '{severity}'")
    check = data["check"]
    if not isinstance(check, dict) or "type" not in check:
        raise ValueError("`check` doit être un dict avec un champ `type`")
    check_type = check["type"]
    check_params = {k: v for k, v in check.items() if k != "type"}
    return Rule(
        id=data["id"], title=data["title"], severity=severity,
        description=data["description"],
        enabled=bool(data.get("enabled", True)),
        check_type=check_type, check_params=check_params,
        category=data.get("category", "general"),
        rationale=data.get("rationale", ""),
        remediation=data.get("remediation", ""),
        tags=data.get("tags", []),
        source_path=source_path,
    )


# =============================================================================
# Registry des checks
# =============================================================================

CheckFunc = Callable[[dict, dict, dict], list[Finding]]
CHECK_FUNCTIONS: dict[str, CheckFunc] = {}


def register_check(check_type: str):
    def decorator(func: CheckFunc):
        CHECK_FUNCTIONS[check_type] = func
        return func
    return decorator


# =============================================================================
# Contexte commun à tous les checks
# =============================================================================

def build_context(model: dict) -> dict:
    """
    Pré-calcule des structures utilisées par les checks :
    - index : id -> (section, item)
    - by_section : section -> [items]
    - flow_endpoints : flow_id -> {from: item, to: item, through: item|None}
    - container_zone : container_id -> NetworkZone item
    - networkzone_hosting : nz_id -> Hosting item
    """
    index = build_index(model)
    by_section = {}
    for section in (
        "localisations", "hostings", "vpcs", "networkZones",
        "containers", "frameworkMiddlewares", "components",
        "serviceZones", "services", "externalApplications", "flows",
    ):
        by_section[section] = model.get(section) or []

    # Helper pour résoudre une référence
    def resolve(ref):
        return index.get(ref, (None, None))[1]

    # Flow endpoints résolus
    flow_endpoints = {}
    for f in by_section["flows"]:
        if not isinstance(f, dict):
            continue
        flow_endpoints[f.get("id")] = {
            "from": resolve(f.get("from")),
            "to": resolve(f.get("to")),
            "through": resolve(f.get("through")) if f.get("through") else None,
            "from_section": index.get(f.get("from"), (None, None))[0],
            "to_section": index.get(f.get("to"), (None, None))[0],
        }

    # Container -> NetworkZone
    container_zone = {}
    for c in by_section["containers"]:
        if isinstance(c, dict):
            container_zone[c.get("id")] = resolve(c.get("zone"))

    # Helper : pour un endpoint quelconque, retrouve le container racine
    # (utile pour parler de "zone du flux source")
    def root_container_for(item, section):
        """Remonte la chaîne Component -> Framework -> Container."""
        if item is None:
            return None
        if section == "containers":
            return item
        if section == "frameworkMiddlewares":
            return resolve(item.get("container"))
        if section == "components":
            fw = resolve(item.get("frameworkMiddleware"))
            if fw:
                return resolve(fw.get("container"))
        return None

    # Helper : zone d'un endpoint (container, service ou external)
    def zone_for_endpoint(item, section):
        """
        Retourne (zone_kind, zone_item) :
        - zone_kind ∈ {'networkZone', 'serviceZone', 'external', None}
        """
        if item is None:
            return (None, None)
        if section in ("containers", "frameworkMiddlewares", "components"):
            cont = root_container_for(item, section)
            if cont:
                return ("networkZone", resolve(cont.get("zone")))
        if section == "services":
            return ("serviceZone", resolve(item.get("zone")))
        if section == "externalApplications":
            return ("external", None)
        return (None, None)

    return {
        "model": model,
        "index": index,
        "by_section": by_section,
        "flow_endpoints": flow_endpoints,
        "container_zone": container_zone,
        "resolve": resolve,
        "root_container_for": root_container_for,
        "zone_for_endpoint": zone_for_endpoint,
        "application": model.get("application") or {},
    }


def _label(item):
    if not item:
        return "?"
    return item.get("name") or item.get("label") or item.get("id") or "?"


def _normalize_yes_no(value):
    if value is True: return "Yes"
    if value is False: return "No"
    return value


def _is_secured(flow):
    return _normalize_yes_no(flow.get("isSecured")) == "Yes" \
           or flow.get("protocol") in SECURED_PROTOCOLS


# =============================================================================
# CHECKS — version langage v2
# =============================================================================

@register_check("flow_unsecured")
def check_flow_unsecured(model: dict, params: dict, ctx: dict) -> list[Finding]:
    """Détecte les flux où isSecured != 'Yes' (et protocole non sécurisé)."""
    findings = []
    for f in ctx["by_section"]["flows"]:
        if not isinstance(f, dict):
            continue
        if _is_secured(f):
            continue
        ep = ctx["flow_endpoints"][f["id"]]
        src_label = _label(ep["from"])
        dst_label = _label(ep["to"])
        proto = f.get("protocol", "?")
        findings.append(Finding(
            rule_id="", severity="high",
            title="Flux non sécurisé",
            description=(
                f"Le flux {proto} entre « {src_label} » et « {dst_label} » "
                f"n'est pas sécurisé (isSecured = '{f.get('isSecured')}')."
            ),
            affected=[f.get("from", ""), f.get("to", "")],
        ))
    return findings


@register_check("flow_crosses_networkzone_without_gateway")
def check_flow_crosses_nz(model: dict, params: dict, ctx: dict) -> list[Finding]:
    """
    Détecte les flux qui changent de NetworkZone sans passer par un Service
    (gateway, proxy, file gateway). Les firewalls sont implicites et ne
    nécessitent pas d'être modélisés.
    """
    findings = []
    ignore_managed_targets = params.get("ignore_managed_targets", True)

    for f in ctx["by_section"]["flows"]:
        if not isinstance(f, dict):
            continue
        ep = ctx["flow_endpoints"][f["id"]]
        src_kind, src_zone = ctx["zone_for_endpoint"](ep["from"], ep["from_section"])
        dst_kind, dst_zone = ctx["zone_for_endpoint"](ep["to"], ep["to_section"])

        # On regarde seulement les flux entre NetworkZones différentes
        if src_kind != "networkZone" or dst_kind != "networkZone":
            continue
        if not src_zone or not dst_zone:
            continue
        if src_zone.get("id") == dst_zone.get("id"):
            continue

        # La cible est-elle un service managé ?
        if ignore_managed_targets and ep["to_section"] == "services":
            if ep["to"].get("type") == "Managed":
                continue

        # Le flux a-t-il un through ?
        if ep["through"]:
            continue

        src_zone_name = src_zone.get("name", "?")
        dst_zone_name = dst_zone.get("name", "?")
        findings.append(Finding(
            rule_id="", severity="high",
            title="Franchissement de NetworkZone sans gateway",
            description=(
                f"Le flux entre « {_label(ep['from'])} » (zone {src_zone_name}) "
                f"et « {_label(ep['to'])} » (zone {dst_zone_name}) ne passe "
                f"par aucun Service (gateway, proxy, file gateway)."
            ),
            affected=[f.get("from", ""), f.get("to", "")],
        ))
    return findings


@register_check("protocol_blacklist")
def check_protocol_blacklist(model: dict, params: dict, ctx: dict) -> list[Finding]:
    findings = []
    blacklist = {str(p).lower() for p in params.get("protocols", [])}
    if not blacklist:
        return findings
    for f in ctx["by_section"]["flows"]:
        if not isinstance(f, dict):
            continue
        if str(f.get("protocol", "")).lower() in blacklist:
            ep = ctx["flow_endpoints"][f["id"]]
            findings.append(Finding(
                rule_id="", severity="high",
                title=f"Protocole déconseillé : {f.get('protocol')}",
                description=(
                    f"Le flux entre « {_label(ep['from'])} » et "
                    f"« {_label(ep['to'])} » utilise {f.get('protocol')}, "
                    f"considéré comme non sécurisé."
                ),
                affected=[f.get("from", ""), f.get("to", "")],
            ))
    return findings


@register_check("container_tier_production_min_az")
def check_tier_prod_az(model: dict, params: dict, ctx: dict) -> list[Finding]:
    findings = []
    for c in ctx["by_section"]["containers"]:
        if not isinstance(c, dict):
            continue
        if c.get("tier") not in {"P", "PA", "PAD"}:
            continue
        deployment = c.get("deployment", "")
        if deployment not in {"Multi-AZ", "Multi-Region"}:
            findings.append(Finding(
                rule_id="", severity="medium",
                title="Tier production sans déploiement multi-AZ",
                description=(
                    f"Le container « {c.get('name')}» (tier {c.get('tier')}) "
                    f"a deployment = '{deployment}', alors qu'un "
                    f"déploiement multi-AZ est attendu."
                ),
                affected=[c.get("id", "")],
            ))
    return findings


@register_check("application_critical_requires_drp")
def check_app_drp(model: dict, params: dict, ctx: dict) -> list[Finding]:
    findings = []
    app = ctx["application"]
    if app.get("continuitylevel") in {"Important", "Critical"} \
            and _normalize_yes_no(app.get("drp")) != "Yes":
        findings.append(Finding(
            rule_id="", severity="high",
            title="Application critique sans DRP",
            description=(
                f"L'application '{app.get('name')}' a un niveau de "
                f"continuité '{app.get('continuitylevel')}' mais "
                f"drp = '{app.get('drp')}'. Un DRP est attendu."
            ),
            affected=[app.get("id", "")],
        ))
    return findings


@register_check("sensitive_component_exposed")
def check_sensitive_exposed(model: dict, params: dict, ctx: dict) -> list[Finding]:
    """
    Les composants/services sensibles ne doivent pas avoir de flux entrant
    direct depuis une ExternalApplication (Internet, partenaire).

    Catalogue de noms "sensibles" (sous-chaîne, case-insensitive) configurable
    via le paramètre `sensitive_keywords`.
    """
    default_keywords = [
        "postgres", "mysql", "oracle", "db2", "exacc", "mongo", "redis",
        "vault", "ldap", "active directory", "kerberos",
        "backup", "siem", "splunk",
    ]
    keywords = [k.lower() for k in params.get("sensitive_keywords", default_keywords)]
    findings = []

    for f in ctx["by_section"]["flows"]:
        if not isinstance(f, dict):
            continue
        ep = ctx["flow_endpoints"][f["id"]]
        if ep["from_section"] != "externalApplications":
            continue
        # Cible sensible ?
        target = ep["to"]
        if not target:
            continue
        target_name = (target.get("name") or "").lower()
        if not any(kw in target_name for kw in keywords):
            continue
        # Si un through existe et est de type Group/Managed, c'est OK
        if ep["through"]:
            continue
        findings.append(Finding(
            rule_id="", severity="critical",
            title="Composant sensible exposé directement",
            description=(
                f"« {_label(target)} » est joignable directement depuis "
                f"« {_label(ep['from'])} » sans passer par un Service."
            ),
            affected=[f.get("to", "")],
        ))
    return findings


@register_check("data_classification_flow_must_be_secured")
def check_classified_flow(model: dict, params: dict, ctx: dict) -> list[Finding]:
    """
    Tout flux source ou cible d'un composant marqué Confidential/Secret
    (effective_data_classification) doit être sécurisé.
    """
    findings = []
    app = ctx["application"]
    classified_levels = set(
        params.get("classifications", ["Confidential", "Secret"])
    )

    def is_classified(item, section):
        if section != "components":
            return False
        dc = effective_data_classification(item, app)
        return dc in classified_levels

    for f in ctx["by_section"]["flows"]:
        if not isinstance(f, dict):
            continue
        ep = ctx["flow_endpoints"][f["id"]]
        src_classified = is_classified(ep["from"], ep["from_section"])
        dst_classified = is_classified(ep["to"], ep["to_section"])
        if not (src_classified or dst_classified):
            continue
        if _is_secured(f):
            continue
        findings.append(Finding(
            rule_id="", severity="high",
            title="Flux concernant une donnée classifiée non sécurisé",
            description=(
                f"Le flux {f.get('protocol')} entre « {_label(ep['from'])} » "
                f"et « {_label(ep['to'])} » manipule une donnée classifiée "
                f"mais n'est pas sécurisé."
            ),
            affected=[f.get("from", ""), f.get("to", "")],
        ))
    return findings


@register_check("composite_constraint")
def check_composite(model: dict, params: dict, ctx: dict) -> list[Finding]:
    """
    Règle métier composable (langage v2).

    applies_to:
      flows: { ... sélecteurs ... }     # OU
      containers: { ... }               # OU
      components: { ... }               # OU
      services: { ... }

    require: { ... contraintes }
    forbid:  { ... contraintes }
    message: gabarit avec {flow}, {node}, etc.

    Sélecteurs flow :
      source_kind_in / target_kind_in : ['container','framework','component','service','external']
      source_service_type_in / target_service_type_in : ['Group','Managed']
      source_zone_in / target_zone_in : noms de NetworkZone ou ServiceZone
      source_zone_not_in / target_zone_not_in
      source_container_tier_in / target_container_tier_in
      source_hosting_in / target_hosting_in : noms d'Hosting
      protocol_in / encrypted_eq / has_through

    Contraintes require/forbid flow :
      through_kind_in : ['service']  (toujours Service en v2)
      through_service_type_in : ['Group','Managed']
      through_id_in : ['SVC-...']
      through_name_contains_any : ['Apigee','WAF']  (sous-chaîne casse insensible)
      encrypted_eq / protocol_in / source_zone_eq / target_zone_eq

    Sélecteurs node (containers/components/services/etc) :
      type_in, tier_in, zone_in, name_contains_any
      hosting_name_in, vpc_type_in
      attribute_eq: { key: value }

    Contraintes node :
      min_occurrence: N
      deployment_in
      resilience_in
      effective_classification_in
      delivery_model_eq (équivalent : type_eq pour Service)
    """
    applies_to = params.get("applies_to") or {}
    require = params.get("require") or {}
    forbid = params.get("forbid") or {}
    message_template = params.get("message") or "Contrainte non respectée : {element}"

    findings = []

    # --- Sélection des flows ----------------------------------------------
    if "flows" in applies_to:
        sel = applies_to["flows"]
        for f in ctx["by_section"]["flows"]:
            if not isinstance(f, dict):
                continue
            if not _flow_matches(f, sel, ctx):
                continue
            if not _flow_satisfies(f, require, ctx, mode="require"):
                findings.append(_flow_finding(f, message_template, ctx))
                continue
            if forbid and not _flow_satisfies(f, forbid, ctx, mode="forbid"):
                findings.append(_flow_finding(f, message_template, ctx))

    # --- Sélection des nodes (containers / components / services) --------
    for section in ("containers", "components", "services"):
        if section in applies_to:
            sel = applies_to[section]
            for n in ctx["by_section"][section]:
                if not isinstance(n, dict):
                    continue
                if not _node_matches(n, section, sel, ctx):
                    continue
                if not _node_satisfies(n, section, require, ctx, mode="require"):
                    findings.append(_node_finding(n, message_template))
                    continue
                if forbid and not _node_satisfies(n, section, forbid, ctx, mode="forbid"):
                    findings.append(_node_finding(n, message_template))

    return findings


# =============================================================================
# Helpers pour composite_constraint
# =============================================================================

_KIND_TO_SECTION = {
    "container": "containers",
    "framework": "frameworkMiddlewares",
    "component": "components",
    "service": "services",
    "external": "externalApplications",
}


def _endpoint_kind(section):
    """Inverse du mapping ci-dessus."""
    for k, v in _KIND_TO_SECTION.items():
        if v == section:
            return k
    return None


def _endpoint_zone_name(item, section, ctx) -> str | None:
    kind, zone = ctx["zone_for_endpoint"](item, section)
    if zone:
        return zone.get("name") or zone.get("id")
    return None


def _endpoint_hosting_name(item, section, ctx) -> str | None:
    kind, zone = ctx["zone_for_endpoint"](item, section)
    if not zone:
        return None
    host = ctx["resolve"](zone.get("hosting"))
    if host:
        return host.get("name")
    return None


def _endpoint_container_tier(item, section, ctx) -> str | None:
    if section in ("containers", "frameworkMiddlewares", "components"):
        cont = ctx["root_container_for"](item, section)
        if cont:
            return cont.get("tier")
    return None


def _flow_matches(flow, sel, ctx):
    ep = ctx["flow_endpoints"][flow["id"]]
    src, src_sec = ep["from"], ep["from_section"]
    dst, dst_sec = ep["to"], ep["to_section"]

    if "source_kind_in" in sel and _endpoint_kind(src_sec) not in sel["source_kind_in"]:
        return False
    if "target_kind_in" in sel and _endpoint_kind(dst_sec) not in sel["target_kind_in"]:
        return False
    if "source_service_type_in" in sel:
        if src_sec != "services" or src.get("type") not in sel["source_service_type_in"]:
            return False
    if "target_service_type_in" in sel:
        if dst_sec != "services" or dst.get("type") not in sel["target_service_type_in"]:
            return False
    if "source_zone_in" in sel:
        if _endpoint_zone_name(src, src_sec, ctx) not in sel["source_zone_in"]:
            return False
    if "source_zone_not_in" in sel:
        if _endpoint_zone_name(src, src_sec, ctx) in sel["source_zone_not_in"]:
            return False
    if "target_zone_in" in sel:
        if _endpoint_zone_name(dst, dst_sec, ctx) not in sel["target_zone_in"]:
            return False
    if "target_zone_not_in" in sel:
        if _endpoint_zone_name(dst, dst_sec, ctx) in sel["target_zone_not_in"]:
            return False
    if "source_container_tier_in" in sel:
        if _endpoint_container_tier(src, src_sec, ctx) not in sel["source_container_tier_in"]:
            return False
    if "target_container_tier_in" in sel:
        if _endpoint_container_tier(dst, dst_sec, ctx) not in sel["target_container_tier_in"]:
            return False
    if "source_hosting_in" in sel:
        if _endpoint_hosting_name(src, src_sec, ctx) not in sel["source_hosting_in"]:
            return False
    if "target_hosting_in" in sel:
        if _endpoint_hosting_name(dst, dst_sec, ctx) not in sel["target_hosting_in"]:
            return False
    if "protocol_in" in sel:
        if flow.get("protocol") not in sel["protocol_in"]:
            return False
    if "encrypted_eq" in sel and _is_secured(flow) != bool(sel["encrypted_eq"]):
        return False
    if "has_through" in sel:
        has = bool(flow.get("through"))
        if has != bool(sel["has_through"]):
            return False
    return True


def _flow_satisfies(flow, constraints, ctx, mode="require"):
    if not constraints:
        return True
    ep = ctx["flow_endpoints"][flow["id"]]
    through = ep["through"]
    results = []

    if "through_kind_in" in constraints:
        # En v2, through est toujours un Service, mais on garde la généricité
        through_sec = ctx["index"].get(flow.get("through", ""), (None, None))[0]
        results.append(_endpoint_kind(through_sec) in constraints["through_kind_in"]
                       if through_sec else False)
    if "through_service_type_in" in constraints:
        results.append(
            bool(through) and through.get("type") in constraints["through_service_type_in"]
        )
    if "through_id_in" in constraints:
        results.append(flow.get("through") in constraints["through_id_in"])
    if "through_name_contains_any" in constraints:
        name = (through or {}).get("name", "").lower()
        results.append(any(kw.lower() in name
                          for kw in constraints["through_name_contains_any"]))
    if "encrypted_eq" in constraints:
        results.append(_is_secured(flow) == bool(constraints["encrypted_eq"]))
    if "protocol_in" in constraints:
        results.append(flow.get("protocol") in constraints["protocol_in"])
    if "source_zone_eq" in constraints:
        results.append(_endpoint_zone_name(ep["from"], ep["from_section"], ctx)
                       == constraints["source_zone_eq"])
    if "target_zone_eq" in constraints:
        results.append(_endpoint_zone_name(ep["to"], ep["to_section"], ctx)
                       == constraints["target_zone_eq"])

    if mode == "require":
        return all(results) if results else True
    else:
        return not any(results) if results else True


def _node_matches(node, section, sel, ctx):
    if "type_in" in sel:
        if node.get("type") not in sel["type_in"]:
            return False
    if "tier_in" in sel and section == "containers":
        if node.get("tier") not in sel["tier_in"]:
            return False
    if "zone_in" in sel:
        if section == "containers":
            zone = ctx["resolve"](node.get("zone"))
            zname = (zone or {}).get("name") if zone else None
            if zname not in sel["zone_in"]:
                return False
        elif section == "services":
            zone = ctx["resolve"](node.get("zone"))
            zname = (zone or {}).get("name") if zone else None
            if zname not in sel["zone_in"]:
                return False
    if "name_contains_any" in sel:
        name = (node.get("name") or "").lower()
        if not any(kw.lower() in name for kw in sel["name_contains_any"]):
            return False
    if "hosting_name_in" in sel:
        if section == "containers":
            zone = ctx["resolve"](node.get("zone"))
            if zone:
                host = ctx["resolve"](zone.get("hosting"))
                if not host or host.get("name") not in sel["hosting_name_in"]:
                    return False
        elif section == "services":
            zone = ctx["resolve"](node.get("zone"))
            if zone:
                host = ctx["resolve"](zone.get("hosting"))
                if not host or host.get("name") not in sel["hosting_name_in"]:
                    return False
    if "attribute_eq" in sel:
        for k, v in sel["attribute_eq"].items():
            if node.get(k) != v:
                return False
    return True


def _node_satisfies(node, section, constraints, ctx, mode="require"):
    if not constraints:
        return True
    results = []
    if "min_occurrence" in constraints and section == "containers":
        try:
            occ = int(node.get("occurrence", 0))
        except (TypeError, ValueError):
            occ = 0
        results.append(occ >= int(constraints["min_occurrence"]))
    if "deployment_in" in constraints and section == "containers":
        results.append(node.get("deployment") in constraints["deployment_in"])
    if "resilience_in" in constraints and section == "containers":
        results.append(node.get("resilienceType") in constraints["resilience_in"])
    if "effective_classification_in" in constraints and section == "components":
        dc = effective_data_classification(node, ctx["application"])
        results.append(dc in constraints["effective_classification_in"])
    if "service_type_eq" in constraints and section == "services":
        results.append(node.get("type") == constraints["service_type_eq"])

    if mode == "require":
        return all(results) if results else True
    else:
        return not any(results) if results else True


def _flow_finding(flow, template, ctx):
    ep = ctx["flow_endpoints"][flow["id"]]
    src_label = _label(ep["from"])
    dst_label = _label(ep["to"])
    msg = template
    msg = msg.replace("{flow}", f"{src_label} → {dst_label}")
    msg = msg.replace("{flow.from}", src_label)
    msg = msg.replace("{flow.to}", dst_label)
    msg = msg.replace("{flow.protocol}", flow.get("protocol", "?"))
    return Finding(
        rule_id="", severity="medium",
        title="Contrainte métier non respectée",
        description=msg,
        affected=[flow.get("from", ""), flow.get("to", "")],
    )


def _node_finding(node, template):
    msg = template
    msg = msg.replace("{node}", node.get("name", "?"))
    msg = msg.replace("{node.id}", node.get("id", ""))
    msg = msg.replace("{node.type}", str(node.get("type", "")))
    return Finding(
        rule_id="", severity="medium",
        title="Contrainte métier non respectée",
        description=msg,
        affected=[node.get("id", "")],
    )


# =============================================================================
# Schéma des paramètres par check (pour l'aide UI)
# =============================================================================

CHECK_PARAM_SCHEMAS = {
    "flow_unsecured": {},
    "flow_crosses_networkzone_without_gateway": {
        "ignore_managed_targets": {
            "type": "bool", "default": True,
            "description": "Ignore les flux dont la cible est un Service Managed.",
        },
    },
    "protocol_blacklist": {
        "protocols": {
            "type": "list[str]", "required": True,
            "description": "Liste de protocoles interdits (ex: http, telnet, ftp).",
        },
    },
    "container_tier_production_min_az": {},
    "application_critical_requires_drp": {},
    "sensitive_component_exposed": {
        "sensitive_keywords": {
            "type": "list[str]", "default": None,
            "description": "Mots-clés pour identifier un composant sensible.",
        },
    },
    "data_classification_flow_must_be_secured": {
        "classifications": {
            "type": "list[str]", "default": ["Confidential", "Secret"],
            "description": "Niveaux de classification à protéger.",
        },
    },
    "composite_constraint": {
        "applies_to": {
            "type": "dict", "required": True,
            "description": (
                "Sélecteur. Contient `flows:`, `containers:`, `components:` "
                "ou `services:` avec leurs filtres."
            ),
        },
        "require": {
            "type": "dict", "default": {},
            "description": "Contraintes que les éléments DOIVENT satisfaire.",
        },
        "forbid": {
            "type": "dict", "default": {},
            "description": "Contraintes qui ne DOIVENT PAS être satisfaites.",
        },
        "message": {
            "type": "str", "default": "Contrainte non respectée : {element}",
            "description": (
                "Gabarit. Placeholders : {flow}, {flow.from}, {flow.to}, "
                "{flow.protocol}, {node}, {node.id}, {node.type}."
            ),
        },
    },
}


def get_check_param_schema(check_type: str) -> dict:
    return CHECK_PARAM_SCHEMAS.get(check_type, {})


# =============================================================================
# EXÉCUTION
# =============================================================================

def run_audit(model: dict, rules: list[Rule] | None = None) -> list[Finding]:
    if rules is None:
        rules = load_rules()

    try:
        ctx = build_context(model)
    except Exception as e:
        return [Finding(
            rule_id="ERR", severity="info",
            title="Modèle non chargeable",
            description=f"Erreur de construction du contexte : {e}",
        )]

    all_findings: list[Finding] = []
    for rule in rules:
        if not rule.enabled:
            continue
        check_func = CHECK_FUNCTIONS.get(rule.check_type)
        if not check_func:
            all_findings.append(Finding(
                rule_id=rule.id, severity="info",
                title=f"Type de check inconnu : {rule.check_type}",
                description=(
                    f"La règle « {rule.title} » référence le check "
                    f"« {rule.check_type} » non implémenté."
                ),
            ))
            continue
        try:
            findings = check_func(model, rule.check_params, ctx)
            for f in findings:
                f.rule_id = rule.id
                f.severity = rule.severity
            all_findings.extend(findings)
        except Exception as e:
            all_findings.append(Finding(
                rule_id=rule.id, severity="info",
                title=f"Erreur d'exécution de la règle {rule.id}",
                description=str(e),
            ))

    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return all_findings
