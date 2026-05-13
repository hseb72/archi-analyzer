"""
Lecture, écriture et validation du modèle descriptif conforme à
ArchitectureDescriptionLanguage v1.

Le modèle est plat : sections séparées (localisations, hostings, vpcs,
networkZones, containers, ...). Les containments sont exprimés via les
attributs (container.zone, framework.container, etc.).

La validation applique le bloc Constraints du langage et retourne une
liste de tuples (severity, path, message) :
    severity ∈ {"error", "warning"}
    path     : chemin pointant l'élément fautif (ex: "containers[3].tier")
    message  : description lisible
"""

from __future__ import annotations
import re
from pathlib import Path
from typing import Any

import yaml


# =============================================================================
# Énumérations issues du bloc Constraints
# =============================================================================

CONFIDENTIALITY = {"Public", "Internal", "Confidential", "Secret"}
INTEGRITY = {"Low", "Medium", "High", "Critical"}
AVAILABILITY = INTEGRITY
TRACEABILITY = INTEGRITY
CONTINUITY = {"None", "Standard", "Important", "Critical"}
DRP = {"Yes", "No"}
EXPOSITION = {"Internet", "Intranet", "Partner", "Internal"}

LOCALISATION_NAMES = {"Internet", "Intranet", "Datacenters"}
HOSTING_NAMES = {
    "Dry", "sMZR", "dMZR", "FSCloud", "FSCloud 3P",
    "OCI", "Amazon", "Azure", "Google", "OVH", "any", "...",
}
HOSTING_NAMES_DATACENTERS = {"Dry", "sMZR", "dMZR", "FSCloud"}
CLOUD_TYPES = {"N/A", 1, 2, 3, 4, 5}

VPC_TYPES = {"N/A", "Prezi", "Restricted", "Network", "Unknown"}
NZ_NAMES = {
    "Kubernetes Namespace", "L1-P", "L1-R", "L1-V", "L1-RW", "L1-PAD",
    "L2-HE", "L2-LE", "ISZ-IN", "ISZ-OUT", "NSZ", "ISZ-BIDIR", "MicroSeg",
}
CONTAINER_TYPES = {"POD", "VSI", "VM", "Baremetal", "Mainframe"}
CONTAINER_TIERS = {"P", "A", "D", "PA", "PAD", "AD"}
RESILIENCE_TYPES = {
    "None", "Active-Active", "Active-Passive", "Clustered", "Backup-Restore",
}
DEPLOYMENT_MODES = {"Single", "Multi-AZ", "Multi-Region", "Manual", "Automated"}
YES_NO = {"Yes", "No"}
SERVICE_ZONE_NAMES = {"Group Services", "Managed Services", "Any"}
SERVICE_TYPES = {"Group", "Managed"}
PROTOCOLS = {
    "http", "https", "mq", "cft", "smtp", "smtps",
    "sftp", "ftps", "jdbc", "tcp", "udp", "api",
}
SECURED_PROTOCOLS = {"https", "smtps", "sftp", "ftps"}

# Sections du modèle (ordre = ordre de la hiérarchie de Composition)
SECTIONS_SINGLE = ("schema", "application")
SECTIONS_LIST = (
    "localisations", "hostings", "vpcs", "networkZones",
    "containers", "frameworkMiddlewares", "components",
    "serviceZones", "services", "externalApplications", "flows",
)


_DURATION_RE = re.compile(r"^\d+\s*(m|h|d|min|mn)$", re.IGNORECASE)


# =============================================================================
# Issue : un problème de validation
# =============================================================================

class ValidationIssue:
    __slots__ = ("severity", "path", "message")

    def __init__(self, severity: str, path: str, message: str):
        self.severity = severity
        self.path = path
        self.message = message

    def __repr__(self):
        return f"[{self.severity.upper()}] {self.path}: {self.message}"


# =============================================================================
# IO
# =============================================================================

def load_model(path: Path | str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def save_model(model: dict, path: Path | str) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        yaml.dump(model, f, sort_keys=False, allow_unicode=True,
                  default_flow_style=False)
    return p


# =============================================================================
# Index utilitaires
# =============================================================================

def build_index(model: dict) -> dict:
    """Construit un index id → objet pour les références croisées."""
    index = {}
    for section in SECTIONS_LIST:
        for item in model.get(section, []) or []:
            if isinstance(item, dict) and item.get("id"):
                index[item["id"]] = (section, item)
    return index


# =============================================================================
# Validation principale
# =============================================================================

def validate_model(model: dict) -> list[ValidationIssue]:
    """
    Valide le modèle complet. Retourne tous les problèmes détectés.
    Une `error` indique une violation du langage ; un `warning`
    signale une incohérence ou une bonne pratique non respectée.
    """
    issues: list[ValidationIssue] = []

    if not isinstance(model, dict):
        return [ValidationIssue("error", "", "Le modèle doit être un dict.")]

    # 1) Structure générale
    _validate_structure(model, issues)

    # 2) Schema + Application (singletons)
    _validate_schema(model.get("schema"), issues)
    application = model.get("application") or {}
    _validate_application(application, issues)

    # 3) Index pour références croisées
    index = build_index(model)
    _check_unique_ids(model, issues)

    # 4) Sections en liste
    _validate_localisations(model.get("localisations") or [], issues)

    loc_index = {l.get("id"): l for l in (model.get("localisations") or [])
                 if isinstance(l, dict)}
    _validate_hostings(model.get("hostings") or [], loc_index, issues)

    host_index = {h.get("id"): h for h in (model.get("hostings") or [])
                  if isinstance(h, dict)}
    vpc_list = model.get("vpcs") or []
    _validate_vpcs(vpc_list, issues)
    vpc_index = {v.get("id"): v for v in vpc_list if isinstance(v, dict)}

    nz_list = model.get("networkZones") or []
    _validate_networkZones(nz_list, host_index, vpc_index, issues)
    nz_index = {z.get("id"): z for z in nz_list if isinstance(z, dict)}

    cont_list = model.get("containers") or []
    _validate_containers(cont_list, nz_index, issues)
    cont_index = {c.get("id"): c for c in cont_list if isinstance(c, dict)}

    fw_list = model.get("frameworkMiddlewares") or []
    _validate_frameworks(fw_list, cont_index, issues)
    fw_index = {f.get("id"): f for f in fw_list if isinstance(f, dict)}

    cmp_list = model.get("components") or []
    _validate_components(cmp_list, fw_index, application, issues)

    sz_list = model.get("serviceZones") or []
    _validate_serviceZones(sz_list, host_index, issues)
    sz_index = {s.get("id"): s for s in sz_list if isinstance(s, dict)}

    svc_list = model.get("services") or []
    _validate_services(svc_list, sz_index, issues)

    ext_list = model.get("externalApplications") or []
    _validate_externalApplications(ext_list, issues)

    flow_list = model.get("flows") or []
    _validate_flows(flow_list, index, issues)

    return issues


def has_errors(issues: list[ValidationIssue]) -> bool:
    return any(i.severity == "error" for i in issues)


def split_issues(issues: list[ValidationIssue]) -> tuple[list, list]:
    errors = [i for i in issues if i.severity == "error"]
    warnings = [i for i in issues if i.severity == "warning"]
    return errors, warnings


# =============================================================================
# Sous-validateurs
# =============================================================================

def _err(issues, path, msg):
    issues.append(ValidationIssue("error", path, msg))


def _warn(issues, path, msg):
    issues.append(ValidationIssue("warning", path, msg))


def _check_required(item, path, required, issues):
    for k in required:
        if k not in item or item.get(k) in (None, ""):
            _err(issues, f"{path}.{k}", f"Champ requis manquant.")


def _normalize_yes_no(value):
    """YAML interprète Yes/No non quotés comme booléens. On normalise."""
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    return value


def _check_in(value, allowed, path, issues, *, optional=False):
    if value is None and optional:
        return
    # Normalisation pour les ensembles Yes/No
    if allowed == YES_NO or allowed == DRP:
        value = _normalize_yes_no(value)
    if value not in allowed:
        _err(issues, path,
             f"Valeur '{value}' invalide. Attendu : un de {sorted(map(str, allowed))}.")


def _validate_structure(model, issues):
    for s in SECTIONS_SINGLE:
        if s in model and not isinstance(model[s], dict):
            _err(issues, s, f"Doit être un objet, pas {type(model[s]).__name__}.")
    for s in SECTIONS_LIST:
        if s in model and model[s] is not None and not isinstance(model[s], list):
            _err(issues, s, f"Doit être une liste, pas {type(model[s]).__name__}.")


def _check_unique_ids(model, issues):
    seen: dict[str, str] = {}
    for section in SECTIONS_LIST:
        for i, item in enumerate(model.get(section) or []):
            if not isinstance(item, dict):
                continue
            iid = item.get("id")
            if not iid:
                continue
            if iid in seen:
                _err(issues, f"{section}[{i}].id",
                     f"Id '{iid}' déjà utilisé dans {seen[iid]}.")
            else:
                seen[iid] = section


def _validate_schema(schema, issues):
    if schema is None:
        _err(issues, "schema", "Bloc `schema` requis.")
        return
    _check_required(schema, "schema",
                    ["id", "filename", "currentVersion", "currentStatus"], issues)


def _validate_application(app, issues):
    if not app:
        _err(issues, "application", "Bloc `application` requis (un seul par schéma).")
        return
    required = ["id", "code", "name", "shortname", "confidentiality", "integrity",
                "availability", "traceability", "continuitylevel", "drp",
                "rto", "rpo", "entity", "metier", "technicalArchitect"]
    _check_required(app, "application", required, issues)

    _check_in(app.get("confidentiality"), CONFIDENTIALITY,
              "application.confidentiality", issues)
    _check_in(app.get("integrity"), INTEGRITY,
              "application.integrity", issues)
    _check_in(app.get("availability"), AVAILABILITY,
              "application.availability", issues)
    _check_in(app.get("traceability"), TRACEABILITY,
              "application.traceability", issues)
    _check_in(app.get("continuitylevel"), CONTINUITY,
              "application.continuitylevel", issues)
    _check_in(app.get("drp"), DRP, "application.drp", issues)
    _check_in(app.get("exposition"), EXPOSITION,
              "application.exposition", issues, optional=True)

    for k in ("rto", "rpo"):
        v = app.get(k)
        if v is not None and not _is_duration(v):
            _err(issues, f"application.{k}",
                 f"Doit être une durée (5m, 30m, 4h, 2d). Reçu : '{v}'.")

    # Contraintes croisées
    if app.get("confidentiality") in {"Confidential", "Secret"} \
            and not app.get("securityArchitect"):
        _err(issues, "application.securityArchitect",
             "Requis dès que confidentiality ∈ {Confidential, Secret}.")
    if app.get("continuitylevel") in {"Important", "Critical"} \
            and _normalize_yes_no(app.get("drp")) != "Yes":
        _err(issues, "application.drp",
             "Doit être 'Yes' dès que continuitylevel ∈ {Important, Critical}.")


def _is_duration(v):
    if isinstance(v, str) and _DURATION_RE.match(v.strip()):
        return True
    return False


def _validate_localisations(items, issues):
    for i, loc in enumerate(items):
        path = f"localisations[{i}]"
        if not isinstance(loc, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(loc, path, ["id", "name"], issues)
        _check_in(loc.get("name"), LOCALISATION_NAMES, f"{path}.name", issues)


def _validate_hostings(items, loc_index, issues):
    for i, h in enumerate(items):
        path = f"hostings[{i}]"
        if not isinstance(h, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(h, path, ["id", "name", "cloud_type", "localisation"], issues)
        _check_in(h.get("name"), HOSTING_NAMES, f"{path}.name", issues)
        _check_in(h.get("cloud_type"), CLOUD_TYPES, f"{path}.cloud_type", issues)
        loc_id = h.get("localisation")
        loc = loc_index.get(loc_id)
        if loc is None:
            _err(issues, f"{path}.localisation",
                 f"Référence inconnue : '{loc_id}'.")
        elif loc.get("name") == "Datacenters" \
                and h.get("name") not in HOSTING_NAMES_DATACENTERS:
            _err(issues, f"{path}.name",
                 f"Pour localisation 'Datacenters', name doit être dans "
                 f"{sorted(HOSTING_NAMES_DATACENTERS)}.")


def _validate_vpcs(items, issues):
    for i, v in enumerate(items):
        path = f"vpcs[{i}]"
        if not isinstance(v, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(v, path, ["id", "type", "name"], issues)
        _check_in(v.get("type"), VPC_TYPES, f"{path}.type", issues)


def _validate_networkZones(items, host_index, vpc_index, issues):
    for i, z in enumerate(items):
        path = f"networkZones[{i}]"
        if not isinstance(z, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(z, path, ["id", "hosting", "vpc", "name"], issues)
        _check_in(z.get("name"), NZ_NAMES, f"{path}.name", issues)
        if z.get("hosting") not in host_index:
            _err(issues, f"{path}.hosting",
                 f"Référence Hosting inconnue : '{z.get('hosting')}'.")
        vpc = vpc_index.get(z.get("vpc"))
        if vpc is None:
            _err(issues, f"{path}.vpc",
                 f"Référence VPC inconnue : '{z.get('vpc')}'.")
        elif vpc.get("type") in {"Prezi", "Restricted"} \
                and z.get("name") != "Kubernetes Namespace":
            _err(issues, f"{path}.name",
                 f"Pour vpc.type ∈ {{Prezi, Restricted}}, name doit être "
                 f"'Kubernetes Namespace'.")


def _validate_containers(items, nz_index, issues):
    for i, c in enumerate(items):
        path = f"containers[{i}]"
        if not isinstance(c, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(c, path, ["id", "name", "zone", "type", "tier",
                                  "occurrence", "deployment", "resilienceType"], issues)
        _check_in(c.get("type"), CONTAINER_TYPES, f"{path}.type", issues)
        _check_in(c.get("tier"), CONTAINER_TIERS, f"{path}.tier", issues)
        _check_in(c.get("resilienceType"), RESILIENCE_TYPES,
                  f"{path}.resilienceType", issues)
        _check_in(c.get("deployment"), DEPLOYMENT_MODES,
                  f"{path}.deployment", issues)

        zone = nz_index.get(c.get("zone"))
        if zone is None:
            _err(issues, f"{path}.zone",
                 f"Référence NetworkZone inconnue : '{c.get('zone')}'.")
        else:
            zname = zone.get("name")
            if zname == "Kubernetes Namespace" and c.get("type") != "POD":
                _err(issues, f"{path}.type",
                     "Doit être 'POD' dans une NetworkZone Kubernetes Namespace.")
            if zname == "MicroSeg" and c.get("type") != "VSI":
                _err(issues, f"{path}.type",
                     "Doit être 'VSI' dans une NetworkZone MicroSeg.")


def _validate_frameworks(items, cont_index, issues):
    for i, fw in enumerate(items):
        path = f"frameworkMiddlewares[{i}]"
        if not isinstance(fw, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(fw, path, ["id", "name", "container", "isInCatalog"], issues)
        _check_in(fw.get("isInCatalog"), YES_NO, f"{path}.isInCatalog", issues)
        if fw.get("container") not in cont_index:
            _err(issues, f"{path}.container",
                 f"Référence Container inconnue : '{fw.get('container')}'.")


def _validate_components(items, fw_index, application, issues):
    for i, c in enumerate(items):
        path = f"components[{i}]"
        if not isinstance(c, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(c, path, ["id", "name", "frameworkMiddleware"], issues)
        if c.get("frameworkMiddleware") not in fw_index:
            _err(issues, f"{path}.frameworkMiddleware",
                 f"Référence FrameworkMiddleware inconnue : "
                 f"'{c.get('frameworkMiddleware')}'.")
        # Extension : dataClassification optionnel
        dc = c.get("dataClassification")
        if dc is not None:
            _check_in(dc, CONFIDENTIALITY, f"{path}.dataClassification", issues)


def _validate_serviceZones(items, host_index, issues):
    for i, sz in enumerate(items):
        path = f"serviceZones[{i}]"
        if not isinstance(sz, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(sz, path, ["id", "name", "hosting"], issues)
        _check_in(sz.get("name"), SERVICE_ZONE_NAMES, f"{path}.name", issues)
        if sz.get("hosting") not in host_index:
            _err(issues, f"{path}.hosting",
                 f"Référence Hosting inconnue : '{sz.get('hosting')}'.")


def _validate_services(items, sz_index, issues):
    for i, s in enumerate(items):
        path = f"services[{i}]"
        if not isinstance(s, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(s, path, ["id", "name", "zone", "type"], issues)
        _check_in(s.get("type"), SERVICE_TYPES, f"{path}.type", issues)
        if s.get("zone") not in sz_index:
            _err(issues, f"{path}.zone",
                 f"Référence ServiceZone inconnue : '{s.get('zone')}'.")


def _validate_externalApplications(items, issues):
    for i, ext in enumerate(items):
        path = f"externalApplications[{i}]"
        if not isinstance(ext, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(ext, path, ["id", "name", "code"], issues)


def _validate_flows(items, full_index, issues):
    # `from` et `to` ∈ Container | FrameworkMiddleware | Component | Service | ExternalApplication
    valid_endpoint_sections = {
        "containers", "frameworkMiddlewares", "components",
        "services", "externalApplications",
    }
    for i, f in enumerate(items):
        path = f"flows[{i}]"
        if not isinstance(f, dict):
            _err(issues, path, "Doit être un dict.")
            continue
        _check_required(f, path,
                        ["id", "protocol", "ports", "isSecured", "from", "to"], issues)
        _check_in(f.get("protocol"), PROTOCOLS, f"{path}.protocol", issues)
        _check_in(f.get("isSecured"), YES_NO, f"{path}.isSecured", issues)

        # ports : liste d'entiers (langage : "ports contains integer")
        ports = f.get("ports")
        if ports is not None:
            if not isinstance(ports, list) or not all(isinstance(p, int) for p in ports):
                _err(issues, f"{path}.ports",
                     "Doit être une liste d'entiers.")

        # from / to
        for endpoint_key in ("from", "to"):
            ref = f.get(endpoint_key)
            if ref is None:
                continue
            if ref not in full_index:
                _err(issues, f"{path}.{endpoint_key}",
                     f"Référence inconnue : '{ref}'.")
            else:
                section, _ = full_index[ref]
                if section not in valid_endpoint_sections:
                    _err(issues, f"{path}.{endpoint_key}",
                         f"Doit pointer un Container/FrameworkMiddleware/Component"
                         f"/Service/ExternalApplication. '{ref}' est dans "
                         f"'{section}'.")

        # through : exclusivement un Service
        through = f.get("through")
        if through is not None:
            if through not in full_index:
                _err(issues, f"{path}.through",
                     f"Référence inconnue : '{through}'.")
            else:
                section, _ = full_index[through]
                if section != "services":
                    _err(issues, f"{path}.through",
                         f"Doit pointer un Service. '{through}' est dans "
                         f"'{section}'.")

        # isSecured = 'Yes' si protocol sécurisé
        if f.get("protocol") in SECURED_PROTOCOLS \
                and _normalize_yes_no(f.get("isSecured")) != "Yes":
            _err(issues, f"{path}.isSecured",
                 f"Doit être 'Yes' pour le protocole {f.get('protocol')}.")


# =============================================================================
# Helper : sensibilité effective d'un composant
# (utilisée par le moteur d'audit)
# =============================================================================

def effective_data_classification(component: dict, application: dict) -> str | None:
    """
    Retourne la classification effective d'un composant :
    component.dataClassification si défini, sinon application.confidentiality.
    """
    dc = component.get("dataClassification") if isinstance(component, dict) else None
    if dc:
        return dc
    return (application or {}).get("confidentiality")
