"""
Extracteur vision → modèle ADL v2.

Stratégie en 3 passes :
1. Hiérarchie : Hostings, NetworkZones, ServiceZones
2. Charge applicative : Containers, FrameworkMiddlewares, Services, ExternalApps
3. Flows : connexions entre éléments

À chaque passe, on demande au modèle vision un YAML structuré court
(plus fiable qu'un YAML complet). On consolide ensuite avec le classifier
pour normaliser les noms (FSCloud, Kubernetes Namespace, etc.) et
appliquer les valeurs par défaut des attributs.
"""

from __future__ import annotations
import io
import json
import re
from typing import Callable

import yaml

from parsers.classifier import (
    classify_element,
    detect_protocol,
)


# =============================================================================
# Prompts
# =============================================================================

_PROMPT_HIERARCHY = """Tu es un expert en architecture cloud / OpenShift / mainframe.

Analyse cette image de schéma d'architecture.

Liste UNIQUEMENT les **zones de regroupement** visibles (les "boîtes" qui
contiennent d'autres éléments) :
- Hostings (cloud platform : FSCloud, dMZR, OCI, Amazon, etc.)
- NetworkZones (Kubernetes Namespace, ISZ-IN, MicroSeg, L1-*, etc.)
- ServiceZones (Managed Services, Group Services)

Réponds UNIQUEMENT en YAML valide, sans commentaire ni préambule :

```yaml
hostings:
  - label: "<label exact>"
  - label: "..."
networkZones:
  - label: "<label exact>"
    inside_hosting: "<label du hosting parent si visible, sinon null>"
serviceZones:
  - label: "<label exact>"
    inside_hosting: "<label du hosting parent si visible>"
```

Si un type est absent du schéma, mets une liste vide.
"""


_PROMPT_WORKLOAD = """Voici les zones identifiées du schéma :

{hierarchy_yaml}

Examine MAINTENANT cette même image et liste les **éléments applicatifs** :
- Containers (POD, VM, VSI, Mainframe — unités de déploiement)
- FrameworkMiddlewares (technologies dans un container : nginx, OpenJDK, IMS, etc.)
- Services (gateways, proxies, services managés cloud, services groupe)
- ExternalApplications (utilisateurs, partenaires, applications externes au schéma)

Réponds UNIQUEMENT en YAML valide :

```yaml
containers:
  - label: "<label exact, ex: POD Front>"
    inside_zone: "<label de la NetworkZone parente si visible>"
frameworkMiddlewares:
  - label: "<label exact, ex: nginx>"
    inside_container: "<label du container parent>"
services:
  - label: "<label exact>"
    inside_serviceZone: "<label de la ServiceZone parente si visible>"
externalApplications:
  - label: "<label exact>"
```

Préserve les labels exacts (français, sigles inclus). Si tu hésites sur un parent, mets null.
"""


_PROMPT_FLOWS = """Voici les éléments du schéma :

{elements_yaml}

Examine MAINTENANT les FLÈCHES de l'image et liste tous les flux visibles.

Réponds UNIQUEMENT en YAML valide :

```yaml
flows:
  - from_label: "<label de l'élément source>"
    to_label: "<label de l'élément cible>"
    protocol_hint: "<texte écrit sur la flèche, ex: HTTPS, mq, postgres 5432>"
    through_label: "<label d'un élément intermédiaire visible sur le chemin, ou null>"
```

Règles :
- N'INVENTE AUCUNE flèche. Liste seulement ce que tu vois clairement.
- Réutilise les labels exacts apparus dans la liste ci-dessus.
- Pour le `through_label`, c'est UN service (proxy, gateway, API gateway) visible sur le chemin.
  Les firewalls ne sont PAS modélisés.
"""


# =============================================================================
# Helpers
# =============================================================================

def _extract_yaml(text: str):
    """Extrait un bloc YAML ou JSON d'une réponse libre."""
    if not text:
        return None
    m = re.search(r"```(?:yaml|yml|json)?\s*(.*?)```", text, re.DOTALL)
    candidate = m.group(1).strip() if m else text.strip()
    try:
        return yaml.safe_load(candidate)
    except Exception:
        pass
    for marker in ("hostings:", "containers:", "flows:", "{"):
        idx = candidate.find(marker)
        if idx >= 0:
            try:
                return yaml.safe_load(candidate[idx:])
            except Exception:
                continue
    try:
        return json.loads(candidate)
    except Exception:
        return None


def _resize_if_needed(image_bytes: bytes, max_dim: int = 1600) -> bytes:
    try:
        from PIL import Image
    except ImportError:
        return image_bytes
    try:
        img = Image.open(io.BytesIO(image_bytes))
        w, h = img.size
        if max(w, h) <= max_dim:
            return image_bytes
        ratio = max_dim / max(w, h)
        new_size = (int(w * ratio), int(h * ratio))
        resized = img.resize(new_size, Image.LANCZOS)
        out = io.BytesIO()
        fmt = (img.format or "PNG").upper()
        if fmt == "JPEG":
            resized = resized.convert("RGB")
            resized.save(out, format="JPEG", quality=88)
        else:
            resized.save(out, format="PNG", optimize=True)
        return out.getvalue()
    except Exception:
        return image_bytes


def _slug(prefix: str, label: str, used: set) -> str:
    base = "".join(
        ch if ch.isalnum() else "_"
        for ch in (label or "").upper()
    ).strip("_") or "X"
    base = base[:24]
    candidate = f"{prefix}-{base}"
    i = 1
    while candidate in used:
        i += 1
        candidate = f"{prefix}-{base}-{i}"
    used.add(candidate)
    return candidate


# =============================================================================
# Pipeline d'extraction
# =============================================================================

def extract_from_image(
    image_bytes: bytes,
    provider,
    progress_callback: Callable[[str, float], None] | None = None,
    max_image_dim: int = 1600,
) -> dict:
    """
    Extrait un modèle ADL v2 d'une image. Le résultat est un dict prêt à
    être validé via model.validate_model. Tous les champs obligatoires
    sont remplis (avec des placeholders si nécessaire).

    Retourne aussi un champ '_extraction_warnings' listant les éléments
    incertains ou à compléter manuellement.
    """
    def progress(step, ratio):
        if progress_callback:
            progress_callback(step, ratio)

    progress("Préparation de l'image…", 0.05)
    image_bytes = _resize_if_needed(image_bytes, max_image_dim)

    warnings = []

    # ------------------------------------------------------------------
    # Pass 1 : hiérarchie
    # ------------------------------------------------------------------
    progress("Pass 1/3 — Hiérarchie (hostings, zones réseau, zones service)…", 0.15)
    raw_hier = provider.analyze_image(image_bytes, _PROMPT_HIERARCHY)
    hier = _extract_yaml(raw_hier) or {}
    if not isinstance(hier, dict):
        hier = {}
    hostings_raw = hier.get("hostings") or []
    nz_raw = hier.get("networkZones") or []
    sz_raw = hier.get("serviceZones") or []
    progress(f"Pass 1/3 OK : {len(hostings_raw)}h / {len(nz_raw)}nz / {len(sz_raw)}sz", 0.35)

    # ------------------------------------------------------------------
    # Pass 2 : charge applicative
    # ------------------------------------------------------------------
    progress("Pass 2/3 — Containers, frameworks, services…", 0.45)
    hierarchy_yaml = yaml.dump(
        {"hostings": hostings_raw, "networkZones": nz_raw,
         "serviceZones": sz_raw},
        sort_keys=False, allow_unicode=True, default_flow_style=False,
    )
    raw_workload = provider.analyze_image(
        image_bytes,
        _PROMPT_WORKLOAD.format(hierarchy_yaml=hierarchy_yaml),
    )
    workload = _extract_yaml(raw_workload) or {}
    if not isinstance(workload, dict):
        workload = {}
    cont_raw = workload.get("containers") or []
    fw_raw = workload.get("frameworkMiddlewares") or []
    svc_raw = workload.get("services") or []
    ext_raw = workload.get("externalApplications") or []
    progress(
        f"Pass 2/3 OK : {len(cont_raw)}c / {len(fw_raw)}fw / "
        f"{len(svc_raw)}s / {len(ext_raw)}e", 0.70,
    )

    # ------------------------------------------------------------------
    # Pass 3 : flows
    # ------------------------------------------------------------------
    progress("Pass 3/3 — Flux…", 0.80)
    elements_yaml = yaml.dump(
        {"containers": cont_raw, "frameworkMiddlewares": fw_raw,
         "services": svc_raw, "externalApplications": ext_raw},
        sort_keys=False, allow_unicode=True, default_flow_style=False,
    )
    raw_flows = provider.analyze_image(
        image_bytes,
        _PROMPT_FLOWS.format(elements_yaml=elements_yaml),
    )
    flows_obj = _extract_yaml(raw_flows) or {}
    if isinstance(flows_obj, list):
        flows_raw = flows_obj
    elif isinstance(flows_obj, dict):
        flows_raw = flows_obj.get("flows") or []
    else:
        flows_raw = []
    progress(f"Pass 3/3 OK : {len(flows_raw)} flow(s)", 0.92)

    # ------------------------------------------------------------------
    # Consolidation : on construit le YAML ADL v2 final
    # ------------------------------------------------------------------
    progress("Consolidation…", 0.95)
    used_ids: set[str] = set()

    # Localisation et hosting / vpc placeholders
    localisations = [{
        "id": "LOC-DEFAULT", "name": "Datacenters",
        "description": "Placeholder — préciser (Internet/Intranet/Datacenters)",
    }]
    default_loc_id = "LOC-DEFAULT"

    # Hostings : enregistrement + index label→id
    hostings = []
    host_label_to_id = {}
    for h in hostings_raw:
        if not isinstance(h, dict):
            continue
        label = h.get("label", "") or ""
        adl_type, defaults, _ = classify_element(label)
        host_name = defaults.get("name") if adl_type == "hosting" else "FSCloud"
        adl_id = _slug("HOST", label or host_name, used_ids)
        hostings.append({
            "id": adl_id, "name": host_name,
            "cloud_type": "N/A",
            "localisation": default_loc_id,
            "description": label,
        })
        host_label_to_id[label] = adl_id

    if not hostings:
        hostings.append({
            "id": "HOST-DEFAULT", "name": "FSCloud", "cloud_type": 3,
            "localisation": default_loc_id,
            "description": "Placeholder",
        })
        warnings.append("Aucun hosting détecté → HOST-DEFAULT créé.")
    default_host_id = hostings[0]["id"]

    # VPC placeholder unique
    default_vpc_id = "VPC-DEFAULT"
    vpcs = [{"id": default_vpc_id, "type": "Restricted",
             "name": "VPC par défaut (placeholder vision)"}]

    # NetworkZones
    networkZones = []
    nz_label_to_id = {}
    for z in nz_raw:
        if not isinstance(z, dict):
            continue
        label = z.get("label", "") or ""
        adl_type, defaults, _ = classify_element(label)
        nz_name = defaults.get("name") if adl_type == "networkZone" else "Kubernetes Namespace"
        host_label = z.get("inside_hosting")
        host_ref = host_label_to_id.get(host_label, default_host_id)
        adl_id = _slug("NZ", label or nz_name, used_ids)
        networkZones.append({
            "id": adl_id, "hosting": host_ref,
            "vpc": default_vpc_id, "name": nz_name,
            "description": label,
        })
        nz_label_to_id[label] = adl_id

    if not networkZones:
        networkZones.append({
            "id": "NZ-DEFAULT", "hosting": default_host_id,
            "vpc": default_vpc_id, "name": "Kubernetes Namespace",
            "description": "Placeholder",
        })
        warnings.append("Aucune NetworkZone détectée → NZ-DEFAULT créée.")
    default_nz_id = networkZones[0]["id"]

    # ServiceZones
    serviceZones = []
    sz_label_to_id = {}
    for s in sz_raw:
        if not isinstance(s, dict):
            continue
        label = s.get("label", "") or ""
        host_label = s.get("inside_hosting")
        host_ref = host_label_to_id.get(host_label, default_host_id)
        sz_name = "Managed Services" if "managed" in label.lower() else "Group Services"
        adl_id = _slug("SZ", label or sz_name, used_ids)
        serviceZones.append({
            "id": adl_id, "name": sz_name, "hosting": host_ref,
            "description": label,
        })
        sz_label_to_id[label] = adl_id

    if not serviceZones:
        serviceZones.append({
            "id": "SZ-DEFAULT", "name": "Group Services",
            "hosting": default_host_id, "description": "Placeholder",
        })
    default_sz_id = serviceZones[0]["id"]

    # Containers
    containers = []
    cont_label_to_id = {}
    for c in cont_raw:
        if not isinstance(c, dict):
            continue
        label = c.get("label", "") or ""
        adl_type, defaults, _ = classify_element(label)
        zone_label = c.get("inside_zone")
        zone_ref = nz_label_to_id.get(zone_label, default_nz_id)
        adl_id = _slug("CON", label, used_ids)
        containers.append({
            "id": adl_id, "name": label or "Container sans label",
            "zone": zone_ref,
            "type": defaults.get("type", "POD"),
            "tier": defaults.get("tier", "A"),
            "occurrence": 1,
            "deployment": defaults.get("deployment", "Single"),
            "resilienceType": defaults.get("resilienceType", "None"),
        })
        cont_label_to_id[label] = adl_id

    # Frameworks
    frameworks = []
    fw_label_to_id = {}
    for fw in fw_raw:
        if not isinstance(fw, dict):
            continue
        label = fw.get("label", "") or ""
        adl_type, defaults, _ = classify_element(label)
        cont_label = fw.get("inside_container")
        cont_ref = cont_label_to_id.get(cont_label)
        if not cont_ref:
            # Créer un placeholder de container pour ce framework
            ph_id = _slug("CON", f"PLACEHOLDER-{label}", used_ids)
            containers.append({
                "id": ph_id, "name": f"[à préciser] Container pour {label}",
                "zone": default_nz_id, "type": "POD", "tier": "A",
                "occurrence": 1, "deployment": "Single",
                "resilienceType": "None",
                "description": "Placeholder créé par l'extracteur vision",
            })
            cont_ref = ph_id
            warnings.append(
                f"Le framework « {label} » n'a pas de container parent identifié. "
                f"Placeholder créé."
            )
        adl_id = _slug("FW", label, used_ids)
        frameworks.append({
            "id": adl_id,
            "name": defaults.get("name", label or "Framework"),
            "container": cont_ref,
            "isInCatalog": defaults.get("isInCatalog", "No"),
        })
        fw_label_to_id[label] = adl_id

    # Services
    services = []
    svc_label_to_id = {}
    for s in svc_raw:
        if not isinstance(s, dict):
            continue
        label = s.get("label", "") or ""
        adl_type, defaults, _ = classify_element(label)
        sz_label = s.get("inside_serviceZone")
        sz_ref = sz_label_to_id.get(sz_label, default_sz_id)
        adl_id = _slug("SVC", label, used_ids)
        services.append({
            "id": adl_id,
            "name": defaults.get("name_hint", label or "Service"),
            "zone": sz_ref,
            "type": defaults.get("type", "Group"),
        })
        svc_label_to_id[label] = adl_id

    # ExternalApplications
    externals = []
    ext_label_to_id = {}
    for e in ext_raw:
        if not isinstance(e, dict):
            continue
        label = e.get("label", "") or ""
        adl_type, defaults, _ = classify_element(label)
        adl_id = _slug("EXT", label, used_ids)
        externals.append({
            "id": adl_id, "name": label or "External",
            "code": defaults.get("code_hint", "EXT-CODE"),
        })
        ext_label_to_id[label] = adl_id

    # Index global label → id pour résolution des flows
    all_label_to_id = {}
    all_label_to_id.update(cont_label_to_id)
    all_label_to_id.update(fw_label_to_id)
    all_label_to_id.update(svc_label_to_id)
    all_label_to_id.update(ext_label_to_id)

    # Flows
    flows = []
    skipped = 0
    for f in flows_raw:
        if not isinstance(f, dict):
            continue
        src_label = f.get("from_label", "")
        tgt_label = f.get("to_label", "")
        src = all_label_to_id.get(src_label)
        tgt = all_label_to_id.get(tgt_label)
        if not src or not tgt:
            skipped += 1
            continue
        proto_hint = f.get("protocol_hint", "") or ""
        proto_info = detect_protocol(proto_hint) or {
            "protocol": "https", "ports": [443], "isSecured": "Yes",
        }
        through = None
        through_label = f.get("through_label")
        if through_label:
            through = svc_label_to_id.get(through_label)

        flow_entry = {
            "id": _slug("F", proto_hint or f"FLOW{len(flows)}", used_ids),
            "protocol": proto_info["protocol"],
            "ports": proto_info["ports"],
            "isSecured": proto_info["isSecured"],
            "from": src, "to": tgt,
            "description": proto_hint,
        }
        if through:
            flow_entry["through"] = through
        flows.append(flow_entry)

    if skipped:
        warnings.append(
            f"{skipped} flow(s) ignoré(s) car référençant des éléments non extraits."
        )

    # ------------------------------------------------------------------
    # Application + Schema placeholders
    # ------------------------------------------------------------------
    application = {
        "id": "APP-EXTRACTED", "code": "TBD",
        "name": "Application extraite (vision)",
        "shortname": "VisionExt",
        "confidentiality": "Internal", "integrity": "Medium",
        "availability": "Medium", "traceability": "Medium",
        "continuitylevel": "Standard", "drp": "No",
        "rto": "4h", "rpo": "1h",
        "entity": "TBD", "metier": "TBD",
        "technicalArchitect": "TBD",
        "description": (
            "Application extraite automatiquement par le pipeline vision. "
            "Compléter tous les attributs marqués TBD avant un audit définitif."
        ),
    }
    schema = {
        "id": "SCH-VISION-EXTRACTED",
        "filename": "image",
        "currentVersion": "0.1",
        "currentStatus": "Draft",
        "description": "Modèle extrait par vision — à valider via l'éditeur.",
    }

    progress("Extraction terminée.", 1.0)

    return {
        "schema": schema,
        "application": application,
        "localisations": localisations,
        "hostings": hostings,
        "vpcs": vpcs,
        "networkZones": networkZones,
        "containers": containers,
        "frameworkMiddlewares": frameworks,
        "components": [],
        "serviceZones": serviceZones,
        "services": services,
        "externalApplications": externals,
        "flows": flows,
        "_extraction_warnings": warnings,
        "_raw_responses": {
            "hierarchy": raw_hier,
            "workload": raw_workload,
            "flows": raw_flows,
        },
    }
