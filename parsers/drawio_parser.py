"""
Parser draw.io → modèle ADL v2.

Stratégie :
1. Lire l'XML draw.io (potentiellement compressé)
2. Pour chaque cellule, déterminer son type ADL via le classifier
3. Reconstruire la hiérarchie de containment via l'attribut `parent` des cellules
4. Pour ce qui n'est pas explicite (Application, Localisation, Hosting),
   produire des placeholders à compléter par l'utilisateur

Le résultat est un modèle ADL v2 **toujours structurellement complet** :
toutes les sections obligatoires sont présentes (au minimum avec des
placeholders explicites).
"""

from __future__ import annotations
import base64
import zlib
from collections import defaultdict
from urllib.parse import unquote

from lxml import etree

from .classifier import classify_element, detect_protocol


# =============================================================================
# Décompression / nettoyage XML draw.io
# =============================================================================

def _try_decompress(content: str) -> str:
    content = content.strip()
    if content.startswith("<"):
        return content
    try:
        decoded = base64.b64decode(content)
        decompressed = zlib.decompress(decoded, -15)
        return unquote(decompressed.decode("utf-8"))
    except Exception:
        return content


def _strip_html(text: str) -> str:
    if not text:
        return ""
    try:
        elem = etree.fromstring(f"<root>{text}</root>")
        return " ".join(" ".join(elem.itertext()).split()).strip()
    except Exception:
        return text


# =============================================================================
# Slugifier pour produire des IDs ADL lisibles
# =============================================================================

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
# Parsing principal
# =============================================================================

def parse_drawio_to_adl(file_content: bytes | str) -> dict:
    """
    Parse un fichier .drawio et produit un modèle ADL v2.
    Retourne un dict prêt à valider via model.validate_model.
    """
    if isinstance(file_content, bytes):
        file_content = file_content.decode("utf-8", errors="replace")

    root = etree.fromstring(file_content.encode("utf-8"))

    # Trouver le mxGraphModel (avec gestion compression)
    diagrams = root.findall(".//diagram")
    if diagrams:
        diagram = diagrams[0]
        title = diagram.get("name", "Diagramme")
        if len(diagram) == 0 and diagram.text:
            xml = _try_decompress(diagram.text)
            graph_model = etree.fromstring(xml.encode("utf-8"))
            if graph_model.tag != "mxGraphModel":
                sub = graph_model.find(".//mxGraphModel")
                if sub is not None:
                    graph_model = sub
        else:
            sub = diagram.find(".//mxGraphModel")
            graph_model = sub if sub is not None else diagram
    else:
        graph_model = root.find(".//mxGraphModel")
        if graph_model is None:
            raise ValueError("Aucun mxGraphModel trouvé.")
        title = "Diagramme"

    cells = graph_model.findall(".//mxCell")

    # ------------------------------------------------------------------
    # Étape 1 : parcourir toutes les cellules, classer + indexer
    # ------------------------------------------------------------------
    raw = {}  # cell_id -> {value, style, parent, is_edge, geometry, ...}
    for cell in cells:
        cid = cell.get("id")
        if cid in (None, "0", "1"):
            continue
        value = _strip_html(cell.get("value", ""))
        style = cell.get("style", "") or ""
        parent = cell.get("parent")
        is_edge = cell.get("edge") == "1"
        is_vertex = cell.get("vertex") == "1"
        source = cell.get("source")
        target = cell.get("target")

        geom = {}
        ge = cell.find("mxGeometry")
        if ge is not None:
            for attr in ("x", "y", "width", "height"):
                v = ge.get(attr)
                if v is not None:
                    try:
                        geom[attr] = float(v)
                    except ValueError:
                        pass

        adl_type, defaults, confidence = (
            classify_element(value, style) if is_vertex else ("flow", {}, 0.0)
        )
        if is_edge:
            adl_type, defaults, confidence = ("flow", {}, 0.0)

        raw[cid] = {
            "cell_id": cid,
            "label": value,
            "style": style,
            "parent": parent,
            "is_edge": is_edge,
            "is_vertex": is_vertex,
            "source": source,
            "target": target,
            "geometry": geom,
            "adl_type": adl_type,
            "defaults": defaults,
            "confidence": confidence,
        }

    # ------------------------------------------------------------------
    # Étape 2 : construire l'arbre de parents pour pouvoir remonter
    # ------------------------------------------------------------------
    def ancestors(cid):
        """Liste les ancêtres d'une cellule (du plus proche au plus lointain)."""
        out = []
        cur = raw.get(cid, {}).get("parent")
        seen = set()
        while cur and cur not in seen and cur in raw:
            seen.add(cur)
            out.append(cur)
            cur = raw[cur].get("parent")
        return out

    def first_ancestor_of_type(cid, types):
        """Cherche le premier ancêtre dont adl_type ∈ types."""
        for a in ancestors(cid):
            if raw[a]["adl_type"] in types:
                return a
        return None

    # ------------------------------------------------------------------
    # Étape 3 : construire les sections ADL
    # ------------------------------------------------------------------
    used_ids: set[str] = set()

    # On remplit progressivement ces structures
    localisations = []
    hostings = []
    vpcs = []
    networkZones = []
    containers = []
    frameworkMiddlewares = []
    components = []
    serviceZones = []
    services = []
    externalApplications = []
    flows = []

    # Mapping cell_id -> id ADL généré, pour les références croisées
    cell_to_adl_id = {}

    # Stratégie : si la hiérarchie draw.io est partielle (ce qui est le
    # cas habituel), on **crée des placeholders** pour les niveaux
    # manquants.

    # Placeholder de localisation par défaut
    default_loc_id = "LOC-DEFAULT"
    localisations.append({
        "id": default_loc_id,
        "name": "Datacenters",
        "description": "Placeholder — à préciser (Internet/Intranet/Datacenters)",
    })

    # Placeholder de hosting par défaut
    default_host_id = "HOST-DEFAULT"
    hostings.append({
        "id": default_host_id,
        "name": "FSCloud",
        "cloud_type": 3,
        "localisation": default_loc_id,
        "description": "Placeholder — vérifier le hosting réel",
    })

    # Placeholder de VPC par défaut
    default_vpc_id = "VPC-DEFAULT"
    vpcs.append({
        "id": default_vpc_id,
        "type": "Restricted",
        "name": "VPC par défaut (placeholder)",
    })

    # Placeholder de NetworkZone par défaut
    default_nz_id = "NZ-DEFAULT"
    networkZones.append({
        "id": default_nz_id,
        "hosting": default_host_id,
        "vpc": default_vpc_id,
        "name": "Kubernetes Namespace",
        "description": "Placeholder — vérifier la zone réseau réelle",
    })

    # Placeholder de ServiceZone par défaut
    default_sz_id = "SZ-DEFAULT"
    serviceZones.append({
        "id": default_sz_id,
        "name": "Group Services",
        "hosting": default_host_id,
        "description": "Placeholder",
    })

    # ---- Hostings, NetworkZones, ServiceZones explicites du schéma ----
    # On enregistre les hostings/zones/svc-zones réellement détectés
    # pour permettre aux containers/services de pointer dessus.

    detected_hostings = {}     # cell_id -> hosting_adl_id
    detected_nzs = {}           # cell_id -> nz_adl_id
    detected_szs = {}           # cell_id -> sz_adl_id
    detected_vpcs = {}          # cell_id -> vpc_adl_id

    # On crée d'abord les hostings explicites
    for cid, r in raw.items():
        if r["adl_type"] == "hosting":
            adl_id = _slug("HOST", r["label"], used_ids)
            hostings.append({
                "id": adl_id,
                "name": r["defaults"].get("name", "FSCloud"),
                "cloud_type": "N/A",
                "localisation": default_loc_id,
                "description": r["label"] or "",
            })
            detected_hostings[cid] = adl_id
            cell_to_adl_id[cid] = adl_id

    # Puis les NetworkZones
    for cid, r in raw.items():
        if r["adl_type"] == "networkZone":
            adl_id = _slug("NZ", r["label"], used_ids)
            # Trouver le hosting ancêtre
            host_anc = first_ancestor_of_type(cid, {"hosting"})
            hosting_ref = detected_hostings.get(host_anc, default_host_id)
            networkZones.append({
                "id": adl_id,
                "hosting": hosting_ref,
                "vpc": default_vpc_id,
                "name": r["defaults"].get("name", "Kubernetes Namespace"),
                "description": r["label"] or "",
            })
            detected_nzs[cid] = adl_id
            cell_to_adl_id[cid] = adl_id

    # ---- Containers ----------------------------------------------------
    for cid, r in raw.items():
        if r["adl_type"] != "container":
            continue
        adl_id = _slug("CON", r["label"], used_ids)
        # Zone réseau ancêtre
        nz_anc = first_ancestor_of_type(cid, {"networkZone"})
        zone_ref = detected_nzs.get(nz_anc, default_nz_id)
        defaults = r["defaults"]
        containers.append({
            "id": adl_id,
            "name": r["label"] or "Container sans label",
            "zone": zone_ref,
            "type": defaults.get("type", "POD"),
            "tier": defaults.get("tier", "A"),
            "occurrence": 1,
            "deployment": defaults.get("deployment", "Single"),
            "resilienceType": defaults.get("resilienceType", "None"),
            "description": "",
        })
        cell_to_adl_id[cid] = adl_id

    # ---- FrameworkMiddlewares -----------------------------------------
    for cid, r in raw.items():
        if r["adl_type"] != "frameworkMiddleware":
            continue
        adl_id = _slug("FW", r["label"], used_ids)
        cont_anc = first_ancestor_of_type(cid, {"container"})
        if cont_anc and cont_anc in cell_to_adl_id:
            container_ref = cell_to_adl_id[cont_anc]
        else:
            # Pas de container ancêtre identifié : on crée un container
            # placeholder spécialement pour ce framework.
            placeholder_id = _slug("CON", f"PLACEHOLDER-{r['label']}", used_ids)
            containers.append({
                "id": placeholder_id,
                "name": f"[à préciser] Container pour {r['label']}",
                "zone": default_nz_id,
                "type": "POD",
                "tier": "A",
                "occurrence": 1,
                "deployment": "Single",
                "resilienceType": "None",
                "description": "Placeholder créé par le parser draw.io",
            })
            container_ref = placeholder_id

        frameworkMiddlewares.append({
            "id": adl_id,
            "name": r["defaults"].get("name", r["label"] or "Framework"),
            "container": container_ref,
            "isInCatalog": r["defaults"].get("isInCatalog", "No"),
        })
        cell_to_adl_id[cid] = adl_id

    # ---- Services -----------------------------------------------------
    for cid, r in raw.items():
        if r["adl_type"] != "service":
            continue
        adl_id = _slug("SVC", r["label"], used_ids)
        # ServiceZone ancêtre ?
        sz_anc = first_ancestor_of_type(cid, {"serviceZone"})
        zone_ref = detected_szs.get(sz_anc, default_sz_id)
        services.append({
            "id": adl_id,
            "name": r["defaults"].get("name_hint", r["label"] or "Service"),
            "zone": zone_ref,
            "type": r["defaults"].get("type", "Group"),
        })
        cell_to_adl_id[cid] = adl_id

    # ---- ExternalApplications -----------------------------------------
    for cid, r in raw.items():
        if r["adl_type"] != "externalApplication":
            continue
        adl_id = _slug("EXT", r["label"], used_ids)
        externalApplications.append({
            "id": adl_id,
            "name": r["label"] or "External",
            "code": r["defaults"].get("code_hint", "EXT-CODE"),
        })
        cell_to_adl_id[cid] = adl_id

    # ---- Composants (à partir de cellules unclassified imbriquées dans
    #      un framework — on n'en crée pas systématiquement) ------------
    # Pour cette version, on laisse les components à 0 par défaut.
    # L'utilisateur les ajoute via l'onglet d'édition s'il les souhaite.

    # ---- Flows --------------------------------------------------------
    for cid, r in raw.items():
        if not r["is_edge"]:
            continue
        src = r["source"]
        tgt = r["target"]
        if not src or not tgt:
            continue
        src_adl = cell_to_adl_id.get(src)
        tgt_adl = cell_to_adl_id.get(tgt)
        if not src_adl or not tgt_adl:
            # Endpoint non identifié → on saute le flow (sinon validation HS)
            continue

        flow_id = _slug("F", r["label"] or f"FLOW{len(flows)}", used_ids)
        proto = detect_protocol(r["label"])
        if proto is None:
            proto = {"protocol": "https", "ports": [443], "isSecured": "Yes"}

        flows.append({
            "id": flow_id,
            "protocol": proto["protocol"],
            "ports": proto["ports"],
            "isSecured": proto["isSecured"],
            "from": src_adl,
            "to": tgt_adl,
            "description": r["label"] or "",
        })

    # ------------------------------------------------------------------
    # Étape 4 : Application + Schema (placeholders)
    # ------------------------------------------------------------------

    # Détection grossière d'un nom d'application (label de plus haut niveau)
    app_name = title or "Application à compléter"

    application = {
        "id": "APP-EXTRACTED",
        "code": "TBD",
        "name": app_name,
        "shortname": app_name[:16],
        "confidentiality": "Internal",
        "integrity": "Medium",
        "availability": "Medium",
        "traceability": "Medium",
        "continuitylevel": "Standard",
        "drp": "No",
        "rto": "4h",
        "rpo": "1h",
        "entity": "TBD",
        "metier": "TBD",
        "technicalArchitect": "TBD",
        "description": (
            "Application extraite automatiquement par parse_drawio_to_adl. "
            "Compléter les attributs métier avant audit définitif."
        ),
    }

    schema = {
        "id": "SCH-EXTRACTED",
        "filename": title,
        "currentVersion": "0.1",
        "currentStatus": "Draft",
        "description": (
            f"Modèle extrait automatiquement du schéma draw.io « {title} ». "
            f"Contient des placeholders à compléter."
        ),
    }

    # Avertissements à l'utilisateur
    warnings = []
    if not detected_hostings:
        warnings.append(
            "Aucun Hosting détecté dans le schéma source. "
            "Un placeholder par défaut a été créé (HOST-DEFAULT)."
        )
    if not detected_nzs:
        warnings.append(
            "Aucune NetworkZone détectée. Tous les containers pointent "
            "vers NZ-DEFAULT (Kubernetes Namespace placeholder)."
        )
    if not containers:
        warnings.append(
            "Aucun Container détecté. Le moteur d'audit pourra avoir "
            "peu d'éléments à analyser."
        )

    return {
        "schema": schema,
        "application": application,
        "localisations": localisations,
        "hostings": hostings,
        "vpcs": vpcs,
        "networkZones": networkZones,
        "containers": containers,
        "frameworkMiddlewares": frameworkMiddlewares,
        "components": components,
        "serviceZones": serviceZones,
        "services": services,
        "externalApplications": externalApplications,
        "flows": flows,
        # Champ non standard, ignoré par le validateur mais utile à l'UI :
        "_extraction_warnings": warnings,
    }
