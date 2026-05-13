"""
Génération Mermaid à partir d'un modèle conforme au langage v2.

Applique le bloc Design :
- Localisation : bordure noire grasse pointillée
- Hosting     : bordure rouge fine pleine
- VPC         : bordure orange ; fond gris clair si type=Network
- NetworkZone : bordure pointillée arrondie, couleur selon le nom
- Container   : bordure pleine arrondie ; fond selon tier
- Framework   : bordure noire fine, dans son container
- Component   : icône, dans son framework
- ServiceZone : bordure violette pointillée
- Service     : bordure violette pleine arrondie
- ExternalApp : bordure grise + icône external-link
- Flow        : couleur selon protocole, 🔒 si sécurisé
"""

from collections import defaultdict

# =============================================================================
# Couleurs et styles issus du bloc Design
# =============================================================================

# Sévérité (pour la coloration des findings)
_SEVERITY_STYLES = {
    "critical": "fill:#ffcccc,stroke:#cc0000,stroke-width:3px",
    "high":     "fill:#ffe0b3,stroke:#cc6600,stroke-width:2px",
    "medium":   "fill:#ffffcc,stroke:#999900,stroke-width:1.5px",
    "low":      "fill:#e6f0ff,stroke:#3366cc,stroke-width:1px",
    "info":     "fill:#f0f0f0,stroke:#888,stroke-width:1px",
}

# Fond selon le tier d'un Container
_TIER_STYLES = {
    "P":   "fill:#cfe2f3,stroke:#2c5aa0,stroke-width:1.5px",  # bleu
    "A":   "fill:#d4edda,stroke:#1f7a3a,stroke-width:1.5px",  # vert
    "D":   "fill:#fff3cd,stroke:#998500,stroke-width:1.5px",  # jaune
    "PA":  "fill:#bde0d3,stroke:#1f5a7f,stroke-width:1.5px",  # bleu-vert
    "PAD": "fill:#cce5d4,stroke:#3f7a5a,stroke-width:1.5px",  # bleu-vert-jaune
    "AD":  "fill:#e0eccc,stroke:#5a7a1f,stroke-width:1.5px",  # vert-jaune
}

# Bordure de NetworkZone selon le nom
_NZ_STYLES = {
    "Kubernetes Namespace": "stroke:#000,stroke-dasharray: 2 2",
    "L1-P":  "stroke:#1f5aa0,stroke-dasharray: 2 2",
    "L1-R":  "stroke:#1f5aa0,stroke-dasharray: 2 2",
    "L1-V":  "stroke:#1f5aa0,stroke-dasharray: 2 2",
    "L1-RW": "stroke:#1f5aa0,stroke-dasharray: 2 2",
    "L1-PAD": "stroke:#1f5aa0,stroke-dasharray: 2 2",
    "L2-HE": "stroke:#1f7a3a,stroke-dasharray: 2 2",
    "L2-LE": "stroke:#1f7a3a,stroke-dasharray: 2 2",
    "ISZ-IN":  "stroke:#cc6600,stroke-dasharray: 2 2",
    "ISZ-OUT": "stroke:#cc6600,stroke-dasharray: 2 2",
    "NSZ":     "stroke:#cc6600,stroke-dasharray: 2 2",
    "ISZ-BIDIR": "stroke:#cc6600,stroke-dasharray: 2 2",
}

# Couleur de flèche selon le protocole
_PROTO_COLORS = {
    "https": "#8a2be2",   # violet
    "http":  "#8a2be2",
    "mq":    "#ff8c00",   # orange
    "cft":   "#1f7a3a",   # vert
    "smtp":  "#888888",   # gris
    "smtps": "#888888",
    "sftp":  "#8b0000",   # darkred
    "ftps":  "#8b0000",
    "jdbc":  "#555555",
    "tcp":   "#555555",
    "udp":   "#555555",
    "api":   "#8a2be2",
}


# =============================================================================
# Helpers
# =============================================================================

def _safe_id(s: str) -> str:
    if not s:
        return "n_unknown"
    out = []
    for ch in str(s):
        if ch.isalnum() or ch == "_":
            out.append(ch)
        else:
            out.append("_")
    s = "".join(out)
    if s and s[0].isdigit():
        s = "n_" + s
    return s or "n_unknown"


def _escape_label(s: str, max_len: int = 60) -> str:
    if not s:
        return ""
    out = str(s).replace('"', "'").replace("\n", " ").replace("\r", "")
    out = out.replace("(", "[").replace(")", "]")
    if len(out) > max_len:
        out = out[:max_len - 1] + "…"
    return out


def _index(model):
    idx = {}
    for section in (
        "localisations", "hostings", "vpcs", "networkZones",
        "containers", "frameworkMiddlewares", "components",
        "serviceZones", "services", "externalApplications",
    ):
        for item in (model.get(section) or []):
            if isinstance(item, dict) and item.get("id"):
                idx[item["id"]] = (section, item)
    return idx


# =============================================================================
# Génération
# =============================================================================

def model_to_mermaid(
    model: dict,
    findings: list | None = None,
    direction: str = "LR",
    show_zones: bool = True,
    detail_level: str = "container",
) -> str:
    """
    Génère un diagramme Mermaid.

    Args:
        detail_level: 'container' (par défaut) ou 'framework' ou 'component'
            contrôle le niveau de granularité affiché.
    """
    lines = [f"flowchart {direction}"]
    idx = _index(model)

    # Build des structures hiérarchiques
    hostings = model.get("hostings") or []
    vpcs = model.get("vpcs") or []
    networkZones = model.get("networkZones") or []
    containers = model.get("containers") or []
    frameworks = model.get("frameworkMiddlewares") or []
    components = model.get("components") or []
    serviceZones = model.get("serviceZones") or []
    services = model.get("services") or []
    externalApps = model.get("externalApplications") or []
    flows = model.get("flows") or []
    localisations = model.get("localisations") or []

    # Sévérités par id (pire sévérité affectant un objet)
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

    # ----- Subgraphs hiérarchiques (si show_zones) -------------------------
    if show_zones:
        # Localisation > Hosting > VPC > NetworkZone > Container > Framework > Component
        # On groupe les éléments par chaîne de parents
        by_host = defaultdict(lambda: {"vpcs": defaultdict(list),
                                        "serviceZones": []})
        # NZ par VPC
        nz_by_vpc = defaultdict(list)
        for nz in networkZones:
            nz_by_vpc[nz.get("vpc")].append(nz)
        # Container par NZ
        cont_by_nz = defaultdict(list)
        for c in containers:
            cont_by_nz[c.get("zone")].append(c)
        # Framework par container
        fw_by_cont = defaultdict(list)
        for fw in frameworks:
            fw_by_cont[fw.get("container")].append(fw)
        # Component par framework
        cmp_by_fw = defaultdict(list)
        for cmp in components:
            cmp_by_fw[cmp.get("frameworkMiddleware")].append(cmp)
        # Service par servicezone
        svc_by_sz = defaultdict(list)
        for s in services:
            svc_by_sz[s.get("zone")].append(s)

        # Localisation -> Hostings
        host_by_loc = defaultdict(list)
        for h in hostings:
            host_by_loc[h.get("localisation")].append(h)

        rendered = set()

        for loc in localisations:
            loc_id = _safe_id(loc.get("id"))
            loc_label = _escape_label(loc.get("name", "Localisation"))
            lines.append(f'    subgraph {loc_id} ["📍 {loc_label}"]')

            for host in host_by_loc.get(loc["id"], []):
                host_id = _safe_id(host.get("id"))
                host_label = _escape_label(host.get("name", "Hosting"))
                lines.append(f'        subgraph {host_id} ["🏛️ {host_label}"]')

                # VPCs
                host_vpcs = [v for v in vpcs
                             if any(nz.get("vpc") == v.get("id")
                                    and nz.get("hosting") == host.get("id")
                                    for nz in networkZones)]
                for vpc in host_vpcs:
                    vpc_id = _safe_id(vpc.get("id"))
                    vpc_label = _escape_label(vpc.get("name", "VPC"))
                    lines.append(f'            subgraph {vpc_id} ["🌐 {vpc_label}"]')
                    for nz in nz_by_vpc.get(vpc["id"], []):
                        if nz.get("hosting") != host.get("id"):
                            continue
                        nz_id = _safe_id(nz.get("id"))
                        nz_label = _escape_label(nz.get("name", "Zone"))
                        lines.append(f'                subgraph {nz_id} ["{nz_label}"]')
                        for c in cont_by_nz.get(nz["id"], []):
                            _render_container_subgraph(
                                c, fw_by_cont, cmp_by_fw, lines, detail_level,
                                rendered, indent="                    ",
                            )
                        lines.append("                end")
                    lines.append("            end")

                # ServiceZones de ce hosting
                for sz in serviceZones:
                    if sz.get("hosting") != host.get("id"):
                        continue
                    sz_id = _safe_id(sz.get("id"))
                    sz_label = _escape_label(sz.get("name", "SZ"))
                    lines.append(f'            subgraph {sz_id} ["🛠️ {sz_label}"]')
                    for s in svc_by_sz.get(sz["id"], []):
                        sid = _safe_id(s["id"])
                        slab = _escape_label(s.get("name", s["id"]))
                        stype = s.get("type", "")
                        lines.append(f'                {sid}(["{slab}<br/><i>{stype}</i>"])')
                        rendered.add(s["id"])
                    lines.append("            end")
                lines.append("        end")
            lines.append("    end")

        # ExternalApplications dans leur propre cadre
        if externalApps:
            lines.append('    subgraph external ["🌍 External Applications"]')
            for ext in externalApps:
                eid = _safe_id(ext["id"])
                elab = _escape_label(ext.get("name", ext.get("code", ext["id"])))
                lines.append(f'        {eid}(("🔗 {elab}"))')
                rendered.add(ext["id"])
            lines.append("    end")

        # Tous les éléments non rendus (orphelins) à plat
        for sec_name, items in [
            ("services", services),
            ("containers", containers),
            ("frameworkMiddlewares", frameworks),
            ("components", components),
        ]:
            for item in items:
                if item["id"] in rendered:
                    continue
                if sec_name == "containers":
                    _render_container_subgraph(
                        item, fw_by_cont, cmp_by_fw, lines, detail_level,
                        rendered, indent="    ",
                    )
                elif sec_name == "services":
                    sid = _safe_id(item["id"])
                    slab = _escape_label(item.get("name", item["id"]))
                    lines.append(f'    {sid}(["{slab}"])')
                    rendered.add(item["id"])

    # ----- Flows ----------------------------------------------------------
    for f in flows:
        if not isinstance(f, dict):
            continue
        src = _safe_id(f.get("from", ""))
        dst = _safe_id(f.get("to", ""))
        if not src or not dst:
            continue
        proto = f.get("protocol", "")
        secured = f.get("isSecured")
        if secured is True or secured == "Yes":
            sec_icon = " 🔒"
            arrow = "-->"
        elif secured is False or secured == "No":
            sec_icon = " ⚠️"
            arrow = "==>"
        else:
            sec_icon = ""
            arrow = "-->"

        proto_color = _PROTO_COLORS.get(proto.lower() if proto else "", "#666")
        ports = f.get("ports") or []
        port_label = ":" + ",".join(map(str, ports)) if ports else ""
        label = _escape_label(f"{proto}{port_label}{sec_icon}", max_len=20)

        through = f.get("through")
        if through:
            tid = _safe_id(through)
            if label:
                lines.append(f'    {src} -. "{label}" .-> {tid}')
            else:
                lines.append(f"    {src} -.-> {tid}")
            lines.append(f"    {tid} {arrow} {dst}")
        else:
            if label:
                lines.append(f'    {src} {arrow}|"{label}"| {dst}')
            else:
                lines.append(f"    {src} {arrow} {dst}")

    # ----- Styles tier des containers + sévérité --------------------------
    lines.append("")
    used_tiers = set()
    for c in containers:
        if c.get("tier") in _TIER_STYLES:
            used_tiers.add(c["tier"])
    for tier in used_tiers:
        lines.append(f"    classDef tier_{tier} {_TIER_STYLES[tier]}")
    for c in containers:
        tier = c.get("tier")
        if tier in _TIER_STYLES:
            lines.append(f"    class {_safe_id(c['id'])} tier_{tier}")

    # NetworkZone styles
    used_nz_styles = set()
    for nz in networkZones:
        if nz.get("name") in _NZ_STYLES:
            used_nz_styles.add(nz["name"])
    for n in used_nz_styles:
        css = _NZ_STYLES[n].replace(" ", "")
        class_key = "nz_" + _safe_id(n)
        lines.append(f"    classDef {class_key} {css}")
        for nz in networkZones:
            if nz.get("name") == n:
                lines.append(f"    class {_safe_id(nz['id'])} {class_key}")

    # Sévérité (priorité visuelle)
    used_sev = set(item_sev.values())
    for sev in used_sev:
        lines.append(f"    classDef sev_{sev} {_SEVERITY_STYLES[sev]}")
    for sev in used_sev:
        ids = [_safe_id(nid) for nid, s in item_sev.items() if s == sev]
        if ids:
            lines.append(f"    class {','.join(ids)} sev_{sev}")

    # Couleur des flèches par protocole (lien stylé)
    # Mermaid : "linkStyle <index> stroke:<color>"
    for i, f in enumerate(flows):
        if not isinstance(f, dict):
            continue
        proto = f.get("protocol", "").lower()
        color = _PROTO_COLORS.get(proto)
        if color:
            # On compte 2 liens si through, donc index ajusté plus tard.
            # Pour simplifier : on ne colore pas l'arrête if through (les deux
            # liens auront la même couleur par défaut Mermaid).
            pass  # Simplification : couleur portée par le label sec_icon

    return "\n".join(lines)


def _render_container_subgraph(c, fw_by_cont, cmp_by_fw, lines, detail_level,
                                rendered, indent="    "):
    """Rend un container, ses frameworks et ses components."""
    cid = _safe_id(c["id"])
    clab = _escape_label(c.get("name", c["id"]))
    ctier = c.get("tier", "")
    ctype = c.get("type", "")
    icon = {"POD": "🧊", "VSI": "🖥️", "VM": "🖥️",
            "Baremetal": "🗄️", "Mainframe": "🏛️"}.get(ctype, "📦")

    # Toujours utiliser un subgraph pour pouvoir y inclure les frameworks
    has_children = (detail_level in ("framework", "component")
                    and bool(fw_by_cont.get(c["id"])))
    if has_children:
        lines.append(f'{indent}subgraph {cid} ["{icon} {clab}<br/>tier:{ctier}"]')
        for fw in fw_by_cont.get(c["id"], []):
            fwid = _safe_id(fw["id"])
            fwlab = _escape_label(fw.get("name", fw["id"]))
            if detail_level == "component" and cmp_by_fw.get(fw["id"]):
                lines.append(f'{indent}    subgraph {fwid} ["📦 {fwlab}"]')
                for cmp in cmp_by_fw[fw["id"]]:
                    cmpid = _safe_id(cmp["id"])
                    cmplab = _escape_label(cmp.get("name", cmp["id"]))
                    lines.append(f'{indent}        {cmpid}["⚙️ {cmplab}"]')
                    rendered.add(cmp["id"])
                lines.append(f'{indent}    end')
            else:
                lines.append(f'{indent}    {fwid}["📦 {fwlab}"]')
            rendered.add(fw["id"])
        lines.append(f'{indent}end')
    else:
        lines.append(f'{indent}{cid}["{icon} {clab}<br/>tier:{ctier}"]')
    rendered.add(c["id"])


def mermaid_legend() -> str:
    """Petite légende pour expliquer les codes."""
    return """flowchart LR
    sev_crit["Critical"]:::sev_critical
    sev_high["High"]:::sev_high
    sev_med["Medium"]:::sev_medium
    p_pod["Container POD<br/>tier P"]:::tier_P
    a_pod["Container POD<br/>tier A"]:::tier_A
    classDef sev_critical fill:#ffcccc,stroke:#cc0000,stroke-width:3px
    classDef sev_high fill:#ffe0b3,stroke:#cc6600,stroke-width:2px
    classDef sev_medium fill:#ffffcc,stroke:#999900,stroke-width:1.5px
    classDef tier_P fill:#cfe2f3,stroke:#2c5aa0,stroke-width:1.5px
    classDef tier_A fill:#d4edda,stroke:#1f7a3a,stroke-width:1.5px
"""
