"""
Génération de la description en langage naturel à partir d'un modèle v2.
"""

from collections import Counter, defaultdict

from model.model_io import effective_data_classification


def generate_description(model: dict) -> str:
    """Décrit un modèle v2 en français Markdown."""
    lines = []
    app = model.get("application") or {}
    schema = model.get("schema") or {}

    title = app.get("name") or schema.get("id") or "Architecture"
    lines.append(f"# {title}")
    lines.append("")

    # ----- Application -----------------------------------------------------
    if app:
        lines.append("## Application")
        lines.append("")
        lines.append(
            f"L'application **{app.get('name', '?')}** (code `{app.get('code', '?')}`) "
            f"est rattachée à l'entité « {app.get('entity', '?')} » sur le métier "
            f"« {app.get('metier', '?')} »."
        )
        lines.append("")
        lines.append("**Classification CIA + traçabilité** :")
        lines.append(
            f"- Confidentialité : `{app.get('confidentiality', '?')}`"
            f" — Intégrité : `{app.get('integrity', '?')}`"
            f" — Disponibilité : `{app.get('availability', '?')}`"
            f" — Traçabilité : `{app.get('traceability', '?')}`"
        )
        lines.append(
            f"- Continuité : `{app.get('continuitylevel', '?')}`"
            f" — DRP : `{app.get('drp', '?')}`"
            f" — RTO : `{app.get('rto', '?')}` — RPO : `{app.get('rpo', '?')}`"
        )
        if app.get("exposition"):
            lines.append(f"- Exposition : `{app['exposition']}`")
        if app.get("description"):
            lines.append("")
            lines.append(f"> {app['description']}")
        lines.append("")

    # ----- Localisations / Hostings ----------------------------------------
    locs = model.get("localisations") or []
    hosts = model.get("hostings") or []
    if locs or hosts:
        lines.append("## Infrastructure")
        lines.append("")
        host_by_loc = defaultdict(list)
        for h in hosts:
            host_by_loc[h.get("localisation")].append(h)
        for loc in locs:
            lines.append(f"### 📍 {loc.get('name', '?')}")
            host_list = host_by_loc.get(loc["id"], [])
            if not host_list:
                lines.append("*(aucun hosting)*")
            for h in host_list:
                lines.append(
                    f"- **{h.get('name', '?')}** (cloud_type {h.get('cloud_type', '?')})"
                    + (f" — {h.get('description', '')}" if h.get("description") else "")
                )
            lines.append("")

    # ----- Containers -----------------------------------------------------
    containers = model.get("containers") or []
    if containers:
        lines.append("## Containers")
        lines.append("")
        type_counter = Counter(c.get("type") for c in containers if isinstance(c, dict))
        tier_counter = Counter(c.get("tier") for c in containers if isinstance(c, dict))
        lines.append(
            f"{len(containers)} container(s) au total — "
            f"types : {dict(type_counter)} — tiers : {dict(tier_counter)}."
        )
        lines.append("")
        for c in containers:
            if not isinstance(c, dict):
                continue
            lines.append(
                f"- **{c.get('name', '?')}** ({c.get('type', '?')}, tier {c.get('tier', '?')}) "
                f"— `{c.get('deployment', '?')}`, "
                f"occurrence {c.get('occurrence', '?')}, "
                f"résilience `{c.get('resilienceType', '?')}`"
            )
        lines.append("")

    # ----- Services --------------------------------------------------------
    services = model.get("services") or []
    if services:
        lines.append("## Services")
        lines.append("")
        managed = [s for s in services if s.get("type") == "Managed"]
        group = [s for s in services if s.get("type") == "Group"]
        if group:
            lines.append(f"**Services Groupe** ({len(group)}) : "
                         + ", ".join(s.get("name", "?") for s in group))
        if managed:
            lines.append("")
            lines.append(f"**Services managés** ({len(managed)}) : "
                         + ", ".join(s.get("name", "?") for s in managed))
        lines.append("")

    # ----- Components ------------------------------------------------------
    components = model.get("components") or []
    if components:
        lines.append("## Components et classification")
        lines.append("")
        for c in components:
            if not isinstance(c, dict):
                continue
            dc = effective_data_classification(c, app)
            note = ""
            if c.get("dataClassification"):
                note = f" *(override : {c['dataClassification']})*"
            lines.append(f"- **{c.get('name', '?')}** — classification effective : `{dc}`{note}")
        lines.append("")

    # ----- Flows -----------------------------------------------------------
    flows = model.get("flows") or []
    if flows:
        lines.append("## Flux")
        lines.append("")
        proto_counter = Counter(f.get("protocol") for f in flows if isinstance(f, dict))
        sec_yes = sum(1 for f in flows
                      if isinstance(f, dict)
                      and (f.get("isSecured") is True or f.get("isSecured") == "Yes"))
        lines.append(
            f"{len(flows)} flux total. Protocoles : {dict(proto_counter)}. "
            f"Sécurisés explicitement : {sec_yes}/{len(flows)}."
        )
        lines.append("")
        # Flux passant par un through
        with_through = [f for f in flows if isinstance(f, dict) and f.get("through")]
        if with_through:
            lines.append(
                f"**{len(with_through)} flux** transitent par un Service "
                f"(gateway, proxy, file gateway)."
            )
            lines.append("")

    return "\n".join(lines)


def format_findings_nl(findings: list) -> str:
    """Formatage Markdown des findings."""
    if not findings:
        return "✅ **Aucun point d'attention détecté.**\n"

    lines = []
    by_severity = defaultdict(list)
    for f in findings:
        by_severity[f.severity].append(f)

    emojis = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "ℹ️"}
    labels = {"critical": "Critique", "high": "Élevée", "medium": "Moyenne",
              "low": "Faible", "info": "Information"}

    counts = ", ".join(
        f"{len(by_severity[s])} {labels[s].lower()}"
        for s in ["critical", "high", "medium", "low", "info"]
        if by_severity.get(s)
    )
    lines.append(f"**{len(findings)} point(s) détecté(s)** : {counts}.")
    lines.append("")

    for sev in ["critical", "high", "medium", "low", "info"]:
        items = by_severity.get(sev, [])
        if not items:
            continue
        lines.append(f"### {emojis[sev]} Sévérité : {labels[sev]}")
        lines.append("")
        for f in items:
            lines.append(f"**[{f.rule_id}] {f.title}**")
            lines.append("")
            lines.append(f.description)
            if f.affected:
                lines.append("")
                lines.append(f"*Éléments concernés : {', '.join(f.affected)}*")
            lines.append("")
    return "\n".join(lines)
