"""
Export des résultats d'audit en Excel et CSV — version langage v2.

Feuilles Excel :
  1. Synthèse          (Application + CIA + compteurs)
  2. Findings          (détail filtrable)
  3. Containers        (inventaire des unités de déploiement)
  4. Components        (avec classification effective)
  5. Services          (Group / Managed)
  6. Flows             (matrice détaillée)
"""

import csv
import io
from collections import Counter
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from model.model_io import effective_data_classification


_SEVERITY_FILL = {
    "critical": "FFCCCC", "high": "FFE0B3", "medium": "FFFFCC",
    "low": "E6F0FF", "info": "F0F0F0",
}
_SEVERITY_FONT = {
    "critical": "8B0000", "high": "B85C00", "medium": "806600",
    "low": "2F4F8F", "info": "555555",
}
_TIER_FILL = {
    "P": "CFE2F3", "A": "D4EDDA", "D": "FFF3CD",
    "PA": "BDE0D3", "PAD": "CCE5D4", "AD": "E0ECCC",
}

_HEADER_FILL = PatternFill("solid", fgColor="2C3E50")
_HEADER_FONT = Font(bold=True, color="FFFFFF", name="Calibri", size=11)
_HEADER_ALIGN = Alignment(horizontal="center", vertical="center", wrap_text=True)
_DEFAULT_FONT = Font(name="Calibri", size=10)
_BORDER_THIN = Border(
    left=Side(style="thin", color="DDDDDD"),
    right=Side(style="thin", color="DDDDDD"),
    top=Side(style="thin", color="DDDDDD"),
    bottom=Side(style="thin", color="DDDDDD"),
)


def _apply_header(ws, row, headers):
    for col_idx, h in enumerate(headers, start=1):
        c = ws.cell(row=row, column=col_idx, value=h)
        c.fill = _HEADER_FILL
        c.font = _HEADER_FONT
        c.alignment = _HEADER_ALIGN
        c.border = _BORDER_THIN


def _set_row(ws, row, values, fill_color=None, severity=None):
    for col_idx, v in enumerate(values, start=1):
        c = ws.cell(row=row, column=col_idx, value=v)
        c.font = _DEFAULT_FONT
        c.border = _BORDER_THIN
        c.alignment = Alignment(vertical="top", wrap_text=True)
        if severity and col_idx == 2:
            c.fill = PatternFill("solid", fgColor=_SEVERITY_FILL.get(severity, "FFFFFF"))
            c.font = Font(name="Calibri", size=10, bold=True,
                          color=_SEVERITY_FONT.get(severity, "000000"))
        elif fill_color:
            c.fill = PatternFill("solid", fgColor=fill_color)


# =============================================================================
# CSV
# =============================================================================

CSV_COLUMNS = [
    "rule_id", "severity", "title", "description",
    "affected_count", "affected_ids", "affected_names",
]


def findings_to_csv(findings: list, model: dict) -> str:
    index = {}
    for section in ("containers", "frameworkMiddlewares", "components",
                    "services", "externalApplications"):
        for item in model.get(section) or []:
            if isinstance(item, dict) and item.get("id"):
                index[item["id"]] = item

    rows = []
    for f in findings:
        ids = getattr(f, "affected", []) or []
        names = []
        for i in ids:
            n = index.get(i)
            names.append(n.get("name") if n else i)
        rows.append({
            "rule_id": f.rule_id, "severity": f.severity,
            "title": f.title, "description": f.description,
            "affected_count": len(ids),
            "affected_ids": ", ".join(ids),
            "affected_names": ", ".join(names),
        })

    buf = io.StringIO()
    buf.write("\ufeff")  # BOM UTF-8 pour Excel-FR
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, delimiter=";",
                             quoting=csv.QUOTE_MINIMAL, extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow(r)
    return buf.getvalue()


# =============================================================================
# Excel
# =============================================================================

def build_excel_report(model: dict, findings: list,
                       source_name: str = "", rules: list | None = None) -> bytes:
    wb = Workbook()

    ws = wb.active
    ws.title = "Synthèse"
    _fill_summary(ws, model, findings, source_name, rules)

    ws_f = wb.create_sheet("Findings")
    _fill_findings(ws_f, model, findings)

    ws_c = wb.create_sheet("Containers")
    _fill_containers(ws_c, model)

    ws_cmp = wb.create_sheet("Components")
    _fill_components(ws_cmp, model)

    ws_s = wb.create_sheet("Services")
    _fill_services(ws_s, model)

    ws_fl = wb.create_sheet("Flows")
    _fill_flows(ws_fl, model)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _fill_summary(ws, model, findings, source_name, rules):
    app = model.get("application") or {}
    title_font = Font(bold=True, name="Calibri", size=16, color="2C3E50")
    section_font = Font(bold=True, name="Calibri", size=12, color="2C3E50")

    ws["A1"] = f"Rapport d'audit — {app.get('name', 'Architecture')}"
    ws["A1"].font = title_font
    ws.merge_cells("A1:F1")
    ws["A2"] = f"Source : {source_name or 'non précisée'}"
    ws["A2"].font = _DEFAULT_FONT
    ws["A3"] = f"Date : {datetime.now().strftime('%d/%m/%Y %H:%M')}"
    ws["A3"].font = _DEFAULT_FONT

    row = 5
    ws.cell(row=row, column=1, value="Application").font = section_font
    row += 1
    for label, key in [
        ("Code", "code"), ("Entité", "entity"), ("Métier", "metier"),
        ("Confidentialité", "confidentiality"), ("Intégrité", "integrity"),
        ("Disponibilité", "availability"), ("Traçabilité", "traceability"),
        ("Continuité", "continuitylevel"), ("DRP", "drp"),
        ("RTO", "rto"), ("RPO", "rpo"), ("Exposition", "exposition"),
        ("Architecte technique", "technicalArchitect"),
        ("Architecte sécurité", "securityArchitect"),
    ]:
        ws.cell(row=row, column=1, value=label).font = Font(bold=True, size=10)
        ws.cell(row=row, column=2, value=str(app.get(key, "—"))).font = _DEFAULT_FONT
        row += 1

    row += 1
    ws.cell(row=row, column=1, value="Inventaire").font = section_font
    row += 1
    for label, key in [
        ("Localisations", "localisations"), ("Hostings", "hostings"),
        ("VPCs", "vpcs"), ("NetworkZones", "networkZones"),
        ("Containers", "containers"), ("Components", "components"),
        ("Services", "services"), ("Flows", "flows"),
        ("External Apps", "externalApplications"),
    ]:
        ws.cell(row=row, column=1, value=label).font = Font(bold=True, size=10)
        ws.cell(row=row, column=2, value=len(model.get(key) or [])).font = _DEFAULT_FONT
        row += 1

    row += 1
    ws.cell(row=row, column=1, value="Findings par sévérité").font = section_font
    row += 1
    sev_counter = Counter(f.severity for f in findings)
    _apply_header(ws, row, ["Sévérité", "Nombre"])
    row += 1
    for sev in ["critical", "high", "medium", "low", "info"]:
        cnt = sev_counter.get(sev, 0)
        _set_row(ws, row, [sev.capitalize(), cnt],
                  fill_color=_SEVERITY_FILL.get(sev) if cnt > 0 else None)
        row += 1

    row += 1
    ws.cell(row=row, column=1, value="Findings par règle").font = section_font
    row += 1
    rules_index = {r.id: r for r in (rules or [])}
    rc = Counter(f.rule_id for f in findings)
    _apply_header(ws, row, ["Règle", "Titre", "Catégorie", "Sévérité", "Nombre"])
    row += 1
    for rid, cnt in sorted(rc.items(), key=lambda x: -x[1]):
        r = rules_index.get(rid)
        sev = r.severity if r else ""
        _set_row(
            ws, row,
            [rid, r.title if r else "", r.category if r else "",
             sev.capitalize() if sev else "", cnt],
            fill_color=_SEVERITY_FILL.get(sev) if sev else None,
        )
        row += 1

    for col, w in [("A", 28), ("B", 36), ("C", 18), ("D", 14), ("E", 10), ("F", 14)]:
        ws.column_dimensions[col].width = w


def _fill_findings(ws, model, findings):
    index = {}
    for section in ("containers", "frameworkMiddlewares", "components",
                    "services", "externalApplications"):
        for item in model.get(section) or []:
            if isinstance(item, dict) and item.get("id"):
                index[item["id"]] = item

    headers = ["Règle", "Sévérité", "Titre", "Description",
               "# concernés", "IDs", "Noms"]
    _apply_header(ws, 1, headers)
    for row_idx, f in enumerate(findings, start=2):
        ids = getattr(f, "affected", []) or []
        names = [(index.get(i) or {}).get("name", i) for i in ids]
        _set_row(ws, row_idx,
                 [f.rule_id, f.severity.capitalize(), f.title, f.description,
                  len(ids), ", ".join(ids), ", ".join(names)],
                 severity=f.severity)
    for col, w in [("A", 12), ("B", 12), ("C", 32), ("D", 60),
                   ("E", 12), ("F", 25), ("G", 30)]:
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"
    if findings:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(findings) + 1}"


def _fill_containers(ws, model):
    headers = ["ID", "Nom", "Type", "Tier", "Zone", "Occurrence",
               "Déploiement", "Résilience"]
    _apply_header(ws, 1, headers)
    containers = model.get("containers") or []
    nz_index = {z.get("id"): z for z in model.get("networkZones") or []
                if isinstance(z, dict)}
    for row_idx, c in enumerate(containers, start=2):
        if not isinstance(c, dict):
            continue
        zone_name = (nz_index.get(c.get("zone")) or {}).get("name", "?")
        tier = c.get("tier", "")
        _set_row(ws, row_idx, [
            c.get("id"), c.get("name"), c.get("type"), tier, zone_name,
            c.get("occurrence"), c.get("deployment"), c.get("resilienceType"),
        ], fill_color=_TIER_FILL.get(tier))
    for col, w in [("A", 22), ("B", 32), ("C", 12), ("D", 8),
                   ("E", 25), ("F", 12), ("G", 16), ("H", 18)]:
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"
    if containers:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(containers) + 1}"


def _fill_components(ws, model):
    headers = ["ID", "Nom", "Framework", "Container",
               "dataClassification (override)", "Classification effective"]
    _apply_header(ws, 1, headers)
    app = model.get("application") or {}
    fw_index = {fw.get("id"): fw for fw in model.get("frameworkMiddlewares") or []
                if isinstance(fw, dict)}
    cont_index = {c.get("id"): c for c in model.get("containers") or []
                  if isinstance(c, dict)}
    components = model.get("components") or []
    for row_idx, cmp in enumerate(components, start=2):
        if not isinstance(cmp, dict):
            continue
        fw = fw_index.get(cmp.get("frameworkMiddleware"), {})
        cont = cont_index.get(fw.get("container"), {})
        eff = effective_data_classification(cmp, app)
        _set_row(ws, row_idx, [
            cmp.get("id"), cmp.get("name"),
            fw.get("name", ""), cont.get("name", ""),
            cmp.get("dataClassification", ""), eff or "",
        ])
    for col, w in [("A", 22), ("B", 32), ("C", 24), ("D", 24),
                   ("E", 22), ("F", 22)]:
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"
    if components:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(components) + 1}"


def _fill_services(ws, model):
    headers = ["ID", "Nom", "Type", "Zone", "Hosting", "Code"]
    _apply_header(ws, 1, headers)
    services = model.get("services") or []
    sz_index = {sz.get("id"): sz for sz in model.get("serviceZones") or []
                if isinstance(sz, dict)}
    host_index = {h.get("id"): h for h in model.get("hostings") or []
                  if isinstance(h, dict)}
    for row_idx, s in enumerate(services, start=2):
        if not isinstance(s, dict):
            continue
        sz = sz_index.get(s.get("zone"), {})
        host = host_index.get(sz.get("hosting"), {})
        _set_row(ws, row_idx, [
            s.get("id"), s.get("name"), s.get("type"),
            sz.get("name", ""), host.get("name", ""), s.get("code", ""),
        ])
    for col, w in [("A", 22), ("B", 32), ("C", 12),
                   ("E", 18), ("F", 14), ("G", 14)]:
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"
    if services:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(services) + 1}"


def _fill_flows(ws, model):
    headers = ["ID", "Protocole", "Ports", "Sécurisé",
               "From", "To", "Through", "Description"]
    _apply_header(ws, 1, headers)
    flows = model.get("flows") or []
    index = {}
    for section in ("containers", "frameworkMiddlewares", "components",
                    "services", "externalApplications"):
        for item in model.get(section) or []:
            if isinstance(item, dict) and item.get("id"):
                index[item["id"]] = item

    def lbl(ref):
        if not ref: return ""
        item = index.get(ref)
        return item.get("name", ref) if item else ref

    for row_idx, f in enumerate(flows, start=2):
        if not isinstance(f, dict):
            continue
        ports = ", ".join(map(str, f.get("ports") or []))
        secured = f.get("isSecured")
        sec_str = "Yes" if secured in (True, "Yes") else "No" if secured in (False, "No") else str(secured)
        _set_row(ws, row_idx, [
            f.get("id"), f.get("protocol"), ports, sec_str,
            lbl(f.get("from")), lbl(f.get("to")), lbl(f.get("through")),
            f.get("description", ""),
        ])
    for col, w in [("A", 10), ("B", 12), ("C", 14), ("D", 10),
                   ("E", 28), ("F", 28), ("G", 22), ("H", 40)]:
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"
    if flows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(flows) + 1}"
