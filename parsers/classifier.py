"""
Classifier sémantique pour le langage ADL v1.

À partir d'un label/style/icône d'élément graphique, déduit :
- Le type d'objet ADL (container, framework, component, service,
  externalApplication, networkZone, hosting, ...)
- Les attributs spécifiques (Container.type, Container.tier, Service.type,
  NetworkZone.name, etc.)

Approche : dictionnaires de mots-clés, match en frontière de mot.
"""

import re

# =============================================================================
# Reconnaissance du TYPE D'OBJET ADL
# Format : (mots-clés, type_adl, attributs_par_défaut)
# Ordre : plus spécifique d'abord.
# =============================================================================

OBJECT_PATTERNS = [
    # --- NetworkZones (noms du langage) ---------------------------------
    (["kubernetes namespace", "k8s namespace", "namespace roks"],
     "networkZone", {"name": "Kubernetes Namespace"}),
    (["microseg"], "networkZone", {"name": "MicroSeg"}),
    (["isz-in", "isz_in"], "networkZone", {"name": "ISZ-IN"}),
    (["isz-out", "isz_out"], "networkZone", {"name": "ISZ-OUT"}),
    (["isz-bidir", "isz_bidir"], "networkZone", {"name": "ISZ-BIDIR"}),
    (["nsz"], "networkZone", {"name": "NSZ"}),

    # --- Hostings (noms du langage) -------------------------------------
    (["fscloud 3p"], "hosting", {"name": "FSCloud 3P"}),
    (["fscloud"], "hosting", {"name": "FSCloud"}),
    (["dmzr"], "hosting", {"name": "dMZR"}),
    (["smzr"], "hosting", {"name": "sMZR"}),
    (["dry"], "hosting", {"name": "Dry"}),
    (["oci", "oracle cloud"], "hosting", {"name": "OCI"}),
    (["amazon", "aws"], "hosting", {"name": "Amazon"}),
    (["azure"], "hosting", {"name": "Azure"}),
    (["google cloud", "gcp"], "hosting", {"name": "Google"}),
    (["ovh"], "hosting", {"name": "OVH"}),

    # --- Services : Group (groupe) -------------------------------------
    # Ces patterns DOIVENT venir avant 'internet' (localisation) car
    # "Apigee Internet" doit être classé service.
    (["apigee"], "service", {"type": "Group", "name_hint": "Apigee"}),
    (["anti-ddos", "antiddos", "akamai"], "service",
     {"type": "Group", "name_hint": "Anti-DDoS"}),
    (["waf"], "service", {"type": "Group", "name_hint": "WAF"}),
    (["websso", "web sso"], "service",
     {"type": "Group", "name_hint": "WebSSO"}),
    (["hvault", "hashicorp vault", "vault "], "service",
     {"type": "Group", "name_hint": "HVault"}),
    (["dynatrace"], "service", {"type": "Group", "name_hint": "Dynatrace"}),
    (["laas", "logging as a service"], "service",
     {"type": "Group", "name_hint": "LaaS"}),
    (["biz proxy", "business proxy"], "service",
     {"type": "Group", "name_hint": "Biz Proxy"}),
    (["ema ", "ema(", "mail relay"], "service",
     {"type": "Group", "name_hint": "eMA"}),

    # --- Localisations (en BAS pour ne pas avaler Apigee Internet) ----
    (["intranet"], "localisation", {"name": "Intranet"}),
    (["datacenter", "datacentre"], "localisation", {"name": "Datacenters"}),

    # --- Container : Mainframe -----------------------------------------
    (["mainframe", "zos", "z/os", "sehd"], "container",
     {"type": "Mainframe", "tier": "P", "deployment": "Single",
      "resilienceType": "Clustered"}),

    # --- Container : POD ------------------------------------------------
    (["pod ", "pod_", "openshift pod", "k8s pod"], "container",
     {"type": "POD", "tier": "A", "deployment": "Multi-AZ",
      "resilienceType": "Active-Active"}),

    # --- Container : VSI ------------------------------------------------
    (["vsi"], "container",
     {"type": "VSI", "tier": "A", "deployment": "Multi-AZ",
      "resilienceType": "Active-Active"}),

    # --- Container : VM / Baremetal ------------------------------------
    (["rhel", "redhat enterprise linux", " vm ", " vm,"], "container",
     {"type": "VM", "tier": "A", "deployment": "Single",
      "resilienceType": "None"}),
    (["baremetal", "bare metal"], "container",
     {"type": "Baremetal", "tier": "P", "deployment": "Single",
      "resilienceType": "None"}),

    # --- FrameworkMiddleware --------------------------------------------
    (["initcontainer vault", "init container vault"], "frameworkMiddleware",
     {"name": "InitContainer Vault", "isInCatalog": "Yes"}),
    (["vault-agent", "vault agent"], "frameworkMiddleware",
     {"name": "Vault-Agent", "isInCatalog": "Yes"}),
    (["sidecar proxy", "sidecar"], "frameworkMiddleware",
     {"name": "Sidecar proxy", "isInCatalog": "Yes"}),
    (["nginx"], "frameworkMiddleware",
     {"name": "nginx", "isInCatalog": "Yes"}),
    (["apache", "httpd"], "frameworkMiddleware",
     {"name": "Apache HTTPD", "isInCatalog": "Yes"}),
    (["tomcat"], "frameworkMiddleware",
     {"name": "Tomcat", "isInCatalog": "Yes"}),
    (["jboss", "wildfly"], "frameworkMiddleware",
     {"name": "JBoss/Wildfly", "isInCatalog": "Yes"}),
    (["openjdk", "java"], "frameworkMiddleware",
     {"name": "OpenJDK", "isInCatalog": "Yes"}),
    (["cft-monitor", "cft monitor", "monitor cft"], "frameworkMiddleware",
     {"name": "CFT Monitor", "isInCatalog": "Yes"}),
    (["ibm mq", "ibmmq", "websphere mq"], "frameworkMiddleware",
     {"name": "IBM MQ", "isInCatalog": "Yes"}),
    (["qmanager", "queue manager"], "frameworkMiddleware",
     {"name": "QManager", "isInCatalog": "Yes"}),
    (["ims connect"], "frameworkMiddleware",
     {"name": "IMS Connect", "isInCatalog": "Yes"}),
    (["zos connect"], "frameworkMiddleware",
     {"name": "zOS Connect", "isInCatalog": "Yes"}),
    (["db2"], "frameworkMiddleware",
     {"name": "DB2", "isInCatalog": "Yes"}),
    (["ims"], "frameworkMiddleware",
     {"name": "IMS", "isInCatalog": "Yes"}),
    (["batch traitement", "batch mainframe"], "frameworkMiddleware",
     {"name": "Batch Traitements", "isInCatalog": "Yes"}),

    # --- Services : Managed (cloud) -------------------------------------
    (["bucket cos", "ibm cos", "cloud object storage"], "service",
     {"type": "Managed", "name_hint": "IBM COS"}),
    (["event streams", "ibm event streams"], "service",
     {"type": "Managed", "name_hint": "Event Streams (Kafka)"}),
    (["cftaas", "cft as a service"], "service",
     {"type": "Managed", "name_hint": "CFTaaS"}),
    (["sysdig"], "service",
     {"type": "Managed", "name_hint": "SYSDIG"}),
    (["ibm cloud logs", "cloud logs"], "service",
     {"type": "Managed", "name_hint": "IBM Cloud Logs"}),
    (["postgresql", "postgres", " pg "], "service",
     {"type": "Managed", "name_hint": "PostgreSQL"}),
    (["mysql", "mariadb"], "service",
     {"type": "Managed", "name_hint": "MySQL"}),
    (["oracle exacc", "exacc", "exadata"], "service",
     {"type": "Managed", "name_hint": "Oracle ExaCC"}),
    (["oracle"], "service", {"type": "Managed", "name_hint": "Oracle"}),

    # --- External applications ------------------------------------------
    (["partenaire externe", "external partner", "partner"],
     "externalApplication", {"code_hint": "PARTNER"}),
    (["poste collaborateur", "poste utilisateur", "workstation",
      "end user", "browser"], "externalApplication",
     {"code_hint": "USER"}),
    (["apxxxxx", "ap24659", "external app"], "externalApplication",
     {"code_hint": "EXT-APP"}),
]


# =============================================================================
# Protocoles (pour Flow.protocol et Flow.ports)
# =============================================================================

PROTOCOL_PATTERNS = {
    "https": {"protocol": "https", "ports": [443], "isSecured": "Yes"},
    "mtls":  {"protocol": "https", "ports": [443], "isSecured": "Yes"},
    "http":  {"protocol": "http",  "ports": [80],  "isSecured": "No"},
    "sftp":  {"protocol": "sftp",  "ports": [22],  "isSecured": "Yes"},
    "ssh":   {"protocol": "sftp",  "ports": [22],  "isSecured": "Yes"},
    "ftps":  {"protocol": "ftps",  "ports": [990], "isSecured": "Yes"},
    "ftp":   {"protocol": "ftp",   "ports": [21],  "isSecured": "No"},
    "smtps": {"protocol": "smtps", "ports": [465], "isSecured": "Yes"},
    "smtp":  {"protocol": "smtp",  "ports": [25],  "isSecured": "No"},
    "kafka": {"protocol": "tcp",   "ports": [9093], "isSecured": "Yes"},
    "sasl_ssl": {"protocol": "tcp", "ports": [9093], "isSecured": "Yes"},
    "mq":    {"protocol": "mq",    "ports": [1414], "isSecured": "No"},
    "cft":   {"protocol": "cft",   "ports": [1761], "isSecured": "Yes"},
    "sql*net": {"protocol": "jdbc", "ports": [1521], "isSecured": "No"},
    "sql net": {"protocol": "jdbc", "ports": [1521], "isSecured": "No"},
    "tns":   {"protocol": "jdbc",  "ports": [1521], "isSecured": "No"},
    "jdbc":  {"protocol": "jdbc",  "ports": [],     "isSecured": "No"},
    "postgres": {"protocol": "jdbc", "ports": [5432], "isSecured": "No"},
    "ldap":  {"protocol": "tcp",   "ports": [389],  "isSecured": "No"},
    "ldaps": {"protocol": "tcp",   "ports": [636],  "isSecured": "Yes"},
    "zosconnect": {"protocol": "https", "ports": [443], "isSecured": "Yes"},
    "zos connect": {"protocol": "https", "ports": [443], "isSecured": "Yes"},
    "api":   {"protocol": "api",   "ports": [],     "isSecured": "Yes"},
}


# =============================================================================
# Helpers
# =============================================================================

def _normalize(s):
    if not s:
        return ""
    return str(s).lower().strip()


def _word_boundary_match(keyword, text):
    pattern = r"(?:^|[^a-z0-9])" + re.escape(keyword) + r"(?:$|[^a-z0-9])"
    return bool(re.search(pattern, text))


def classify_element(label: str, style: str = "") -> tuple[str, dict, float]:
    """
    Classifie un élément graphique en type ADL.
    Retourne (type_adl, attributs_par_défaut, confidence).

    type_adl ∈ {'container', 'frameworkMiddleware', 'component',
                'service', 'externalApplication', 'networkZone',
                'hosting', 'localisation', 'unknown'}
    """
    label_n = _normalize(label)
    style_n = _normalize(style)
    if not (label_n or style_n):
        return ("unknown", {}, 0.0)

    best = ("unknown", {}, 0.0)
    for keywords, type_adl, defaults in OBJECT_PATTERNS:
        for kw in keywords:
            kw_n = kw.strip()
            if not kw_n:
                continue

            # Style draw.io très fiable
            if _word_boundary_match(kw_n, style_n):
                return (type_adl, dict(defaults), 0.95)

            # Match exact dans le label
            if label_n == kw_n:
                return (type_adl, dict(defaults), 0.92)

            # Sous-chaîne multi-mots
            if " " in kw_n and kw_n in label_n:
                score = 0.88
                if score > best[2]:
                    best = (type_adl, dict(defaults), score)

            # Mot-clé simple en frontière de mot
            elif " " not in kw_n and _word_boundary_match(kw_n, label_n):
                score = 0.9 if len(kw_n) >= 4 else 0.78
                if score > best[2]:
                    best = (type_adl, dict(defaults), score)

    return best


def detect_protocol(label: str) -> dict | None:
    """
    Détecte un protocole dans un label de flux.
    Retourne un dict {protocol, ports, isSecured} ou None.
    """
    if not label:
        return None
    n = _normalize(label)

    # Recherche des clés les plus longues d'abord
    for kw in sorted(PROTOCOL_PATTERNS.keys(), key=len, reverse=True):
        if _word_boundary_match(kw, n) or kw in n.split():
            return dict(PROTOCOL_PATTERNS[kw])

    # Port explicite
    m = re.search(r"(?:port\s*[:= ]?|:)(\d{1,5})", n)
    if m:
        port = int(m.group(1))
        is_secured = "Yes" if port in {443, 22, 636, 465, 990, 9093, 5671} else "No"
        # Devine le protocole générique
        proto = "https" if port == 443 else "tcp"
        return {"protocol": proto, "ports": [port], "isSecured": is_secured}

    return None
