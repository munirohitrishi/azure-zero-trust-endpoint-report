#!/usr/bin/env python3
"""Read-only Azure endpoint inventory and zero trust check (version 4).

Lists external and internal endpoints for every resource it can see, checks
common hardening settings, and writes:
  report.html, endpoints.csv, findings.csv, resource_types.csv

It runs only Azure CLI "list", "show" and "rest --method get" commands, and
"kubectl get" with --kubectl. It changes nothing and does not ask for keys or
secrets. Only host names are kept from URLs, never paths or query strings.

For every endpoint it shows whether it is public, and whether Azure WAF,
Cloudflare or your identity-aware proxy (IAP) is in front of it.
  --resolve  adds DNS lookups. Needed to find Cloudflare and most IAP setups.
  --probe    also opens one normal connection to each public endpoint.
             Use it only with approval from the owner.

Usage:
  python3 azure_zt_report.py -g my-dev-rg
  python3 azure_zt_report.py -g my-dev-rg -g my-test-rg --resolve --kubectl
  python3 azure_zt_report.py --all            (whole current subscription)
  python3 azure_zt_report.py -g my-dev-rg --resolve --iap-host proxy.example.com --iap-cidr 192.0.2.0/24
"""
import argparse
import csv
import datetime
import html
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

PASS, GAP, REVIEW, UNCHECKED = "Pass", "Gap", "Review", "Not checked"
EXT, LIM, INT, UNK = "External", "Restricted", "Internal", "Unknown"
ORDER = {GAP: 0, REVIEW: 1, UNCHECKED: 2, PASS: 3}
LEVELS = {EXT: 0, UNK: 1, LIM: 2, INT: 3}
ANY_SOURCE = {"*", "internet", "any", "0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22, 3389, 5985, 5986}
SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease", "gatekeeper-system"}
NO_NSG = {"gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet",
          "azurebastionsubnet", "routeserversubnet"}
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]

# type | label | area | exposure when Azure returns no setting | rating if external
# G = gap (should normally be private), R = review (often public by design)
CATALOGUE = """
microsoft.cognitiveservices/accounts|Foundry / Azure OpenAI|AI|External|G
microsoft.search/searchservices|Azure AI Search|AI|External|G
microsoft.machinelearningservices/workspaces|ML / Foundry hub workspace|AI|External|G
microsoft.machinelearningservices/registries|ML registry|AI|External|G
microsoft.machinelearningservices/workspaces/onlineendpoints|ML online endpoint|AI|External|G
microsoft.machinelearningservices/workspaces/batchendpoints|ML batch endpoint|AI|Unknown|G
microsoft.botservice/botservices|Bot Service|AI|External|R
microsoft.videoindexer/accounts|AI Video Indexer|AI|External|G
microsoft.web/sites|Web / Function app|Apps|External|R
microsoft.web/sites/slots|Web app slot|Apps|External|R
microsoft.web/staticsites|Static Web App|Apps|External|R
microsoft.web/hostingenvironments|App Service Environment|Apps|Unknown|R
microsoft.app/managedenvironments|Container Apps environment|Containers|External|R
microsoft.app/containerapps|Container App|Containers|Unknown|R
microsoft.containerservice/managedclusters|AKS API server|Containers|External|G
microsoft.containerinstance/containergroups|Container Instance|Containers|Internal|G
microsoft.containerregistry/registries|Container registry|Containers|External|G
microsoft.redhatopenshift/openshiftclusters|Azure Red Hat OpenShift|Containers|External|G
microsoft.servicefabric/clusters|Service Fabric|Containers|Unknown|G
microsoft.servicefabric/managedclusters|Service Fabric managed|Containers|External|G
microsoft.batch/batchaccounts|Batch account|Compute|External|G
microsoft.desktopvirtualization/hostpools|Azure Virtual Desktop host pool|Compute|External|R
microsoft.desktopvirtualization/workspaces|Azure Virtual Desktop workspace|Compute|External|R
microsoft.apimanagement/service|API Management|Integration|External|R
microsoft.logic/workflows|Logic App|Integration|Unknown|R
microsoft.signalrservice/signalr|SignalR|Integration|External|G
microsoft.signalrservice/webpubsub|Web PubSub|Integration|External|G
microsoft.communication/communicationservices|Communication Services|Integration|External|R
microsoft.notificationhubs/namespaces|Notification Hubs|Integration|External|R
microsoft.eventgrid/topics|Event Grid topic|Integration|External|G
microsoft.eventgrid/domains|Event Grid domain|Integration|External|G
microsoft.eventgrid/namespaces|Event Grid namespace|Integration|External|G
microsoft.eventgrid/partnernamespaces|Event Grid partner namespace|Integration|External|G
microsoft.relay/namespaces|Azure Relay|Integration|External|G
microsoft.eventhub/namespaces|Event Hubs|Integration|External|G
microsoft.servicebus/namespaces|Service Bus|Integration|External|G
microsoft.healthcareapis/workspaces|Health Data Services|Integration|External|G
microsoft.healthcareapis/workspaces/fhirservices|FHIR service|Integration|External|G
microsoft.healthcareapis/workspaces/dicomservices|DICOM service|Integration|External|G
microsoft.maps/accounts|Azure Maps|Integration|External|R
microsoft.storage/storageaccounts|Storage account|Data|External|G
microsoft.storagesync/storagesyncservices|Azure File Sync|Data|External|G
microsoft.sql/servers|SQL server|Data|External|G
microsoft.sql/managedinstances|SQL Managed Instance|Data|Internal|G
microsoft.documentdb/databaseaccounts|Cosmos DB|Data|External|G
microsoft.documentdb/mongoclusters|DocumentDB (vCore)|Data|Unknown|G
microsoft.dbforpostgresql/flexibleservers|PostgreSQL|Data|Unknown|G
microsoft.dbforpostgresql/servergroupsv2|Cosmos DB for PostgreSQL|Data|Unknown|G
microsoft.dbformysql/flexibleservers|MySQL|Data|Unknown|G
microsoft.cache/redis|Redis|Data|External|G
microsoft.cache/redisenterprise|Azure Managed Redis|Data|Unknown|G
microsoft.datafactory/factories|Data Factory|Data|External|G
microsoft.synapse/workspaces|Synapse|Data|External|G
microsoft.databricks/workspaces|Databricks|Data|External|G
microsoft.kusto/clusters|Data Explorer|Data|External|G
microsoft.hdinsight/clusters|HDInsight|Data|External|G
microsoft.fabric/capacities|Fabric capacity|Data|Unknown|R
microsoft.powerbidedicated/capacities|Power BI capacity|Data|Unknown|R
microsoft.purview/accounts|Purview|Management|External|G
microsoft.devices/iothubs|IoT Hub|IoT|External|R
microsoft.devices/provisioningservices|IoT device provisioning|IoT|External|R
microsoft.iotcentral/iotapps|IoT Central|IoT|External|R
microsoft.digitaltwins/digitaltwinsinstances|Digital Twins|IoT|External|G
microsoft.appconfiguration/configurationstores|App Configuration|Management|External|G
microsoft.automation/automationaccounts|Automation account|Management|External|G
microsoft.operationalinsights/workspaces|Log Analytics|Management|External|R
microsoft.insights/components|Application Insights|Management|External|R
microsoft.dashboard/grafana|Managed Grafana|Management|External|R
microsoft.monitor/accounts|Managed Prometheus|Management|External|R
microsoft.recoveryservices/vaults|Recovery Services vault|Management|External|R
microsoft.keyvault/vaults|Key Vault|Security|External|G
microsoft.keyvault/managedhsms|Managed HSM|Security|External|G
microsoft.attestation/attestationproviders|Attestation provider|Security|External|R
microsoft.hybridcompute/machines|Azure Arc server|Hybrid|Unknown|R
microsoft.kubernetes/connectedclusters|Azure Arc cluster|Hybrid|Unknown|R
microsoft.network/publicipaddresses|Public IP|Network|External|R
microsoft.network/loadbalancers|Load balancer|Network|Unknown|R
microsoft.network/applicationgateways|Application Gateway|Network|Unknown|R
microsoft.servicenetworking/trafficcontrollers|App Gateway for Containers|Network|External|R
microsoft.servicenetworking/trafficcontrollers/frontends|App Gateway for Containers frontend|Network|External|R
microsoft.cdn/profiles|Front Door / CDN profile|Network|External|R
microsoft.cdn/profiles/afdendpoints|Front Door endpoint|Network|External|R
microsoft.cdn/profiles/endpoints|CDN endpoint|Network|External|R
microsoft.network/frontdoors|Front Door (classic)|Network|External|R
microsoft.network/trafficmanagerprofiles|Traffic Manager|Network|External|R
microsoft.network/azurefirewalls|Azure Firewall|Network|External|R
microsoft.network/virtualnetworkgateways|VPN / ExpressRoute gateway|Network|External|R
microsoft.network/vpngateways|Virtual WAN VPN gateway|Network|External|R
microsoft.network/bastionhosts|Bastion|Network|External|R
microsoft.network/privatelinkservices|Private Link service|Network|Internal|R
microsoft.network/privateendpoints|Private endpoint|Network|Internal|R
microsoft.network/dnszones|Public DNS zone|Network|External|R
microsoft.network/privatednszones|Private DNS zone|Network|Internal|R
microsoft.network/networkinterfaces|Network interface|Network|Internal|R
"""
TYPES = {}
for _line in CATALOGUE.strip().splitlines():
    _t, _label, _area, _default, _rate = _line.split("|")
    TYPES[_t] = (_label, _area, _default, _rate)

# Checked for settings, but they have no endpoint of their own.
SETTINGS_ONLY = {
    "microsoft.network/networksecuritygroups": "NSG", "microsoft.network/virtualnetworks": "Virtual network",
    "microsoft.network/firewallpolicies": "Firewall policy",
    "microsoft.compute/virtualmachinescalesets": "VM scale set",
    "microsoft.compute/disks": "Managed disk", "microsoft.compute/snapshots": "Snapshot",
    "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": "WAF policy",
    "microsoft.network/frontdoorwebapplicationfirewallpolicies": "WAF policy (Front Door)",
}
# Known types with no endpoint. Listed in resource_types.csv, not opened.
NO_ENDPOINT = {
    "microsoft.managedidentity/userassignedidentities", "microsoft.compute/virtualmachines",
    "microsoft.compute/virtualmachines/extensions", "microsoft.compute/sshpublickeys",
    "microsoft.compute/images", "microsoft.compute/galleries", "microsoft.compute/galleries/images",
    "microsoft.compute/galleries/images/versions", "microsoft.compute/availabilitysets",
    "microsoft.compute/diskencryptionsets", "microsoft.compute/diskaccesses",
    "microsoft.compute/proximityplacementgroups", "microsoft.network/routetables",
    "microsoft.network/natgateways", "microsoft.network/applicationsecuritygroups",
    "microsoft.network/networkwatchers", "microsoft.network/networkwatchers/flowlogs",
    "microsoft.network/privatednszones/virtualnetworklinks", "microsoft.network/ddosprotectionplans",
    "microsoft.network/publicipprefixes", "microsoft.network/expressroutecircuits",
    "microsoft.network/connections", "microsoft.network/localnetworkgateways",
    "microsoft.network/ipgroups", "microsoft.network/virtualhubs", "microsoft.network/virtualwans", "microsoft.web/serverfarms", "microsoft.web/certificates",
    "microsoft.web/connections", "microsoft.insights/actiongroups", "microsoft.insights/metricalerts",
    "microsoft.insights/activitylogalerts", "microsoft.insights/scheduledqueryrules",
    "microsoft.insights/datacollectionrules",
    "microsoft.insights/autoscalesettings", "microsoft.insights/webtests", "microsoft.insights/workbooks",
    "microsoft.alertsmanagement/smartdetectoralertrules", "microsoft.alertsmanagement/prometheusrulegroups",
    "microsoft.operationsmanagement/solutions", "microsoft.portal/dashboards",
    "microsoft.dataprotection/backupvaults", "microsoft.resources/deploymentscripts",
    "microsoft.sql/servers/databases", "microsoft.sql/servers/elasticpools",
    "microsoft.sql/managedinstances/databases", "microsoft.automation/automationaccounts/runbooks",
    "microsoft.eventgrid/systemtopics", "microsoft.streamanalytics/streamingjobs",
    "microsoft.synapse/workspaces/bigdatapools", "microsoft.synapse/workspaces/sqlpools",
    "microsoft.containerregistry/registries/replications", "microsoft.containerregistry/registries/webhooks",
    "microsoft.cognitiveservices/accounts/projects", "microsoft.netapp/netappaccounts",
    "microsoft.app/jobs", "microsoft.databricks/accessconnectors",
}

LOCAL_AUTH = {
    "microsoft.cognitiveservices/accounts", "microsoft.search/searchservices",
    "microsoft.documentdb/databaseaccounts", "microsoft.eventhub/namespaces",
    "microsoft.servicebus/namespaces", "microsoft.relay/namespaces", "microsoft.eventgrid/topics",
    "microsoft.eventgrid/domains", "microsoft.signalrservice/signalr", "microsoft.signalrservice/webpubsub",
    "microsoft.appconfiguration/configurationstores", "microsoft.automation/automationaccounts",
    "microsoft.botservice/botservices", "microsoft.maps/accounts", "microsoft.cache/redis",
    "microsoft.devices/iothubs", "microsoft.insights/components", "microsoft.operationalinsights/workspaces",
    "microsoft.communication/communicationservices",
}
# Services whose network rules are a separate child resource.
FIREWALL_RULES = {
    "microsoft.sql/servers": "2021-11-01", "microsoft.dbforpostgresql/flexibleservers": "2022-12-01",
    "microsoft.dbformysql/flexibleservers": "2021-05-01", "microsoft.cache/redis": "2023-08-01",
    "microsoft.synapse/workspaces": "2021-06-01",
}
NETWORK_RULES = {"microsoft.eventhub/namespaces": "2021-11-01", "microsoft.servicebus/namespaces": "2021-11-01",
                 "microsoft.relay/namespaces": "2021-11-01"}

HOST_KEY = re.compile(r"endpoint|host|fqdn|fullyqualified|url|uri|domain|loginserver|ipaddress|dnsname", re.I)
SKIP_KEY = re.compile(
    r"outbound|allowed|denied|rule|definition|parameter|repository|sourcecontrol|callback|redirect|logo|icon|"
    r"documentation|cors|connection|encryption|identit|template|privateendpoint|issuer|prefix|secret|password|"
    r"sslstates|keyvault|userowned|hostingenvironment|hostheader|^(source|target|origin|storage|tags|id)",
    re.I)
HOSTNAME = re.compile(r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)
SHARED_HOSTS = {"management.azure.com", "login.microsoftonline.com", "login.windows.net", "portal.azure.com",
                "schema.management.azure.com", "ml.azure.com", "ai.azure.com", "web.azuresynapse.net"}

# Published at https://www.cloudflare.com/ips/ (list last changed 28 Sep 2023).
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32")]

# Endpoint types that serve web traffic, so a WAF or IAP should be in front of them.
WEB = {"Web / Function app", "Web app slot", "Static Web App", "Container App", "API Management", "Logic App",
       "Container Instance", "Application Gateway", "Application Gateway listener", "App Gateway for Containers",
       "App Gateway for Containers frontend", "Front Door endpoint", "Front Door custom domain", "Front Door (classic)",
       "CDN endpoint", "Kubernetes ingress", "Kubernetes gateway", "Kubernetes service (LoadBalancer)"}
# These may or may not carry web traffic. The result is shown, but no finding is raised.
MAYBE_WEB = {"Load balancer", "Public IP", "Traffic Manager", "Firewall DNAT rule", "Azure Firewall",
             "Public DNS record (A)", "Public DNS record (AAAA)", "Public DNS record (CNAME)"}
# Never contacted by --probe: hosts shared with other customers, or possibly owned by others.
NO_TEST = {"Logic App", "Firewall DNAT rule", "Public DNS record (A)", "Public DNS record (AAAA)",
           "Public DNS record (CNAME)", "AI Video Indexer", "Bot Service", "Traffic Manager"}
PORTS = {"SQL server": 1433, "PostgreSQL": 5432, "MySQL": 3306, "Redis": 6380, "SQL Managed Instance": 3342}

findings, endpoints, cache = [], [], {}
cache_extra, IAP_NETS = {}, []  # policies from other groups, IAP ranges
GROUP_TAGS = {}
OWNER_WORDS = ("owner", "contact", "responsible", "custodian", "maintainer", "steward")
FRONTS, ORIGINS, LOCKS = {}, {}, {}  # host -> WAF in front, backend host -> WAF, resource ID -> access rules


# ---------- helpers ----------

# The only commands this script can run. Anything else is refused.
ALLOWED = (("az", "account", "show"), ("az", "group", "show"), ("az", "group", "list"), ("az", "resource", "show"),
           ("az", "resource", "list"), ("az", "role", "assignment", "list"), ("az", "rest", "--method", "get", "--url"),
           ("kubectl", "get"))
ARM_HOSTS = {"management.azure.com", "management.usgovcloudapi.net", "management.chinacloudapi.cn"}


def run(cmd):
    """Run one read-only command. Returns (data, error)."""
    if not any(tuple(cmd[:len(a)]) == a for a in ALLOWED):
        raise RuntimeError(f"Blocked, not a read-only command: {' '.join(cmd)}")
    exe = shutil.which(cmd[0])
    if not exe:
        return None, f"{cmd[0]} is not installed"
    try:
        p = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return None, "timed out"
    if p.returncode != 0:
        lines = [x for x in p.stderr.strip().splitlines() if x.strip()]
        return None, (lines[0] if lines else "command failed")[:250]
    try:
        return json.loads(p.stdout or "null"), None
    except ValueError:
        return None, "unexpected output"


def az(*args):
    return run(["az", *args, "-o", "json", "--only-show-errors"])


def child(rid, path, api):
    """Read a child resource. Lists are followed to the last page."""
    url, items = f"{rid}/{path}?api-version={api}", []
    for _ in range(50):
        data, err = run(["az", "rest", "--method", "get", "--url", url, "-o", "json", "--only-show-errors"])
        if err:
            return None, err
        if not isinstance(data, dict) or "value" not in data:
            return data, None
        items += data["value"] or []
        url = data.get("nextLink")
        if not url:
            return items, None
        if urlsplit(url).hostname not in ARM_HOSTS:  # the sign-in token must only go to Azure
            return None, "Azure returned an unexpected next page address"
    return items, None


def dig(obj, *path):
    """Nested lookup that ignores upper and lower case."""
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = next((v for k, v in obj.items() if k.lower() == key.lower()), None)
    return obj


def rows(obj, *path):
    value = dig(obj, *path)
    return [x for x in value if x is not None] if isinstance(value, list) else []


def is_private(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return any(addr in n for n in PRIVATE_NETS if n.version == addr.version)


def inside(item, nets):
    """True if an address or network is fully within one of the networks."""
    try:
        net = ipaddress.ip_network(str(item), strict=False)
    except ValueError:
        return False
    return any(n.version == net.version and net.subnet_of(n) for n in nets)


def to_host(value):
    """Host name or IP only. Paths and query strings can hold secrets, so drop them."""
    value = str(value).strip()
    if "://" in value:
        try:
            value = urlsplit(value).hostname or ""
        except ValueError:
            return None
    value = value.split("/")[0].rstrip(".")
    if value.count(":") == 1:
        value = value.split(":")[0]
    try:
        ipaddress.ip_address(value)
        return None if value in ("0.0.0.0", "::") else value
    except ValueError:
        return value.lower() if HOSTNAME.match(value) and value.lower() not in SHARED_HOSTS else None


def harvest(obj, wanted=False, found=None):
    """Collect host names and IPs from any resource, whatever its type."""
    found = [] if found is None else found
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not SKIP_KEY.search(k):
                harvest(v, wanted or bool(HOST_KEY.search(k)), found)
    elif isinstance(obj, list):
        for v in obj:
            harvest(v, wanted, found)
    elif wanted and isinstance(obj, str):
        host = to_host(obj)
        if host and host not in found:
            found.append(host)
    return found


def owner_of(tags, group_tags):
    """Name of the owner tag, from the resource or its resource group. Values are shown only with --show-owner."""
    def find(found):
        for k, v in (found or {}).items():
            name = k.lower()
            if name in ARGS.owner_tag or any(w in name for w in OWNER_WORDS):
                if not str(v or "").strip():
                    return f"{k} is empty"
                return f"{k}: {v}" if ARGS.show_owner else f"Yes ({k})"
        return None

    own, inherited = find(tags), find(group_tags)
    if own:
        return own
    if inherited:
        return f"From resource group: {inherited}"
    names = sorted(k for k in (tags or {}) if not k.lower().startswith("hidden-"))
    return f"No owner tag. Has: {', '.join(names[:8])}" if names else "No tags"


class Res:
    """One Azure resource."""

    def __init__(self, raw):
        self.id, self.name, self.raw = raw["id"], raw.get("name", ""), raw
        self.type = raw.get("type", "").lower()
        parts = self.id.split("/")
        self.group = parts[4] if len(parts) > 4 else ""
        self.p = raw.get("properties") or {}
        self.label, self.area, self.default, self.rate = TYPES.get(
            self.type, (raw.get("type", ""), "Other", UNK, "R"))
        self.owner = owner_of(raw.get("tags"), GROUP_TAGS.get(self.group.lower())) if self.id else "Not applicable"
        self.links = rows(self.p, "privateEndpointConnections")

    def add(self, status, check, detail, fix="", req="", cis="", priority="High"):
        findings.append(dict(status=status, priority=priority, area=self.area, resource=self.name,
                             group=self.group, type=self.label, check=check, detail=str(detail),
                             fix="" if status == PASS else fix, cis="CIS " + cis if cis else ""))  # text, so Excel keeps 13.10

    def test(self, ok, check, detail, fix, req, cis, priority="High"):
        self.add(PASS if ok else GAP, check, detail, fix, req, cis, priority)

    def endpoint(self, host, level, label=None):
        endpoints.append(dict(exposure=level, type=label or self.label, resource=self.name, group=self.group,
                              endpoint=host or "(no host name returned)", private_endpoints=len(self.links),
                              owner_tag=self.owner, dns="", answers="Not tested", http_status="Not tested", rid=self.id.lower()))


def shell(area, name, group, label):
    """A stand-in for things that are not Azure resources."""
    r = Res({"id": "", "name": name})
    r.area, r.group, r.label = area, group, label
    return r


def public_ip(rid):
    p = (cache.get(str(rid).lower()) or {}).get("properties") or {}
    return dig(p, "dnsSettings", "fqdn") or p.get("ipAddress") or "public IP " + str(rid).rsplit("/", 1)[-1]


def ports_of(*values):
    """Expand '22', '20-25', '*' into a test for admin ports."""
    hit = set()
    for v in values:
        v = str(v)
        if v in ("*", "0"):
            return set(ADMIN_PORTS)
        low, _, high = v.partition("-")
        if low.isdigit():
            top = int(high) if high.isdigit() else int(low)
            hit |= {p for p in ADMIN_PORTS if int(low) <= p <= top}
    return hit


# ---------- exposure ----------

def firewall_rules(r):
    """SQL, PostgreSQL, MySQL, Redis and Synapse IP rules. Returns an exposure level or None."""
    rules, err = child(r.id, "firewallRules", FIREWALL_RULES[r.type])
    if err:
        r.add(UNCHECKED, "Firewall rules are narrow", err, "Check the Networking page", "1, 3", "4.4, 13.4")
        return None
    wide = []
    for f in rules or []:
        lo, hi = dig(f, "properties", "startIpAddress") or dig(f, "properties", "startIP"), \
            dig(f, "properties", "endIpAddress") or dig(f, "properties", "endIP")
        try:
            size = int(ipaddress.ip_address(hi)) - int(ipaddress.ip_address(lo)) + 1
        except ValueError:
            continue
        if lo == hi == "0.0.0.0":
            wide.append("any Azure service, including other customers")
        elif size > 256:
            wide.append(f"{size} addresses")
    if not rules:
        if r.type == "microsoft.cache/redis":
            return None  # Redis with no rules accepts every address
        r.add(PASS, "Firewall rules are narrow", "No IP rules", "", "1, 3", "4.4, 13.4")
        return LIM
    r.test(not wide, "Firewall rules are narrow", "; ".join(wide) or f"{len(rules)} small rule(s)",
           "Remove wide rules and use private endpoints", "1, 3", "4.4, 13.4")
    return EXT if wide else LIM


def exposure(r):
    """External, Restricted, Internal or Unknown, from the resource's own settings."""
    p, t = r.p, r.type
    if t == "microsoft.containerservice/managedclusters":
        if dig(p, "apiServerAccessProfile", "enablePrivateCluster") is True:
            return INT
        ranges = rows(p, "apiServerAccessProfile", "authorizedIPRanges")
        return LIM if ranges and not any(str(x).lower() in ANY_SOURCE for x in ranges) else EXT
    if t == "microsoft.app/managedenvironments" and dig(p, "vnetConfiguration", "internal") is True:
        return INT
    if t == "microsoft.app/containerapps":
        ingress = dig(p, "configuration", "ingress")
        if not ingress:
            return None
        env = cache.get(str(p.get("environmentId") or p.get("managedEnvironmentId")).lower())
        if ingress.get("external") is not True:
            return INT
        if env is None:
            return UNK
        if exposure(Res(env)) == INT:
            return INT
        return LIM if ingress.get("ipSecurityRestrictions") else EXT
    if t == "microsoft.containerinstance/containergroups":
        kind = dig(p, "ipAddress", "type")
        return EXT if kind == "Public" else INT if kind else None
    if t == "microsoft.redhatopenshift/openshiftclusters":
        seen = [dig(p, "apiserverProfile", "visibility")] + [x.get("visibility") for x in rows(p, "ingressProfiles")]
        return INT if seen and all(x == "Private" for x in seen) else EXT
    if t == "microsoft.web/hostingenvironments":
        mode = str(p.get("internalLoadBalancingMode") or "None")
        return EXT if mode == "None" else INT
    if t == "microsoft.apimanagement/service" and p.get("virtualNetworkType") == "Internal":
        return INT
    if t == "microsoft.logic/workflows":
        triggers = dig(p, "definition", "triggers") or {}
        if not any(dig(x, "type") in ("Request", "HttpWebhook", "ApiConnectionWebhook") for x in triggers.values()):
            return None
        return LIM if dig(p, "accessControl", "triggers", "allowedCallerIpAddresses") else EXT
    if t == "microsoft.sql/managedinstances":
        return EXT if p.get("publicDataEndpointEnabled") else INT
    if t in ("microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers") \
            and dig(p, "network", "delegatedSubnetResourceId"):
        return INT
    if t == "microsoft.storagesync/storagesyncservices":
        return INT if p.get("incomingTrafficPolicy") == "AllowVirtualNetworksOnly" else EXT
    if t == "microsoft.hdinsight/clusters" and dig(p, "networkProperties", "privateLink") == "Enabled":
        return INT
    if t == "microsoft.network/virtualnetworkgateways" and p.get("gatewayType") == "ExpressRoute":
        return INT
    if t in ("microsoft.operationalinsights/workspaces", "microsoft.insights/components"):
        both = [str(p.get(k, "Enabled")) for k in ("publicNetworkAccessForIngestion", "publicNetworkAccessForQuery")]
        return INT if set(both) == {"Disabled"} else EXT if set(both) == {"Enabled"} else LIM

    value = next((v for v in (dig(p, "publicNetworkAccess"), dig(p, "network", "publicNetworkAccess"),
                              dig(p, "networkProfile", "publicNetworkAccess"),
                              dig(p, "networkProperties", "publicNetworkAccess")) if v is not None), None)
    text = "" if value is None else str(value).lower()
    if text in ("disabled", "false"):
        return INT
    denied = any(str(dig(p, k, "defaultAction")).lower() == "deny"
                 for k in ("networkAcls", "networkRuleSet", "networkRuleSets"))
    listed = rows(p, "ipRules") or rows(p, "inboundIpRules") or rows(p, "networkRuleSet", "ipRules") \
        or rows(p, "allowedIpRangeList") or rows(p, "ipFilterRules") or p.get("isVirtualNetworkFilterEnabled")
    if text == "securedbyperimeter" or denied or listed:
        return LIM
    level = EXT if text in ("enabled", "true") else r.default
    if t in FIREWALL_RULES and level in (EXT, UNK):
        level = firewall_rules(r) or level
    if t in NETWORK_RULES and level == EXT:
        rule, err = child(r.id, "networkRuleSets/default", NETWORK_RULES[t])
        if err:
            r.add(UNCHECKED, "Network rules are set", err, "Check the Networking page", "1, 3", "13.4")
        elif str(dig(rule, "properties", "defaultAction")).lower() == "deny":
            level = LIM
    return level


def rate(r, level):
    """Turn an exposure level into a finding."""
    note = f"{level}, {len(r.links)} private endpoint(s)"
    if level == INT:
        r.add(PASS, "Endpoint is private", note, "", "1", "4.8, 12.2")
    elif level == EXT and r.rate == "G":
        r.add(GAP, "Endpoint is private", note + (". Public access is still open" if r.links else ""),
              "Add a private endpoint and DNS, test, then disable public access", "1", "4.8, 12.2")
    elif level == EXT:
        r.add(REVIEW, "Public endpoint has a documented reason", note,
              "Record the owner and reason, or make it private", "1, 2", "4.8, 13.10")
    elif level == LIM:
        r.add(REVIEW, "Allowed networks are approved", note, "Review the allowed networks and IP ranges", "1, 3",
              "4.4, 13.4")
    else:
        r.add(REVIEW, "Endpoint is private", "Azure did not return a clear setting", "Check the Networking page",
              "1", "4.8, 12.2")


# ---------- settings common to many services ----------

def common(r):
    p = r.p
    off = next((v for v in (dig(p, "disableLocalAuth"), dig(p, "features", "disableLocalAuth"),
                            dig(p, "disableAccessKeyAuthentication")) if v is not None), None)
    if off is not None or r.type in LOCAL_AUTH:
        check, fix = "Keys and local sign-in are disabled", "Move apps to managed identity, then disable local authentication"
        if off is None:
            r.add(REVIEW, check, "Azure did not return this setting", "Check it in the portal", "3", "5.6, 6.7")
        else:
            r.test(off is True, check, f"Disabled: {off}", fix, "3", "5.6, 6.7")
    tls = next((dig(p, k) for k in ("minimumTlsVersion", "minimalTlsVersion", "minTlsVersion") if dig(p, k)), None)
    if tls:
        digits = re.sub(r"\D", "", str(tls))
        r.test(digits.isdigit() and int(digits[:2]) >= 12, "Minimum TLS is 1.2 or later", f"Minimum: {tls}",
               "Set minimum TLS to 1.2 or later", "3, 6", "3.10", "Medium")
    waiting = [dig(x, "properties", "privateLinkServiceConnectionState", "status") for x in r.links]
    if any(s and s != "Approved" for s in waiting):
        r.add(GAP, "Private endpoint connections are approved", ", ".join(map(str, waiting)),
              "Approve or remove the connection", "1", "12.2", "Medium")


# ---------- checks for one service each ----------

def aks(r):
    p = r.p
    off = p.get("disableLocalAccounts") is True
    r.test(off, "Local accounts are disabled", f"Disabled: {off}", "Move access to Entra ID, then disable them",
           "3", "4.7, 5.6")
    r.test(bool(p.get("aadProfile")), "Entra ID sign-in is enabled", f"Enabled: {bool(p.get('aadProfile'))}",
           "Turn on AKS-managed Entra integration", "3", "5.6, 6.7")
    policy = dig(p, "networkProfile", "networkPolicy")
    r.test(bool(policy) and policy != "none", "A network policy engine is on", f"Engine: {policy or 'none'}",
           "Turn on network policy, then add default deny", "3", "13.4")
    wi = dig(p, "securityProfile", "workloadIdentity", "enabled") is True
    r.test(wi, "Workload identity is enabled", f"Enabled: {wi}", "Turn it on and remove stored secrets", "3",
           "5.5, 6.7")
    pools = [x.get("name") for x in rows(p, "agentPoolProfiles") if x.get("enableNodePublicIP")]
    r.test(not pools, "Nodes have no public IP", ", ".join(pools) or "None", "Rebuild the pool without public IPs",
           "1", "4.8, 12.2")


def web(r):
    p = r.p
    r.test(p.get("httpsOnly") is True, "HTTPS only is on", f"HTTPS only: {p.get('httpsOnly')}",
           "Turn on HTTPS only", "3, 6", "3.10")
    conf, err = child(r.id, "config/web", "2022-03-01")
    if err:
        r.add(UNCHECKED, "App settings are hardened", err, "Check the Configuration page", "3, 6", "4.1")
    else:
        c = dig(conf, "properties") or {}
        tls = str(c.get("minTlsVersion"))
        r.test(tls in ("1.2", "1.3"), "Minimum TLS is 1.2 or later", f"Minimum: {tls}", "Set it to 1.2 or later",
               "3, 6", "3.10", "Medium")
        r.test(c.get("ftpsState") in ("Disabled", "FtpsOnly"), "Plain FTP is off", f"FTP: {c.get('ftpsState')}",
               "Disable FTP", "3", "4.8", "Medium")
        r.test(c.get("remoteDebuggingEnabled") is not True, "Remote debugging is off",
               f"On: {c.get('remoteDebuggingEnabled')}", "Turn it off", "3", "4.8")
        access_rules(r, rows(c, "ipSecurityRestrictions"), "ipAddress",
                     str(c.get("ipSecurityRestrictionsDefaultAction")), c.get("scmIpSecurityRestrictionsUseMain") is True)
        limited = any(x.get("action") == "Allow" and str(x.get("ipAddress")).lower() not in ANY_SOURCE
                      for x in rows(c, "ipSecurityRestrictions"))
        r.add(PASS if limited else REVIEW, "Access restrictions are set", f"Set: {limited}",
              "Accept traffic only from the proxy or gateway", "2, 3", "12.2, 13.10")
    auth, err = child(r.id, "config/authsettingsV2", "2022-03-01")
    on = dig(auth, "properties", "platform", "enabled") is True
    r.add(UNCHECKED if err else PASS if on else REVIEW, "Sign-in is required", err or f"Built-in sign-in: {on}",
          "Confirm the app or its proxy requires sign-in", "2, 3", "6.3")
    basic, err = child(r.id, "basicPublishingCredentialsPolicies", "2022-03-01")
    if err:
        r.add(UNCHECKED, "Basic publishing sign-in is off", err, "Check the Configuration page", "3", "4.7")
    else:
        allowed = [x.get("name") for x in basic or [] if dig(x, "properties", "allow") is not False]
        r.test(not allowed, "Basic publishing sign-in is off", f"Allowed: {', '.join(map(str, allowed)) or 'none'}",
               "Turn off basic auth for SCM and FTP", "3", "4.7")


def storage(r):
    p = r.p
    anon, shared = p.get("allowBlobPublicAccess"), p.get("allowSharedKeyAccess")
    r.test(anon is False, "Anonymous blob access is off", f"Setting: {anon}", "Disable it", "1, 3", "3.3")
    r.test(shared is False, "Shared key access is off", "Blank, which means allowed" if shared is None
           else f"Allowed: {shared}", "Move apps to Entra ID, then disable shared keys", "3", "3.3, 6.7")
    r.test(p.get("supportsHttpsTrafficOnly") is not False, "HTTPS only is on",
           f"HTTPS only: {p.get('supportsHttpsTrafficOnly')}", "Require secure transfer", "3, 6", "3.10")
    if p.get("isSftpEnabled"):
        r.add(REVIEW, "SFTP is needed", "SFTP is on", "Turn it off, or review the local users", "1, 3", "4.8")


def keyvault(r):
    for key, title, fix in (("enableRbacAuthorization", "Azure RBAC is used", "Move to Azure RBAC"),
                            ("enablePurgeProtection", "Purge protection is on",
                             "Turn on purge protection (cannot be reversed)")):
        if r.type.endswith("managedhsms") and key == "enableRbacAuthorization":
            continue
        r.test(r.p.get(key) is True, title, f"Enabled: {r.p.get(key) is True}", fix, "3", "3.3, 6.8")


def registry(r):
    r.test(r.p.get("adminUserEnabled") is not True, "Admin user is off", f"Enabled: {r.p.get('adminUserEnabled')}",
           "Use managed identity, then turn it off", "3", "3.3, 4.7")
    r.test(r.p.get("anonymousPullEnabled") is not True, "Anonymous pull is off",
           f"Enabled: {r.p.get('anonymousPullEnabled')}", "Turn it off", "1, 3", "3.3")


def container_app(r):
    ingress = dig(r.p, "configuration", "ingress")
    if ingress:
        access_rules(r, rows(ingress, "ipSecurityRestrictions"), "ipAddressRange", "", True)
        r.test(ingress.get("allowInsecure") is not True, "HTTPS only is on",
               f"Plain HTTP allowed: {ingress.get('allowInsecure')}", "Turn off insecure connections", "3, 6", "3.10")


def apim(r):
    apis, err = child(r.id, "apis", "2022-08-01")
    if err:
        r.add(UNCHECKED, "APIs require a subscription or token", err, "Check the APIs page", "2, 3", "6.7")
        return
    names = [x.get("name") for x in apis or [] if dig(x, "properties", "subscriptionRequired") is False]
    r.add(REVIEW if names else PASS, "APIs require a subscription or token",
          f"No subscription key needed: {', '.join(map(str, names[:15])) or 'none'}",
          "Confirm each one validates a token", "2, 3", "6.7")


def ml_endpoint(r):
    mode = r.p.get("authMode")
    r.test(mode in ("AADToken", "AMLToken"), "Endpoint uses tokens, not keys", f"Sign-in: {mode}",
           "Use Entra ID tokens", "3", "5.6, 6.7")


def redis(r):
    r.test(r.p.get("enableNonSslPort") is not True, "Plain text port is off", f"On: {r.p.get('enableNonSslPort')}",
           "Turn off port 6379", "3, 6", "3.10")


def databricks(r):
    flag = dig(r.p, "parameters", "enableNoPublicIp", "value")
    r.test(flag is True, "Clusters have no public IP", f"No public IP: {flag}", "Use secure cluster connectivity",
           "1", "4.8, 12.2")


def grafana(r):
    r.test(r.p.get("apiKey") != "Enabled", "API keys are off", f"API keys: {r.p.get('apiKey')}", "Turn them off",
           "3", "5.6, 6.7")


def automation(r):
    hooks, err = child(r.id, "webhooks", "2015-10-31")
    live = [x.get("name") for x in hooks or [] if dig(x, "properties", "isEnabled")]
    r.add(UNCHECKED if err else REVIEW if live else PASS, "Webhooks are needed",
          err or f"Enabled: {', '.join(map(str, live)) or 'none'}", "Remove unused webhooks", "1, 3", "4.8")


# ---------- network ----------

def nsg(r):
    hits = 0
    for rule in rows(r.p, "securityRules"):
        q = rule.get("properties") or {}
        sources = [q.get("sourceAddressPrefix")] + (q.get("sourceAddressPrefixes") or [])
        if q.get("access") != "Allow" or q.get("direction") != "Inbound" or \
                not any(str(s).lower() in ANY_SOURCE for s in sources if s):
            continue
        hits += 1
        ports = [x for x in [q.get("destinationPortRange")] + (q.get("destinationPortRanges") or []) if x]
        admin = " Includes admin ports" if ports_of(*ports) else ""
        r.add(REVIEW if set(ports) == {"443"} else GAP, "Inbound rules do not allow any source",
              f"Rule {rule.get('name')}, ports {', '.join(ports) or 'unknown'}.{admin}",
              "Limit the source to known ranges", "1, 3", "4.4, 13.4")
    if not hits:
        r.add(PASS, "Inbound rules do not allow any source", "No open custom rule", "", "1, 3", "4.4, 13.4")


def vnet(r):
    bare = [s.get("name") for s in rows(r.p, "subnets") if str(s.get("name")).lower() not in NO_NSG
            and not dig(s, "properties", "networkSecurityGroup")]
    r.add(REVIEW if bare else PASS, "Every subnet has an NSG", f"Without: {', '.join(map(str, bare)) or 'none'}",
          "Add an NSG where the service supports it", "3", "4.4, 13.4", "Medium")


def public_address(r):
    p = r.p
    used = p.get("ipConfiguration") or p.get("natGateway")
    host = dig(p, "dnsSettings", "fqdn") or p.get("ipAddress")
    if not used:
        r.add(GAP, "Public IP is in use", "Not attached to anything", "Confirm with the owner, then remove it", "1",
              "4.8", "Medium")
        return
    target = str(dig(p, "ipConfiguration", "id") or "NAT gateway (outbound only)")
    parts = target.split("/")
    r.endpoint(host, EXT)
    r.add(REVIEW, "Public IP has a justification", f"Used by {parts[8] if len(parts) > 8 else target}",
          "Record the owner and reason, or remove it", "1", "4.8, 12.2")


def frontends(r):
    """Load balancer, Application Gateway, firewall, gateways and Bastion."""
    p = r.p
    fronts = rows(p, "frontendIPConfigurations") + rows(p, "ipConfigurations")
    if isinstance(dig(p, "managementIpConfiguration"), dict):
        fronts.append(p["managementIpConfiguration"])
    outside = False
    for f in fronts:
        q = f.get("properties") or {}
        if dig(q, "publicIPAddress", "id"):
            outside = True
            r.endpoint(public_ip(q["publicIPAddress"]["id"]), EXT)
        elif q.get("privateIPAddress"):
            r.endpoint(q["privateIPAddress"], INT)
    for x in rows(p, "hubIPAddresses", "publicIPs", "addresses"):  # firewall inside a Virtual WAN hub
        outside = True
        r.endpoint(x.get("address"), EXT)
    if r.type.endswith("loadbalancers"):
        rules = rows(p, "inboundNatRules") + rows(p, "loadBalancingRules")
        admin = [x.get("name") for x in rules if ports_of(dig(x, "properties", "backendPort"))]
        if outside:
            r.test(not admin, "No admin ports are published", ", ".join(map(str, admin)) or "None",
                   "Remove the rule and use Bastion", "1, 3", "4.6, 12.2")
    elif r.type.endswith("applicationgateways"):
        for x in rows(p, "httpListeners"):
            q = x.get("properties") or {}
            for host in (q.get("hostNames") or []) + [q.get("hostName")]:
                if host:
                    r.endpoint(host, EXT if outside else INT, "Application Gateway listener")
        whole = waf_state(dig(p, "firewallPolicy", "id"), p.get("webApplicationFirewallConfiguration"))
        waf = whole != "No WAF"
        for f in fronts:
            if dig(f, "properties", "publicIPAddress", "id"):
                FRONTS[str(public_ip(f["properties"]["publicIPAddress"]["id"])).lower()] = (r.name, whole)
        for x in rows(p, "httpListeners"):
            q = x.get("properties") or {}
            own = waf_state(q["firewallPolicy"].get("id")) if q.get("firewallPolicy") else whole
            for host in (q.get("hostNames") or []) + [q.get("hostName")]:
                if host:
                    FRONTS[host.lower()] = (r.name, own)
        for pool in rows(p, "backendAddressPools"):
            for b in rows(pool, "properties", "backendAddresses"):
                ORIGINS[str(b.get("fqdn") or b.get("ipAddress")).lower()] = (r.name, whole)
        r.test(waf, "WAF is attached", f"WAF: {waf}", "Attach a WAF policy in Prevention mode", "2", "13.10")
        plain = [x.get("name") for x in rows(p, "httpListeners") if dig(x, "properties", "protocol") == "Http"]
        r.add(REVIEW if plain else PASS, "Listeners use HTTPS", f"HTTP: {', '.join(map(str, plain)) or 'none'}",
              "Keep HTTP only as a redirect to HTTPS", "3, 6", "3.10")
    elif r.type.endswith("bastionhosts"):
        r.test(p.get("enableShareableLink") is not True, "Shareable links are off",
               f"On: {p.get('enableShareableLink')}", "Turn them off", "3", "4.6")
    elif r.type.endswith("virtualnetworkgateways"):
        kinds = rows(p, "vpnClientConfiguration", "vpnAuthenticationTypes")
        if kinds:
            r.test(set(kinds) == {"AAD"}, "VPN users sign in with Entra ID", ", ".join(kinds),
                   "Use Entra ID with MFA", "3", "6.4")
    if outside:
        r.add(REVIEW, "Public endpoint has a documented reason", "Has a public front end",
              "Record the owner and reason, or make it private", "1, 2", "4.8, 13.10")


def waf_state(policy_id, old_config=None):
    """Prevention, Detection only, No WAF or WAF not confirmed."""
    if policy_id:
        key = str(policy_id).lower()
        if key not in cache:  # the policy can be in a resource group that was not requested
            full, err = az("resource", "show", "--ids", policy_id)
            if err or not full:
                return "WAF not confirmed"
            cache_extra[key] = full
        p = (cache.get(key) or cache_extra.get(key) or {}).get("properties") or {}
        q = dig(p, "policySettings") or {}
        if (q.get("state") or q.get("enabledState")) != "Enabled":
            return "No WAF"
        return "Prevention" if q.get("mode") == "Prevention" else "Detection only"
    if dig(old_config, "enabled") is True:
        return "Prevention" if dig(old_config, "firewallMode") == "Prevention" else "Detection only"
    return "No WAF"


def access_rules(r, rules, key, default, scm):
    """Work out who the app accepts traffic from: everyone, listed networks, or only a proxy."""
    allow = [x for x in rules if str(x.get("action")).lower() == "allow"]
    if not allow or any(str(x.get(key)).lower() in ANY_SOURCE for x in allow) or \
            (default.lower() == "allow"):
        LOCKS[r.id.lower()] = ("Open", "", scm)
        return
    via, other, notes = set(), [], []
    for x in allow:
        value = str(x.get(key) or x.get("vnetSubnetResourceId") or "").strip()
        if x.get("vnetSubnetResourceId"):
            via.add("private network")
        elif value.lower() == "azurefrontdoor.backend":
            via.add("Azure Front Door")
            if not dig(x, "headers", "x-azure-fdid"):
                notes.append("any Front Door customer can pass: add your Front Door ID")
        else:
            for part in value.split(","):
                try:
                    net = ipaddress.ip_network(part.strip(), strict=False)
                except ValueError:
                    other.append(part)
                    continue
                if inside(net, CLOUDFLARE):
                    via.add("Cloudflare")
                elif inside(net, IAP_NETS):
                    via.add(ARGS.iap_name)
                else:
                    other.append(part)
    if other:
        LOCKS[r.id.lower()] = ("Listed", f"also allows {', '.join(other[:5])}", scm)
    else:
        LOCKS[r.id.lower()] = ("Weak" if notes else "Proxy only", "; ".join([", ".join(sorted(via)), *notes]), scm)


def firewall_policy(r):
    groups, err = child(r.id, "ruleCollectionGroups", "2023-09-01")
    if err:
        r.add(UNCHECKED, "Inbound DNAT rules are justified", err, "Check the firewall policy", "1", "4.4, 13.4")
        return
    count = 0
    for g in groups or []:
        for c in rows(g, "properties", "ruleCollections"):
            if c.get("ruleCollectionType") != "FirewallPolicyNatRuleCollection":
                continue
            for x in rows(c, "rules"):
                count += 1
                ports, src = x.get("destinationPorts") or [], x.get("sourceAddresses") or []
                is_open = any(str(s).lower() in ANY_SOURCE for s in src)
                for dest in x.get("destinationAddresses") or []:
                    r.endpoint(f"{dest}:{','.join(map(str, ports))}", EXT if is_open else LIM, "Firewall DNAT rule")
                inside = x.get("translatedAddress") or x.get("translatedFqdn")
                r.add(GAP if is_open and ports_of(x.get("translatedPort"), *ports) else REVIEW,
                      "Inbound DNAT rules are justified",
                      f"{x.get('name')} to {inside}:{x.get('translatedPort')}, any source: {is_open}",
                      "Limit the source or remove the rule", "1, 3", "4.4, 13.4")
    if not count:
        r.add(PASS, "Inbound DNAT rules are justified", "No DNAT rules", "", "1", "4.4, 13.4")


def waf_policy(r):
    s = dig(r.p, "policySettings") or {}
    on = (s.get("state") or s.get("enabledState")) == "Enabled"
    r.test(on and s.get("mode") == "Prevention", "WAF blocks attacks", f"On: {on}, mode: {s.get('mode')}",
           "Tune the rules, then use Prevention mode", "2", "13.10")


def front_door(r):
    if "frontdoor" not in str(dig(r.raw, "sku", "name")).lower():
        return  # classic CDN: its endpoints are separate resources
    policies, err = child(r.id, "securityPolicies", "2023-05-01")
    covered = {}
    if err:
        r.add(UNCHECKED, "WAF is attached", err, "Check the Security policies page", "2", "13.10")
    for x in policies or []:
        state = waf_state(dig(x, "properties", "parameters", "wafPolicy", "id"))
        for link in rows(x, "properties", "parameters", "associations"):
            covered.update({str(d.get("id")).lower(): state for d in rows(link, "domains")})
    missing = "WAF not confirmed" if err else "No WAF"
    domains, err2 = child(r.id, "customDomains", "2023-05-01")
    if err2:
        r.add(UNCHECKED, "Custom domains are listed", err2, "Check the Domains page", "1", "1.1")
    names = [(str(d.get("id")).lower(), dig(d, "properties", "hostName"), "custom domain") for d in domains or []]
    names += [(k, dig(v, "properties", "hostName"), "") for k, v in cache.items()
              if k.startswith(r.id.lower() + "/afdendpoints/")]
    bare = []
    for rid, host, kind in names:
        state = covered.get(rid, missing)
        if host:
            FRONTS[host.lower()] = (r.name, state)
            if kind:
                r.endpoint(host, EXT, "Front Door custom domain")
            if state == "No WAF":
                bare.append(host)
    if not err:
        r.test(not bare and bool(policies), "WAF is attached", f"Without WAF: {', '.join(bare) or 'none'}. "
               f"Security policies: {len(policies or [])}", "Attach a WAF policy to every domain", "2", "13.10")
    best = next((x for x in ("Prevention", "Detection only", "WAF not confirmed") if x in covered.values()), missing)
    groups, err = child(r.id, "originGroups", "2023-05-01")
    for g in groups or []:
        origins, err3 = child(g["id"], "origins", "2023-05-01")
        err = err or err3
        for o in origins or []:
            ORIGINS[str(dig(o, "properties", "hostName")).lower()] = (r.name, best)
    if err:
        r.add(UNCHECKED, "Origins are listed", err, "Check the Origin groups page", "2", "13.10")


def classic_front(r):
    """Front Door (classic) and classic CDN endpoints."""
    best = "No WAF"
    for f in rows(r.p, "frontendEndpoints"):
        state = waf_state(dig(f, "properties", "webApplicationFirewallPolicyLink", "id"))
        best = state if state != "No WAF" else best
        FRONTS[str(dig(f, "properties", "hostName")).lower()] = (r.name, state)
    if r.p.get("hostName"):
        best = waf_state(dig(r.p, "webApplicationFirewallPolicyLink", "id"))
        FRONTS[r.p["hostName"].lower()] = (r.name, best)
    for pool in rows(r.p, "backendPools"):
        for b in rows(pool, "properties", "backends"):
            ORIGINS[str(b.get("address")).lower()] = (r.name, best)
    for o in rows(r.p, "origins"):
        ORIGINS[str(dig(o, "properties", "hostName")).lower()] = (r.name, best)


def traffic_manager(r):
    r.endpoint(dig(r.p, "dnsConfig", "fqdn"), EXT)
    targets = [dig(x, "properties", "target") for x in rows(r.p, "endpoints")]
    r.add(REVIEW, "Targets are still in use", ", ".join(str(x) for x in targets if x) or "No targets",
          "Remove targets that no longer exist", "1", "4.8")


def private_endpoint(r):
    links = rows(r.p, "privateLinkServiceConnections") + rows(r.p, "manualPrivateLinkServiceConnections")
    states = [dig(x, "properties", "privateLinkServiceConnectionState", "status") for x in links]
    target = str(dig(links[0], "properties", "privateLinkServiceId") if links else "").rsplit("/", 1)[-1]
    r.test(bool(states) and all(s == "Approved" for s in states), "Private endpoint is approved",
           f"To {target}: {', '.join(map(str, states)) or 'no connection'}", "Approve or remove it", "1", "12.2",
           "Medium")
    named = False
    for d in rows(r.p, "customDnsConfigs"):
        named = True
        r.endpoint(f"{d.get('fqdn')} ({', '.join(d.get('ipAddresses') or []) or 'no IP'})", INT)
    if not named:
        for n in rows(r.p, "networkInterfaces"):
            nic = cache.get(str(n.get("id")).lower()) or {}
            for c in rows(nic, "properties", "ipConfigurations"):
                r.endpoint(f"{dig(c, 'properties', 'privateIPAddress')} (to {target})", INT)
                named = True
    if not named:
        r.endpoint(f"to {target}", INT)


def nic(r):
    if r.p.get("privateEndpoint"):
        return  # already listed under the private endpoint
    for c in rows(r.p, "ipConfigurations"):
        q = c.get("properties") or {}
        r.endpoint(q.get("privateIPAddress"), INT)
        if dig(q, "publicIPAddress", "id"):
            r.endpoint(public_ip(q["publicIPAddress"]["id"]), EXT)
            r.add(GAP, "VM has no public IP", "A public IP is attached", "Remove it and use Bastion", "1, 3",
                  "4.6, 12.2")


def link_service(r):
    r.endpoint(r.p.get("alias"), INT)
    seen = rows(r.p, "visibility", "subscriptions")
    r.test("*" not in seen, "Private Link service has limited visibility", f"Visible to: {', '.join(seen) or 'RBAC only'}",
           "Limit it to known subscriptions", "3", "3.3")


def scale_set(r):
    text = json.dumps(dig(r.p, "virtualMachineProfile", "networkProfile") or {}).lower()
    has = '"publicipaddressconfiguration": {' in text
    r.test(not has, "Instances have no public IP", f"Public IP per instance: {has}", "Remove it", "1, 3",
           "4.6, 12.2")


def disk(r):
    is_open = r.p.get("networkAccessPolicy", "AllowAll") == "AllowAll" and r.p.get("publicNetworkAccess") != "Disabled"
    r.add(REVIEW if is_open else PASS, "Public export is off", f"Policy: {r.p.get('networkAccessPolicy')}",
          "Set the network access policy to deny public export", "1, 3", "3.3", "Medium")


def dns_zone(r):
    private = r.type.endswith("privatednszones")
    records, err = child(r.id, "ALL" if private else "recordsets", "2020-06-01" if private else "2018-05-01")
    if err:
        r.add(UNCHECKED, "DNS records are listed", err, "Check the DNS zone", "1", "1.1")
        return
    level = INT if private else EXT
    for x in records or []:
        q, kind = x.get("properties") or {}, str(x.get("type", "")).rsplit("/", 1)[-1].upper()
        if kind not in ("A", "AAAA", "CNAME"):
            continue
        name = r.name if x.get("name") == "@" else f"{x.get('name')}.{r.name}"
        target = dig(q, "cnameRecord", "cname") or dig(q, "targetResource", "id") or ", ".join(
            str(a.get("ipv4Address") or a.get("ipv6Address")) for a in rows(q, "aRecords") + rows(q, "aaaaRecords"))
        r.endpoint(f"{name} -> {str(target).rsplit('/', 1)[-1]}", level,
                   f"{'Private' if private else 'Public'} DNS record ({kind})")
        cname = dig(q, "cnameRecord", "cname")
        if ARGS.resolve and not private and cname and lookup(cname) == "Not found":
            r.add(GAP, "DNS records point to live targets", f"{name} points to a name that does not resolve",
                  "Remove the record. Someone else may be able to claim that name", "1", "4.8")


HANDLERS = {
    "microsoft.containerservice/managedclusters": aks, "microsoft.web/sites": web, "microsoft.web/sites/slots": web,
    "microsoft.storage/storageaccounts": storage, "microsoft.keyvault/vaults": keyvault,
    "microsoft.keyvault/managedhsms": keyvault, "microsoft.containerregistry/registries": registry,
    "microsoft.app/containerapps": container_app, "microsoft.apimanagement/service": apim,
    "microsoft.machinelearningservices/workspaces/onlineendpoints": ml_endpoint, "microsoft.cache/redis": redis,
    "microsoft.databricks/workspaces": databricks, "microsoft.dashboard/grafana": grafana,
    "microsoft.automation/automationaccounts": automation, "microsoft.cdn/profiles": front_door,
    "microsoft.network/frontdoors": classic_front, "microsoft.cdn/profiles/endpoints": classic_front,
}
# These describe their own endpoints, so the general exposure check is skipped.
OWN = {
    "microsoft.network/publicipaddresses": public_address, "microsoft.network/loadbalancers": frontends,
    "microsoft.network/applicationgateways": frontends, "microsoft.network/azurefirewalls": frontends,
    "microsoft.network/virtualnetworkgateways": frontends, "microsoft.network/bastionhosts": frontends,
    "microsoft.network/trafficmanagerprofiles": traffic_manager, "microsoft.network/privateendpoints": private_endpoint,
    "microsoft.network/networkinterfaces": nic, "microsoft.network/privatelinkservices": link_service,
    "microsoft.network/dnszones": dns_zone, "microsoft.network/privatednszones": dns_zone,
    "microsoft.network/networksecuritygroups": nsg, "microsoft.network/virtualnetworks": vnet,
    "microsoft.network/firewallpolicies": firewall_policy, "microsoft.compute/virtualmachinescalesets": scale_set,
    "microsoft.compute/disks": disk, "microsoft.compute/snapshots": disk,
    "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": waf_policy,
    "microsoft.network/frontdoorwebapplicationfirewallpolicies": waf_policy, "microsoft.cdn/profiles": front_door,
}
for _t, _label in SETTINGS_ONLY.items():
    TYPES[_t] = (_label, "Compute" if "compute" in _t else "Network", UNK, "R")


def assess(raw):
    r = Res(raw)
    try:
        if r.type in OWN:
            OWN[r.type](r)
            return
        level = exposure(r)
        hosts = harvest(r.p)
        known = r.type in TYPES
        if level is not None and (known or hosts or dig(r.p, "publicNetworkAccess") is not None):
            if r.type == "microsoft.containerservice/managedclusters":
                hosts = [dig(r.p, "privateFQDN") if level == INT else r.p.get("fqdn")]
            for h in hosts or [None]:
                own = is_private(h) if h else None
                r.endpoint(h, INT if own else level)
            rate(r, level)
        common(r)
        if r.type in HANDLERS:
            HANDLERS[r.type](r)
    except Exception as e:  # one odd resource must not stop the report
        r.add(UNCHECKED, "Resource could be checked", f"{type(e).__name__}: {e}", "Check it by hand")


# ---------- identity and Kubernetes ----------

def access(scope_args, name):
    r = shell("Identity", name, name, "Role assignments")
    data, err = az("role", "assignment", "list", *scope_args)
    if err:
        r.add(UNCHECKED, "No broad standing roles", err, "Check your access", "3", "5.4, 6.8")
        return
    counts = {}
    for x in data or []:  # counts only, so the report holds no personal names
        if x.get("roleDefinitionName") in ("Owner", "Contributor", "User Access Administrator"):
            key = f"{x.get('roleDefinitionName')} ({x.get('principalType')})"
            counts[key] = counts.get(key, 0) + 1
    r.add(REVIEW if counts else PASS, "No broad standing roles",
          ", ".join(f"{k}: {n}" for k, n in sorted(counts.items())) or "None found",
          "Confirm each is needed, and use PIM for people", "3", "5.4, 6.8")


def kubernetes(context):
    def get(kind, optional=False):
        out, err = run(["kubectl", "get", kind, "-A", "-o", "json"])
        if err:
            if not (optional and "resource type" in err):
                shell("Kubernetes", kind, context, kind).add(UNCHECKED, f"Could read {kind}", err,
                                                             "Check cluster access and the kubectl context")
            return None
        return out.get("items") or []

    def obj(x, label):
        return shell("Kubernetes", f"{dig(x, 'metadata', 'namespace')}/{dig(x, 'metadata', 'name')}", context, label)

    def level_of(addresses):
        kinds = [is_private(a) for a in addresses]
        return UNK if not kinds or None in kinds else EXT if False in kinds else INT

    for s in get("services") or []:
        kind = dig(s, "spec", "type")
        r = obj(s, f"Kubernetes service ({kind})")
        ports = ",".join(str(x.get("port")) for x in rows(s, "spec", "ports"))
        inside = f"{dig(s, 'metadata', 'name')}.{dig(s, 'metadata', 'namespace')}.svc.cluster.local:{ports}"
        r.endpoint(inside, INT)
        if kind == "LoadBalancer":
            addr = [i.get("ip") or i.get("hostname") for i in rows(s, "status", "loadBalancer", "ingress")]
            notes = dig(s, "metadata", "annotations") or {}
            internal = str(notes.get("service.beta.kubernetes.io/azure-load-balancer-internal")).lower() == "true"
            level = INT if internal else level_of(addr)
            limited = rows(s, "spec", "loadBalancerSourceRanges")
            if level == EXT and limited and not any(x in ANY_SOURCE for x in limited):
                level = LIM
            for a in addr or ["pending"]:
                r.endpoint(f"{a}:{ports}", level)
            r.add({INT: PASS, EXT: GAP}.get(level, REVIEW), "Load balancer is internal", f"{level}, ports {ports}",
                  "Use an internal load balancer or approved ingress", "1", "4.8, 12.2")
        elif kind == "NodePort":
            r.add(REVIEW, "NodePort is needed", f"Ports {ports}", "Use ClusterIP with an approved ingress", "1", "4.8",
                  "Medium")
    for i in get("ingresses") or []:
        r = obj(i, "Kubernetes ingress")
        addr = [x.get("ip") or x.get("hostname") for x in rows(i, "status", "loadBalancer", "ingress")]
        level, tls = level_of(addr), bool(dig(i, "spec", "tls"))
        for rule in rows(i, "spec", "rules") or [{}]:
            r.endpoint(rule.get("host") or "* (any host)", level)
        r.add(PASS if tls else REVIEW, "Ingress uses TLS", f"TLS section: {tls}",
              "Add TLS, or confirm it ends at an approved proxy", "3", "3.10")
        if level != INT:
            r.add(REVIEW, "Public endpoint has a documented reason", level,
                  "Record the owner and reason, or make it private", "1, 2", "4.8, 13.10")
    for g in get("gateways.gateway.networking.k8s.io", optional=True) or []:
        r = obj(g, "Kubernetes gateway")
        level = level_of([x.get("value") for x in rows(g, "status", "addresses")])
        for x in rows(g, "spec", "listeners"):
            r.endpoint(f"{x.get('hostname') or '*'}:{x.get('port')}", level)
        if level != INT:
            r.add(REVIEW, "Public endpoint has a documented reason", level, "Record the owner and reason, or make it private", "1, 2",
                  "4.8, 13.10")
    spaces, policies, pods = get("namespaces"), get("networkpolicies"), get("pods")
    if spaces is not None and policies is not None:
        covered = {dig(p, "metadata", "namespace") for p in policies}
        for n in spaces:
            ns = dig(n, "metadata", "name")
            if ns not in SYSTEM_NS:
                shell("Kubernetes", ns, context, "Namespace").test(
                    ns in covered, "Namespace has a network policy",
                    "Found (check it is default deny)" if ns in covered else "None",
                    "Add default deny, then allow needed flows", "3", "13.4")
    for p in pods or []:
        spec = p.get("spec") or {}
        if dig(p, "metadata", "namespace") in SYSTEM_NS:
            continue
        boxes = rows(spec, "containers") + rows(spec, "initContainers")
        why = [k for k in ("hostNetwork", "hostPID", "hostIPC") if spec.get(k)]
        why += [f"hostPort {q['hostPort']}" for c in boxes for q in rows(c, "ports") if q.get("hostPort")]
        if any(dig(c, "securityContext", "privileged") for c in boxes):
            why.insert(0, "privileged")
        if why:
            obj(p, "Pod").add(GAP, "Pod is not privileged", ", ".join(why),
                              "Remove the setting, and enforce a pod security standard", "3, 4", "4.1, 16.7")


# ---------- DNS, connection test and protection ----------

_seen = {}


def resolve(host):
    """(answer, addresses, names in the CNAME chain)"""
    host = to_host(host.split(" ")[0]) or ""
    if not host or host.startswith("*") or host.endswith("cluster.local"):
        return "", [], []
    if is_private(host) is not None:
        return "", [host], []
    if host not in _seen:
        names = []
        try:
            name, aliases, _ = socket.gethostbyname_ex(host)
            names = [n.lower().rstrip(".") for n in [name, *aliases] if n.lower().rstrip(".") != host]
        except (OSError, UnicodeError):
            pass
        try:
            ips = sorted({x[4][0] for x in socket.getaddrinfo(host, None)})
            _seen[host] = ("Private IP" if all(is_private(i) for i in ips) else "Public IP", ips, names)
        except (OSError, UnicodeError):
            _seen[host] = ("Not found", [], names)
    return _seen[host]


def lookup(host):
    return resolve(host)[0]


def http_text(code, location):
    """Plain words for a status code."""
    words = {200: "opens", 301: "redirect", 302: "redirect", 303: "redirect", 307: "redirect", 308: "redirect",
             400: "bad request", 401: "sign-in needed", 403: "access denied", 404: "page not found",
             405: "method not allowed", 429: "too many requests", 500: "server error", 502: "bad gateway",
             503: "unavailable", 504: "gateway timeout"}
    kind = {1: "information", 2: "success", 3: "redirect", 4: "request refused", 5: "server error"}
    to = to_host(location or "")
    return f"{code} {words.get(code) or kind.get(code // 100, 'unknown')}" + (f" to {to}" if to else "")


def probe(x):
    """One web request, or one TCP connection for databases. Returns (answer, HTTP status, headers)."""
    host = to_host(x["endpoint"].split(" ")[0]) or ""
    if x["exposure"] == INT:
        return "Not tested", "Not applicable", {}
    if x["type"] in NO_TEST:
        return "Not tested", "Skipped, may be a shared or third-party host", {}
    if not host or host.startswith("*") or is_private(host):
        return "Not tested", "Not tested", {}
    ips = resolve(host)[1]
    where = " (internal network, not internet)" if ips and all(is_private(i) for i in ips) else ""
    if x["type"] in PORTS:
        try:
            with socket.create_connection((host, PORTS[x["type"]]), 8):
                return f"Yes, port {PORTS[x['type']]}{where}", "Not a web service", {}
        except OSError:
            return "No answer", "Not a web service", {}

    def ask(method, context):
        conn = http.client.HTTPSConnection(host, timeout=8, context=context)
        try:
            conn.request(method, "/", headers={"User-Agent": "azure-zt-report (authorized check)"})
            reply = conn.getresponse()
            return reply.status, {k.lower(): v for k, v in reply.getheaders()}
        finally:
            conn.close()

    context, note = ssl.create_default_context(), ""
    try:
        try:
            code, headers = ask("HEAD", context)
        except ssl.SSLCertVerificationError:
            # Still read the status code. Nothing private is sent.
            context, note = ssl._create_unverified_context(), ", certificate problem"
            code, headers = ask("HEAD", context)
        if code in (405, 501):  # some servers do not support HEAD
            code, headers = ask("GET", context)
    except (OSError, http.client.HTTPException):
        return ("Yes" + note + where, "No HTTP status", {}) if note else ("No answer", "No answer", {})
    return "Yes" + note + where, http_text(code, headers.get("location")) + where, headers


def is_iap(name):
    return any(name == h or name.endswith("." + h) for h in ARGS.iap_host)


def protect(x, headers):
    """Fill in the public, WAF, Cloudflare, IAP and direct access columns for one endpoint."""
    host = (to_host(x["endpoint"].split(" ")[0]) or x["endpoint"].split(" ")[0]).lower()
    web, maybe = x["type"] in WEB, x["type"] in MAYBE_WEB
    state, why, scm = LOCKS.get(x["rid"], ("", "", False))
    if ".scm." in host and not scm:
        state, why = "Open", ""
    if x["exposure"] == EXT and state in ("Listed", "Proxy only", "Weak"):
        x["exposure"] = LIM
    x["public"] = {EXT: "Yes", LIM: "Limited", INT: "No", UNK: "Unknown"}[x["exposure"]]
    if x["exposure"] == INT or not (web or maybe):
        x.update(azure_waf="Not applicable", cloudflare="Not applicable", iap="Not applicable",
                 direct_access="Not applicable")
        return
    _, ips, names = resolve(host) if ARGS.resolve or ARGS.probe else ("", [], [])
    # An internal DNS answer says nothing about what the internet sees, so it must not count as "No".
    internal_dns = bool(ips) and all(is_private(i) for i in ips) and not is_private(host)
    looked = bool(headers) or (bool(ips or names) and not internal_dns)
    unseen = "Not checked, internal DNS answer" if internal_dns else "Not checked"
    server = headers.get("server", "").lower()
    to = to_host(headers.get("location", "")) or ""

    # Azure WAF: from Azure settings first, then from DNS and response headers.
    front, origin = FRONTS.get(host), ORIGINS.get(host)
    if front:
        waf = f"{front[1]} ({front[0]})"
    elif origin:
        waf = f"Behind {origin[0]}: {origin[1]}"
    elif any(n.endswith((".azurefd.net", ".azureedge.net")) for n in names) or "x-azure-ref" in headers:
        waf = "Front Door seen, WAF not confirmed"
    elif "application-gateway" in server:
        waf = "App Gateway seen, WAF not confirmed"
    else:
        waf = "Not found"
    # Cloudflare: public DNS or response headers. Its WAF rules cannot be read from Azure.
    direct_cf = any(inside(i, CLOUDFLARE) for i in ips) or "cf-ray" in headers or server == "cloudflare" \
        or any(n.endswith(".cdn.cloudflare.net") for n in names)
    cf = "Yes" if direct_cf else "Yes, app accepts only Cloudflare" if state == "Proxy only" and "Cloudflare" in why \
        else "No" if looked else unseen
    # IAP: only if the user described it.
    direct_iap = any(inside(i, IAP_NETS) for i in ips) or any(is_iap(n) for n in [host, *names]) or (to and is_iap(to))
    known = bool(ARGS.iap_host or IAP_NETS)
    iap = "Yes" if direct_iap else f"Yes, app accepts only {ARGS.iap_name}" if state == "Proxy only" and \
        ARGS.iap_name in why else "Not checked" if not known else "No" if looked else unseen

    good_front = bool(front and front[1] == "Prevention")
    strong = [n for n, ok in (("Azure WAF", good_front), ("Cloudflare", direct_cf), (ARGS.iap_name, direct_iap)) if ok]
    if state == "Proxy only":
        bypass = f"Blocked, accepts only {why}"
    elif state == "Weak":
        bypass = f"Partly blocked: {why}"
    elif state == "Listed":
        bypass = f"Limited, {why}"
    elif strong or front:
        bypass = "Check the app behind it"
    else:
        bypass = "Possible"
    x.update(azure_waf=waf, cloudflare=cf, iap=iap, direct_access=bypass)
    x["protected"] = bool(strong) or state == "Proxy only"
    if not web:
        return

    r = shell("Web protection", x["resource"], x["group"], x["type"])
    seen = f"{host}: Azure WAF {waf}; Cloudflare {cf}; {ARGS.iap_name} {iap}"
    check = "Public web endpoint is behind a WAF or IAP"
    if strong or (state == "Proxy only" and why != "private network"):
        r.add(PASS, check, seen, "", "2", "13.10")
    elif origin and origin[1] == "Prevention":
        r.add(GAP, "WAF cannot be bypassed", f"{host} is behind {origin[0]}, but the app may also be reached directly. Direct access: {bypass}",
              "Accept traffic only from the WAF or IAP, using access rules or a private endpoint", "2, 3", "12.2, 13.10")
    elif (front and front[1] == "Detection only") or (origin and origin[1] == "Detection only"):
        r.add(GAP, check, seen + ". Detection logs attacks but does not block them", "Use Prevention mode", "2", "13.10")
    elif "not confirmed" in waf or cf.startswith("Not checked") or iap.startswith("Not checked"):
        r.add(REVIEW, check, seen, "Run again with --resolve and the --iap options from outside the internal network, or confirm by hand", "2", "13.10")
    else:
        r.add(GAP, check, seen, "Put it behind the approved WAF or IAP, or make it private", "2", "13.10")
    if (direct_cf or direct_iap) and x["rid"] and state in ("Open", "Listed", "Weak"):
        r.add(GAP if state == "Open" else REVIEW, "WAF cannot be bypassed",
              f"{host} goes through {' and '.join(strong)}, but the app also accepts other traffic. {why}".strip(),
              "Accept traffic only from the WAF or IAP", "2, 3", "12.2, 13.10")


# ---------- output ----------

F_COLS = ["status", "priority", "area", "type", "resource", "group", "check", "detail", "fix", "cis"]
E_COLS = ["public", "http_status", "type", "resource", "group", "endpoint",
          "azure_waf", "cloudflare", "iap", "direct_access",
          "dns", "answers", "private_endpoints", "owner_tag"]
T_COLS = ["type", "count", "coverage"]
TITLES = {"cis": "CIS v8.1", "private_endpoints": "Private endpoints", "owner_tag": "Owner tag",
          "dns": "DNS from here", "public": "Public?", "azure_waf": "Azure WAF", "iap": "IAP",
          "direct_access": "Direct access to the app", "answers": "Answers from here", "http_status": "HTTP status"}


def title(c):
    return TITLES.get(c, c.capitalize())


def write_csv(path, data, cols):
    def safe(v):  # stop spreadsheet apps reading a value as a formula
        v = str(v)
        return "'" + v if v.startswith(("=", "+", "-", "@")) else v
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow([title(c) for c in cols])
        w.writerows([[safe(r[c]) for c in cols] for r in data])


def write_html(path, scope, sub, types):
    def e(v):
        return html.escape(str(v))

    def table(data, cols):
        if not data:
            return "<p>None found.</p>"
        head = "".join(f"<th>{e(title(c))}</th>" for c in cols)
        body = "".join("<tr>" + "".join(
            f'<td class="{e(r[c]).replace(" ", "")}">{e(r[c])}</td>' if c in ("status", "public")
            else f"<td>{e(r[c])}</td>" for c in cols) + "</tr>" for r in data)
        return f'<div class="wrap"><table><tr>{head}</tr>{body}</table></div>'

    count = {s: sum(f["status"] == s for f in findings) for s in ORDER}
    seen = {x: sum(p["exposure"] == x for p in endpoints) for x in LEVELS}
    sites = [x for x in endpoints if x["type"] in WEB and x["exposure"] != INT]
    cards = "".join(f"<div><b>{n}</b>{e(t)}</div>" for t, n in (
        ("Public", seen[EXT]), ("Limited", seen[LIM]), ("Unknown", seen[UNK]), ("Private", seen[INT]),
        ("Public web endpoints", len(sites)), ("With WAF or IAP", sum(bool(x.get("protected")) for x in sites)),
        ("Gaps", count[GAP]), ("To review", count[REVIEW]), ("Not checked", count[UNCHECKED])))
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><title>Azure endpoint report</title><style>
body{{font:15px/1.5 Segoe UI,Arial,sans-serif;margin:32px auto;max-width:1400px;padding:0 20px;color:#1b1f24;background:#fff}}
h1{{margin-bottom:4px}}h2{{margin-top:36px}}.cards{{display:flex;flex-wrap:wrap;gap:12px;margin:24px 0}}
.cards div{{border:1px solid #d5d9de;border-radius:6px;padding:12px 20px}}.cards b{{display:block;font-size:28px}}
.wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{text-align:left;vertical-align:top;padding:7px;border-bottom:1px solid #e3e6ea;overflow-wrap:anywhere;min-width:70px}}
th{{background:#f3f4f6;overflow-wrap:normal}}.Gap,.Yes{{color:#b42318;font-weight:600}}
.Pass,.No{{color:#18703a;font-weight:600}}.Review,.Limited,.Unknown,.Notchecked{{color:#8a5a00;font-weight:600}}
</style></head><body><h1>Azure endpoint and zero trust report</h1>
<p>Subscription: {e(sub)}<br>Scope: {e(scope)}<br>Created: {datetime.datetime.now().astimezone():%d %b %Y %H:%M %Z}</p>
<div class="cards">{cards}</div>
<p>"Public?" comes from Azure settings. "HTTP status" and "Answers from here" are live tests and are filled in only
with --probe. An answer does not mean access: 401 and 403 mean the service replied but refused the request. "Not found" for a WAF means this script did not see one. It may be in
a subscription that your account cannot read. "Not checked" is not a pass. One service can appear on several rows. Contains internal details: share only in approved locations.</p>
<h2>All endpoints: public or not, and what protects them</h2>{table(endpoints, E_COLS)}
<h2>Gaps and items to review</h2>{table([f for f in findings if f["status"] != PASS], F_COLS)}
<h2>Resource types found</h2>{table(types, T_COLS)}
<h2>Passed checks</h2>{table([f for f in findings if f["status"] == PASS], ["area", "type", "resource", "check", "detail"])}
<h2>Still to check by hand</h2><p>Cloudflare WAF rules, IAP sign-in policy, outbound traffic, MFA and PIM, critical findings and SLA, real
data in dev and test, content filters, logging, pipeline secrets, approved deviations, and anything your account cannot
see, such as shared gateways and DNS.</p></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)


def new_folder(path):
    """Never overwrite an earlier report: zt-report, zt-report-2, zt-report-3 ..."""
    base, number = path.rstrip("/\\") or path, 1
    while True:
        name = base if number == 1 else f"{base}-{number}"
        try:
            os.makedirs(name, mode=0o700)  # private to you on Linux, macOS and Cloud Shell
            return name
        except FileExistsError:
            number += 1


def coverage(t):
    return ("Detailed check" if t in HANDLERS or t in OWN else "Endpoint check" if t in TYPES
            else "No endpoint of its own" if t in NO_ENDPOINT else "Not in the list: general check only")


def main():
    global ARGS
    ap = argparse.ArgumentParser(description="Read-only Azure endpoint and zero trust check")
    ap.add_argument("-g", "--group", action="append", default=[], help="resource group (repeatable)")
    ap.add_argument("--all", action="store_true", help="check the whole current subscription")
    ap.add_argument("--kubectl", action="store_true", help="also check the current kubectl cluster")
    ap.add_argument("--resolve", action="store_true", help="look up each host name in DNS from this machine")
    ap.add_argument("--probe", action="store_true",
                    help="open one connection to each public endpoint (get approval first)")
    ap.add_argument("--iap-host", action="append", default=[], help="host name of your IAP (repeatable)")
    ap.add_argument("--iap-cidr", action="append", default=[], help="IP range of your IAP (repeatable)")
    ap.add_argument("--iap-name", default="IAP", help="name to show in the report")
    ap.add_argument("--owner-tag", action="append", default=[], help="your owner tag name, if it is unusual (repeatable)")
    ap.add_argument("--show-owner", action="store_true", help="show owner tag values, which can be personal names")
    ap.add_argument("--out", default="zt-report", help="output folder. If it exists, a number is added: zt-report-2")
    ARGS = ap.parse_args()
    if not ARGS.group and not ARGS.all:
        ap.error("give at least one -g GROUP, or --all")
    ARGS.owner_tag = [t.lower() for t in ARGS.owner_tag]
    ARGS.iap_host = [h.lower().strip().lstrip("*.").rstrip(".") for h in ARGS.iap_host if h.strip("*. ")]
    try:
        IAP_NETS.extend(ipaddress.ip_network(c, strict=False) for c in ARGS.iap_cidr)
    except ValueError as e:
        ap.error(f"--iap-cidr: {e}")

    account, err = az("account", "show")
    if err:
        sys.exit(f"Cannot use the Azure CLI: {err}\nRun 'az login' first.")
    print(f"Subscription: {account.get('name')}")

    listed, queue, done = {}, ([None] if ARGS.all else list(ARGS.group)), set()
    while queue:
        group = queue.pop(0)
        if str(group).lower() in done:
            continue
        done.add(str(group).lower())
        name = group or "whole subscription"
        data, err = az("resource", "list", *(["-g", group] if group else []))
        if err:
            shell("Inventory", name, name, "Resource group").add(
                UNCHECKED, "Could read the resource group", err, "Check the name, subscription and your access", "1", "1.1")
            continue
        found, _ = az("group", "show", "-n", group) if group else az("group", "list")
        for g in found if isinstance(found, list) else [found or {}]:
            GROUP_TAGS[str(g.get("name")).lower()] = g.get("tags") or {}
        new = [r for r in data or [] if r["id"].lower() not in listed]
        listed.update({r["id"].lower(): r for r in new})
        todo = [r for r in new if r.get("type", "").lower() not in NO_ENDPOINT]
        print(f"Reading {name}: {len(new)} resources ...")
        with ThreadPoolExecutor(6) as pool:
            for r, (full, err) in zip(todo, pool.map(lambda x: az("resource", "show", "--ids", x["id"]), todo)):
                if err or not full:
                    Res(r).add(UNCHECKED, "Resource could be read", err or "no data", "Check your access", "1", "1.1")
                    continue
                full.setdefault("type", r.get("type"))
                full["tags"] = full.get("tags") or r.get("tags")
                full["id"] = r["id"]
                cache[r["id"].lower()] = full
                extra = dig(full, "properties", "nodeResourceGroup")
                if extra and not ARGS.all:
                    queue.append(extra)  # AKS keeps its load balancers and IPs in another group
        if group in ARGS.group:
            access(["-g", group, "--include-inherited"], group)
    if ARGS.all:
        access(["--all"], "whole subscription")

    print(f"Checking {len(cache)} resources ...")
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(assess, list(cache.values())))

    if ARGS.kubectl:
        p = subprocess.run([shutil.which("kubectl") or "kubectl", "config", "current-context"],
                           capture_output=True, text=True) if shutil.which("kubectl") else None
        context = p.stdout.strip() if p and p.returncode == 0 else ""
        print(f"Checking Kubernetes: {context or 'no context set'} ...")
        kubernetes(context or "no context")

    unique = {}
    for x in endpoints:
        unique.setdefault((x["type"], x["group"], x["resource"], x["endpoint"], x["exposure"]), x)
    endpoints[:] = sorted(unique.values(), key=lambda x: (LEVELS[x["exposure"]], x["type"], x["resource"], x["endpoint"]))
    if ARGS.resolve or ARGS.probe:
        print("Looking up host names ...")
        with ThreadPoolExecutor(12) as pool:
            for x, answer in zip(endpoints, pool.map(lambda x: lookup(x["endpoint"]), endpoints)):
                x["dns"] = answer
    replies = [("Not tested", "Not applicable" if x["exposure"] == INT else "Not tested", {}) for x in endpoints]
    if ARGS.probe:
        print("Testing public endpoints, one connection each ...")
        with ThreadPoolExecutor(6) as pool:
            replies = list(pool.map(probe, endpoints))
    for x, (answer, status, headers) in zip(endpoints, replies):
        x["answers"], x["http_status"] = answer, status
        protect(x, headers)
    endpoints.sort(key=lambda x: (LEVELS[x["exposure"]], x["type"], x["resource"], x["endpoint"]))

    counts = {}
    for r in listed.values():
        counts[r.get("type", "")] = counts.get(r.get("type", ""), 0) + 1
    types = [dict(type=t, count=n, coverage=coverage(t.lower())) for t, n in sorted(counts.items(), key=lambda x: x[0].lower())]
    for t in types:
        if t["coverage"].startswith("Not in the list"):
            shell("Inventory", t["type"], "", "Resource type").add(
                REVIEW, "Resource type is fully covered", f"{t['count']} found, general check only",
                "Check this service by hand and add it to the checklist", "1", "1.1")

    findings.sort(key=lambda f: (ORDER[f["status"]], f["priority"] != "High", f["area"], f["resource"], f["check"]))
    ARGS.out = new_folder(ARGS.out)
    write_csv(os.path.join(ARGS.out, "findings.csv"), findings, F_COLS)
    write_csv(os.path.join(ARGS.out, "endpoints.csv"), endpoints, E_COLS)
    write_csv(os.path.join(ARGS.out, "resource_types.csv"), types, T_COLS)
    write_html(os.path.join(ARGS.out, "report.html"), ", ".join(ARGS.group) or "whole subscription",
               account.get("name"), types)
    ext = sum(x["exposure"] == EXT for x in endpoints)
    inn = sum(x["exposure"] == INT for x in endpoints)
    sites = [x for x in endpoints if x["type"] in WEB and x["exposure"] != INT]
    print(f"Endpoints: {len(endpoints)} (public {ext}, private {inn}, limited or unknown {len(endpoints) - ext - inn})")
    print(f"Public web endpoints: {len(sites)}, with WAF or IAP confirmed: {sum(bool(x.get('protected')) for x in sites)}")
    print(f"Gaps: {sum(f['status'] == GAP for f in findings)}  Not checked: {sum(f['status'] == UNCHECKED for f in findings)}")
    print(f"Report saved in: {os.path.abspath(ARGS.out)}")


ARGS = argparse.Namespace(resolve=False, probe=False, iap_host=[], iap_cidr=[], iap_name="IAP", owner_tag=[], show_owner=False)
if __name__ == "__main__":
    main()
