#!/usr/bin/env bash
# Read-only Azure endpoint inventory and zero trust check (Bash version).
#
# Needs: bash 4+, Azure CLI (signed in) and jq. Azure Cloud Shell has all three.
# Runs only: az account show, az resource list, az resource show.
# It changes nothing and does not ask for keys or secrets.
#
# This is the shorter version. azure_zt_report.py checks more settings, such as
# firewall rules, app settings, DNS records and Kubernetes objects.
#
# Usage:
#   bash azure_zt_report.sh -g my-dev-rg
#   bash azure_zt_report.sh -g my-dev-rg -g my-test-rg -o zt-report-bash
#   bash azure_zt_report.sh --all
set -uo pipefail
umask 077  # reports are private to you

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; }

groups=(); all=0; out="zt-report-bash"
while [ $# -gt 0 ]; do
  case "$1" in
    -g|--group) [ $# -ge 2 ] || { echo "-g needs a name" >&2; exit 2; }; groups+=("$2"); shift 2 ;;
    -o|--out)   [ $# -ge 2 ] || { echo "-o needs a folder" >&2; exit 2; }; out="$2"; shift 2 ;;
    --all)      all=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[ "$all" -eq 1 ] || [ "${#groups[@]}" -gt 0 ] || { usage >&2; exit 2; }
for tool in az jq; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done

sub=$(az account show --query name -o tsv --only-show-errors) || { echo "Run 'az login' first." >&2; exit 1; }
echo "Subscription: $sub"

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
: > "$tmp/resources"; : > "$tmp/failed"; : > "$tmp/seen"

read_scope() {  # $1 = resource group, or empty for the whole subscription
  local name="${1:-whole subscription}" id total=0
  local args=(); [ -n "$1" ] && args=(-g "$1")
  if ! az resource list "${args[@]}" -o json --only-show-errors > "$tmp/list" 2> "$tmp/err"; then
    jq -nc --arg n "$name" --arg e "$(head -c 200 "$tmp/err")" '{name:$n,type:"Resource group",group:$n,error:$e}' >> "$tmp/failed"
    return
  fi
  echo "Reading $name: $(jq length "$tmp/list") resources ..."
  while IFS= read -r id; do
    grep -qixF -- "$id" "$tmp/seen" && continue
    echo "$id" >> "$tmp/seen"
    if az resource show --ids "$id" -o json --only-show-errors > "$tmp/one" 2> "$tmp/err" < /dev/null && [ -s "$tmp/one" ]; then
      jq -c . "$tmp/one" >> "$tmp/resources"
    else
      jq -c --arg id "$id" --arg e "$(head -c 200 "$tmp/err")" \
        '.[] | select(.id==$id) | {name,type,group:(.id|split("/")[4]),error:$e}' "$tmp/list" >> "$tmp/failed"
    fi
    total=$((total + 1)); [ $((total % 25)) -eq 0 ] && echo "  $total done"
  done < <(jq -r '.[].id' "$tmp/list" | tr -d '\r')
}

if [ "$all" -eq 1 ]; then
  read_scope ""
else
  for g in "${groups[@]}"; do read_scope "$g"; done
  # AKS keeps its load balancers and public IPs in a second resource group.
  while IFS= read -r g; do read_scope "$g"; done < <(
    jq -r 'select((.type|ascii_downcase)=="microsoft.containerservice/managedclusters") | .properties.nodeResourceGroup // empty' \
      "$tmp/resources" | tr -d '\r' | sort -u)
fi

cat > "$tmp/rules.jq" <<'JQ'
def t: (.type // "") | ascii_downcase;
def grp: (.id | split("/")[4]) // "";
def low: tostring | ascii_downcase;
def anysrc: low | IN("*", "internet", "any", "0.0.0.0/0", "::/0");
def private: test("^(10\\.|192\\.168\\.|127\\.|169\\.254\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.)");

# Host name only. Paths and query strings can hold secrets, so drop them.
def host: sub("^[a-zA-Z][a-zA-Z0-9+.-]*://"; "") | sub("[/?#].*$"; "") | sub("^.*@"; "") | sub(":[0-9]+$"; "") | ascii_downcase
  | select(test("^(\\*\\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\\.)+[a-z][a-z0-9-]+$") or test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$"))
  | select(IN("0.0.0.0", "management.azure.com", "login.microsoftonline.com", "portal.azure.com", "ml.azure.com", "ai.azure.com") | not);
def hosts: (.properties // {}) as $p
  | [ $p | paths(type == "string") as $k | ($k | map(select(type == "string"))) as $names
      | select(any($names[]; test("endpoint|host|fqdn|fullyqualified|url|uri|domain|loginserver|ipaddress|dnsname"; "i")))
      | select(any($names[]; test("outbound|allowed|denied|rule|definition|parameter|repository|sourcecontrol|callback|redirect|logo|icon|documentation|cors|connection|encryption|identit|template|privateendpoint|issuer|prefix|secret|password|sslstates|keyvault|userowned|hostingenvironment|hostheader|^(source|target|origin|storage|tags|id)"; "i")) | not)
      | $p | getpath($k) | host ] | unique;

# Services that are normally public. They need a review, not an automatic gap.
def front: t | test("^microsoft\\.(web/|app/|apimanagement/|logic/|cdn/|servicenetworking/|communication/|maps/|notificationhubs/|devices/|dashboard/|monitor/|operationalinsights/|insights/|recoveryservices/|desktopvirtualization/|network/|attestation/)");
# Services that are public when Azure returns no setting.
def public_default: t | test("^microsoft\\.(cognitiveservices/accounts|search/searchservices|machinelearningservices/(workspaces|registries)(/onlineendpoints)?|botservice/botservices|storage/storageaccounts|keyvault/(vaults|managedhsms)|containerregistry/registries|documentdb/databaseaccounts|sql/servers|cache/redis|eventhub/namespaces|servicebus/namespaces|relay/namespaces|eventgrid/(topics|domains|namespaces)|signalrservice/[a-z]+|datafactory/factories|synapse/workspaces|databricks/workspaces|kusto/clusters|hdinsight/clusters|purview/accounts|appconfiguration/configurationstores|automation/automationaccounts|batch/batchaccounts|web/(sites(/slots)?|staticsites)|app/managedenvironments|apimanagement/service|cdn/profiles(/afdendpoints|/endpoints)?|network/(frontdoors|trafficmanagerprofiles|vpngateways)|servicenetworking/trafficcontrollers(/frontends)?|communication/communicationservices|notificationhubs/namespaces|maps/accounts|devices/(iothubs|provisioningservices)|digitaltwins/digitaltwinsinstances|dashboard/grafana|monitor/accounts|operationalinsights/workspaces|insights/components|recoveryservices/vaults|attestation/attestationproviders|healthcareapis/workspaces(/[a-z]+services)?|desktopvirtualization/(hostpools|workspaces))$");

def exposure($all): (.properties // {}) as $p | t as $t
  | if $t == "microsoft.containerservice/managedclusters" then
      if $p.apiServerAccessProfile.enablePrivateCluster == true then "Internal"
      elif (($p.apiServerAccessProfile.authorizedIPRanges // []) | length > 0 and (any(.[]; anysrc) | not)) then "Restricted"
      else "External" end
    elif $t == "microsoft.app/managedenvironments" and $p.vnetConfiguration.internal == true then "Internal"
    elif $t == "microsoft.app/containerapps" then
      if $p.configuration.ingress == null then null
      elif $p.configuration.ingress.external != true then "Internal"
      else (($p.environmentId // $p.managedEnvironmentId // "") | low) as $e
        | [$all[] | select((.id | low) == $e)] as $env
        | if ($env | length) == 0 then "Unknown" elif $env[0].properties.vnetConfiguration.internal == true then "Internal" else "External" end end
    elif $t == "microsoft.containerinstance/containergroups" then
      if $p.ipAddress == null then null elif $p.ipAddress.type == "Public" then "External" else "Internal" end
    elif $t == "microsoft.redhatopenshift/openshiftclusters" then
      if all($p.apiserverProfile.visibility, ($p.ingressProfiles[]?.visibility); . == "Private") then "Internal" else "External" end
    elif $t == "microsoft.apimanagement/service" and $p.virtualNetworkType == "Internal" then "Internal"
    elif $t == "microsoft.logic/workflows" then
      if any($p.definition.triggers[]?; .type | IN("Request", "HttpWebhook", "ApiConnectionWebhook")) then
        if (($p.accessControl.triggers.allowedCallerIpAddresses // []) | length) > 0 then "Restricted" else "External" end
      else null end
    elif $t == "microsoft.sql/managedinstances" then (if $p.publicDataEndpointEnabled == true then "External" else "Internal" end)
    elif ($p.network.delegatedSubnetResourceId // "") != "" then "Internal"
    elif ($p.publicNetworkAccessForIngestion // $p.publicNetworkAccessForQuery) != null then
      ([$p.publicNetworkAccessForIngestion // "Enabled", $p.publicNetworkAccessForQuery // "Enabled"] | unique) as $u
      | if $u == ["Disabled"] then "Internal" elif $u == ["Enabled"] then "External" else "Restricted" end
    else
      ([$p.publicNetworkAccess, $p.network.publicNetworkAccess, $p.networkProfile.publicNetworkAccess] | map(select(type == "string" or type == "boolean")) | first // "" | low) as $v
      | (if $v == "" and ($p | has("publicNetworkAccess")) and $p.publicNetworkAccess == false then "false" else $v end) as $v
      | if $v == "disabled" or $v == "false" then "Internal"
        elif $v == "securedbyperimeter"
          or any(($p.networkAcls, $p.networkACLs, $p.networkRuleSet, $p.networkRuleSets) | objects; (.defaultAction // "" | low) == "deny")
          or any(($p.ipRules, $p.inboundIpRules, $p.networkRuleSet.ipRules?, $p.allowedIpRangeList) | arrays; length > 0)
          or $p.isVirtualNetworkFilterEnabled == true then "Restricted"
        elif $v == "enabled" or $v == "true" or public_default then "External"
        else "Unknown" end
    end;

def ep($level; $h): {exposure: $level, type, resource: .name, group: grp, endpoint: $h,
  private_endpoints: ((.properties.privateEndpointConnections // []) | length)};
def pip($all; $id): ([$all[] | select((.id | low) == ($id | low))] | first // {}) as $x
  | $x.properties.dnsSettings.fqdn // $x.properties.ipAddress // ("public IP " + ($id | split("/") | last));

def endpoints($all): . as $r | (.properties // {}) as $p | t as $t
  | if $t == "microsoft.network/publicipaddresses" then
      select($p.ipConfiguration != null or $p.natGateway != null) | ep("External"; $p.dnsSettings.fqdn // $p.ipAddress // "(no address)")
    elif $t | test("^microsoft\\.network/(loadbalancers|applicationgateways|azurefirewalls|virtualnetworkgateways|bastionhosts|networkinterfaces)$") then
      if $p.privateEndpoint != null then empty else
        ($p.frontendIPConfigurations // []) + ($p.ipConfigurations // []) | .[].properties
        | (if .publicIPAddress.id then . as $c | $r | ep("External"; pip($all; $c.publicIPAddress.id)) else empty end),
          (if .privateIPAddress then . as $c | $r | ep("Internal"; $c.privateIPAddress) else empty end) end
    elif $t == "microsoft.network/privateendpoints" then
      if (($p.customDnsConfigs // []) | length) > 0 then $p.customDnsConfigs[] | . as $d
        | $r | ep("Internal"; "\($d.fqdn) (\(($d.ipAddresses // []) | join(", ")))")
      else ep("Internal"; "to " + (($p.privateLinkServiceConnections[0].properties.privateLinkServiceId // "unknown") | split("/") | last)) end
    elif $t == "microsoft.network/privatelinkservices" then ep("Internal"; $p.alias // "")
    elif $t == "microsoft.network/dnszones" then ep("External"; .name + " (public DNS zone: review its records)")
    elif $t == "microsoft.network/privatednszones" then ep("Internal"; .name + " (private DNS zone)")
    elif $t == "microsoft.network/trafficmanagerprofiles" then ep("External"; $p.dnsConfig.fqdn // "")
    elif $t | test("^microsoft\\.(network/(networksecuritygroups|virtualnetworks|firewallpolicies|routetables|natgateways)|compute/)") then empty
    else exposure($all) as $x
      | if $x == null then empty else
          (if $t == "microsoft.containerservice/managedclusters" then [if $x == "Internal" then $p.privateFQDN else $p.fqdn end | values] else hosts end) as $h
          | if ($h | length) > 0 then $h[] as $n | ep(if $n | private then "Internal" else $x end; $n)
            elif public_default or $x != "Unknown" then ep($x; "(no host name returned)") else empty end end
    end;

def f($s; $prio; $check; $detail; $fix; $cis): {status: $s, priority: $prio, type, resource: .name, group: grp,
  check: $check, detail: ($detail | tostring), fix: (if $s == "Pass" then "" else $fix end), cis: ("CIS " + $cis)};
def test($ok; $check; $detail; $fix; $cis): f(if $ok then "Pass" else "Gap" end; "High"; $check; $detail; $fix; $cis);

def findings($all): (.properties // {}) as $p | t as $t | ([endpoints($all).exposure] | unique) as $x
  | (if $t | test("^microsoft\\.(sql/servers|dbforpostgresql/|dbformysql/|cache/redis|synapse/workspaces|eventhub/|servicebus/|relay/)")
     then "External. IP and network rules are not read by this version" else "External" end) as $ext
  | (if $t | test("^microsoft\\.network/(privateendpoints|privatednszones|privatelinkservices|networkinterfaces|publicipaddresses)$") then empty
     elif $x | index("External") then
       if front then f("Review"; "High"; "External endpoint is justified and protected"; "External"; "Record the reason, and confirm a proxy or WAF covers it"; "4.8, 13.10")
       else f("Gap"; "High"; "Endpoint is private"; $ext; "Add a private endpoint and DNS, test, then disable public access"; "4.8, 12.2") end
     elif $x | index("Restricted") then f("Review"; "High"; "Allowed networks are approved"; "Restricted"; "Review the allowed networks and IP ranges"; "4.4, 13.4")
     elif $x | index("Unknown") then f("Review"; "High"; "Endpoint is private"; "Azure did not return a clear setting"; "Check the Networking page"; "4.8, 12.2")
     elif $x | index("Internal") then f("Pass"; "High"; "Endpoint is private"; "Internal"; ""; "4.8, 12.2")
     else empty end),
    ([$p.disableLocalAuth, $p.DisableLocalAuth, $p.features.disableLocalAuth?, $p.disableAccessKeyAuthentication] | map(select(type == "boolean")) as $a
      | if ($a | length) > 0 then $a[0] else null end) as $off
    | (if $off != null then test($off; "Keys and local sign-in are disabled"; "Disabled: \($off)"; "Move apps to managed identity, then disable local authentication"; "5.6, 6.7") else empty end),
      (($p.minimumTlsVersion // $p.minimalTlsVersion // $p.minTlsVersion) as $v
        | if $v then test(($v | tostring | gsub("[^0-9]"; "") | .[0:2] | (tonumber? // 0)) >= 12; "Minimum TLS is 1.2 or later"; "Minimum: \($v)"; "Set minimum TLS to 1.2 or later"; "3.10") else empty end),
      (if $t == "microsoft.containerservice/managedclusters" then
         test($p.disableLocalAccounts == true; "Local accounts are disabled"; "Disabled: \($p.disableLocalAccounts)"; "Move access to Entra ID, then disable them"; "4.7, 5.6"),
         test($p.aadProfile != null; "Entra ID sign-in is enabled"; "Enabled: \($p.aadProfile != null)"; "Turn on AKS-managed Entra integration"; "5.6, 6.7"),
         test(($p.networkProfile.networkPolicy // "none") != "none"; "A network policy engine is on"; "Engine: \($p.networkProfile.networkPolicy // "none")"; "Turn on network policy, then add default deny"; "13.4"),
         test($p.securityProfile.workloadIdentity.enabled == true; "Workload identity is enabled"; "Enabled: \($p.securityProfile.workloadIdentity.enabled)"; "Turn it on and remove stored secrets"; "5.5, 6.7"),
         ([$p.agentPoolProfiles[]? | select(.enableNodePublicIP == true) | .name] | join(", ")) as $n
           | test($n == ""; "Nodes have no public IP"; if $n == "" then "None" else $n end; "Rebuild the pool without public IPs"; "4.8, 12.2")
       elif $t == "microsoft.storage/storageaccounts" then
         test($p.allowBlobPublicAccess == false; "Anonymous blob access is off"; "Setting: \($p.allowBlobPublicAccess)"; "Disable it"; "3.3"),
         test($p.allowSharedKeyAccess == false; "Shared key access is off"; "Allowed: \($p.allowSharedKeyAccess) (null means allowed)"; "Move apps to Entra ID, then disable shared keys"; "3.3, 6.7")
       elif $t == "microsoft.keyvault/vaults" then
         test($p.enableRbacAuthorization == true; "Azure RBAC is used"; "Enabled: \($p.enableRbacAuthorization)"; "Move to Azure RBAC"; "3.3, 6.8"),
         test($p.enablePurgeProtection == true; "Purge protection is on"; "Enabled: \($p.enablePurgeProtection)"; "Turn on purge protection (cannot be reversed)"; "3.3, 6.8")
       elif $t == "microsoft.containerregistry/registries" then
         test($p.adminUserEnabled != true; "Admin user is off"; "Enabled: \($p.adminUserEnabled)"; "Use managed identity, then turn it off"; "3.3, 4.7")
       elif $t == "microsoft.web/sites" or $t == "microsoft.web/sites/slots" then
         test($p.httpsOnly == true; "HTTPS only is on"; "HTTPS only: \($p.httpsOnly)"; "Turn on HTTPS only"; "3.10")
       elif $t == "microsoft.cache/redis" then
         test($p.enableNonSslPort != true; "Plain text port is off"; "On: \($p.enableNonSslPort)"; "Turn off port 6379"; "3.10")
       elif $t == "microsoft.network/publicipaddresses" then
         if $p.ipConfiguration == null and $p.natGateway == null
         then f("Gap"; "Medium"; "Public IP is in use"; "Not attached to anything"; "Confirm with the owner, then remove it"; "4.8")
         else f("Review"; "High"; "Public IP has a justification"; "Used by " + (($p.ipConfiguration.id // "////////NAT gateway") | split("/")[8] // "unknown"); "Record the owner and reason, or remove it"; "4.8, 12.2") end
       elif $t == "microsoft.network/networkinterfaces" then
         if any($p.ipConfigurations[]?; .properties.publicIPAddress.id != null)
         then f("Gap"; "High"; "VM has no public IP"; "A public IP is attached"; "Remove it and use Bastion"; "4.6, 12.2") else empty end
       elif $t == "microsoft.network/privateendpoints" then
         ([(($p.privateLinkServiceConnections // []) + ($p.manualPrivateLinkServiceConnections // []))[] | .properties.privateLinkServiceConnectionState.status]) as $s
         | test(($s | length) > 0 and all($s[]; . == "Approved"); "Private endpoint is approved"; if $s == [] then "No connection" else $s | join(", ") end; "Approve or remove it"; "12.2")
       elif $t == "microsoft.network/applicationgateways" then
         test($p.firewallPolicy != null or $p.webApplicationFirewallConfiguration.enabled == true; "WAF is attached"; "WAF: \($p.firewallPolicy != null or $p.webApplicationFirewallConfiguration.enabled == true)"; "Attach a WAF policy in Prevention mode"; "13.10")
       elif $t == "microsoft.network/networksecuritygroups" then
         . as $r | [$p.securityRules[]? | .name as $n | .properties
           | select(.access == "Allow" and .direction == "Inbound" and any(.sourceAddressPrefix, (.sourceAddressPrefixes // [])[]; . != null and anysrc))
           | {n: $n, ports: ([.destinationPortRange, (.destinationPortRanges // [])[]] | map(select(. != null and . != "")) | unique)}] as $open
         | if ($open | length) == 0 then f("Pass"; "High"; "Inbound rules do not allow any source"; "No open custom rule"; ""; "4.4, 13.4")
           else $open[] as $o | $r | f(if $o.ports == ["443"] then "Review" else "Gap" end; "High"; "Inbound rules do not allow any source"; "Rule \($o.n), ports \($o.ports | join(", "))"; "Limit the source to known ranges"; "4.4, 13.4") end
       else empty end);
JQ

cat > "$tmp/main.jq" <<'JQ'
include "rules";
. as $all
| {endpoints: ([.[] | endpoints($all)] | unique
     | sort_by({External: 0, Unknown: 1, Restricted: 2, Internal: 3}[.exposure], .type, .resource, .endpoint)),
   findings: ([.[] | findings($all)] + ($failed | map({status: "Not checked", priority: "High", type, resource: .name, group,
       check: "Resource could be read", detail: .error, fix: "Check your access", cis: "CIS 1.1"}))
     | sort_by({"Gap": 0, "Review": 1, "Not checked": 2, "Pass": 3}[.status], .priority, .type, .resource)),
   types: (group_by(.type | ascii_downcase) | map({type: .[0].type, count: length}))}
JQ

if ! jq -s -L "$tmp" --slurpfile failed "$tmp/failed" -f "$tmp/main.jq" "$tmp/resources" > "$tmp/result"; then
  echo "Could not analyse the data. Use azure_zt_report.py instead." >&2; exit 1
fi

# Never overwrite an earlier report: zt-report-bash, zt-report-bash-2, ...
base="${out%/}"; out="$base"; n=1
while [ -e "$out" ]; do n=$((n + 1)); out="$base-$n"; done
mkdir -p "$out" || exit 1
# A leading quote stops spreadsheet apps reading a value as a formula.
to_csv='def safe: tostring | if test("^[=+@-]") then "\u0027" + . else . end;
  (.[$list][0] // {} | keys_unsorted) as $c | $c, (.[$list][] | [.[$c[]] | safe]) | @csv'
for list in endpoints findings types; do
  jq -r --arg list "$list" "$to_csv" "$tmp/result" > "$out/$list.csv"
done
mv "$out/types.csv" "$out/resource_types.csv"

jq -r --arg sub "$sub" --arg scope "$([ "$all" -eq 1 ] && echo "whole subscription" || (IFS=,; echo "${groups[*]}"))" --arg now "$(date '+%d %b %Y %H:%M %Z')" '
  def table: if length == 0 then "<p>None found.</p>" else (.[0] | keys_unsorted) as $c
    | "<div class=w><table><tr>" + ($c | map("<th>" + (gsub("_"; " ") | @html) + "</th>") | join("")) + "</tr>"
      + (map(. as $r | "<tr>" + ($c | map("<td>" + ($r[.] | tostring | @html) + "</td>") | join("")) + "</tr>") | join("\n")) + "</table></div>" end;
  def n($k; $v): map(select(.[$k] == $v)) | length;
  "<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Azure endpoint report</title>
<style>body{font:15px/1.5 Segoe UI,Arial,sans-serif;margin:32px auto;max-width:1400px;padding:0 20px;color:#1b1f24;background:#fff}.w{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:7px;border-bottom:1px solid #e3e6ea;overflow-wrap:anywhere;min-width:70px}th{background:#f3f4f6;text-transform:capitalize}</style>
<h1>Azure endpoint and zero trust report</h1><p>Subscription: \($sub | @html)<br>Scope: \($scope | @html)<br>Created: \($now | @html)</p>
<p><b>Endpoints:</b> \(.endpoints | n("exposure"; "External")) external, \(.endpoints | n("exposure"; "Restricted")) restricted, \(.endpoints | n("exposure"; "Unknown")) unknown, \(.endpoints | n("exposure"; "Internal")) internal<br>
<b>Checks:</b> \(.findings | n("status"; "Gap")) gaps, \(.findings | n("status"; "Review")) to review, \(.findings | n("status"; "Not checked")) not checked, \(.findings | n("status"; "Pass")) passed</p>
<p>Exposure comes from Azure settings. It is not proof that an endpoint can or cannot be reached. Contains internal details: share only in approved locations.</p>
<h2>External, restricted and unknown endpoints</h2>\(.endpoints | map(select(.exposure != "Internal")) | table)
<h2>Gaps and items to review</h2>\(.findings | map(select(.status != "Pass")) | table)
<h2>Internal endpoints</h2>\(.endpoints | map(select(.exposure == "Internal")) | table)
<h2>Resource types found</h2>\(.types | table)
<h2>Passed checks</h2>\(.findings | map(select(.status == "Pass")) | table)</html>"' "$tmp/result" > "$out/report.html"

jq -r '"Endpoints: \(.endpoints | length) (external \([.endpoints[] | select(.exposure == "External")] | length), internal \([.endpoints[] | select(.exposure == "Internal")] | length))",
  "Gaps: \([.findings[] | select(.status == "Gap")] | length)  Not checked: \([.findings[] | select(.status == "Not checked")] | length)"' "$tmp/result"
echo "Report saved in: $(cd "$out" && pwd)"
