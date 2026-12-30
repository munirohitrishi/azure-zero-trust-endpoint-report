# Azure Zero Trust Endpoint Report

Read-only scripts that list your **Azure endpoints**, show which are **public or private**, check whether a **WAF, Cloudflare or identity-aware proxy (IAP)** protects them, and create an HTML and CSV report. Findings are mapped to CIS Controls v8.1.

- [Which script to use](#which-script-to-use)
- [Step-by-step guide](#step-by-step-guide)
- [How WAF, Cloudflare and IAP are detected](#how-waf-cloudflare-and-iap-are-detected)
- [Extra checks on a live host](#extra-checks-on-a-live-host)
- [Commands to check each item by hand](#commands-to-check-each-item-by-hand)
- [Troubleshooting](#troubleshooting)
- [Safety and limits](#safety-and-limits)

## Which script to use

| | `azure_zt_report.py` | `azure_zt_report.sh` |
|---|---|---|
| Use it for | The full check (recommended) | A quick check without Python |
| Needs | Python 3.9+, Azure CLI | Bash 4+, Azure CLI, `jq` |
| Endpoint inventory | Yes | Yes |
| Public access, keys, TLS, NSG, AKS, storage, Key Vault, registry | Yes | Yes |
| Database firewall rules, web app settings, API Management APIs | Yes | No |
| DNS records, firewall DNAT rules, Front Door domains and WAF | Yes | No |
| Role assignments | Yes | No |
| Kubernetes services, ingress and pods (`--kubectl`) | Yes | No |
| Azure WAF, Cloudflare and IAP in front of each web endpoint | Yes | No |
| DNS lookup of each hostname (`--resolve`) | Yes | No |
| HTTP status of each public endpoint (`--probe`) | Yes | No |

The Bash version finds fewer issues. Use the Python version for a final report.

## Step-by-step guide

### Step 1: Get permission

Run the scripts only on subscriptions you are authorized to assess. They only read settings, but the report contains real hostnames and IP addresses. Agree first on where to store it.

### Step 2: Check your access

You need:

- The **Reader** role on each resource group, or on the subscription for `--all`
- For `--kubectl`: read access inside the AKS cluster

### Step 3: Open a terminal

**Option A: Azure Cloud Shell (easiest).** Open <https://shell.azure.com> and choose **Bash**. Azure CLI, Python, `jq` and `kubectl` are already installed, and you are signed in.

**Option B: your own computer.** Install the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) and Python 3.9 or later. For the Bash script, also install `jq`. On Windows, run the Bash script in WSL or Cloud Shell. Then sign in:

```bash
az login
```

Check the tools:

```bash
az version
python3 --version
jq --version        # Bash script only
```

### Step 4: Download the scripts

```bash
git clone https://github.com/munirohitrishi/azure-zero-trust-endpoint-report.git
cd azure-zero-trust-endpoint-report
```

If `git clone` fails with a message about the hash algorithm or repository format, update Git, or use **Code > Download ZIP** on the GitHub page.

Read the code before you run it.

### Step 5: Choose the subscription

```bash
az account list --query "[].{name:name,id:id,current:isDefault}" -o table
az account set --subscription "<subscription name or ID>"
az account show --query name -o tsv
```

### Step 6: Find your resource groups

```bash
az group list --query "[].{name:name,managedBy:managedBy}" -o table
```

Shared gateways, firewalls and DNS are often in a separate group. Include it if you have access. The AKS node resource group is added automatically.

### Step 7: See which resource types you have

```bash
az resource list -g <resource-group> --query "[].type" -o tsv | sort | uniq -c
```

Keep this list. You will compare it with the report in step 11.

### Step 8: Run a first check on one non-production group

**Python:**

```bash
python3 azure_zt_report.py -g <dev-resource-group>
```

**Bash:**

```bash
bash azure_zt_report.sh -g <dev-resource-group>
```

Expect a wait of a second or more per resource.

### Step 9: Run the full check

```bash
# Several resource groups
python3 azure_zt_report.py -g <group-1> -g <group-2>

# Whole subscription
python3 azure_zt_report.py --all

# Add a DNS lookup for each hostname
python3 azure_zt_report.py -g <group> --resolve

# Find Cloudflare and your identity-aware proxy (use your own values)
python3 azure_zt_report.py -g <group> --resolve \
  --iap-name "My IAP" --iap-host <proxy.example.com> --iap-cidr <192.0.2.0/24>

# Add a live test of each public endpoint. Get the owner's approval first
python3 azure_zt_report.py -g <group> --resolve --probe

# Add Kubernetes objects
az aks get-credentials -g <group> -n <cluster>
kubectl config current-context        # confirm it is the right cluster
python3 azure_zt_report.py -g <group> --resolve --kubectl
```

For a private AKS cluster, run the `--kubectl` command from a machine inside the network.

| Option | Python | Bash | Meaning |
|---|---|---|---|
| `-g`, `--group` | Yes | Yes | Resource group. Can be repeated |
| `--all` | Yes | Yes | Whole current subscription |
| `--out` | Yes | Yes | Output folder |
| `--resolve` | Yes | No | Look up each hostname in DNS from this machine |
| `--kubectl` | Yes | No | Check the current `kubectl` cluster |
| `--iap-host` | Yes | No | Host name of your IAP, including its subdomains. Can be repeated |
| `--iap-cidr` | Yes | No | IP range of your IAP. Can be repeated |
| `--iap-name` | Yes | No | Name to show in the report |
| `--probe` | Yes | No | Test each public endpoint and show its HTTP status |
| `--owner-tag` | Yes | No | Your owner tag name, if it is unusual. Can be repeated |
| `--show-owner` | Yes | No | Show owner tag values. They can be personal names |

Run with `--resolve` from **outside** the company network to see what the internet sees. Public DNS can give a different answer inside. If DNS gives a private IP for a public endpoint, the report shows "Not checked, internal DNS answer" instead of "No".

The **Public?** column does not depend on where you run the script, because it comes from Azure settings. Only `--resolve` and `--probe` depend on your location. Standard Azure Cloud Shell runs outside your virtual network, even if you open it from the office. Cloud Shell deployed in a virtual network runs inside it.

### Step 10: Open the report

Python writes to `zt-report/` and Bash writes to `zt-report-bash/`. Later runs never overwrite a report. They create `zt-report-2/`, `zt-report-3/` and so on. The last line of the output shows the folder.

| File | Content |
|---|---|
| `report.html` | Summary, endpoints, gaps and fixes. Open it in a browser |
| `endpoints.csv` | Every endpoint, whether it is public, and what protects it |
| `findings.csv` | Every check, its result, the fix and the CIS safeguard |
| `resource_types.csv` | Resource types found. The Python version also shows how well each is covered |

In Cloud Shell, download a file with:

```bash
download zt-report/report.html
```

### Step 11: Read the results

**Public?** (the Bash version calls this column "exposure")

| Python | Bash | Meaning | What to do |
|---|---|---|---|
| Yes | External | Azure settings allow public access | Justify it and protect it, or make it private |
| Limited | Restricted | Public, but only for some networks, IPs or a proxy | Confirm each allowed range |
| No | Internal | Private network only | Confirm DNS returns a private IP |
| Unknown | Unknown | Azure did not return a clear setting | Check the Networking page |

**Protection columns (Python only)**

| Column | Values |
|---|---|
| Azure WAF | `Prevention`, `Detection only`, `No WAF`, `Behind <gateway>`, `Not found`, or `WAF not confirmed` |
| Cloudflare | `Yes`, `No`, `Not checked`, or `Yes, app accepts only Cloudflare` |
| IAP | `Yes`, `No`, `Not checked`, or `Yes, app accepts only <name>` |
| Direct access to the app | `Blocked`, `Partly blocked`, `Limited`, `Possible`, or `Check the app behind it` |
| Owner tag | The tag found on the resource or its resource group. If there is none, it lists the tag names that exist |
| HTTP status | The response code from each public endpoint, with `--probe`. See the table below |
| Answers from here | Whether the endpoint replied, with `--probe` |

**HTTP status**

| Code | Meaning | What to check |
|---|---|---|
| 1xx | Information | Rare. It is not normally a final answer |
| 2xx | The page opens | Should it open without sign-in? |
| 3xx | Redirect. The report shows where to | Does it go to your approved sign-in or IAP? |
| 401, 403 | Reached, but sign-in is needed or access is denied | Often good. It can also be a WAF block |
| Other 4xx | Reached, but the request was not accepted | Normal for many APIs at `/`. The endpoint is still reachable |
| 5xx | Server or gateway error | Ask the owner. The app may be stopped, or its backend may be down |
| No answer | No reply from where you ran the script | It may be blocked, stopped, or not use port 443 |

The script tests only the main page (`/`), and does not follow redirects. "(internal network, not internet)" means DNS gave a private IP, so the code does not show what the internet sees.

These columns show `Not applicable` for private endpoints and for services that do not use a web WAF, such as databases and Key Vault.

**Status**

| Value | Meaning |
|---|---|
| Gap | The setting is not hardened. Confirm with the owner |
| Review | A person must decide |
| Not checked | The script could not read it. **This is not a pass** |
| Pass | The setting is as expected |

Then:

1. Compare `resource_types.csv` with your list from step 7.
2. In the Python report, check by hand any type marked **Not in the list**.
3. Ask for access to anything marked **Not checked**, and run it again.

### Step 12: Confirm the important findings

Test DNS from inside and outside the network:

```bash
nslookup <hostname>
```

If a private endpoint is used, the inside result should be a private IP. For web apps, also confirm that the original hostname cannot be reached by going around your proxy or WAF. Test only with approval.

### Step 13: Fix in a safe order

1. External endpoints that nobody needs: remove them.
2. Admin ports open to the internet (22, 3389): close them and use Bastion.
3. Data, Key Vault, registry and AI services open to the public: move them to private endpoints.
4. Keys and local accounts: move to managed identity and Entra ID.
5. TLS, logging and remaining items.

**Before you disable public access**, create the private endpoint and DNS record and test the app. Otherwise the app can stop working. Try each fix in non-production first.

### Step 14: Verify and keep evidence

Run the script again. It creates a new folder, so you can compare the two reports:

```bash
python3 azure_zt_report.py -g <group>
diff zt-report/findings.csv zt-report-2/findings.csv
```

Store both reports in your approved location as evidence.

## How WAF, Cloudflare and IAP are detected

| Protection | How the script finds it | What it cannot confirm |
|---|---|---|
| Azure WAF | Reads the WAF policy and mode on Application Gateway and Front Door, and the apps behind them | Gateways in subscriptions your account cannot read |
| Cloudflare | Hostname resolves to a [Cloudflare IP range](https://www.cloudflare.com/ips/), Cloudflare response headers, or app access rules that allow only Cloudflare | Whether Cloudflare WAF rules are turned on. Check in the Cloudflare dashboard |
| IAP | Hostname resolves to `--iap-host` or `--iap-cidr`, a sign-in redirect to that host, or app access rules that allow only that range | The sign-in policy of the IAP |

**Bypass check:** a WAF does not help if the app can also be reached directly. The script reads the access rules of web apps and container apps, and reports a gap when they accept other traffic. For Azure Front Door, it also checks that the rule is limited to your own Front Door ID.

`Not found` means the script did not see that protection. It is not proof that there is none.

**Do not commit your real IAP hostnames, IP ranges or reports to a public repository.**

## Extra checks on a live host

These commands send a normal request to one host. Use them only on hosts you are allowed to test.

**Security headers, and signs of Cloudflare or Front Door**

```bash
curl -sI https://<host> | grep -iE '^HTTP|strict-transport-security|content-security-policy|x-content-type-options|x-frame-options|^server|cf-ray|x-azure-ref'
```

`cf-ray` means Cloudflare. `x-azure-ref` means Azure Front Door. A security header that is not listed is missing.

**Certificate owner and expiry date**

```bash
openssl s_client -connect <host>:443 -servername <host> </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -enddate
```

**Old TLS versions**

The report already shows the minimum TLS version for many Azure services. To test a live host:

```bash
openssl s_client -connect <host>:443 -servername <host> -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' </dev/null 2>&1 | grep -E 'Protocol|Cipher|alert|error'
```

`Cipher is (NONE)` together with a protocol version alert means TLS 1.1 is refused, which is good. A real cipher name means it is accepted. Any other error is not a result: check the host name and your connection.

**Can the WAF be bypassed?**

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://<public-hostname>
curl -s -o /dev/null -w '%{http_code}\n' https://<app>.azurewebsites.net
```

If the second address opens normally, the app can be reached without the WAF.

## Commands to check each item by hand

All of these are read-only. Replace the values in `< >`.

**1. Public IP addresses**

```bash
az network public-ip list -g <rg> --query "[].{name:name,ip:ipAddress,attached:ipConfiguration.id}" -o table
```

Look for: IPs with nothing attached, or with no known owner.

**2. Open network security group rules**

```bash
az network nsg list -g <rg> --query "[].{nsg:name,rules:securityRules[?access=='Allow' && direction=='Inbound'].{name:name,source:sourceAddressPrefix,port:destinationPortRange}}" -o json
```

Look for: a source of `*`, `Internet` or `0.0.0.0/0`.

**3. AKS**

```bash
az aks show -g <rg> -n <cluster> --query "{private:apiServerAccessProfile.enablePrivateCluster,ipRanges:apiServerAccessProfile.authorizedIpRanges,localAccountsOff:disableLocalAccounts,networkPolicy:networkProfile.networkPolicy,workloadIdentity:securityProfile.workloadIdentity.enabled}" -o json
kubectl get svc,ingress,networkpolicy -A -o wide
```

Goal: a private cluster or limited IP ranges, local accounts off, a network policy engine on, and no unexpected `LoadBalancer` with a public IP.

**4. Foundry and Azure OpenAI**

```bash
az cognitiveservices account list -g <rg> --query "[].{name:name,endpoint:properties.endpoint,public:properties.publicNetworkAccess,keysOff:properties.disableLocalAuth}" -o table
```

Goal: `public` is `Disabled` and `keysOff` is `True`.

**5. Storage accounts**

```bash
az storage account list -g <rg> --query "[].{name:name,public:publicNetworkAccess,default:networkRuleSet.defaultAction,anonymous:allowBlobPublicAccess,sharedKey:allowSharedKeyAccess,tls:minimumTlsVersion}" -o table
```

Goal: `anonymous` and `sharedKey` are `False`. A blank `sharedKey` means it is allowed.

**6. Key Vault**

```bash
az keyvault show -n <vault> --query "{public:properties.publicNetworkAccess,rbac:properties.enableRbacAuthorization,purge:properties.enablePurgeProtection}" -o json
```

Goal: `public` is `Disabled`, and `rbac` and `purge` are `true`.

**7. Container registry**

```bash
az acr list -g <rg> --query "[].{name:name,public:publicNetworkAccess,admin:adminUserEnabled}" -o table
```

Goal: `admin` is `False`.

**8. Web and function apps**

```bash
az webapp show -g <rg> -n <app> --query "{host:defaultHostName,public:publicNetworkAccess,httpsOnly:httpsOnly}" -o json
```

Goal: `httpsOnly` is `true`, and any public app is behind a proxy or WAF.

**9. Private endpoints**

```bash
az network private-endpoint list -g <rg> --query "[].{name:name,target:privateLinkServiceConnections[0].privateLinkServiceId,state:privateLinkServiceConnections[0].privateLinkServiceConnectionState.status}" -o table
```

Goal: every `state` is `Approved`.

**10. Role assignments**

```bash
az role assignment list -g <rg> --include-inherited --query "[].{who:principalName,role:roleDefinitionName,scope:scope}" -o table
```

Look for: `Owner` or `Contributor` given permanently to people.

**The scripts cannot check these. Do them by hand:** Cloudflare WAF rules, IAP sign-in policy, outbound traffic, MFA and PIM, vulnerability deadlines, real data in dev and test, AI content filters, logging, and pipeline secrets.

## Troubleshooting

| Message | What to do |
|---|---|
| `Run 'az login' first` | Sign in, then run it again |
| `AuthorizationFailed` | Ask for the Reader role on that group |
| `ResourceGroupNotFound` | Check the name and the selected subscription |
| `jq is not installed` | Install `jq`, use Cloud Shell, or use the Python script |
| `Could not read services` with `--kubectl` | Check `kubectl config current-context` and your cluster access |
| `\r: command not found` in Bash | The file has Windows line endings. Run `sed -i 's/\r$//' azure_zt_report.sh` |

## Safety and limits

- The Python script runs only the Azure CLI `list`, `show` and `rest --method get` commands in its `ALLOWED` list, `kubectl get`, and `kubectl config current-context`. It refuses anything else.
- By default it connects only to Azure. `--kubectl` also reads your cluster, `--resolve` does DNS lookups, and `--probe` contacts your public endpoints.
- The Bash script runs only `az account show`, `az resource list` and `az resource show`.
- `--probe` opens one normal connection to each public endpoint: a `HEAD /` request on port 443, or a TCP connection for databases. It tries a second time only if the server does not support `HEAD` or has a certificate problem. It does not scan ports or send attacks. It connects directly and does not use a proxy server.
- Neither script changes anything or calls Azure commands that return keys. Some settings that Azure or Kubernetes returns, such as workflow definitions or pod settings, can contain secrets that somebody put there. The scripts read them in memory but do not write them to the report.
- `--probe` skips Logic Apps, Traffic Manager, firewall rules and public DNS records, because those hosts can be shared or belong to a third party.
- Report folders are readable only by you on Linux, macOS and Cloud Shell.
- Reports contain real hostnames and IPs. `.gitignore` excludes the default report folders. Never commit reports.
- **Tested on simulated Azure data only so far.** Start with one non-production resource group.
- Exposure comes from Azure settings. It does not prove that an endpoint can or cannot be reached.
- The scripts see only what your account can read.
- The CIS mapping is the author's own and is not endorsed by CIS.
