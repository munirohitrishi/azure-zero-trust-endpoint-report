# Azure Zero Trust Endpoint Report

Read-only scripts that list your **external and internal Azure endpoints**, check common hardening settings, and create an HTML and CSV report. Findings are mapped to CIS Controls v8.1.

- [Which script to use](#which-script-to-use)
- [Step-by-step guide](#step-by-step-guide)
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
| DNS lookup of each hostname (`--resolve`) | Yes | No |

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

### Step 10: Open the report

Python writes to `zt-report/` and Bash writes to `zt-report-bash/`.

| File | Content |
|---|---|
| `report.html` | Summary, endpoints, gaps and fixes. Open it in a browser |
| `endpoints.csv` | Every endpoint and its exposure |
| `findings.csv` | Every check, its result, the fix and the CIS safeguard |
| `resource_types.csv` | Resource types found. The Python version also shows how well each is covered |

In Cloud Shell, download a file with:

```bash
download zt-report/report.html
```

### Step 11: Read the results

**Exposure**

| Value | Meaning | What to do |
|---|---|---|
| External | Azure settings allow public access | Justify it and protect it, or make it private |
| Restricted | Public, but limited to some networks or IPs | Confirm each allowed range |
| Internal | Private network only | Confirm DNS returns a private IP |
| Unknown | Azure did not return a clear setting | Check the Networking page |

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

Run the script again with a new folder and compare:

```bash
python3 azure_zt_report.py -g <group> --out zt-report-after
diff zt-report/findings.csv zt-report-after/findings.csv
```

Store both reports in your approved location as evidence.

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

**The scripts cannot check these. Do them by hand:** proxy and WAF bypass, outbound traffic, MFA and PIM, vulnerability deadlines, real data in dev and test, AI content filters, logging, and pipeline secrets.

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

- The Python script runs only `list`, `show`, `rest --method get` and `kubectl get` or `config` commands. It blocks anything else.
- The Bash script runs only `az account show`, `az resource list` and `az resource show`.
- Neither script changes anything or requests keys or secrets.
- Reports contain real hostnames and IPs. `.gitignore` excludes the default report folders. Never commit reports.
- **Tested on simulated Azure data only so far.** Start with one non-production resource group.
- Exposure comes from Azure settings. It does not prove that an endpoint can or cannot be reached.
- The scripts see only what your account can read.
- The CIS mapping is the author's own and is not endorsed by CIS.
