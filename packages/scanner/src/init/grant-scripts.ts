/**
 * GRANT AND REMOVAL SCRIPTS — text an administrator reads and runs, never
 * code scanent runs.
 *
 * The access pack (`access-pack.ts`) hands each administrator, besides the
 * request in words, a script that creates exactly the read-only access the
 * request names, and a second script that removes it again. scanent itself
 * only ever reads: it writes these files and executes none of them.
 *
 * Rules every script here keeps:
 *   • WITHOUT `--apply` (`-Apply`) IT CHANGES NOTHING. It runs only the reads
 *     it needs to plan, and prints each change it would make.
 *   • A secret or a key goes to a file the administrator names, created
 *     0600, and is never printed. The administrator's own token (Okta) is
 *     read from the environment and never put on a command line.
 *   • What it created is written to a record file, ids only, which the
 *     removal script reads: it removes what was created and nothing else.
 *   • Every value from the configuration is quoted for the shell it is
 *     pasted into (`shq`, `psq`), although the configuration's own schema
 *     already restricts each of them to ids, hosts and names.
 *   • No JMESPath query uses `|`: `az` on Windows is a `.cmd` file, and
 *     cmd.exe would read the character as a pipe.
 *
 * Pure: these functions return text and read nothing.
 */
import { AGENT365_REQUIRED_ROLE } from '../sources/agent365';
import { ENTRA_REQUIRED_ROLE } from '../sources/entra';
import { ENTRA_AGENT_IDENTITY_REQUIRED_ROLE } from '../sources/entra-agent-identities';
import { ENTRA_INTEGRATIONS_REQUIRED_ROLES, ENTRA_SIGN_IN_ROLE } from '../sources/entra-integrations';
import { OKTA_READ_ONLY_ROLE_TYPES } from '../sources/okta-roles';

/** The Microsoft Graph application everyone's directory holds, by its fixed application id. */
export const GRAPH_APPLICATION_ID = '00000003-0000-0000-c000-000000000000';
/** The Azure role a Key Vault reader is given on an RBAC vault. */
export const KEY_VAULT_READER_ROLE = 'Key Vault Reader';
/** The Google role the `gcp-sa` source reads with, on each project. */
export const GCP_READ_ROLE = 'roles/iam.serviceAccountViewer';
/** The API `doctor`'s write check needs in the service account's own project. */
export const GCP_DOCTOR_API = 'cloudresourcemanager.googleapis.com';
/** The Okta administrator role the token's user is given: the first of the read-only types. */
export const OKTA_READ_ROLE = OKTA_READ_ONLY_ROLE_TYPES[0];

/** The Graph application permissions one Azure group of sources needs, in a fixed order. */
export function graphRolesFor(kinds: {
    readonly entraSp: boolean;
    readonly entraIntegrations: boolean;
    readonly signInActivity: boolean;
    readonly agent365?: boolean;
    readonly entraAgentIdentities?: boolean;
}): string[] {
    const roles: string[] = [];
    const add = (r: string) => {
        if (!roles.includes(r)) roles.push(r);
    };
    if (kinds.entraSp) add(ENTRA_REQUIRED_ROLE);
    if (kinds.entraIntegrations) for (const r of ENTRA_INTEGRATIONS_REQUIRED_ROLES) add(r);
    if (kinds.entraIntegrations && kinds.signInActivity) add(ENTRA_SIGN_IN_ROLE);
    if (kinds.entraAgentIdentities === true) add(ENTRA_AGENT_IDENTITY_REQUIRED_ROLE);
    if (kinds.agent365 === true) add(AGENT365_REQUIRED_ROLE);
    return roles;
}

/** A value as one POSIX shell word. */
export function shq(value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** A value as one PowerShell string literal. */
export function psq(value: string): string {
    return `'${value.replace(/'/g, "''")}'`;
}

const bashArray = (values: readonly string[]) => `(${values.map(shq).join(' ')})`;
const psArray = (values: readonly string[]) => (values.length === 0 ? '@()' : `@(${values.map(psq).join(', ')})`);

const header = (comment: string, lines: readonly string[]) => lines.map((l) => (l === '' ? comment : `${comment} ${l}`)).join('\n');

/** The service account name for an estate: `scanent-<estate>`, cut to Google's 30 characters. */
export function gcpServiceAccountName(estate: string): string {
    return `scanent-${estate}`.slice(0, 30).replace(/-+$/, '');
}

/** The app registration's display name, and the Okta user's last name, for an estate. */
export function grantObjectName(estate: string): string {
    return `scanent-${estate}`;
}

// ───────────────────────────── Microsoft Entra and Azure Key Vault ─────────────────────────────

export interface AzureGrantInput {
    readonly estate: string;
    /** The pack's file prefix for this directory: `azure`, or `azure-2` for a second directory. */
    readonly prefix: string;
    /** The directory the sources name; null when the configuration names it by domain only. */
    readonly directoryId: string | null;
    readonly graphRoles: readonly string[];
    /** Vault names (the first label of each vault URL). */
    readonly vaults: readonly string[];
}

function azureIntro(input: AzureGrantInput, removal: boolean): string[] {
    const name = grantObjectName(input.estate);
    return [
        `Generated by \`scanent init\` for the estate ${input.estate}. Read it before you run it.`,
        '',
        removal
            ? `It removes the read-only access ${input.prefix}-grant created for scanent, using the record that script wrote (${input.prefix}-grant-record.json):`
            : 'It grants scanent read-only access in one Microsoft Entra directory, and nothing else:',
        `  - the app registration ${name}${removal ? ', deleted with its service principal and its secrets (Entra keeps it 30 days as a deleted application)' : ', with its service principal'}`,
        ...(input.graphRoles.length === 0 ? [] : [`  - Microsoft Graph application permissions: ${input.graphRoles.join(', ')}${removal ? '' : ', with admin consent'}`]),
        ...input.vaults.map((v) => `  - ${KEY_VAULT_READER_ROLE} on the vault ${v} (on an access-policy vault: List on secrets and certificates)`),
        '',
        'Without --apply it changes nothing: it prints each change it would make.',
        'Run it in Azure Cloud Shell, or anywhere the Azure CLI is signed in, as an administrator of the directory',
        removal ? 'who can delete app registrations and role assignments.' : 'who can grant admin consent (Privileged Role Administrator or Global Administrator)',
        ...(removal ? [] : ['and, for each vault, assign roles on it (Owner or User Access Administrator).']),
        ...(input.vaults.length === 0 ? [] : ['Select the subscription that holds the vaults first: az account set --subscription <id>']),
    ];
}

export function azureGrantBash(input: AzureGrantInput): string {
    return `#!/usr/bin/env bash
${header('#', azureIntro(input, false))}
#
# Usage: bash ${input.prefix}-grant.sh [--apply] [--secret-out <new file>]
#   --secret-out  also create a client secret, written to that file (0600) and never printed.
#                 Hand the file to whoever holds the scanner's credentials, then delete it.
set -euo pipefail
umask 077

APP_NAME=${shq(grantObjectName(input.estate))}
DIRECTORY_ID=${shq(input.directoryId ?? '')}
GRAPH_ROLES=${bashArray(input.graphRoles)}
VAULTS=${bashArray(input.vaults)}
GRAPH_APP_ID=${shq(GRAPH_APPLICATION_ID)}
RECORD=${shq(`${input.prefix}-grant-record.json`)}
RETURNED=${shq(`${input.prefix}-returned-values.json`)}

APPLY=0
SECRET_OUT=''
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --secret-out) SECRET_OUT="\${2:?--secret-out needs a file name}"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ -n "$SECRET_OUT" ] && [ -e "$SECRET_OUT" ]; then echo "$SECRET_OUT already exists; name a new file" >&2; exit 2; fi

would() { printf 'would run:'; printf ' %q' "$@"; printf '\\n'; }
change() { if [ "$APPLY" = 1 ]; then "$@"; else would "$@"; fi; }
[ "$APPLY" = 1 ] || echo "Planning only: nothing is changed without --apply."

tenant=$(az account show --query tenantId -o tsv)
if [ -n "$DIRECTORY_ID" ] && [ "$tenant" != "$DIRECTORY_ID" ]; then
  echo "The Azure CLI is signed in to the directory $tenant, but this script is for $DIRECTORY_ID. Run: az login --tenant $DIRECTORY_ID" >&2
  exit 1
fi

app_id=$(az ad app list --display-name "$APP_NAME" --query '[0].appId' -o tsv)
if [ -z "$app_id" ]; then
  if [ "$APPLY" = 1 ]; then
    app_id=$(az ad app create --display-name "$APP_NAME" --sign-in-audience AzureADMyOrg --query appId -o tsv)
  else
    would az ad app create --display-name "$APP_NAME" --sign-in-audience AzureADMyOrg
    app_id='<new application id>'
  fi
else
  echo "The app registration $APP_NAME already exists ($app_id); it is reused."
fi

sp_id=''
if [ "$app_id" != '<new application id>' ]; then
  sp_id=$(az ad sp list --filter "appId eq '$app_id'" --query '[0].id' -o tsv)
fi
if [ -z "$sp_id" ]; then
  if [ "$APPLY" = 1 ]; then
    sp_id=$(az ad sp create --id "$app_id" --query id -o tsv)
  else
    would az ad sp create --id "$app_id"
    sp_id='<new service principal id>'
  fi
fi

for role in "\${GRAPH_ROLES[@]}"; do
  role_id=$(az ad sp show --id "$GRAPH_APP_ID" --query "appRoles[?value=='$role'].id" -o tsv | sed -n 1p)
  if [ -z "$role_id" ]; then echo "Microsoft Graph has no application permission named $role" >&2; exit 1; fi
  change az ad app permission add --id "$app_id" --api "$GRAPH_APP_ID" --api-permissions "$role_id=Role"
done
if [ "\${#GRAPH_ROLES[@]}" -gt 0 ]; then
  if [ "$APPLY" = 1 ]; then
    # A new application can take a minute to reach every replica of the directory.
    for attempt in 1 2 3 4 5 6; do
      if az ad app permission admin-consent --id "$app_id"; then break; fi
      if [ "$attempt" = 6 ]; then echo "Admin consent failed; grant it in the Entra admin centre: App registrations, $APP_NAME, API permissions" >&2; exit 1; fi
      sleep 10
    done
  else
    would az ad app permission admin-consent --id "$app_id"
  fi
fi

assignments=()
policies=()
for vault in "\${VAULTS[@]}"; do
  vault_id=$(az keyvault show --name "$vault" --query id -o tsv)
  rbac=$(az keyvault show --name "$vault" --query properties.enableRbacAuthorization -o tsv)
  if [ "$rbac" = true ]; then
    if [ "$APPLY" = 1 ]; then
      assignments+=("$(az role assignment create --assignee-object-id "$sp_id" --assignee-principal-type ServicePrincipal --role ${shq(KEY_VAULT_READER_ROLE)} --scope "$vault_id" --query id -o tsv)")
    else
      would az role assignment create --assignee-object-id "$sp_id" --assignee-principal-type ServicePrincipal --role ${shq(KEY_VAULT_READER_ROLE)} --scope "$vault_id"
    fi
  else
    change az keyvault set-policy --name "$vault" --spn "$app_id" --secret-permissions list --certificate-permissions list --output none
    policies+=("$vault")
  fi
done

if [ -n "$SECRET_OUT" ]; then
  if [ "$APPLY" = 1 ]; then
    az ad app credential reset --id "$app_id" --append --display-name scanent --years 1 --query password -o tsv > "$SECRET_OUT"
    chmod 600 "$SECRET_OUT"
    echo "The client secret is in $SECRET_OUT. Hand it to whoever holds the scanner's credentials, then delete the file."
  else
    would az ad app credential reset --id "$app_id" --append --display-name scanent --years 1 --query password -o tsv
  fi
else
  echo "No client secret was created. Create one in the Entra admin centre (Certificates and secrets), or run again with --secret-out <new file>."
fi

if [ "$APPLY" = 1 ]; then
  list() { local out='' v; for v in "$@"; do out="$out\${out:+,}\\"$v\\""; done; printf '%s' "$out"; }
  printf '{"record":"scanent-grant-record/1","kind":"azure","directoryId":"%s","applicationId":"%s","servicePrincipalId":"%s","roleAssignments":[%s],"accessPolicyVaults":[%s]}\\n' \\
    "$tenant" "$app_id" "$sp_id" "$(list "\${assignments[@]}")" "$(list "\${policies[@]}")" > "$RECORD"
  printf '{"returned":"scanent-returned/1","kind":"azure","pack":"%s","directoryId":"%s","clientId":"%s"}\\n' ${shq(input.prefix)} "$tenant" "$app_id" > "$RETURNED"
  echo "Done. Send $RETURNED back to whoever set up the scanner: it holds the directory id and the application (client) id, and no secret."
  echo "Keep $RECORD: ${input.prefix}-remove.sh reads it to remove this access when the scan ends."
fi
`;
}

export function azureRemoveBash(input: AzureGrantInput): string {
    return `#!/usr/bin/env bash
${header('#', azureIntro(input, true))}
#
# Usage: bash ${input.prefix}-remove.sh [--apply]
set -euo pipefail

RECORD=${shq(`${input.prefix}-grant-record.json`)}
APPLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
command -v jq >/dev/null || { echo "jq is needed to read $RECORD" >&2; exit 1; }
[ -f "$RECORD" ] || { echo "$RECORD not found: run this beside the record ${input.prefix}-grant.sh wrote" >&2; exit 1; }
[ "$(jq -r .record "$RECORD")" = scanent-grant-record/1 ] && [ "$(jq -r .kind "$RECORD")" = azure ] || { echo "$RECORD is not an Azure grant record" >&2; exit 1; }

would() { printf 'would run:'; printf ' %q' "$@"; printf '\\n'; }
change() { if [ "$APPLY" = 1 ]; then "$@"; else would "$@"; fi; }
[ "$APPLY" = 1 ] || echo "Planning only: nothing is changed without --apply."

directory=$(jq -r .directoryId "$RECORD")
tenant=$(az account show --query tenantId -o tsv)
if [ "$tenant" != "$directory" ]; then echo "The Azure CLI is signed in to $tenant; the record is for $directory. Run: az login --tenant $directory" >&2; exit 1; fi
app_id=$(jq -r .applicationId "$RECORD")

jq -r '.roleAssignments[]' "$RECORD" | while IFS= read -r assignment; do
  change az role assignment delete --ids "$assignment"
done
jq -r '.accessPolicyVaults[]' "$RECORD" | while IFS= read -r vault; do
  change az keyvault delete-policy --name "$vault" --spn "$app_id" --output none
done
change az ad app delete --id "$app_id"
[ "$APPLY" = 1 ] && echo "Removed. The client secret went with the application."
exit 0
`;
}

export function azureGrantPowerShell(input: AzureGrantInput): string {
    return `${header('#', azureIntro(input, false))}
#
# Usage: pwsh ./${input.prefix}-grant.ps1 [-Apply] [-SecretOut <new file>]
#   -SecretOut  also create a client secret, written to that file and never printed.
#               Hand the file to whoever holds the scanner's credentials, then delete it.
param([switch]$Apply, [string]$SecretOut = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$AppName = ${psq(grantObjectName(input.estate))}
$DirectoryId = ${psq(input.directoryId ?? '')}
$GraphRoles = ${psArray(input.graphRoles)}
$Vaults = ${psArray(input.vaults)}
$GraphAppId = ${psq(GRAPH_APPLICATION_ID)}
$Record = ${psq(`${input.prefix}-grant-record.json`)}
$Returned = ${psq(`${input.prefix}-returned-values.json`)}

function Invoke-Az { $out = & az @args; if ($LASTEXITCODE -ne 0) { throw "az $($args[0..1] -join ' ') failed" }; return $out }
function Show-Would { Write-Output ('would run: az ' + ($args -join ' ')) }
function Invoke-Change { if ($Apply) { Invoke-Az @args | Out-Null } else { Show-Would @args } }
if ($SecretOut -ne '' -and (Test-Path -LiteralPath $SecretOut)) { throw "$SecretOut already exists; name a new file" }
if (-not $Apply) { Write-Output 'Planning only: nothing is changed without -Apply.' }

$tenant = Invoke-Az account show --query tenantId -o tsv
if ($DirectoryId -ne '' -and $tenant -ne $DirectoryId) { throw "The Azure CLI is signed in to the directory $tenant, but this script is for $DirectoryId. Run: az login --tenant $DirectoryId" }

$appId = Invoke-Az ad app list --display-name $AppName --query '[0].appId' -o tsv
if (-not $appId) {
  if ($Apply) { $appId = Invoke-Az ad app create --display-name $AppName --sign-in-audience AzureADMyOrg --query appId -o tsv }
  else { Show-Would ad app create --display-name $AppName --sign-in-audience AzureADMyOrg; $appId = '<new application id>' }
} else { Write-Output "The app registration $AppName already exists ($appId); it is reused." }

$spId = ''
if ($appId -ne '<new application id>') { $spId = Invoke-Az ad sp list --filter "appId eq '$appId'" --query '[0].id' -o tsv }
if (-not $spId) {
  if ($Apply) { $spId = Invoke-Az ad sp create --id $appId --query id -o tsv }
  else { Show-Would ad sp create --id $appId; $spId = '<new service principal id>' }
}

foreach ($role in $GraphRoles) {
  $roleId = @(Invoke-Az ad sp show --id $GraphAppId --query "appRoles[?value=='$role'].id" -o tsv)[0]
  if (-not $roleId) { throw "Microsoft Graph has no application permission named $role" }
  Invoke-Change ad app permission add --id $appId --api $GraphAppId --api-permissions "$roleId=Role"
}
if ($GraphRoles.Count -gt 0) {
  if ($Apply) {
    # A new application can take a minute to reach every replica of the directory.
    for ($attempt = 1; $attempt -le 6; $attempt++) {
      & az ad app permission admin-consent --id $appId
      if ($LASTEXITCODE -eq 0) { break }
      if ($attempt -eq 6) { throw "Admin consent failed; grant it in the Entra admin centre: App registrations, $AppName, API permissions" }
      Start-Sleep -Seconds 10
    }
  } else { Show-Would ad app permission admin-consent --id $appId }
}

$assignments = @()
$policies = @()
foreach ($vault in $Vaults) {
  $vaultId = Invoke-Az keyvault show --name $vault --query id -o tsv
  $rbac = Invoke-Az keyvault show --name $vault --query properties.enableRbacAuthorization -o tsv
  if ($rbac -eq 'true') {
    if ($Apply) { $assignments += Invoke-Az role assignment create --assignee-object-id $spId --assignee-principal-type ServicePrincipal --role ${psq(KEY_VAULT_READER_ROLE)} --scope $vaultId --query id -o tsv }
    else { Show-Would role assignment create --assignee-object-id $spId --assignee-principal-type ServicePrincipal --role ${psq(KEY_VAULT_READER_ROLE)} --scope $vaultId }
  } else {
    Invoke-Change keyvault set-policy --name $vault --spn $appId --secret-permissions list --certificate-permissions list --output none
    $policies += $vault
  }
}

if ($SecretOut -ne '') {
  if ($Apply) {
    $secret = Invoke-Az ad app credential reset --id $appId --append --display-name scanent --years 1 --query password -o tsv
    New-Item -ItemType File -Path $SecretOut | Out-Null
    if (-not $IsWindows) { & chmod 600 $SecretOut }
    Set-Content -LiteralPath $SecretOut -Value $secret -NoNewline
    Remove-Variable secret
    Write-Output "The client secret is in $SecretOut. Hand it to whoever holds the scanner's credentials, then delete the file."
  } else { Show-Would ad app credential reset --id $appId --append --display-name scanent --years 1 --query password -o tsv }
} else { Write-Output 'No client secret was created. Create one in the Entra admin centre (Certificates and secrets), or run again with -SecretOut <new file>.' }

if ($Apply) {
  [ordered]@{ record = 'scanent-grant-record/1'; kind = 'azure'; directoryId = $tenant; applicationId = $appId; servicePrincipalId = $spId; roleAssignments = @($assignments); accessPolicyVaults = @($policies) } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath $Record
  [ordered]@{ returned = 'scanent-returned/1'; kind = 'azure'; pack = ${psq(input.prefix)}; directoryId = $tenant; clientId = $appId } | ConvertTo-Json -Compress | Set-Content -LiteralPath $Returned
  Write-Output "Done. Send $Returned back to whoever set up the scanner: it holds the directory id and the application (client) id, and no secret."
  Write-Output "Keep $($Record): ${input.prefix}-remove.ps1 reads it to remove this access when the scan ends."
}
`;
}

export function azureRemovePowerShell(input: AzureGrantInput): string {
    return `${header('#', azureIntro(input, true))}
#
# Usage: pwsh ./${input.prefix}-remove.ps1 [-Apply]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Record = ${psq(`${input.prefix}-grant-record.json`)}
function Invoke-Az { $out = & az @args; if ($LASTEXITCODE -ne 0) { throw "az $($args[0..1] -join ' ') failed" }; return $out }
function Invoke-Change { if ($Apply) { Invoke-Az @args | Out-Null } else { Write-Output ('would run: az ' + ($args -join ' ')) } }
if (-not (Test-Path -LiteralPath $Record)) { throw "$Record not found: run this beside the record ${input.prefix}-grant.ps1 wrote" }
$r = Get-Content -LiteralPath $Record -Raw | ConvertFrom-Json
if ($r.record -ne 'scanent-grant-record/1' -or $r.kind -ne 'azure') { throw "$Record is not an Azure grant record" }
if (-not $Apply) { Write-Output 'Planning only: nothing is changed without -Apply.' }

$tenant = Invoke-Az account show --query tenantId -o tsv
if ($tenant -ne $r.directoryId) { throw "The Azure CLI is signed in to $tenant; the record is for $($r.directoryId). Run: az login --tenant $($r.directoryId)" }
foreach ($assignment in @($r.roleAssignments)) { Invoke-Change role assignment delete --ids $assignment }
foreach ($vault in @($r.accessPolicyVaults)) { Invoke-Change keyvault delete-policy --name $vault --spn $r.applicationId --output none }
Invoke-Change ad app delete --id $r.applicationId
if ($Apply) { Write-Output 'Removed. The client secret went with the application.' }
`;
}

// ───────────────────────────── Google Cloud ─────────────────────────────

export interface GcpGrantInput {
    readonly estate: string;
    readonly projects: readonly string[];
}

function gcpIntro(input: GcpGrantInput, removal: boolean): string[] {
    const name = gcpServiceAccountName(input.estate);
    return [
        `Generated by \`scanent init\` for the estate ${input.estate}. Read it before you run it.`,
        '',
        removal ? 'It removes the read-only access gcp-grant created for scanent, using the record that script wrote (gcp-grant-record.json):' : 'It grants scanent read-only access to Google Cloud, and nothing else:',
        `  - the service account ${name}, in the project ${input.projects[0]} unless --sa-project names another${removal ? ', deleted with its keys' : ''}`,
        `  - ${GCP_READ_ROLE} for it on: ${input.projects.join(', ')}`,
        ...(removal ? [] : [`  - the ${GCP_DOCTOR_API} API enabled in the service account's project, so that scanent doctor can show the account cannot write`]),
        ...(removal ? [`The ${GCP_DOCTOR_API} API is left enabled: other things in the project may use it.`] : []),
        '',
        'Without --apply it changes nothing: it prints each change it would make.',
        'Run it in Google Cloud Shell, or anywhere gcloud is signed in, as someone who can manage IAM on those projects.',
    ];
}

export function gcpGrantBash(input: GcpGrantInput): string {
    return `#!/usr/bin/env bash
${header('#', gcpIntro(input, false))}
#
# Usage: bash gcp-grant.sh [--apply] [--key-out <new file>] [--sa-project <project>]
#   --key-out  also create a JSON key for the account, written to that file (0600) and never printed.
#              Hand the file to whoever holds the scanner's credentials, then delete it.
set -euo pipefail
umask 077

SA_NAME=${shq(gcpServiceAccountName(input.estate))}
PROJECTS=${bashArray(input.projects)}
ROLE=${shq(GCP_READ_ROLE)}
API=${shq(GCP_DOCTOR_API)}
RECORD='gcp-grant-record.json'

APPLY=0
KEY_OUT=''
SA_PROJECT="\${PROJECTS[0]}"
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --key-out) KEY_OUT="\${2:?--key-out needs a file name}"; shift ;;
    --sa-project) SA_PROJECT="\${2:?--sa-project needs a project id}"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ -n "$KEY_OUT" ] && [ -e "$KEY_OUT" ]; then echo "$KEY_OUT already exists; name a new file" >&2; exit 2; fi

would() { printf 'would run:'; printf ' %q' "$@"; printf '\\n'; }
change() { if [ "$APPLY" = 1 ]; then "$@"; else would "$@"; fi; }
[ "$APPLY" = 1 ] || echo "Planning only: nothing is changed without --apply."

email="$SA_NAME@$SA_PROJECT.iam.gserviceaccount.com"
change gcloud services enable "$API" --project "$SA_PROJECT"
if gcloud iam service-accounts describe "$email" --project "$SA_PROJECT" >/dev/null 2>&1; then
  echo "The service account $email already exists; it is reused."
else
  change gcloud iam service-accounts create "$SA_NAME" --project "$SA_PROJECT" --display-name 'scanent (read-only)'
fi
for project in "\${PROJECTS[@]}"; do
  if [ "$APPLY" = 1 ]; then
    gcloud projects add-iam-policy-binding "$project" --member "serviceAccount:$email" --role "$ROLE" --condition=None --quiet >/dev/null
  else
    would gcloud projects add-iam-policy-binding "$project" --member "serviceAccount:$email" --role "$ROLE" --condition=None --quiet
  fi
done

key_ids=()
if [ -n "$KEY_OUT" ]; then
  if [ "$APPLY" = 1 ]; then
    gcloud iam service-accounts keys create "$KEY_OUT" --iam-account "$email" --project "$SA_PROJECT" --quiet
    chmod 600 "$KEY_OUT"
    key_ids+=("$(jq -r .private_key_id "$KEY_OUT")")
    echo "The key is in $KEY_OUT. Hand it to whoever holds the scanner's credentials, then delete the file."
  else
    would gcloud iam service-accounts keys create "$KEY_OUT" --iam-account "$email" --project "$SA_PROJECT" --quiet
  fi
else
  echo "No key was created. Create one in the console (the service account, Keys, Add key, JSON), or run again with --key-out <new file>."
fi

if [ "$APPLY" = 1 ]; then
  list() { local out='' v; for v in "$@"; do out="$out\${out:+,}\\"$v\\""; done; printf '%s' "$out"; }
  printf '{"record":"scanent-grant-record/1","kind":"gcp","serviceAccount":"%s","serviceAccountProject":"%s","projects":[%s],"keyIds":[%s]}\\n' \\
    "$email" "$SA_PROJECT" "$(list "\${PROJECTS[@]}")" "$(list "\${key_ids[@]}")" > "$RECORD"
  echo "Done. Keep $RECORD: gcp-remove.sh reads it to remove this access when the scan ends."
fi
`;
}

export function gcpRemoveBash(input: GcpGrantInput): string {
    return `#!/usr/bin/env bash
${header('#', gcpIntro(input, true))}
#
# Usage: bash gcp-remove.sh [--apply]
set -euo pipefail

RECORD='gcp-grant-record.json'
ROLE=${shq(GCP_READ_ROLE)}
APPLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
command -v jq >/dev/null || { echo "jq is needed to read $RECORD" >&2; exit 1; }
[ -f "$RECORD" ] || { echo "$RECORD not found: run this beside the record gcp-grant.sh wrote" >&2; exit 1; }
[ "$(jq -r .record "$RECORD")" = scanent-grant-record/1 ] && [ "$(jq -r .kind "$RECORD")" = gcp ] || { echo "$RECORD is not a Google Cloud grant record" >&2; exit 1; }

would() { printf 'would run:'; printf ' %q' "$@"; printf '\\n'; }
change() { if [ "$APPLY" = 1 ]; then "$@"; else would "$@"; fi; }
[ "$APPLY" = 1 ] || echo "Planning only: nothing is changed without --apply."

email=$(jq -r .serviceAccount "$RECORD")
sa_project=$(jq -r .serviceAccountProject "$RECORD")
jq -r '.keyIds[]' "$RECORD" | while IFS= read -r key; do
  change gcloud iam service-accounts keys delete "$key" --iam-account "$email" --project "$sa_project" --quiet
done
jq -r '.projects[]' "$RECORD" | while IFS= read -r project; do
  if [ "$APPLY" = 1 ]; then
    gcloud projects remove-iam-policy-binding "$project" --member "serviceAccount:$email" --role "$ROLE" --condition=None --quiet >/dev/null
  else
    would gcloud projects remove-iam-policy-binding "$project" --member "serviceAccount:$email" --role "$ROLE" --condition=None --quiet
  fi
done
change gcloud iam service-accounts delete "$email" --project "$sa_project" --quiet
[ "$APPLY" = 1 ] && echo "Removed. Every key of the account went with it."
exit 0
`;
}

export function gcpGrantPowerShell(input: GcpGrantInput): string {
    return `${header('#', gcpIntro(input, false))}
#
# Usage: pwsh ./gcp-grant.ps1 [-Apply] [-KeyOut <new file>] [-SaProject <project>]
#   -KeyOut  also create a JSON key for the account, written to that file and never printed.
#            Hand the file to whoever holds the scanner's credentials, then delete it.
param([switch]$Apply, [string]$KeyOut = '', [string]$SaProject = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$SaName = ${psq(gcpServiceAccountName(input.estate))}
$Projects = ${psArray(input.projects)}
$Role = ${psq(GCP_READ_ROLE)}
$Api = ${psq(GCP_DOCTOR_API)}
$Record = 'gcp-grant-record.json'
if ($SaProject -eq '') { $SaProject = $Projects[0] }

function Invoke-Gcloud { $out = & gcloud @args; if ($LASTEXITCODE -ne 0) { throw "gcloud $($args[0..2] -join ' ') failed" }; return $out }
function Invoke-Change { if ($Apply) { Invoke-Gcloud @args | Out-Null } else { Write-Output ('would run: gcloud ' + ($args -join ' ')) } }
if ($KeyOut -ne '' -and (Test-Path -LiteralPath $KeyOut)) { throw "$KeyOut already exists; name a new file" }
if (-not $Apply) { Write-Output 'Planning only: nothing is changed without -Apply.' }

$email = "$SaName@$SaProject.iam.gserviceaccount.com"
Invoke-Change services enable $Api --project $SaProject
& gcloud iam service-accounts describe $email --project $SaProject *> $null
if ($LASTEXITCODE -eq 0) { Write-Output "The service account $email already exists; it is reused." }
else { Invoke-Change iam service-accounts create $SaName --project $SaProject --display-name 'scanent (read-only)' }
foreach ($project in $Projects) { Invoke-Change projects add-iam-policy-binding $project --member "serviceAccount:$email" --role $Role --condition=None --quiet }

$keyIds = @()
if ($KeyOut -ne '') {
  if ($Apply) {
    Invoke-Gcloud iam service-accounts keys create $KeyOut --iam-account $email --project $SaProject --quiet | Out-Null
    if (-not $IsWindows) { & chmod 600 $KeyOut }
    $keyIds += (Get-Content -LiteralPath $KeyOut -Raw | ConvertFrom-Json).private_key_id
    Write-Output "The key is in $KeyOut. Hand it to whoever holds the scanner's credentials, then delete the file."
  } else { Write-Output "would run: gcloud iam service-accounts keys create $KeyOut --iam-account $email --project $SaProject --quiet" }
} else { Write-Output 'No key was created. Create one in the console (the service account, Keys, Add key, JSON), or run again with -KeyOut <new file>.' }

if ($Apply) {
  [ordered]@{ record = 'scanent-grant-record/1'; kind = 'gcp'; serviceAccount = $email; serviceAccountProject = $SaProject; projects = @($Projects); keyIds = @($keyIds) } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath $Record
  Write-Output "Done. Keep $($Record): gcp-remove.ps1 reads it to remove this access when the scan ends."
}
`;
}

export function gcpRemovePowerShell(input: GcpGrantInput): string {
    return `${header('#', gcpIntro(input, true))}
#
# Usage: pwsh ./gcp-remove.ps1 [-Apply]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Record = 'gcp-grant-record.json'
$Role = ${psq(GCP_READ_ROLE)}
function Invoke-Gcloud { $out = & gcloud @args; if ($LASTEXITCODE -ne 0) { throw "gcloud $($args[0..2] -join ' ') failed" }; return $out }
function Invoke-Change { if ($Apply) { Invoke-Gcloud @args | Out-Null } else { Write-Output ('would run: gcloud ' + ($args -join ' ')) } }
if (-not (Test-Path -LiteralPath $Record)) { throw "$Record not found: run this beside the record gcp-grant.ps1 wrote" }
$r = Get-Content -LiteralPath $Record -Raw | ConvertFrom-Json
if ($r.record -ne 'scanent-grant-record/1' -or $r.kind -ne 'gcp') { throw "$Record is not a Google Cloud grant record" }
if (-not $Apply) { Write-Output 'Planning only: nothing is changed without -Apply.' }

foreach ($key in @($r.keyIds)) { Invoke-Change iam service-accounts keys delete $key --iam-account $r.serviceAccount --project $r.serviceAccountProject --quiet }
foreach ($project in @($r.projects)) { Invoke-Change projects remove-iam-policy-binding $project --member "serviceAccount:$($r.serviceAccount)" --role $Role --condition=None --quiet }
Invoke-Change iam service-accounts delete $r.serviceAccount --project $r.serviceAccountProject --quiet
if ($Apply) { Write-Output 'Removed. Every key of the account went with it.' }
`;
}

// ───────────────────────────── Okta ─────────────────────────────

export interface OktaGrantInput {
    readonly estate: string;
    /** The pack's file prefix for this org: `okta`, or `okta-2` for a second org. */
    readonly prefix: string;
    readonly orgUrl: string;
}

function oktaIntro(input: OktaGrantInput, removal: boolean): string[] {
    return [
        `Generated by \`scanent init\` for the estate ${input.estate}. Read it before you run it.`,
        '',
        removal
            ? `It removes what ${input.prefix}-grant created for scanent in ${input.orgUrl}, using the record that script wrote (${input.prefix}-grant-record.json):`
            : `It grants scanent read-only access to the Okta org ${input.orgUrl}, and nothing else:`,
        removal
            ? `  - the ${OKTA_READ_ROLE} role is taken from the user, and the user is deactivated and deleted; its API tokens go with it`
            : `  - a dedicated user (last name ${grantObjectName(input.estate)}) holding the ${OKTA_READ_ROLE} administrator role, and no other`,
        ...(removal ? [] : ['The API token itself cannot be created by a script: Okta makes it only in the admin console, signed in as that user. The script says how.']),
        '',
        `Without --apply it changes nothing. It reads your own administrator's token from the variable OKTA_ADMIN_TOKEN`,
        '(a Super Administrator, who can assign administrator roles), never from a command-line argument, and never prints it.',
    ];
}

const OKTA_CURL = `api() {
  # The token goes to curl on its standard input, never on its command line.
  local method="$1" path="$2"; shift 2
  printf 'header = "Authorization: SSWS %s"\\n' "$OKTA_ADMIN_TOKEN" | curl -sS -K - -X "$method" -H 'Accept: application/json' -H 'Content-Type: application/json' "$@" "$ORG_URL$path"
}`;

export function oktaGrantBash(input: OktaGrantInput): string {
    return `#!/usr/bin/env bash
${header('#', oktaIntro(input, false))}
#
# Usage: OKTA_ADMIN_TOKEN=... bash ${input.prefix}-grant.sh --email <address> [--login <login>] [--apply]
#   --email  the address that receives the new user's activation e-mail; it is also the login unless --login names one.
set -euo pipefail
umask 077

ORG_URL=${shq(input.orgUrl)}
ROLE=${shq(OKTA_READ_ROLE)}
LAST_NAME=${shq(grantObjectName(input.estate))}
RECORD=${shq(`${input.prefix}-grant-record.json`)}

APPLY=0
EMAIL=''
LOGIN=''
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --email) EMAIL="\${2:?--email needs an address}"; shift ;;
    --login) LOGIN="\${2:?--login needs a login}"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$EMAIL" ] || { echo "--email is required: the address that receives the activation e-mail" >&2; exit 2; }
[ -n "$LOGIN" ] || LOGIN="$EMAIL"
[ -n "\${OKTA_ADMIN_TOKEN:-}" ] || { echo "Set OKTA_ADMIN_TOKEN to your own administrator's API token first" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is needed" >&2; exit 1; }

${OKTA_CURL}
[ "$APPLY" = 1 ] || echo "Planning only: nothing is changed without --apply."

existing=$(api GET "/api/v1/users/$(jq -rn --arg v "$LOGIN" '$v|@uri')" -w '\\n%{http_code}')
status=$(printf '%s' "$existing" | tail -n 1)
if [ "$status" = 200 ]; then
  user_id=$(printf '%s' "$existing" | sed '$d' | jq -r .id)
  echo "The user $LOGIN already exists ($user_id); it is reused."
elif [ "$status" = 404 ]; then
  body=$(jq -n --arg email "$EMAIL" --arg login "$LOGIN" --arg last "$LAST_NAME" '{profile:{firstName:"scanent",lastName:$last,email:$email,login:$login}}')
  if [ "$APPLY" = 1 ]; then
    user_id=$(api POST '/api/v1/users?activate=true' --fail-with-body --data "$body" | jq -r .id)
  else
    echo "would run: POST /api/v1/users?activate=true with $body"
    user_id='<new user id>'
  fi
else
  echo "Okta answered $status when asked for the user $LOGIN" >&2; exit 1
fi

role_body=$(jq -n --arg type "$ROLE" '{type:$type}')
if [ "$APPLY" = 1 ]; then
  role_id=$(api POST "/api/v1/users/$user_id/roles" --fail-with-body --data "$role_body" | jq -r .id)
  printf '{"record":"scanent-grant-record/1","kind":"okta","orgUrl":"%s","userId":"%s","roleAssignmentId":"%s"}\\n' "$ORG_URL" "$user_id" "$role_id" > "$RECORD"
  echo "Done. Keep $RECORD: ${input.prefix}-remove.sh reads it to remove this access when the scan ends."
else
  echo "would run: POST /api/v1/users/$user_id/roles with $role_body"
fi

cat <<'NEXT'

Next, by hand (Okta has no API that creates an API token):
  1. The new user activates the account from the e-mail and sets a password.
  2. Signed in as that user: Security, API, Tokens, Create token.
  3. Hand the token to whoever holds the scanner's credentials. Do not send it by e-mail.
NEXT
`;
}

export function oktaRemoveBash(input: OktaGrantInput): string {
    return `#!/usr/bin/env bash
${header('#', oktaIntro(input, true))}
#
# Usage: OKTA_ADMIN_TOKEN=... bash ${input.prefix}-remove.sh [--apply]
set -euo pipefail

RECORD=${shq(`${input.prefix}-grant-record.json`)}
APPLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "\${OKTA_ADMIN_TOKEN:-}" ] || { echo "Set OKTA_ADMIN_TOKEN to your own administrator's API token first" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is needed to read $RECORD" >&2; exit 1; }
[ -f "$RECORD" ] || { echo "$RECORD not found: run this beside the record ${input.prefix}-grant.sh wrote" >&2; exit 1; }
[ "$(jq -r .record "$RECORD")" = scanent-grant-record/1 ] && [ "$(jq -r .kind "$RECORD")" = okta ] || { echo "$RECORD is not an Okta grant record" >&2; exit 1; }

ORG_URL=$(jq -r .orgUrl "$RECORD")
[ "$ORG_URL" = ${shq(input.orgUrl)} ] || { echo "$RECORD is for $ORG_URL, not ${input.orgUrl}" >&2; exit 1; }
${OKTA_CURL}
[ "$APPLY" = 1 ] || echo "Planning only: nothing is changed without --apply."

user_id=$(jq -r .userId "$RECORD")
role_id=$(jq -r .roleAssignmentId "$RECORD")
if [ "$APPLY" = 1 ]; then
  api DELETE "/api/v1/users/$user_id/roles/$role_id" --fail-with-body >/dev/null
  api POST "/api/v1/users/$user_id/lifecycle/deactivate" --fail-with-body >/dev/null
  api DELETE "/api/v1/users/$user_id" --fail-with-body >/dev/null
  echo "Removed. The user's API tokens went with it."
else
  echo "would run: DELETE /api/v1/users/$user_id/roles/$role_id"
  echo "would run: POST /api/v1/users/$user_id/lifecycle/deactivate"
  echo "would run: DELETE /api/v1/users/$user_id"
fi
`;
}

const OKTA_PS = `function Invoke-Okta([string]$Method, [string]$Path, $Body = $null) {
  $headers = @{ Authorization = "SSWS $env:OKTA_ADMIN_TOKEN"; Accept = 'application/json' }
  if ($null -eq $Body) { return Invoke-RestMethod -Method $Method -Uri "$OrgUrl$Path" -Headers $headers }
  return Invoke-RestMethod -Method $Method -Uri "$OrgUrl$Path" -Headers $headers -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Compress -Depth 4)
}`;

export function oktaGrantPowerShell(input: OktaGrantInput): string {
    return `${header('#', oktaIntro(input, false))}
#
# Usage: $env:OKTA_ADMIN_TOKEN = '...'; pwsh ./${input.prefix}-grant.ps1 -Email <address> [-Login <login>] [-Apply]
#   -Email  the address that receives the new user's activation e-mail; it is also the login unless -Login names one.
param([Parameter(Mandatory = $true)][string]$Email, [string]$Login = '', [switch]$Apply)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$OrgUrl = ${psq(input.orgUrl)}
$Role = ${psq(OKTA_READ_ROLE)}
$LastName = ${psq(grantObjectName(input.estate))}
$Record = ${psq(`${input.prefix}-grant-record.json`)}
if ($Login -eq '') { $Login = $Email }
if (-not $env:OKTA_ADMIN_TOKEN) { throw "Set OKTA_ADMIN_TOKEN to your own administrator's API token first" }
${OKTA_PS}
if (-not $Apply) { Write-Output 'Planning only: nothing is changed without -Apply.' }

$userId = $null
try { $userId = (Invoke-Okta GET "/api/v1/users/$([uri]::EscapeDataString($Login))").id; Write-Output "The user $Login already exists ($userId); it is reused." }
catch { $resp = $_.Exception.PSObject.Properties['Response']; if ($null -ne $resp -and $null -ne $resp.Value -and [int]$resp.Value.StatusCode -eq 404) { $userId = $null } else { throw } }
if (-not $userId) {
  $body = @{ profile = @{ firstName = 'scanent'; lastName = $LastName; email = $Email; login = $Login } }
  if ($Apply) { $userId = (Invoke-Okta POST '/api/v1/users?activate=true' $body).id }
  else { Write-Output "would run: POST /api/v1/users?activate=true with $($body | ConvertTo-Json -Compress -Depth 4)"; $userId = '<new user id>' }
}
if ($Apply) {
  $roleId = (Invoke-Okta POST "/api/v1/users/$userId/roles" @{ type = $Role }).id
  [ordered]@{ record = 'scanent-grant-record/1'; kind = 'okta'; orgUrl = $OrgUrl; userId = $userId; roleAssignmentId = $roleId } | ConvertTo-Json -Compress | Set-Content -LiteralPath $Record
  Write-Output "Done. Keep $($Record): ${input.prefix}-remove.ps1 reads it to remove this access when the scan ends."
} else { Write-Output "would run: POST /api/v1/users/$userId/roles with {""type"":""$Role""}" }

Write-Output ''
Write-Output 'Next, by hand (Okta has no API that creates an API token):'
Write-Output '  1. The new user activates the account from the e-mail and sets a password.'
Write-Output '  2. Signed in as that user: Security, API, Tokens, Create token.'
Write-Output "  3. Hand the token to whoever holds the scanner's credentials. Do not send it by e-mail."
`;
}

export function oktaRemovePowerShell(input: OktaGrantInput): string {
    return `${header('#', oktaIntro(input, true))}
#
# Usage: $env:OKTA_ADMIN_TOKEN = '...'; pwsh ./${input.prefix}-remove.ps1 [-Apply]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Record = ${psq(`${input.prefix}-grant-record.json`)}
if (-not $env:OKTA_ADMIN_TOKEN) { throw "Set OKTA_ADMIN_TOKEN to your own administrator's API token first" }
if (-not (Test-Path -LiteralPath $Record)) { throw "$Record not found: run this beside the record ${input.prefix}-grant.ps1 wrote" }
$r = Get-Content -LiteralPath $Record -Raw | ConvertFrom-Json
if ($r.record -ne 'scanent-grant-record/1' -or $r.kind -ne 'okta') { throw "$Record is not an Okta grant record" }
if ($r.orgUrl -ne ${psq(input.orgUrl)}) { throw "$Record is for $($r.orgUrl), not ${input.orgUrl}" }
$OrgUrl = $r.orgUrl
${OKTA_PS}
if (-not $Apply) { Write-Output 'Planning only: nothing is changed without -Apply.' }

if ($Apply) {
  Invoke-Okta DELETE "/api/v1/users/$($r.userId)/roles/$($r.roleAssignmentId)" | Out-Null
  Invoke-Okta POST "/api/v1/users/$($r.userId)/lifecycle/deactivate" | Out-Null
  Invoke-Okta DELETE "/api/v1/users/$($r.userId)" | Out-Null
  Write-Output "Removed. The user's API tokens went with it."
} else {
  Write-Output "would run: DELETE /api/v1/users/$($r.userId)/roles/$($r.roleAssignmentId)"
  Write-Output "would run: POST /api/v1/users/$($r.userId)/lifecycle/deactivate"
  Write-Output "would run: DELETE /api/v1/users/$($r.userId)"
}
`;
}
