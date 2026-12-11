#Requires -Version 5.1
<#
scanent's Windows launcher. Start it through scanent.cmd beside it, or as
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File scanent.ps1 <command> ...

Windows keeps no permission bits, so before scanent runs, this checks who can
change what it runs and what it reads, by the folders' access lists:

  * this folder, node\, app\, node\node.exe and app\packages\scanner\dist\cli.js:
    the code that runs;
  * with --config <file>: the configuration's folder and every file directly in
    it (init writes the configuration, the signing key and the env file there).

Anybody other than you, SYSTEM, Administrators, TrustedInstaller or CREATOR
OWNER holding a right that changes a file or its permissions refuses the run,
with exit code 4 and the icacls command that fixes it. Anybody else able to
READ the configuration's folder is a warning: the signing key lives there.
An owner other than those is refused too: the owner can always rewrite the
access list.

When the configuration's folder was checked, the scanent.env init wrote there
is read as `docker run --env-file` reads it: NAME=value per line, the value
taken as written, # lines and empty values skipped. A variable already set in
this session wins. NODE_* names other than NODE_EXTRA_CA_CERTS, and
SCANENT_LAUNCHER_ACL, are never loaded: they would change how Node runs or
what doctor is told. Then SCANENT_LAUNCHER_ACL=checked tells `scanent doctor`
so; doctor reports it as the launcher's check and never as a
pass of its own. Then node\node.exe runs the scanner with every argument as
given, and its exit code is this script's.

ASCII only: Windows PowerShell 5.1 reads a file without a byte-order mark in
the machine's code page.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

# The two modules this uses, from this PowerShell's own folder. Started from a
# PowerShell 7 window, Windows PowerShell 5.1 inherits 7's PSModulePath and
# would otherwise try to autoload 7's copy of them, which it cannot load.
foreach ($m in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security')) {
    Import-Module (Join-Path $PSHOME "Modules\$m\$m.psd1")
}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Node = Join-Path $Root 'node\node.exe'
$Cli = Join-Path $Root 'app\packages\scanner\dist\cli.js'

# The exit code scanent uses for a refused configuration (EXIT.CONFIG).
$ExitConfig = 4

$Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
# Who may hold write rights: you, SYSTEM, Administrators, TrustedInstaller and
# CREATOR OWNER (a placeholder that only ever names a file's creator).
$Trusted = @($Me, 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
# Who must not READ the configuration's folder: Everyone, Authenticated Users, Users.
$Broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')

# Rights that change a file, a folder's contents or the permissions, as the
# access mask holds them, generic rights included.
$WriteMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
# Reading data, or the generic rights that include it (GENERIC_READ is 0x80000000).
$ReadMask = [int64]0x1 -bor [int64]0x10000000 -bor [int64]2147483648

function Get-Mask($Rule) {
    $m = [int64][int]$Rule.FileSystemRights
    if ($m -lt 0) { $m += 4294967296 }
    return $m
}

function Get-Fix([string]$Path) {
    $target = $Path
    if (Test-Path -LiteralPath $Path -PathType Leaf) { $target = Split-Path -Parent $Path }
    return "icacls `"$target`" /inheritance:r /grant:r `"*${Me}:(OI)(CI)F`" `"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`" /T"
}

$Problems = New-Object System.Collections.Generic.List[string]
$Warnings = New-Object System.Collections.Generic.List[string]

# One file or folder: who owns it, who may change it, and (with -Readers) who else may read it.
function Test-Access([string]$Path, [switch]$Readers) {
    $acl = Get-Acl -LiteralPath $Path
    $sid = [System.Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sid).Value
    if ($Trusted -notcontains $owner) {
        $Problems.Add("$Path is owned by $owner, who can change its access list. Fix: takeown /F `"$Path`" and then $(Get-Fix $Path)")
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        $who = $rule.IdentityReference.Value
        $mask = Get-Mask $rule
        if (($mask -band $WriteMask) -ne 0 -and $Trusted -notcontains $who) {
            $Problems.Add("$Path can be changed by $who. Fix: $(Get-Fix $Path)")
        } elseif ($Readers -and ($mask -band $ReadMask) -ne 0 -and $Broad -contains $who) {
            $Warnings.Add("$Path can be read by $who; the signing key is kept there. To keep it to yourself: $(Get-Fix $Path)")
        }
    }
}

foreach ($p in @($Root, (Join-Path $Root 'node'), (Join-Path $Root 'app'), $Node, $Cli)) {
    if (-not (Test-Path -LiteralPath $p)) {
        [Console]::Error.WriteLine("scanent: $p is missing; unpack the whole zip again.")
        exit 1
    }
    Test-Access $p
}

# --config <file> or --config=<file>, as the scanner reads it.
$Config = $null
for ($i = 0; $i -lt $args.Count; $i++) {
    $a = [string]$args[$i]
    if ($a -eq '--config' -and $i + 1 -lt $args.Count) { $Config = [string]$args[$i + 1]; break }
    if ($a.StartsWith('--config=')) { $Config = $a.Substring(9); break }
}
$ConfigChecked = $false
if ($null -ne $Config -and $Config -ne '' -and (Test-Path -LiteralPath $Config -PathType Leaf)) {
    $ConfigDir = Split-Path -Parent (Resolve-Path -LiteralPath $Config).ProviderPath
    Test-Access $ConfigDir -Readers
    foreach ($f in Get-ChildItem -LiteralPath $ConfigDir -File -Force) { Test-Access $f.FullName -Readers }
    $ConfigChecked = $true
}

foreach ($w in $Warnings) { [Console]::Error.WriteLine("scanent: warning: $w") }
if ($Problems.Count -gt 0) {
    foreach ($p in $Problems) { [Console]::Error.WriteLine("scanent: refused: $p") }
    [Console]::Error.WriteLine('scanent: nothing was run. Somebody else able to change these could change what scanent runs or reads.')
    exit $ExitConfig
}

if ($ConfigChecked) {
    $EnvFile = Join-Path $ConfigDir 'scanent.env'
    if (Test-Path -LiteralPath $EnvFile -PathType Leaf) {
        foreach ($line in [System.IO.File]::ReadAllLines($EnvFile)) {
            if ($line -match '^\s*#' -or $line -notmatch '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { continue }
            $name = $Matches[1]
            $value = $Matches[2]
            if ($value -eq '') { continue }
            if (($name -like 'NODE_*' -and $name -ne 'NODE_EXTRA_CA_CERTS') -or $name -eq 'SCANENT_LAUNCHER_ACL') {
                [Console]::Error.WriteLine("scanent: warning: $name in $EnvFile was not loaded; set it in the session if you mean it.")
                continue
            }
            if ($null -ne [Environment]::GetEnvironmentVariable($name, 'Process')) { continue }
            [Environment]::SetEnvironmentVariable($name, $value, 'Process')
        }
    }
}

if ($ConfigChecked) { $env:SCANENT_LAUNCHER_ACL = 'checked' } else { Remove-Item Env:SCANENT_LAUNCHER_ACL -ErrorAction SilentlyContinue }
# As the container image sets them.
$env:NODE_ENV = 'production'
$env:NODE_USE_ENV_PROXY = '1'

& $Node $Cli @args
exit $LASTEXITCODE
