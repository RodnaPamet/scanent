# scanent launcher for PowerShell: runs the scanner's container image with the
# hardened line the documentation gives, and mounts what the configuration
# names (#104). Windows PowerShell 5.1 or PowerShell 7, on Windows, Linux or
# macOS.
#
#   .\scanent.ps1 [--runtime docker|podman] [--env-file <file>] <command> [arguments]
#
# The image is pinned by digest when this file is built for a release
# (scripts/build-launcher-zip.js); nothing else is ever run.
#
# Paths: on Linux and macOS each path is mounted at the SAME path inside the
# container. On Windows the container is Linux, so a drive path is mounted at
# a path of its own: C:\Users\op\scanent is /c/Users/op/scanent inside. A
# configuration written through this launcher on Windows names those
# /c/... paths (init writes them for you; a folder you type at its questions,
# you type that way too). The paths to mount come from the scanner's own
# `mounts` command: there is one parser of the configuration, the scanner's.
#
# Every run: --rm --read-only --cap-drop ALL --security-opt no-new-privileges.
# Commands that need no network run with --network none. Credentials reach the
# container only through --env-file; this script never reads or prints a
# value, only the NAME_FILE paths.
#
# Read it before you run it.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$Image = '@IMAGE@'
$Version = '@VERSION@'
$IdentityPrefix = 'https://github.com/RodnaPamet/scanent/.github/workflows/release.yml@refs/tags/v'
$Issuer = 'https://token.actions.githubusercontent.com'
$OnWindows = ($env:OS -eq 'Windows_NT')

function Stop-Launcher([string]$Message, [int]$Code = 1) {
    [Console]::Error.WriteLine("scanent.ps1: $Message")
    exit $Code
}

# C:\Users\op\x -> /c/Users/op/x on Windows; the same path elsewhere.
function ConvertTo-ContainerPath([string]$HostPath) {
    if ($HostPath -match '^([A-Za-z]):[\\/](.*)$') {
        $rest = $Matches[2] -replace '\\', '/'
        return ('/' + $Matches[1].ToLowerInvariant() + '/' + $rest).TrimEnd('/')
    }
    if ($HostPath -match '^[\\/]{2}') { Stop-Launcher "${HostPath}: a network path cannot be mounted; copy it to a drive" 4 }
    return $HostPath
}

# /c/Users/op/x -> C:\Users\op\x on Windows; the same path elsewhere.
function ConvertTo-HostPath([string]$ContainerPath, [bool]$Windows = $OnWindows) {
    if ($Windows) {
        if ($ContainerPath -match '^/([a-z])(/(.*))?$') {
            $rest = ''
            if ($Matches[3]) { $rest = $Matches[3] -replace '/', '\' }
            return $Matches[1].ToUpperInvariant() + ':\' + $rest
        }
        Stop-Launcher "the configuration names $ContainerPath, which is not a drive path; on Windows a path is written /c/folder for C:\folder" 4
    }
    return $ContainerPath
}

function Resolve-Existing([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { Stop-Launcher "$Path does not exist" 4 }
    return (Resolve-Path -LiteralPath $Path).ProviderPath
}

function New-PrivateFolder([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        $null = New-Item -ItemType Directory -Path $Path
        if (-not $OnWindows) { & chmod 0700 -- $Path }
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { Stop-Launcher "$Path is not a folder" 4 }
}

function Get-MountArgument([string]$HostPath, [bool]$ReadOnly) {
    if ($HostPath.Contains(',')) { Stop-Launcher "${HostPath}: a path with a comma cannot be mounted" 4 }
    $inside = ConvertTo-ContainerPath $HostPath
    $spec = "type=bind,src=$HostPath,dst=$inside"
    if ($ReadOnly) { $spec += ',readonly' }
    return @('--mount', $spec)
}

# The NAME_FILE lines of an env file, never a value.
function Get-FileVariableArguments([string]$EnvFile) {
    $out = @()
    foreach ($line in [IO.File]::ReadAllLines($EnvFile)) {
        if ($line -match '^([A-Za-z_][A-Za-z0-9_]*_FILE|NODE_EXTRA_CA_CERTS)=') { $out += @('-e', $line) }
    }
    return $out
}

function Confirm-Image {
    if ($env:SCANENT_LAUNCHER_TEST -eq '1') { return }
    $digest = ($Image -split '@')[1] -replace '^sha256:', ''
    $cache = $env:LOCALAPPDATA
    if (-not $cache) { $cache = Join-Path $HOME '.cache' }
    $marker = Join-Path (Join-Path (Join-Path $cache 'scanent') 'verified') $digest
    if (Test-Path -LiteralPath $marker) { return }
    if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) {
        [Console]::Error.WriteLine('scanent.ps1: cosign is not installed, so the image was not checked here; VERIFY.md says how')
        return
    }
    & cosign verify $Image --certificate-identity "$IdentityPrefix$Version" --certificate-oidc-issuer $Issuer | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Launcher "the image's signature did not verify; nothing was run" }
    $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $marker)
    $null = New-Item -ItemType File -Force -Path $marker
}

function Invoke-Runtime([string[]]$Arguments) {
    & $script:Runtime @Arguments
    exit $LASTEXITCODE
}

# Dot-sourced (by the tests): the functions above, and nothing run.
if ($MyInvocation.InvocationName -eq '.') { return }

if ($env:SCANENT_LAUNCHER_TEST -eq '1' -and $env:SCANENT_IMAGE) { $Image = $env:SCANENT_IMAGE }
if ($Image.StartsWith('@')) { Stop-Launcher 'this launcher was not built for a release: no image is pinned in it' }

# --- The launcher's own options -------------------------------------------
$Runtime = ''
$EnvFile = ''
$rest = @()
for ($i = 0; $i -lt $args.Count; $i++) {
    $a = [string]$args[$i]
    if ($a -eq '--runtime') { if ($i + 1 -ge $args.Count) { Stop-Launcher '--runtime takes docker or podman' 2 }; $Runtime = [string]$args[++$i] }
    elseif ($a.StartsWith('--runtime=')) { $Runtime = $a.Substring(10) }
    elseif ($a -eq '--env-file') { if ($i + 1 -ge $args.Count) { Stop-Launcher '--env-file takes a file' 2 }; $EnvFile = [string]$args[++$i] }
    elseif ($a.StartsWith('--env-file=')) { $EnvFile = $a.Substring(11) }
    else { $rest += $a }
}
if ($Runtime -eq '') {
    if (Get-Command podman -ErrorAction SilentlyContinue) { $Runtime = 'podman' }
    elseif (Get-Command docker -ErrorAction SilentlyContinue) { $Runtime = 'docker' }
    else { Stop-Launcher 'neither podman nor docker is installed' }
} elseif ($Runtime -ne 'docker' -and $Runtime -ne 'podman') {
    Stop-Launcher '--runtime takes docker or podman' 2
} elseif (-not (Get-Command $Runtime -ErrorAction SilentlyContinue)) {
    Stop-Launcher "$Runtime is not installed"
}
$script:Runtime = $Runtime

# --- Who the scanner runs as ----------------------------------------------
$run = @('run', '--rm', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges')
if (-not $OnWindows) {
    $uid = (& id -u).Trim()
    $gid = (& id -g).Trim()
    if ($Runtime -eq 'podman') { $run += @('--userns=keep-id', '--user', "${uid}:${gid}") }
    elseif ((& $Runtime info --format '{{.SecurityOptions}}' 2>$null) -match 'name=rootless') { $run += @('--user', '0:0') }
    else { $run += @('--user', "${uid}:${gid}") }
    if ((Get-Command getenforce -ErrorAction SilentlyContinue) -and ((& getenforce 2>$null) -eq 'Enforcing')) {
        $run += @('--security-opt', 'label=disable')
    }
}
# On Windows the image's own user (1000) runs it, in the runtime's Linux machine.

$command = 'help'
if ($rest.Count -gt 0) { $command = $rest[0] }
$tail = @()
if ($rest.Count -gt 1) { $tail = $rest[1..($rest.Count - 1)] }
$mounts = @()
$outArgs = @()

switch -Exact ($command) {
    { $_ -in @('help', '--help', '-h') } {
        Confirm-Image
        Invoke-Runtime ($run + @('--network', 'none', $Image, 'help'))
    }
    'init' {
        $dir = Join-Path (Get-Location).ProviderPath 'scanent'
        for ($i = 0; $i -lt $tail.Count; $i++) {
            $a = $tail[$i]
            if ($a -eq '--dir') { $dir = $tail[++$i] }
            elseif ($a -eq '--answers' -or $a -eq '--returned') {
                $f = Resolve-Existing $tail[++$i]
                $mounts += Get-MountArgument $f $true
                $outArgs += @($a, (ConvertTo-ContainerPath $f))
            } else { $outArgs += $a }
        }
        New-PrivateFolder $dir
        $dir = Resolve-Existing $dir
        $mounts += Get-MountArgument $dir $false
        Confirm-Image
        $tty = @('-i')
        if (-not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected) { $tty = @('-it') }
        Invoke-Runtime ($run + $tty + @('--network', 'none', '-e', 'SCANENT_PORTABLE=1') + $mounts + @($Image, 'init', '--dir', (ConvertTo-ContainerPath $dir)) + $outArgs)
    }
    'keygen' {
        for ($i = 0; $i -lt $tail.Count; $i++) {
            $a = $tail[$i]
            if ($a -eq '--out' -or $a -eq '--add-ml-dsa') {
                $target = $tail[++$i]
                $parent = Resolve-Existing (Split-Path -Parent ([IO.Path]::GetFullPath($target)))
                $mounts += Get-MountArgument $parent $false
                $outArgs += @($a, (ConvertTo-ContainerPath (Join-Path $parent (Split-Path -Leaf $target))))
            } else { $outArgs += $a }
        }
        Confirm-Image
        Invoke-Runtime ($run + @('--network', 'none') + $mounts + @($Image, 'keygen') + $outArgs)
    }
    { $_ -in @('verify', 'diff') } {
        for ($i = 0; $i -lt $tail.Count; $i++) {
            $a = $tail[$i]
            if ($a -eq '--trust-key' -or $a -eq '--format') { $outArgs += @($a, $tail[++$i]) }
            elseif ($a.StartsWith('-')) { $outArgs += $a }
            else {
                $f = Resolve-Existing $a
                $mounts += Get-MountArgument (Split-Path -Parent $f) $true
                $outArgs += (ConvertTo-ContainerPath $f)
            }
        }
        Confirm-Image
        Invoke-Runtime ($run + @('--network', 'none') + $mounts + @($Image, $command) + $outArgs)
    }
    { $_ -in @('doctor', 'hosts', 'mounts', 'scan', 'schedule', 'public-key', 'share', 'assess', 'support-bundle') } { break }
    default { Stop-Launcher "unknown command: $command; run '.\scanent.ps1 help' for every command" 2 }
}

# --- A command that reads a configuration ---------------------------------
$config = ''
$mountsOut = @()
for ($i = 0; $i -lt $tail.Count; $i++) {
    $a = $tail[$i]
    if ($a -eq '--config') {
        $config = Resolve-Existing $tail[++$i]
        $outArgs += @('--config', (ConvertTo-ContainerPath $config))
    } elseif ($a -eq '--out' -and $command -eq 'support-bundle') {
        $target = $tail[++$i]
        $parent = Resolve-Existing (Split-Path -Parent ([IO.Path]::GetFullPath($target)))
        $mounts += Get-MountArgument $parent $false
        $outArgs += @('--out', (ConvertTo-ContainerPath (Join-Path $parent (Split-Path -Leaf $target))))
    } elseif ($a -eq '--runs') {
        $r = Resolve-Existing $tail[++$i]
        $mounts += Get-MountArgument $r $true
        $outArgs += @('--runs', (ConvertTo-ContainerPath $r))
    } elseif ($a -eq '--out') {
        $target = $tail[++$i]
        New-PrivateFolder $target
        $o = ConvertTo-ContainerPath (Resolve-Existing $target)
        $mountsOut = @('--out', $o)
        $outArgs += @('--out', $o)
    } else { $outArgs += $a }
}
if ($config -eq '') { Stop-Launcher "usage: .\scanent.ps1 $command --config <file> ..." 2 }
$configDir = Split-Path -Parent $config

if ($EnvFile -eq '' -and (Test-Path -LiteralPath (Join-Path $configDir 'scanent.env'))) { $EnvFile = Join-Path $configDir 'scanent.env' }
$envs = @()
$fileVars = @()
if ($EnvFile -ne '') {
    $EnvFile = Resolve-Existing $EnvFile
    $fileVars = Get-FileVariableArguments $EnvFile
    $envs = @('--env-file', $EnvFile)
}

Confirm-Image

# Ask the scanner what to mount: offline, and given the NAME_FILE paths only.
$ask = $run + @('--network', 'none') + $fileVars + (Get-MountArgument $configDir $true) + @($Image, 'mounts', '--config', (ConvertTo-ContainerPath $config)) + $mountsOut
$listed = & $Runtime @ask
if ($LASTEXITCODE -ne 0) { Stop-Launcher 'the scanner could not read the configuration; run doctor for the reason' 4 }
foreach ($m in (($listed -join "`n") | ConvertFrom-Json).mounts) {
    $hostPath = ConvertTo-HostPath ([string]$m.path)
    if ($m.access -eq 'rw') {
        New-PrivateFolder $hostPath
        $mounts += Get-MountArgument $hostPath $false
    } else {
        if (-not (Test-Path -LiteralPath $hostPath)) {
            Stop-Launcher "the configuration names $($m.path), which does not exist on this computer; a configuration for this launcher names this computer's own paths" 4
        }
        $mounts += Get-MountArgument $hostPath $true
    }
}

$network = @()
if ($command -in @('hosts', 'mounts', 'share', 'public-key')) { $network = @('--network', 'none') }
Invoke-Runtime ($run + $network + $envs + $mounts + @($Image, $command) + $outArgs)
