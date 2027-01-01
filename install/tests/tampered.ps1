<#
install/tests/tampered.ps1: install.ps1 against a release with one thing wrong in it. After each case
nothing is installed and nothing is left. install/tests/tampered_ps1.sh makes the release and starts
this, with Windows PowerShell on Windows and with PowerShell 7 elsewhere.

    tampered.ps1 -Site <folder of the release, served at $env:BMA_RELEASES>
#>
param([string]$Site)
$ErrorActionPreference = 'Stop'

$onWindows = $env:OS -eq 'Windows_NT'
$home1 = Join-Path $Site 'home'
$env:LOCALAPPDATA = $home1
if (-not $onWindows) { $env:PROCESSOR_ARCHITECTURE = 'AMD64' }
# The program is a shell script here: it is put in its place and not started.
$env:BMA_NO_SERVICE = '1'
$failed = $false

# $Before makes the machine what it was before.
function Invoke-Install([scriptblock]$Before = {}) {
    if (Test-Path $home1) { Remove-Item -Recurse -Force $home1 }
    $null = New-Item -ItemType Directory $home1
    & $Before
    try {
        & (Join-Path $Site 'helper-stable/install.ps1') *> $null
        return ''
    } catch {
        return [string]$_
    }
}

function Test-Installed([string]$What) {
    $said = Invoke-Install
    $left = @(Get-ChildItem -Force $home1 | ForEach-Object { $_.Name })
    $program = Join-Path $home1 'Programs/BuffMyAgent/buffmyagent.exe'
    if ($said -or -not (Test-Path $program) -or ($left -join ' ') -ne 'Programs') {
        $script:failed = $true
        Write-Host "FAIL  $What`: $said"
    } else { Write-Host "ok    $What" }
}

function Test-Refused([string]$What, [string]$Words) {
    $said = Invoke-Install
    if (-not $said.Contains($Words) -or @(Get-ChildItem -Force $home1).Count -ne 0) {
        $script:failed = $true
        Write-Host "FAIL  $What`: $said"
    } else { Write-Host "ok    $What" }
}

Test-Installed 'a release in order is installed'
foreach ($case in Get-Content (Join-Path $Site 'cases.txt')) {
    # <folder of the case> | <what> | <words the script says>
    $folder, $what, $words = $case -split '\s*\|\s*'
    foreach ($name in 'helper-stable', $env:BMA_VERSION_FOLDER) {
        Remove-Item -Recurse -Force (Join-Path $Site $name)
        Copy-Item -Recurse (Join-Path $Site "cases/$folder/$name") (Join-Path $Site $name)
    }
    if ($what -eq 'in order again') { Test-Installed $what } else { Test-Refused $what $words }
}

# What the helper of this machine saw last.
$signed = ([IO.File]::ReadAllText((Join-Path $Site 'helper-stable/manifest.json')) | ConvertFrom-Json).signed_at
$folder = Join-Path $home1 'buffmyagent'
foreach ($seen in @(
        @('{"serial":2,"signed_at":1}', 'keys.json is older', 'keys from before the last ones this machine saw'),
        @("{`"serial`":1,`"signed_at`":$($signed + 1)}", 'the manifest is older', 'a manifest from before the last one'),
        @('{"serial":', 'does not read', 'with no telling what this machine saw'))) {
    $said = Invoke-Install {
        $null = New-Item -ItemType Directory $folder
        [IO.File]::WriteAllText((Join-Path $folder 'update.json'), $seen[0])
    }
    if (-not $said.Contains($seen[1]) -or (Test-Path (Join-Path $home1 'Programs'))) {
        $script:failed = $true
        Write-Host "FAIL  $($seen[2]): $said"
    } else { Write-Host "ok    $($seen[2])" }
}

# The new program does not get to its place: the one that was there is back, and runs again.
$place = Join-Path $home1 'Programs/BuffMyAgent'
$program = Join-Path $place 'buffmyagent.exe'
function global:Move-Item([string]$LiteralPath, [string]$Destination, [switch]$Force) {
    if ($LiteralPath -like '*BuffMyAgent-install-*') { throw 'the disk is full' }
    Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
}
$said = Invoke-Install {
    $null = New-Item -ItemType Directory $place
    # A program that starts here, and writes down what it is told.
    if ($onWindows) {
        $code = 'public static class StandIn { public static int Main(string[] words) {
            System.IO.File.AppendAllText(@"TOLD", string.Join(" ", words) + "\n"); return 0; } }'
        Add-Type -TypeDefinition $code.Replace('TOLD', (Join-Path $home1 'told')) `
            -OutputAssembly $program -OutputType ConsoleApplication
    } else {
        [IO.File]::WriteAllText($program, "#!/bin/sh\necho `"`$*`" >>'$home1/told'\n".Replace('\n', "`n"))
        chmod 755 $program
    }
    $script:before = (Get-FileHash $program).Hash
}
Remove-Item function:Move-Item
$told = Get-Content (Join-Path $home1 'told') -Tail 1
$left = @(Get-ChildItem -Force $place | ForEach-Object { $_.Name }) -join ' '
if (-not $said.Contains('the disk is full') -or $left -ne 'buffmyagent.exe' -or
    (Get-FileHash $program).Hash -ne $before -or $told -ne 'service start') {
    $script:failed = $true
    Write-Host "FAIL  a program that does not get to its place: $said ($left, $told)"
} else { Write-Host 'ok    a program that does not get to its place' }

$tools = $env:PATH
$env:PATH = $home1
Test-Refused 'a machine without ssh-keygen is told' 'no tool that can check'
$env:PATH = $tools
Copy-Item -Force (Join-Path $env:BMA_SOURCE 'install/install.ps1') (Join-Path $Site 'helper-stable/install.ps1')
Test-Refused 'the script of the repository installs nothing' 'carries no release key'

Copy-Item -Force (Join-Path $Site 'helper-unsigned/install.ps1') (Join-Path $Site 'helper-stable/install.ps1')
Test-Refused 'a build nobody signed is not installed unasked' 'carries no release key'
$env:BMA_ALLOW_UNSIGNED = '1'
Test-Installed 'and is when it is asked for by name'

if ($failed) { exit 1 }
