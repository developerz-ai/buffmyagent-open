<#
Installs the BuffMyAgent helper on Windows 10 and 11, for the person who runs this. It needs no
administrator and writes nothing outside %LOCALAPPDATA%. What it checks and what it cannot:
docs/install.md.

    .\install.ps1                      install, start the service, join an org
    .\install.ps1 -CodeFile <path>     the same with an enrolment code from a file

    $env:BMA_NO_SERVICE = 1            no service: the program alone
    $env:BMA_ALLOW_UNSIGNED = 1        take the newest build that nobody signed

Nothing of a download is used before its signature was checked, and there is no way around that but
BMA_ALLOW_UNSIGNED. The signatures are read by ssh-keygen, which Windows brings (OpenSSH Client).
Written for Windows PowerShell 5.1, the one every Windows has.
#>
param([string]$CodeFile = '')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

# The release root key, an `ssh-ed25519 ...` line. Empty in the repository: bin/release-installers
# writes the one of release/keys/root.pub here.
$RootKey = ''
$Releases = 'https://github.com/developerz-ai/buffmyagent-open/releases/download'

# The longest keys.json, manifest.json or signature, and the longest program, packed and unpacked.
$Small = 64KB
$Large = 64MB
$Unpacked = 256MB
# How many seconds ahead of this machine's clock a manifest may be signed.
$Ahead = 86400

function Get-Target {
    # A 32-bit PowerShell on a 64-bit Windows names the real one in the second variable.
    $machine = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $machine = $env:PROCESSOR_ARCHITEW6432 }
    switch ($machine) {
        'AMD64' { return 'x86_64-pc-windows-msvc' }
        'ARM64' { return 'aarch64-pc-windows-msvc' }
        default { throw "there is no helper for Windows on $machine" }
    }
}

# ssh-keygen that can verify: since OpenSSH 8.1, so not the one of a Windows 10 from before 2020.
function Get-Verifier {
    $found = @(Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue)
    foreach ($tool in $found) {
        # One that can verify asks for the rest of the arguments. An older one does not know the option.
        if ((Invoke-Tool $tool.Source @('-Y', 'verify') '').Contains('Too few arguments')) {
            return $tool.Source
        }
    }
    throw @'
this machine has no tool that can check who made the download, so nothing was downloaded.
Add "OpenSSH Client" in Settings, System, Optional features (version 8.1 or newer), and run this again.
'@
}

# Runs a program, with a file as its standard input when one is named; what it said on both outputs.
# $script:Status has its exit code. PowerShell's own pipe would read the file as text and change it.
function Invoke-Tool([string]$Tool, [string[]]$Arguments, [string]$InputFile) {
    $out = Join-Path $script:Work 'out.txt'
    $err = Join-Path $script:Work 'err.txt'
    $how = @{
        FilePath = $Tool
        ArgumentList = $Arguments | ForEach-Object { '"' + $_ + '"' }
        NoNewWindow = $true
        Wait = $true
        PassThru = $true
        RedirectStandardOutput = $out
        RedirectStandardError = $err
    }
    if ($InputFile) { $how.RedirectStandardInput = $InputFile }
    $script:Status = (Start-Process @how).ExitCode
    return [IO.File]::ReadAllText($out) + [IO.File]::ReadAllText($err)
}

# A file of at most $Most bytes. A server that sends on and on is cut off there.
function Get-Download([string]$Url, [string]$File, [long]$Most) {
    $client = New-Object System.Net.Http.HttpClient
    try {
        $client.MaxResponseContentBufferSize = $Most
        $client.Timeout = [TimeSpan]::FromMinutes(10)
        [IO.File]::WriteAllBytes($File, $client.GetByteArrayAsync($Url).GetAwaiter().GetResult())
    } catch {
        throw "$Url could not be downloaded, or is larger than it may be"
    } finally {
        $client.Dispose()
    }
}

# Ends the script unless $File.sig is the signature of $Key over $File.
function Assert-Signed([string]$Namespace, [string]$Key, [string]$File) {
    $signers = Join-Path $script:Work 'signers'
    [IO.File]::WriteAllText($signers, "release namespaces=`"$Namespace`" $Key`n")
    $arguments = @('-Y', 'verify', '-f', $signers, '-I', 'release', '-n', $Namespace, '-s', "$File.sig")
    $null = Invoke-Tool $script:Verifier $arguments $File
    if ($script:Status -ne 0) {
        throw "$(Split-Path -Leaf $File) is not signed by the key it should be. Nothing was installed."
    }
}

# The highest serial and signed_at the helper of this machine saw, 0 where there was none. As a service
# it keeps them in its own folder, and started by hand in the one BMA_STATE_DIR names.
function Get-Seen {
    $seen = @{ serial = [long]0; signed_at = [long]0 }
    $folders = @((Join-Path $env:LOCALAPPDATA 'buffmyagent'))
    if ($env:BMA_STATE_DIR) { $folders += $env:BMA_STATE_DIR }
    foreach ($folder in $folders) {
        $file = Join-Path $folder 'update.json'
        if (-not (Test-Path -LiteralPath $file)) { continue }
        try {
            $record = [IO.File]::ReadAllText($file) | ConvertFrom-Json
            foreach ($name in 'serial', 'signed_at') {
                $seen[$name] = [Math]::Max($seen[$name], [long]$record.$name)
            }
        } catch {
            throw "$file does not read, so what this machine saw last is not known. Nothing was installed."
        }
    }
    return $seen
}

# The channel's manifest, checked from the root key down.
function Read-Channel([string]$Channel) {
    $names = @('keys.json', 'keys.json.sig', 'manifest.json', 'manifest.json.sig')
    if ($Channel -eq 'unsigned') { $names = @('manifest.json') }
    foreach ($name in $names) {
        Get-Download "$Releases/helper-$Channel/$name" (Join-Path $script:Work $name) $Small
    }
    $manifestFile = Join-Path $script:Work 'manifest.json'
    if ($Channel -ne 'unsigned') {
        $keysFile = Join-Path $script:Work 'keys.json'
        Assert-Signed 'buffmyagent-keys' $RootKey $keysFile
        $keys = [IO.File]::ReadAllText($keysFile) | ConvertFrom-Json
        $seen = Get-Seen
        if ([long]$keys.serial -lt $seen.serial) {
            throw 'keys.json is older than the last one this machine saw. Nothing was installed.'
        }
        if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge [long]$keys.expires_at) {
            throw 'the release key has expired. Nothing was installed.'
        }
        Assert-Signed 'buffmyagent-manifest' $keys.online_key $manifestFile
    }
    $manifest = [IO.File]::ReadAllText($manifestFile) | ConvertFrom-Json
    if ($manifest.product -cne 'helper' -or $manifest.channel -cne $Channel) {
        throw "the manifest is not for the helper on $Channel. Nothing was installed."
    }
    if ($Channel -ne 'unsigned') {
        if ([long]$manifest.signed_at -lt $seen.signed_at) {
            throw 'the manifest is older than the last one this machine saw. Nothing was installed.'
        }
        if ([long]$manifest.signed_at -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $Ahead) {
            throw "the manifest is signed in the future: is this machine's clock right? Nothing was installed."
        }
    }
    return $manifest
}

# The program the manifest names for this system, unpacked in the work folder.
function Read-Program($Manifest) {
    $system = Get-Target
    if (-not $Manifest.targets.PSObject.Properties[$system]) {
        throw "the release has no program for $system"
    }
    $named = $Manifest.targets.$system
    if (-not ([string]$named.url).StartsWith("$Releases/", [StringComparison]::Ordinal)) {
        throw "the manifest names a program somewhere else: $($named.url)"
    }
    if ([long]$named.size -gt $Large) { throw 'the program is larger than it may be' }
    $packed = Join-Path $script:Work 'program.gz'
    Get-Download $named.url $packed ([long]$named.size)
    if ((Get-Item -LiteralPath $packed).Length -ne [long]$named.size) {
        throw 'the program has not the size the manifest names. Nothing was installed.'
    }
    if ((Get-FileHash -LiteralPath $packed -Algorithm SHA256).Hash -ine $named.sha256) {
        throw 'the program has not the hash the manifest names. Nothing was installed.'
    }
    $program = Join-Path $script:Work 'buffmyagent.exe'
    $from = [IO.File]::OpenRead($packed)
    $to = [IO.File]::Create($program)
    try {
        $stream = New-Object IO.Compression.GZipStream($from, [IO.Compression.CompressionMode]::Decompress)
        $buffer = New-Object byte[] 1MB
        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($to.Length + $read -gt $Unpacked) { throw 'the program is larger than it may be. Nothing was installed.' }
            $to.Write($buffer, 0, $read)
        }
    } finally {
        $to.Dispose()
        $from.Dispose()
    }
    return $program
}

# Puts the program in its place. One that runs cannot be written over: it is stopped and moved aside, and
# moved back and started again when the new one does not get there.
function Install-Program([string]$New, [string]$Version, [string]$Folder) {
    $null = New-Item -ItemType Directory -Force -Path $Folder
    $program = Join-Path $Folder 'buffmyagent.exe'
    $old = Join-Path $Folder 'buffmyagent.old.exe'
    $ran = $false
    if (Test-Path -LiteralPath $program) {
        $said = [string](& $program version)
        if ($said -match '^buffmyagent (\d+\.\d+\.\d+)$' -and [version]$Matches[1] -gt [version]$Version) {
            throw "version $($Matches[1]) is installed, and the channel names the older $Version. Nothing was changed."
        }
        $null = & $program service status
        $ran = $LASTEXITCODE -eq 0
        & $program service stop
    }
    try {
        if (Test-Path -LiteralPath $program) { Move-Item -LiteralPath $program -Destination $old -Force }
        Move-Item -LiteralPath $New -Destination $program
    } catch {
        $why = $_
        if (-not (Test-Path -LiteralPath $program) -and (Test-Path -LiteralPath $old)) {
            Move-Item -LiteralPath $old -Destination $program
        }
        if ($ran) { & $program service start }
        throw "the new version could not be put in its place, and nothing was changed: $why"
    }
    [IO.File]::WriteAllText((Join-Path $Folder 'bma.cmd'), "@`"%~dp0buffmyagent.exe`" %*`r`n")
    Write-Host "Installed version ${Version}: $program"
    if (($env:PATH -split [IO.Path]::PathSeparator) -notcontains $Folder) {
        Write-Host 'It is not on your PATH. This adds it for you, for new windows:'
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';$Folder', 'User')"
    }
    return $program
}

function Install-Helper {
    if ($CodeFile -and -not (Test-Path -LiteralPath $CodeFile)) { throw "$CodeFile cannot be read" }
    if (-not $env:LOCALAPPDATA) { throw 'LOCALAPPDATA names no folder' }
    $channel = 'stable'
    if ($env:BMA_ALLOW_UNSIGNED -eq '1') {
        $channel = 'unsigned'
        Write-Warning 'BMA_ALLOW_UNSIGNED=1: nobody signed this build. Whoever can change the download can change what runs here.'
    } elseif (-not $RootKey) {
        throw @'
this copy carries no release key, because there is no signed release yet. Nothing was downloaded.
To try the newest unsigned build all the same, set $env:BMA_ALLOW_UNSIGNED = 1.
'@
    }
    Add-Type -AssemblyName System.Net.Http
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $script:Work = Join-Path $env:LOCALAPPDATA ('BuffMyAgent-install-' + [Guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:Work
    try {
        if ($channel -ne 'unsigned') { $script:Verifier = Get-Verifier }
        $manifest = Read-Channel $channel
        $new = Read-Program $manifest
        $folder = Join-Path (Join-Path $env:LOCALAPPDATA 'Programs') 'BuffMyAgent'
        $program = Install-Program $new $manifest.version $folder
    } finally {
        Remove-Item -LiteralPath $script:Work -Recurse -Force
    }

    $enrol = @('enroll')
    if ($CodeFile) { $enrol += @('--code-file', $CodeFile) }
    if ($env:BMA_NO_SERVICE -eq '1') {
        if ($CodeFile) { & $program $enrol }
        Write-Host "No service was installed. Start the helper with: $program run"
        return
    }
    & $program service install
    if ($LASTEXITCODE -ne 0) { throw 'the program is installed and the service is not' }
    # On a machine that is enrolled this was an update. 4 says that nothing is enrolled; `enroll`
    # starts the service itself.
    & $program service start
    if ($LASTEXITCODE -eq 4) { & $program $enrol }
    elseif ($LASTEXITCODE -ne 0) { throw 'the program is installed and the service did not start' }
}

# The last line, so that half a script does nothing.
Install-Helper
