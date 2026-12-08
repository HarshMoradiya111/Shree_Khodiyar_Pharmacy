$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$runtimeDir = Join-Path $root 'runtime'
$bundledNode = Join-Path $runtimeDir 'node.exe'
$nodeVersion = '24.19.0'
$nodeUrl = "https://nodejs.org/dist/v$nodeVersion/win-x64/node.exe"

function Test-NodeRuntime($path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return $false
    }

    & $path -e "const { DatabaseSync } = require('node:sqlite'); new DatabaseSync(':memory:').close();" 2>$null
    return $LASTEXITCODE -eq 0
}

$node = $null
if (Test-NodeRuntime $bundledNode) {
    $node = $bundledNode
} else {
    $systemNode = Get-Command node.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($systemNode -and (Test-NodeRuntime $systemNode.Source)) {
        $node = $systemNode.Source
    }
}

if (-not $node) {
    Write-Host "Downloading Node.js v$nodeVersion (one-time setup)..."
    New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $downloadPath = Join-Path $runtimeDir 'node.exe.download'
    $downloaded = $false

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Remove-Item -LiteralPath $downloadPath -Force -ErrorAction SilentlyContinue
            Invoke-WebRequest -UseBasicParsing -Uri $nodeUrl -OutFile $downloadPath -TimeoutSec 180
            if (-not (Test-NodeRuntime $downloadPath)) {
                throw 'The downloaded Node.js runtime failed its SQLite compatibility check.'
            }
            Move-Item -LiteralPath $downloadPath -Destination $bundledNode -Force
            $node = $bundledNode
            $downloaded = $true
            break
        } catch {
            Remove-Item -LiteralPath $downloadPath -Force -ErrorAction SilentlyContinue
            Write-Host "Node.js download attempt $attempt of 3 failed: $($_.Exception.Message)"
            if ($attempt -lt 3) {
                Start-Sleep -Seconds 2
            }
        }
    }

    if (-not $downloaded) {
        throw "Could not download Node.js. Connect to the internet and run this file again, or install a Node.js version with the built-in node:sqlite module. Download URL: $nodeUrl"
    }
}

$url = 'http://127.0.0.1:3000'
$readyUrl = "$url/api/auth/me"
$serverScript = Join-Path $root 'src\server.js'
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
$stdoutLog = Join-Path $runtimeDir 'server.log'
$stderrLog = Join-Path $runtimeDir 'server.err.log'
$serverProcess = $null

function Test-PharmacyServer {
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri $readyUrl -TimeoutSec 2
        return $response.StatusCode -eq 200
    } catch {
        if ($_.Exception.Response) {
            return [int]$_.Exception.Response.StatusCode -eq 401
        }
        return $false
    }
}

if (-not (Test-PharmacyServer)) {
    Write-Host 'Starting Shree Khodiyar Pharmacy...'
    $previousPort = $env:PORT
    try {
        $env:PORT = '3000'
        $serverProcess = Start-Process -FilePath $node -ArgumentList ('"' + $serverScript + '"') -WorkingDirectory $root -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -WindowStyle Hidden -PassThru
    } finally {
        $env:PORT = $previousPort
    }

    $ready = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if (Test-PharmacyServer) {
            $ready = $true
            break
        }
        if ($serverProcess.HasExited) {
            break
        }
        Start-Sleep -Milliseconds 500
    }

    if (-not $ready) {
        if (-not $serverProcess.HasExited) {
            Stop-Process -Id $serverProcess.Id -ErrorAction SilentlyContinue
        }
        Write-Host 'The pharmacy server did not start. Check runtime\server.err.log for details.'
        if (Test-Path -LiteralPath $stderrLog) {
            Get-Content -LiteralPath $stderrLog -Tail 30
        }
        throw 'Server startup failed; the browser was not opened.'
    }
}

$chrome = Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
if (Test-Path -LiteralPath $chrome) {
    Start-Process -FilePath $chrome -ArgumentList "--app=$url"
} elseif (Test-Path -LiteralPath $edge) {
    Start-Process -FilePath $edge -ArgumentList "--app=$url"
} else {
    Start-Process $url
}
