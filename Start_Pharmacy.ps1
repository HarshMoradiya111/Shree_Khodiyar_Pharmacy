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
    try {
        $p = Start-Process -FilePath $path -ArgumentList '-e', "new(require('node:sqlite').DatabaseSync)(':memory:').close()" -WindowStyle Hidden -Wait -PassThru
        return ($p -and $p.ExitCode -eq 0)
    } catch {
        return $false
    }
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
    Write-Host "Downloading Node.js v$nodeVersion (one-time setup, ~75 MB)..."
    New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    $downloadPath = Join-Path $runtimeDir 'node.exe.download'
    $downloaded = $false

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Remove-Item -LiteralPath $downloadPath -Force -ErrorAction SilentlyContinue
            Invoke-WebRequest -UseBasicParsing -Uri $nodeUrl -OutFile $downloadPath -TimeoutSec 180
            if (-not (Test-Path -LiteralPath $downloadPath) -or (Get-Item -LiteralPath $downloadPath).Length -lt 10000000) {
                throw 'Downloaded file is incomplete.'
            }
            Move-Item -LiteralPath $downloadPath -Destination $bundledNode -Force
            Unblock-File -LiteralPath $bundledNode -ErrorAction SilentlyContinue
            if (-not (Test-NodeRuntime $bundledNode)) {
                Remove-Item -LiteralPath $bundledNode -Force -ErrorAction SilentlyContinue
                throw 'The downloaded Node.js runtime failed its SQLite compatibility check.'
            }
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

if (Test-Path -LiteralPath (Join-Path $root '.git')) {
    $gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($gitCmd) {
        try {
            Write-Host 'Checking GitHub for code updates...'
            $pullOut = & $gitCmd.Source -C $root pull --ff-only origin main 2>&1
            if ($LASTEXITCODE -eq 0 -and $pullOut -and ($pullOut -notmatch 'Already up to date')) {
                Write-Host ($pullOut | Out-String).Trim()
            }
        } catch {}
    }
}
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
$stdoutLog = Join-Path $runtimeDir 'server.log'
$stderrLog = Join-Path $runtimeDir 'server.err.log'
$pidFile = Join-Path $runtimeDir 'server.pid'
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

if (Test-PharmacyServer) {
    $logTime = if (Test-Path -LiteralPath $stdoutLog) { (Get-Item -LiteralPath $stdoutLog).LastWriteTime } else { [datetime]::MinValue }
    $srcJsFiles = @(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.js' -ErrorAction SilentlyContinue)
    $needsRestart = @($srcJsFiles | Where-Object { $_.LastWriteTime -gt $logTime }).Count -gt 0
    if ($needsRestart) {
        Write-Host 'Code updated - restarting Shree Khodiyar Pharmacy server...'
        $pids = @()
        if (Test-Path -LiteralPath $pidFile) {
            $savedPid = (Get-Content -LiteralPath $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1) -as [int]
            if ($savedPid -gt 0) { $pids += $savedPid }
        }
        $tcpPids = @(Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess)
        if ($tcpPids.Count -gt 0) { $pids += $tcpPids }
        $netstatPids = @(netstat -ano 2>$null | ForEach-Object {
            if ($_ -match ':3000\s+.*LISTENING\s+(\d+)') { [int]$matches[1] }
        })
        if ($netstatPids.Count -gt 0) { $pids += $netstatPids }
        foreach ($oldPid in ($pids | Where-Object { $_ -gt 0 } | Select-Object -Unique)) {
            Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
        }
        for ($w = 0; $w -lt 10; $w++) {
            if (-not (Test-PharmacyServer)) { break }
            Start-Sleep -Milliseconds 300
        }
    }
}

if (-not (Test-PharmacyServer)) {
    Write-Host 'Starting Shree Khodiyar Pharmacy...'
    $previousPort = $env:PORT
    try {
        $env:PORT = '3000'
        $serverProcess = Start-Process -FilePath $node -ArgumentList ('"' + $serverScript + '"') -WorkingDirectory $root -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -WindowStyle Hidden -PassThru
        if ($serverProcess -and $serverProcess.Id) {
            Set-Content -LiteralPath $pidFile -Value $serverProcess.Id -ErrorAction SilentlyContinue
        }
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

$icoPath = Join-Path $root 'public\favicon.ico'
$desktopDir = [Environment]::GetFolderPath('Desktop')
$shortcutTargets = @((Join-Path $root 'Shree Khodiyar Pharmacy.lnk'))
if ($desktopDir -and (Test-Path -LiteralPath $desktopDir)) {
    $shortcutTargets += (Join-Path $desktopDir 'Shree Khodiyar Pharmacy.lnk')
}
if (Test-Path -LiteralPath $icoPath) {
    try {
        $ws = New-Object -ComObject WScript.Shell
        foreach ($scPath in $shortcutTargets) {
            $sc = $ws.CreateShortcut($scPath)
            $sc.TargetPath = Join-Path $root 'Start_Pharmacy.bat'
            $sc.WorkingDirectory = $root
            $sc.IconLocation = "$icoPath,0"
            $sc.WindowStyle = 7
            $sc.Description = 'Launch Shree Khodiyar Medical Pharma'
            $sc.Save()
        }
    } catch {}
}
if (Test-Path -LiteralPath $chrome) {
    Start-Process -FilePath $chrome -ArgumentList "--app=$url"
} elseif (Test-Path -LiteralPath $edge) {
    Start-Process -FilePath $edge -ArgumentList "--app=$url"
} else {
    Start-Process $url
}
