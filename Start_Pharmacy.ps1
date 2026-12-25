$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$runtimeDir = Join-Path $root 'runtime'
$bundledNode = Join-Path $runtimeDir 'node.exe'
$nodeVersion = '24.19.0'
$nodeUrl = "https://nodejs.org/dist/v$nodeVersion/win-x64/node.exe"

# Native borderless Windows splash shown while checking updates & starting server
$splashForm = $null
$splashStatus = $null
$splashBar = $null
try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $splashForm = New-Object System.Windows.Forms.Form
    $splashForm.FormBorderStyle = 'None'
    $splashForm.StartPosition = 'CenterScreen'
    $splashForm.Size = New-Object System.Drawing.Size(460, 230)
    $splashForm.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
    $splashForm.TopMost = $true
    $splashForm.ShowInTaskbar = $false

    $iconLbl = New-Object System.Windows.Forms.Label
    $iconLbl.Text = '+'
    $iconLbl.Font = New-Object System.Drawing.Font('Segoe UI', 28, [System.Drawing.FontStyle]::Bold)
    $iconLbl.ForeColor = [System.Drawing.Color]::FromArgb(52, 211, 153)
    $iconLbl.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $iconLbl.TextAlign = 'MiddleCenter'
    $iconLbl.Size = New-Object System.Drawing.Size(64, 64)
    $iconLbl.Location = New-Object System.Drawing.Point(198, 22)
    $splashForm.Controls.Add($iconLbl)

    $titleLbl = New-Object System.Windows.Forms.Label
    $titleLbl.Text = 'SHREE KHODIYAR MEDICAL'
    $titleLbl.Font = New-Object System.Drawing.Font('Segoe UI', 15, [System.Drawing.FontStyle]::Bold)
    $titleLbl.ForeColor = [System.Drawing.Color]::White
    $titleLbl.TextAlign = 'MiddleCenter'
    $titleLbl.Size = New-Object System.Drawing.Size(420, 32)
    $titleLbl.Location = New-Object System.Drawing.Point(20, 96)
    $splashForm.Controls.Add($titleLbl)

    $subLbl = New-Object System.Windows.Forms.Label
    $subLbl.Text = 'Pharmacy Billing, Stock & Accounting Software'
    $subLbl.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $subLbl.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
    $subLbl.TextAlign = 'MiddleCenter'
    $subLbl.Size = New-Object System.Drawing.Size(420, 22)
    $subLbl.Location = New-Object System.Drawing.Point(20, 128)
    $splashForm.Controls.Add($subLbl)

    $splashBar = New-Object System.Windows.Forms.ProgressBar
    $splashBar.Style = 'Continuous'
    $splashBar.Minimum = 0
    $splashBar.Maximum = 100
    $splashBar.Value = 15
    $splashBar.Size = New-Object System.Drawing.Size(380, 10)
    $splashBar.Location = New-Object System.Drawing.Point(40, 165)
    $splashForm.Controls.Add($splashBar)

    $splashStatus = New-Object System.Windows.Forms.Label
    $splashStatus.Text = 'Checking environment...'
    $splashStatus.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $splashStatus.ForeColor = [System.Drawing.Color]::FromArgb(203, 213, 225)
    $splashStatus.TextAlign = 'MiddleCenter'
    $splashStatus.Size = New-Object System.Drawing.Size(420, 22)
    $splashStatus.Location = New-Object System.Drawing.Point(20, 186)
    $splashForm.Controls.Add($splashStatus)

    $splashForm.Show()
    [System.Windows.Forms.Application]::DoEvents()
} catch {}

function Set-Splash($pct, $msg) {
    try {
        if ($splashBar) { $splashBar.Value = [Math]::Min(100, [Math]::Max(0, $pct)) }
        if ($splashStatus) { $splashStatus.Text = $msg }
        if ($splashForm) { [System.Windows.Forms.Application]::DoEvents() }
    } catch {}
}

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
if (Test-Path -LiteralPath $bundledNode -PathType Leaf) {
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

Set-Splash 55 'Starting pharmacy server...'
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
$stdoutLog = Join-Path $runtimeDir 'server.log'
$stderrLog = Join-Path $runtimeDir 'server.err.log'
$pidFile = Join-Path $runtimeDir 'server.pid'
$serverProcess = $null

function Test-PharmacyPort {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $ar = $c.BeginConnect('127.0.0.1', 3000, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne(250, $false)
        if ($ok -and $c.Connected) { $c.Close(); return $true }
        $c.Close()
        return $false
    } catch { return $false }
}

function Test-PharmacyServer {
    if (-not (Test-PharmacyPort)) { return $false }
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

function Stop-Port3000Processes {
    $pids = @()
    if (Test-Path -LiteralPath $pidFile) {
        $savedPid = (Get-Content -LiteralPath $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1) -as [int]
        if ($savedPid -gt 0) { $pids += $savedPid }
    }
    try {
        $tcpPids = @(Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess)
        if ($tcpPids.Count -gt 0) { $pids += $tcpPids }
    } catch {}
    $netstatPids = @(netstat -ano 2>$null | ForEach-Object {
        if ($_ -match ':3000\s+.*LISTENING\s+(\d+)') { [int]$matches[1] }
    })
    if ($netstatPids.Count -gt 0) { $pids += $netstatPids }
    foreach ($oldPid in ($pids | Where-Object { $_ -gt 0 } | Select-Object -Unique)) {
        Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
    }
    for ($w = 0; $w -lt 10; $w++) {
        if (-not (Test-PharmacyPort)) { break }
        Start-Sleep -Milliseconds 150
    }
}

$serverAlive = Test-PharmacyServer
if ($serverAlive) {
    $logTime = if (Test-Path -LiteralPath $stdoutLog) { (Get-Item -LiteralPath $stdoutLog).LastWriteTime } else { [datetime]::MinValue }
    $srcJsFiles = @(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.js' -ErrorAction SilentlyContinue)
    $needsRestart = @($srcJsFiles | Where-Object { $_.LastWriteTime -gt $logTime }).Count -gt 0
    if ($needsRestart) {
        Write-Host 'Code updated - restarting Shree Khodiyar Pharmacy server...'
        Stop-Port3000Processes
        $serverAlive = $false
    }
} elseif (Test-PharmacyPort) {
    # Port 3000 is held by a frozen/unresponsive process — kill it so we can start clean
    Stop-Port3000Processes
}

if (-not $serverAlive) {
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
    for ($attempt = 0; $attempt -lt 80; $attempt++) {
        Set-Splash (55 + [Math]::Min(35, $attempt)) 'Starting pharmacy server...'
        if (Test-PharmacyPort) {
            $ready = $true
            break
        }
        if ($serverProcess.HasExited) {
            break
        }
        Start-Sleep -Milliseconds 150
    }

    if (-not $ready) {
        if (-not $serverProcess.HasExited) {
            Stop-Process -Id $serverProcess.Id -ErrorAction SilentlyContinue
        }
        try { if ($splashForm) { $splashForm.Close(); $splashForm.Dispose(); $splashForm = $null } } catch {}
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
        $missingSc = @($shortcutTargets | Where-Object { -not (Test-Path -LiteralPath $_) })
        if ($missingSc.Count -gt 0) {
            $ws = New-Object -ComObject WScript.Shell
            $vbsPath = Join-Path $root 'Launch_Pharmacy.vbs'
            foreach ($scPath in $missingSc) {
                $sc = $ws.CreateShortcut($scPath)
                $sc.TargetPath = 'wscript.exe'
                $sc.Arguments = "//nologo `"$vbsPath`""
                $sc.WorkingDirectory = $root
                $sc.IconLocation = "$icoPath,0"
                $sc.WindowStyle = 1
                $sc.Description = 'Launch Shree Khodiyar Medical Pharma'
                $sc.Save()
            }
        }
    } catch {}
}
Set-Splash 95 'Opening Shree Khodiyar Medical...'
if (Test-Path -LiteralPath $chrome) {
    Start-Process -FilePath $chrome -ArgumentList "--app=$url"
} elseif (Test-Path -LiteralPath $edge) {
    Start-Process -FilePath $edge -ArgumentList "--app=$url"
} else {
    Start-Process $url
}
try {
    if ($splashForm) {
        Start-Sleep -Milliseconds 100
        $splashForm.Close()
        $splashForm.Dispose()
    }
} catch {}
