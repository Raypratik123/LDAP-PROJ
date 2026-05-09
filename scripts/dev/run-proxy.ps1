# scripts/dev/run-proxy.ps1
# Windows-safe local dev runner for the LDAP-Proxy admin API + listener.
#
# It reloads `.env` values by fully restarting uvicorn whenever either `.env`
# file changes. Uvicorn's own `--reload` still handles Python app-code changes.

$ErrorActionPreference = "Stop"

function Import-DotEnv {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        return
    }

    foreach ($rawLine in Get-Content $Path) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith("#")) {
            continue
        }
        if ($line -notmatch "^[A-Za-z_][A-Za-z0-9_]*=") {
            continue
        }

        $parts = $line.Split("=", 2)
        $key = $parts[0].Trim()
        $value = $parts[1].Trim()

        if (
            ($value.StartsWith('"') -and $value.EndsWith('"')) -or
            ($value.StartsWith("'") -and $value.EndsWith("'"))
        ) {
            $value = $value.Substring(1, $value.Length - 2)
        }

        [System.Environment]::SetEnvironmentVariable($key, $value, "Process")
    }
}

function Get-FileStamp {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        return ""
    }

    return (Get-Item $Path).LastWriteTimeUtc.Ticks.ToString()
}

function Start-ProxyServer {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoDir,
        [Parameter(Mandatory = $true)]
        [string]$ProxyDir
    )

    Import-DotEnv (Join-Path $RepoDir ".env")
    Import-DotEnv (Join-Path $ProxyDir ".env")

    $RuntimeDir = Join-Path $ProxyDir ".runtime"
    $DataDir    = Join-Path $RuntimeDir "data"
    $LogDir     = Join-Path $RuntimeDir "logs"
    New-Item -ItemType Directory -Force -Path $DataDir, $LogDir | Out-Null

    $env:APP_ENV = if ($env:APP_ENV) { $env:APP_ENV } else { "development" }
    $env:LOG_FORMAT = if ($env:LOG_FORMAT) { $env:LOG_FORMAT } else { "text" }
    $env:DB_PATH = Join-Path $DataDir "broker.db"
    $env:LOG_DIR = $LogDir

    if (-not $env:ADMIN_SECRET -or $env:ADMIN_SECRET.Length -lt 24) {
        Write-Warning "ADMIN_SECRET is missing or too short. Falling back to a dev-only value."
        $env:ADMIN_SECRET = "dev-only-admin-secret-DO-NOT-USE-IN-PROD-aaaaaaaaaaa"
    }
    if (-not $env:LDAP_BACKEND_ADMIN_PASSWORD) {
        Write-Warning "LDAP_BACKEND_ADMIN_PASSWORD is missing. Falling back to a dev-only value."
        $env:LDAP_BACKEND_ADMIN_PASSWORD = "dev-only-ldap-admin-password"
    }

    $AdminPort = if ($env:ADMIN_PORT) { $env:ADMIN_PORT } else { "4000" }

    Write-Host "[dev] LDAP-Proxy starting on http://127.0.0.1:$AdminPort"
    Write-Host "[dev] DB_PATH=$($env:DB_PATH)"
    Write-Host "[dev] LOG_DIR=$($env:LOG_DIR)"
    Write-Host "[dev] app code reload is enabled; .env changes trigger a full restart"

    $UvicornArgs = @(
        "-m", "uvicorn",
        "app.main:app",
        "--host", "0.0.0.0",
        "--port", $AdminPort,
        "--reload",
        "--reload-dir", "app",
        "--reload-exclude=.runtime/*",
        "--reload-exclude=data/*",
        "--reload-exclude=logs/*",
        "--reload-exclude=*.db",
        "--reload-exclude=*.db-wal",
        "--reload-exclude=*.db-shm",
        "--reload-exclude=*.log",
        "--proxy-headers",
        "--forwarded-allow-ips=127.0.0.1"
    )

    return Start-Process `
        -FilePath ".\.venv\Scripts\python.exe" `
        -ArgumentList $UvicornArgs `
        -WorkingDirectory $ProxyDir `
        -NoNewWindow `
        -PassThru
}

$RepoDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ProxyDir = Join-Path $RepoDir "LDAP-Proxy"
Set-Location $ProxyDir

$RepoEnvPath = Join-Path $RepoDir ".env"
$ServiceEnvPath = Join-Path $ProxyDir ".env"
$RepoStamp = Get-FileStamp $RepoEnvPath
$ServiceStamp = Get-FileStamp $ServiceEnvPath
$Process = Start-ProxyServer -RepoDir $RepoDir -ProxyDir $ProxyDir

try {
    while ($true) {
        Start-Sleep -Milliseconds 750

        if ($Process.HasExited) {
            break
        }

        $NextRepoStamp = Get-FileStamp $RepoEnvPath
        $NextServiceStamp = Get-FileStamp $ServiceEnvPath

        if ($NextRepoStamp -ne $RepoStamp -or $NextServiceStamp -ne $ServiceStamp) {
            Write-Host "[dev] .env change detected; restarting LDAP-Proxy..."
            $RepoStamp = $NextRepoStamp
            $ServiceStamp = $NextServiceStamp
            Stop-Process -Id $Process.Id -Force
            Start-Sleep -Seconds 1
            $Process = Start-ProxyServer -RepoDir $RepoDir -ProxyDir $ProxyDir
        }
    }
}
finally {
    if ($Process -and -not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
    }
}
