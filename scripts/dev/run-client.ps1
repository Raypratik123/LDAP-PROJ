# scripts/dev/run-client.ps1
# Windows-safe local dev runner for the LDAP-CLIENT login portal.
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

function Start-ClientServer {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoDir,
        [Parameter(Mandatory = $true)]
        [string]$ClientDir
    )

    Import-DotEnv (Join-Path $RepoDir ".env")
    Import-DotEnv (Join-Path $ClientDir ".env")

    $RuntimeDir = Join-Path $ClientDir ".runtime"
    $DataDir    = Join-Path $RuntimeDir "data"
    $LogDir     = Join-Path $RuntimeDir "logs"
    New-Item -ItemType Directory -Force -Path $DataDir, $LogDir | Out-Null

    $env:APP_ENV = if ($env:APP_ENV) { $env:APP_ENV } else { "development" }
    $env:LOG_FORMAT = if ($env:LOG_FORMAT) { $env:LOG_FORMAT } else { "text" }
    $env:CLIENT_DB_PATH = Join-Path $DataDir "client.db"
    $env:DB_PATH = $env:CLIENT_DB_PATH
    $env:LOG_DIR = $LogDir

    if (-not $env:APP_SECRET_KEY -or $env:APP_SECRET_KEY.Length -lt 24) {
        Write-Warning "APP_SECRET_KEY is missing or too short. Falling back to a dev-only value."
        $env:APP_SECRET_KEY = "dev-only-app-secret-DO-NOT-USE-IN-PROD-aaaaaaaaaaaaaa"
    }
    if (-not $env:PROXY_ADMIN_SECRET -or $env:PROXY_ADMIN_SECRET.Length -lt 24) {
        Write-Warning "PROXY_ADMIN_SECRET is missing or too short. Falling back to a dev-only value."
        $env:PROXY_ADMIN_SECRET = "dev-only-admin-secret-DO-NOT-USE-IN-PROD-aaaaaaaaaaa"
    }

    $AppPort = if ($env:APP_PORT) { $env:APP_PORT } else { "8000" }

    Write-Host "[dev] LDAP-CLIENT starting on http://127.0.0.1:$AppPort"
    Write-Host "[dev] CLIENT_DB_PATH=$($env:CLIENT_DB_PATH)"
    Write-Host "[dev] LOG_DIR=$($env:LOG_DIR)"
    Write-Host "[dev] app code reload is enabled; .env changes trigger a full restart"

    $UvicornArgs = @(
        "-m", "uvicorn",
        "app.main:app",
        "--host", "0.0.0.0",
        "--port", $AppPort,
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
        -WorkingDirectory $ClientDir `
        -NoNewWindow `
        -PassThru
}

$RepoDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ClientDir = Join-Path $RepoDir "LDAP-CLIENT"
Set-Location $ClientDir

$RepoEnvPath = Join-Path $RepoDir ".env"
$ServiceEnvPath = Join-Path $ClientDir ".env"
$RepoStamp = Get-FileStamp $RepoEnvPath
$ServiceStamp = Get-FileStamp $ServiceEnvPath
$Process = Start-ClientServer -RepoDir $RepoDir -ClientDir $ClientDir

try {
    while ($true) {
        Start-Sleep -Milliseconds 750

        if ($Process.HasExited) {
            break
        }

        $NextRepoStamp = Get-FileStamp $RepoEnvPath
        $NextServiceStamp = Get-FileStamp $ServiceEnvPath

        if ($NextRepoStamp -ne $RepoStamp -or $NextServiceStamp -ne $ServiceStamp) {
            Write-Host "[dev] .env change detected; restarting LDAP-CLIENT..."
            $RepoStamp = $NextRepoStamp
            $ServiceStamp = $NextServiceStamp
            Stop-Process -Id $Process.Id -Force
            Start-Sleep -Seconds 1
            $Process = Start-ClientServer -RepoDir $RepoDir -ClientDir $ClientDir
        }
    }
}
finally {
    if ($Process -and -not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
    }
}
