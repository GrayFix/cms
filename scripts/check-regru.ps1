# Проверка доступа к API reg.ru по учётным данным из локального .env.
# Секреты не печатаются. Использование: pwsh ./scripts/check-regru.ps1 [-Domain grayfix.ru]

[CmdletBinding()]
param(
    [string]$Domain = 'grayfix.ru'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'
if (-not (Test-Path -LiteralPath $envPath)) {
    Write-Error ".env не найден: $envPath"
    exit 1
}

$map = @{}
Get-Content -LiteralPath $envPath -Encoding UTF8 | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$') {
        $map[$matches[1]] = $matches[2].Trim()
    }
}

$user = $map['CMS_REGRU_USERNAME']
$pass = $map['CMS_REGRU_PASSWORD']
if ([string]::IsNullOrWhiteSpace($user) -or [string]::IsNullOrWhiteSpace($pass)) {
    Write-Error 'CMS_REGRU_USERNAME/CMS_REGRU_PASSWORD не заданы в .env'
    exit 1
}

$inputData = @{
    username = $user
    password = $pass
    domname  = $Domain
} | ConvertTo-Json -Compress

try {
    $resp = Invoke-RestMethod -Method Post `
        -Uri 'https://api.reg.ru/api/regru2/zone/get_resource_records' `
        -Body @{ input_data = $inputData; output_content_type = 'json' } `
        -TimeoutSec 30
} catch {
    Write-Error "Запрос к reg.ru не удался: $($_.Exception.Message)"
    exit 1
}

if ($resp.result -ne 'success') {
    Write-Host 'reg.ru API вернул ошибку:'
    $resp | ConvertTo-Json -Depth 8
    exit 1
}

Write-Host "OK: доступ к API reg.ru подтверждён для домена $Domain"
