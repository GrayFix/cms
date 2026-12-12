# Загружает переменные из локального .env в текущую сессию PowerShell.
# Использование (точка в начале обязательна):
#   . .\scripts\load-env.ps1
# Секреты не печатаются.

$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'
if (-not (Test-Path -LiteralPath $envPath)) {
    throw ".env не найден: $envPath"
}

Get-Content -LiteralPath $envPath -Encoding UTF8 | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$') {
        $name = $matches[1]
        $value = $matches[2].Trim()
        Set-Item -Path "Env:$name" -Value $value
    }
}

Write-Host "Переменные из .env загружены в текущую сессию."
