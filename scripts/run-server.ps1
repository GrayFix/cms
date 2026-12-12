# Запуск CMS-сервера вне job-объекта DSH: загружает .env и держит процесс.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$envMap = @{}
Get-Content -LiteralPath (Join-Path $root '.env') -Encoding UTF8 | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$') {
        $envMap[$matches[1]] = $matches[2].Trim()
    }
}
foreach ($key in $envMap.Keys) {
    Set-Item -Path "Env:$key" -Value $envMap[$key]
}

$binary = Join-Path $root '.tmp\cms.exe'
$log = Join-Path $root '.tmp\cms.log'
while ($true) {
    & $binary serve *>> $log
    Start-Sleep -Seconds 5
}
