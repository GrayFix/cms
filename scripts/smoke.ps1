#Requires -Version 5.1
# Smoke-тест запущенного CMS: health, readiness, OpenAPI, metrics и 401.
[CmdletBinding()]
param(
    [string]$BaseUrl = $(if ($env:BASE_URL) { $env:BASE_URL } else { 'http://127.0.0.1:8080' }),
    [int]$TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
$BaseUrl = $BaseUrl.TrimEnd('/')
$deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)

if (-not ('System.Net.Http.HttpClient' -as [type])) {
    Add-Type -AssemblyName System.Net.Http
}
$client = New-Object System.Net.Http.HttpClient
$client.Timeout = [TimeSpan]::FromSeconds(5)

function Invoke-CmsRequest {
    param([string]$Path)
    $response = $client.GetAsync("$BaseUrl$Path").GetAwaiter().GetResult()
    try {
        $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        [pscustomobject]@{ StatusCode = [int]$response.StatusCode; Content = $content }
    } finally {
        $response.Dispose()
    }
}

function Test-CmsEndpoint {
    param(
        [string]$Name,
        [string]$Path,
        [int]$Status,
        [string]$Pattern
    )
    try {
        $response = Invoke-CmsRequest -Path $Path
        $content = [string]$response.Content
        if ($response.StatusCode -ne $Status) {
            $shown = $content.Substring(0, [Math]::Min(300, $content.Length))
            Write-Host "FAIL ${Name}: GET $Path -> $($response.StatusCode) (want $Status): $shown" -ForegroundColor Red
            return $false
        }
        if ($Pattern -and $content -notmatch $Pattern) {
            $shown = $content.Substring(0, [Math]::Min(300, $content.Length))
            Write-Host "FAIL ${Name}: GET $Path body lacks '$Pattern': $shown" -ForegroundColor Red
            return $false
        }
        Write-Host "ok   $Name"
        return $true
    } catch {
        Write-Host "FAIL ${Name}: GET $Path -> $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

while ($true) {
    $results = @(
        Test-CmsEndpoint -Name 'healthz' -Path '/healthz' -Status 200 -Pattern '^ok$'
        Test-CmsEndpoint -Name 'readyz' -Path '/readyz' -Status 200 -Pattern '^ok$'
        Test-CmsEndpoint -Name 'openapi' -Path '/api/v1/openapi.json' -Status 200 -Pattern '"openapi"'
        Test-CmsEndpoint -Name 'metrics' -Path '/metrics' -Status 200 -Pattern 'cms_http_requests_total'
        Test-CmsEndpoint -Name 'auth' -Path '/api/v1/organizations' -Status 401 -Pattern ''
    )
    if (-not ($results -contains $false)) {
        Write-Host "smoke: OK ($BaseUrl)"
        exit 0
    }
    if ([DateTime]::UtcNow -ge $deadline) {
        Write-Host "smoke: FAILED after ${TimeoutSeconds}s ($BaseUrl)" -ForegroundColor Red
        exit 1
    }
    Start-Sleep -Seconds 2
}
