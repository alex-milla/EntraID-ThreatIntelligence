# ============================================================
#  E2E de equipos de confianza (reapertura de sesión)
#
#  Levanta la app y comprueba, con la BD restaurada al final:
#    - login con la casilla «mantener sesión» crea la cookie;
#    - una sesión nueva con SOLO la cookie reabre la sesión (302 a /admin);
#    - el token anterior dentro de la gracia de 24 h también reabre;
#    - tras cerrar sesión el equipo queda revocado (200 = login).
#
#  Uso:
#    pwsh tools/smoke/e2e-auth-trusted.ps1
# ============================================================
param(
    [int]$Port = 8897,
    [string]$User = 'admin',
    [string]$Pass = 'admin'
)

$ErrorActionPreference = 'Stop'
$root    = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$docroot = Join-Path $root 'public_html'
$storage = Join-Path $docroot 'storage'
$base    = "http://127.0.0.1:$Port"

$fail = 0
$total = 0
function Check {
    param([string]$label, [bool]$ok, [string]$detail = '')
    $script:total++
    if ($ok) {
        Write-Host "OK   $label" -ForegroundColor Green
        return
    }
    $script:fail++
    Write-Host "FALLO $label" -NoNewline -ForegroundColor Red
    if ($detail -ne '') { Write-Host " - $detail" } else { Write-Host '' }
}

# --- copia de seguridad de la BD principal -------------------------------
$names = @('database.sqlite', 'database.sqlite-wal', 'database.sqlite-shm')
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('auth-e2e-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
foreach ($name in $names) {
    $src = Join-Path $storage $name
    if (Test-Path $src) { Copy-Item $src (Join-Path $tmp $name) -Force }
}

$server = $null
try {
    $server = Start-Process -FilePath 'php' `
        -ArgumentList @('-S', "127.0.0.1:$Port", '-t', $docroot, (Join-Path $PSScriptRoot 'router.php')) `
        -WorkingDirectory $docroot -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2

    # --- login con casilla de recordar -----------------------------------
    $login = Invoke-WebRequest -Uri "$base/admin/login" -SessionVariable ws -UseBasicParsing -TimeoutSec 30
    $token = [regex]::Match($login.Content, 'name="csrf_token"\s+value="([^"]+)"').Groups[1].Value
    if (-not $token) { throw 'No se pudo extraer el token CSRF del login' }
    $post = Invoke-WebRequest -Uri "$base/admin/login" -Method POST -WebSession $ws `
        -Body @{ username = $User; password = $Pass; remember_device = '1'; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Check 'E2E: login correcto' ($post.StatusCode -eq 200 -and $post.Content -notmatch 'name="password"')

    $deviceCookie = $ws.Cookies.GetCookies($base) | Where-Object { $_.Name -eq 'eiti_device' } | Select-Object -First 1
    Check 'E2E: la casilla crea la cookie del equipo' ($null -ne $deviceCookie)

    $probe = {
        param([string]$cookieValue)
        & curl.exe -s -o NUL -w "%{http_code}|%{redirect_url}" -b "eiti_device=$cookieValue" "$base/admin/login"
    }

    $first = & $probe $deviceCookie.Value
    Check 'E2E: solo con la cookie reabre la sesión (302 a admin)' ($first -like '302|*admin*') $first

    # El primer sondeo rotó el token: el anterior sigue valiendo 24 h (gracia).
    $second = & $probe $deviceCookie.Value
    Check 'E2E: el token anterior sigue válido dentro de la gracia' ($second -like '302|*admin*') $second

    # --- logout revoca el equipo ----------------------------------------
    Invoke-WebRequest -Uri "$base/admin/logout" -WebSession $ws -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5 | Out-Null
    $third = & $probe $deviceCookie.Value
    Check 'E2E: tras logout la cookie ya no reabre (200 = login)' ($third -like '200|*') $third
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Start-Sleep -Milliseconds 500
    foreach ($name in $names) {
        $dst = Join-Path $storage $name
        $backup = Join-Path $tmp $name
        if (-not (Test-Path $backup)) { continue }
        for ($i = 0; $i -lt 12; $i++) {
            try {
                if (Test-Path $dst) { Remove-Item $dst -Force -ErrorAction Stop }
                Copy-Item $backup $dst -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Milliseconds 500
            }
        }
    }
    if (Test-Path $tmp) {
        for ($i = 0; $i -lt 10 -and (Test-Path $tmp); $i++) {
            Start-Sleep -Milliseconds 300
            try { Remove-Item $tmp -Recurse -Force -ErrorAction Stop } catch { }
        }
    }
}

Write-Host ''
if ($fail -gt 0) {
    Write-Host "RESULTADO: $fail comprobación(es) fallidas de $total" -ForegroundColor Red
    exit 1
}
Write-Host "RESULTADO: OK ($total comprobaciones)" -ForegroundColor Green
