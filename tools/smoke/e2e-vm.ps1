# ============================================================
#  E2E del seguimiento de vulnerabilidades (v0.3.0)
#
#  Usa copias temporales de database.sqlite y cve.sqlite y las
#  restaura siempre en `finally`. No usa datos reales de clientes.
#
#  Uso:
#    pwsh tools/smoke/e2e-vm.ps1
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
$probe   = Join-Path $PSScriptRoot 'vm-probe.php'
$base    = "http://127.0.0.1:$Port"

$fail = 0
function Check {
    param([string]$label, [bool]$ok, [string]$detail = '')
    if ($ok) {
        Write-Host "OK   $label" -ForegroundColor Green
        return
    }
    $script:fail++
    Write-Host "FALLO $label" -NoNewline -ForegroundColor Red
    if ($detail -ne '') { Write-Host " — $detail" } else { Write-Host '' }
}

function Probe {
    param([string[]]$cmdArgs)
    $raw = & php -f $probe @cmdArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Probe falló: $($cmdArgs -join ' ')"
    }
    return ($raw | ConvertFrom-Json)
}

$names = @(
    'database.sqlite', 'database.sqlite-wal', 'database.sqlite-shm',
    'cve.sqlite', 'cve.sqlite-wal', 'cve.sqlite-shm'
)
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('vm-e2e-' + [guid]::NewGuid().ToString('N'))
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

    # --- login ---
    $login = Invoke-WebRequest -Uri "$base/admin/login" -SessionVariable ws -UseBasicParsing -TimeoutSec 30
    $token = [regex]::Match($login.Content, 'name="csrf_token"\s+value="([^"]+)"').Groups[1].Value
    if (-not $token) { throw 'No se pudo extraer el token CSRF' }
    $post = Invoke-WebRequest -Uri "$base/admin/login" -Method POST -WebSession $ws `
        -Body @{ username = $User; password = $Pass; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    if ($post.Content -match 'name="password"') { throw 'Login fallido' }

    Start-Sleep -Milliseconds 300
    $token = [regex]::Match(
        (Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm" -WebSession $ws -UseBasicParsing -TimeoutSec 30).Content,
        'name="csrf_token"\s+value="([^"]+)"'
    ).Groups[1].Value

    # --- empresa de prueba ---
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/groups/save" -Method POST -WebSession $ws `
        -Body @{ id = 0; name = 'E2E VM'; kind = 'company'; parent_id = 0; position = 0; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    $companyId = [int](Probe @('company', 'E2E VM')).id
    Check 'E2E: empresa creada' ($companyId -gt 0) "id=$companyId"

    # --- v0.4.29.26: la entrada del módulo es el Catálogo (primera pestaña) ---
    $defaultPage = Invoke-WebRequest -Uri "$base/index.php/modules/cve" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E navegación: catálogo por defecto' ($defaultPage.Content -match 'Catálogo de CVEs') 'no abre el catálogo'
    $vmExplicit = Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E navegación: ?tab=vm abre la mesa de trabajo' ($vmExplicit.Content -match 'Mesa de trabajo de vulnerabilidades') 'no abre la mesa de trabajo'

    # --- fixture CSV (datos sintéticos) ---
    $csvPath = Join-Path $tmp 'tvm-1.csv'
    @(
        'Vulnerabilities Export,30 Oct 2026 09:55 PM +00:00',
        'Name,Severity,CVSS v3,Epss score,Age (days),Published,First detected,Updated,Has Exploit,Has Known Threats,Has Associated Alerts,Related Software,Exposed Machines,Description,Status',
        'CVE-2026-96951,High,8.8,0.09813,25,"05 Oct, 2026","05 Oct, 2026","29 Oct, 2026",True,False,False,microsoft:edge_chromium-based,4848,"Command injection",RemediationRequired',
        'CVE-2026-21589,Critical,9.3,0.99477,25,"05 Oct, 2026","17 Oct, 2026","29 Oct, 2026",True,False,False,atlassian:jira,1,"Acceso a ficheros",RemediationRequired',
        'CVE-2026-00001,Low,3.1,0.00100,2,"29 Oct, 2026","29 Oct, 2026","29 Oct, 2026",False,False,False,nginx:nginx,0,"Otra vulnerabilidad",Fixed'
    ) | Set-Content -Path $csvPath -Encoding utf8

    $upload = Invoke-WebRequest -Uri "$base/index.php/modules/cve/import/tvm" -Method POST -WebSession $ws `
        -Form @{ company_id = $companyId; csrf_token = $token; csv = Get-Item $csvPath } `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $imports = (Probe @('imports', "$companyId")).imports
    Check 'E2E: importación registrada' ($imports.Count -eq 1) "n=$($imports.Count)"
    $importId = [int]$imports[0].id
    Check 'E2E: importación completada' ($imports[0].status -eq 'done') $imports[0].status
    Check 'E2E: 3 CVEs importados' ([int]$imports[0].rows_imported -eq 3) "$($imports[0].rows_imported)"

    # --- crear casos (botón manual, todos los CVE) ---
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create" -Method POST -WebSession $ws `
        -Body @{ import_id = $importId; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $cases = (Probe @('cases', "$companyId")).cases
    Check 'E2E: 3 casos creados' ($cases.Count -eq 3) "n=$($cases.Count)"
    $criticalCase = $cases | Where-Object { $_.cve_id -eq 'CVE-2026-21589' }
    Check 'E2E: prioridad crítica por CVSS+EPSS' ($criticalCase.priority -eq 'critical') $criticalCase.priority
    Check 'E2E: estado inicial Detectada' (($cases | Where-Object { $_.status -ne 'detected' }).Count -eq 0)
    Check 'E2E: fecha objetivo guardada' (-not [string]::IsNullOrWhiteSpace([string]$criticalCase.due_date)) "$($criticalCase.due_date)"
    $criticalId = [int]$criticalCase.id
    $firstSeenImport = [int]$criticalCase.last_seen_import_id

    # --- idempotencia: repetir la creación ---
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create" -Method POST -WebSession $ws `
        -Body @{ import_id = $importId; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $casesAgain = (Probe @('cases', "$companyId")).cases
    Check 'E2E: repetir creación no duplica' ($casesAgain.Count -eq 3) "n=$($casesAgain.Count)"

    # --- riesgo aceptado sin motivo: debe rechazarse ---
    $riskCase = $cases | Where-Object { $_.cve_id -eq 'CVE-2026-96951' }
    $riskResp = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/update" -Method POST -WebSession $ws `
        -Body @{
            case_id = [int]$riskCase.id; status = 'risk_accepted'; priority = '';
            due_date = [string]$riskCase.due_date; assignee_name = ''; external_ticket = '';
            accepted_reason = ''; accepted_until = ''; comment = '';
            verification_comment = ''; verification_reference = ''; csrf_token = $token
        } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    $riskAfter = (Probe @('case', [string]$riskCase.id)).case
    Check 'E2E: riesgo aceptado exige motivo' ($riskResp.Content -match 'exige un motivo') 'sin mensaje de error'
    Check 'E2E: estado no cambia si falta motivo' ($riskAfter.status -eq 'detected') $riskAfter.status

    # --- cierre verificado con evidencia manual ---
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/update" -Method POST -WebSession $ws `
        -Body @{
            case_id = $criticalId; status = 'resolved_verified'; priority = '';
            due_date = [string]$criticalCase.due_date; assignee_name = 'Alex';
            external_ticket = 'INC-E2E-1'; accepted_reason = ''; accepted_until = '';
            comment = 'Cierre E2E'; verification_comment = 'Comprobado en el entorno de pruebas';
            verification_reference = 'E2E-REF-1'; csrf_token = $token
        } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $closed = Probe @('case', "$criticalId")
    Check 'E2E: cierre verificado' ($closed.case.status -eq 'resolved_verified') $closed.case.status
    Check 'E2E: verificación marcada como manual' ($closed.case.verification_kind -eq 'manual') $closed.case.verification_kind
    Check 'E2E: evidencia de verificación guardada' (($closed.evidence | Where-Object { $_.kind -eq 'verification' }).Count -eq 1)
    Check 'E2E: evento de cambio de estado' (($closed.events | Where-Object { $_.event_type -eq 'status' }).Count -ge 1)
    Check 'E2E: responsable guardado' ($closed.case.assignee_name -eq 'Alex') $closed.case.assignee_name

    # --- paneles inline (sin recargar) ---
    $casePanel = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/panel" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E panel: fragmento del caso' ($casePanel.StatusCode -eq 200 -and $casePanel.Content -match 'Guardar cambios') "status=$($casePanel.StatusCode)"
    Check 'E2E panel: pestañas de la ficha' (
        $casePanel.Content -match 'data-vm-tab="summary"' -and
        $casePanel.Content -match 'data-vm-tab="remediation"' -and
        $casePanel.Content -match 'data-vm-tab="assets"'
    ) 'faltan las pestañas internas'
    Check 'E2E panel: playbooks y nota rápida' (
        $casePanel.Content -match 'Playbooks de remediación' -and
        $casePanel.Content -match 'Añadir nota o evidencia'
    ) 'faltan playbooks o nota rápida'
    $cvePanel = Invoke-WebRequest -Uri "$base/index.php/modules/cve/detail/CVE-2026-21589/panel" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E panel: ficha del CVE' ($cvePanel.StatusCode -eq 200) "status=$($cvePanel.StatusCode)"
    $casePage = Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm&company=$companyId&case=$criticalId" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E panel: detalle embebido sin errores' ($casePage.StatusCode -eq 200 -and $casePage.Content -match 'Historial') "status=$($casePage.StatusCode)"

    # --- segunda importación SIN el CVE cerrado ---
    $csv2 = Join-Path $tmp 'tvm-2.csv'
    @(
        'Vulnerabilities Export,31 Oct 2026 09:55 PM +00:00',
        'Name,Severity,CVSS v3,Epss score,Age (days),Published,First detected,Updated,Has Exploit,Has Known Threats,Has Associated Alerts,Related Software,Exposed Machines,Description,Status',
        'CVE-2026-00001,Low,3.1,0.00100,3,"29 Oct, 2026","29 Oct, 2026","30 Oct, 2026",False,False,False,nginx:nginx,0,"Otra vulnerabilidad",Fixed'
    ) | Set-Content -Path $csv2 -Encoding utf8
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/import/tvm" -Method POST -WebSession $ws `
        -Form @{ company_id = $companyId; csrf_token = $token; csv = Get-Item $csv2 } `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $imports2 = (Probe @('imports', "$companyId")).imports
    $importId2 = [int]$imports2[0].id
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create" -Method POST -WebSession $ws `
        -Body @{ import_id = $importId2; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $closedAgain = (Probe @('case', "$criticalId")).case
    Check 'E2E: importación sin el CVE no cierra ni altera' ($closedAgain.status -eq 'resolved_verified') $closedAgain.status
    Check 'E2E: la observación del caso cerrado no cambia' ([int]$closedAgain.last_seen_import_id -eq $firstSeenImport) "$($closedAgain.last_seen_import_id)"

    # --- Fase 3: ausente en el último TVM (sin cerrar nada) ---
    $absentQueue = Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm&company=$companyId" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase3: aviso de ausente en la cola' ($absentQueue.Content -match 'No aparece en la última importación') 'sin marca de ausente'
    $absentPanel = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$([int]$riskCase.id)/panel" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase3: aviso de ausente en la ficha' ($absentPanel.Content -match 'No aparece en la última importación') 'sin aviso en la ficha'
    $riskStillOpen = (Probe @('case', [string]$riskCase.id)).case
    Check 'E2E fase3: ausente no cierra el caso' ($riskStillOpen.status -eq 'detected') $riskStillOpen.status

    # --- tercera importación CON el CVE cerrado ---
    $csv3 = Join-Path $tmp 'tvm-3.csv'
    @(
        'Vulnerabilities Export,01 Nov 2026 09:55 PM +00:00',
        'Name,Severity,CVSS v3,Epss score,Age (days),Published,First detected,Updated,Has Exploit,Has Known Threats,Has Associated Alerts,Related Software,Exposed Machines,Description,Status',
        'CVE-2026-21589,Critical,9.3,0.99477,40,"05 Oct, 2026","17 Oct, 2026","31 Oct, 2026",True,False,False,atlassian:jira,1,"Acceso a ficheros",RemediationRequired'
    ) | Set-Content -Path $csv3 -Encoding utf8
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/import/tvm" -Method POST -WebSession $ws `
        -Form @{ company_id = $companyId; csrf_token = $token; csv = Get-Item $csv3 } `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $imports3 = (Probe @('imports', "$companyId")).imports
    $importId3 = [int]$imports3[0].id
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create" -Method POST -WebSession $ws `
        -Body @{ import_id = $importId3; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $reappeared = Probe @('case', "$criticalId")
    Check 'E2E: reaparecer no reabre solo' ($reappeared.case.status -eq 'resolved_verified') $reappeared.case.status
    Check 'E2E: evento de reobservación' (($reappeared.events | Where-Object { $_.event_type -eq 'reobserved' }).Count -ge 1)
    $totalCases = (Probe @('cases', "$companyId")).cases.Count
    Check 'E2E: sin casos duplicados al final' ($totalCases -eq 3) "n=$totalCases"

    # --- casos desde CVEs asignados en Mis CVE (sin importar CSV) ---
    $seed = Probe @('seed-assignment', "$companyId", 'CVE-2030-4242', 'CVE-2026-00001')
    Check 'E2E Mis CVE: asignaciones de prueba sembradas' ($seed.seeded.Count -eq 2) "$($seed.seeded.Count)"

    $lowBefore = (Probe @('cases', "$companyId")).cases | Where-Object { $_.cve_id -eq 'CVE-2026-00001' }
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create-from-group" -Method POST -WebSession $ws `
        -Body @{ company_id = $companyId; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $casesFromGroup = (Probe @('cases', "$companyId")).cases
    $catalogCase = $casesFromGroup | Where-Object { $_.cve_id -eq 'CVE-2030-4242' }
    Check 'E2E Mis CVE: caso creado desde el catálogo' ($null -ne $catalogCase) 'no existe'
    Check 'E2E Mis CVE: origen catalog' ($catalogCase.source -eq 'catalog') $catalogCase.source
    Check 'E2E Mis CVE: prioridad crítica del catálogo' ($catalogCase.priority -eq 'critical') $catalogCase.priority
    Check 'E2E Mis CVE: fecha objetivo guardada' (-not [string]::IsNullOrWhiteSpace([string]$catalogCase.due_date)) "$($catalogCase.due_date)"
    Check 'E2E Mis CVE: solo crea los que faltan' ($casesFromGroup.Count -eq 4) "n=$($casesFromGroup.Count)"

    $lowAfter = $casesFromGroup | Where-Object { $_.cve_id -eq 'CVE-2026-00001' }
    Check 'E2E Mis CVE: no altera un caso de TVM' (
        $lowAfter.status -eq $lowBefore.status -and
        $lowAfter.priority -eq $lowBefore.priority -and
        [int]$lowAfter.last_seen_import_id -eq [int]$lowBefore.last_seen_import_id
    ) "antes=$($lowBefore.status)/$($lowBefore.priority) ahora=$($lowAfter.status)/$($lowAfter.priority)"

    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create-from-group" -Method POST -WebSession $ws `
        -Body @{ company_id = $companyId; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $casesFinal = (Probe @('cases', "$companyId")).cases
    Check 'E2E Mis CVE: repetir no duplica' ($casesFinal.Count -eq 4) "n=$($casesFinal.Count)"

    # --- información del CVE debajo del caso (ficha + fallback IA) ---
    $catalogCaseId = [int]$catalogCase.id
    $catalogInfo = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$catalogCaseId/cve-info" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E info CVE: ficha del catálogo incrustada' ($catalogInfo.StatusCode -eq 200 -and $catalogInfo.Content -match 'CVE-2030-4242') "status=$($catalogInfo.StatusCode)"

    $null = Probe @('seed-assignment-raw', "$companyId", 'CVE-2030-7777')
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/create-from-group" -Method POST -WebSession $ws `
        -Body @{ company_id = $companyId; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $rawCase = (Probe @('cases', "$companyId")).cases | Where-Object { $_.cve_id -eq 'CVE-2030-7777' }
    Check 'E2E info CVE: caso sin catálogo creado' ($null -ne $rawCase) 'no existe'
    $rawCaseId = [int]$rawCase.id

    $fallbackInfo = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/cve-info" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E info CVE: fallback sin datos de catálogo' ($fallbackInfo.StatusCode -eq 200 -and $fallbackInfo.Content -match 'No hay datos de catálogo') "status=$($fallbackInfo.StatusCode)"

    $reportResp = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/ai-report" -Method POST -WebSession $ws `
        -Body @{ no_ai = 1; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 60
    $reportId1 = [regex]::Match($reportResp.Content, 'Informe #(\d+)').Groups[1].Value
    Check 'E2E info CVE: informe local generado' ($reportResp.StatusCode -eq 200 -and $reportId1 -ne '' -and $reportResp.Content -match 'CVE-2030-7777') "status=$($reportResp.StatusCode) id=$reportId1"

    $reportResp2 = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/ai-report" -Method POST -WebSession $ws `
        -Body @{ no_ai = 1; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 60
    $reportId2 = [regex]::Match($reportResp2.Content, 'Informe #(\d+)').Groups[1].Value
    Check 'E2E info CVE: reutiliza el informe existente' ($reportId1 -ne '' -and $reportId1 -eq $reportId2) "primero=$reportId1 segundo=$reportId2"

    $fallbackAfter = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/cve-info" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E info CVE: ofrece ver el informe existente' ($fallbackAfter.Content -match 'Ver informe del CVE') 'sin botón de informe'

    # --- plan de Remediation vinculado a la empresa ---
    $seedPlan = Probe @('seed-remediation-plan', "$companyId", 'CVE-2026-21589')
    Check 'E2E plan: organización y tarea sembradas' ([int]$seedPlan.org_id -gt 0) "org=$($seedPlan.org_id)"
    $planResp = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E plan: visible en el caso' ($planResp.StatusCode -eq 200 -and $planResp.Content -match 'Paso 1: aplicar parche') "status=$($planResp.StatusCode)"
    Check 'E2E plan: enlaza con la tarea' ($planResp.Content -match 'Abrir tarea') 'sin enlace a la tarea'
    $vmPage = Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm&company=$companyId" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E plan: etiqueta Plan en la cola' ($vmPage.Content -match 'data-vm-plan-badge') 'sin etiqueta en la cola'
    Check 'E2E productos: columna Producto en la cola' ($vmPage.Content -match '>Producto<') 'sin columna Producto'
    Check 'E2E productos: pares del CSV visibles' ($vmPage.Content -match 'nginx:nginx' -and $vmPage.Content -match 'atlassian:jira') 'no se muestran productos importados'
    $searchPage = Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm&company=$companyId&vm_q=nginx" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E productos: búsqueda por producto' ($searchPage.Content -match 'CVE-2026-00001') 'la búsqueda no encuentra por producto'
    Check 'E2E navegación: mesa de trabajo y menú Más' (
        $vmPage.Content -match 'Mesa de trabajo' -and
        $vmPage.Content -match 'CVE-2026-00001'
    ) 'la navegación nueva no se pinta'
    $softwarePage = Invoke-WebRequest -Uri "$base/index.php/modules/cve?tab=vm&company=$companyId&vm_group=software" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase3: agrupación por software' (
        $softwarePage.Content -match 'atlassian:jira' -and
        $softwarePage.Content -match 'nginx:nginx' -and
        $softwarePage.Content -match 'Por CVE'
    ) 'los grupos de software no se pintan'

    # --- guardar plan desde una conversación de CVE (sin tarea) ---
    $seedChat = Probe @('seed-remediation-chat', "$companyId", 'CVE-2030-4242')
    Check 'E2E plan: chat de CVE sembrado' ([int]$seedChat.chat_id -gt 0) "chat=$($seedChat.chat_id)"
    $saveFromChat = Invoke-WebRequest -Uri "$base/index.php/modules/remediation/tasks/plan" -Method POST -WebSession $ws `
        -Body @{
            chat_id = [int]$seedChat.chat_id; org_id = $companyId; cve_id = 'CVE-2030-4242';
            content = "# Plan desde chat`n`nPaso CHAT: aplicar mitigación."; csrf_token = $token
        } -UseBasicParsing -TimeoutSec 30
    $saveJson = $saveFromChat.Content | ConvertFrom-Json
    Check 'E2E plan: guardar desde chat crea la tarea' ($saveJson.success -eq $true -and [int]$saveJson.task_id -gt 0) $saveFromChat.Content
    $planFromChat = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$catalogCaseId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E plan: visible tras guardar desde chat' ($planFromChat.Content -match 'Paso CHAT') 'no aparece en el caso'

    # --- guardar de nuevo sobre la tarea existente: anexa, no machaca ---
    $saveAgain = Invoke-WebRequest -Uri "$base/index.php/modules/remediation/tasks/plan" -Method POST -WebSession $ws `
        -Body @{
            task_id = [int]$saveJson.task_id;
            content = "Anexo TASK: segunda parte."; csrf_token = $token
        } -UseBasicParsing -TimeoutSec 30
    $saveAgainJson = $saveAgain.Content | ConvertFrom-Json
    Check 'E2E plan: guardar en tarea existente' ($saveAgainJson.success -eq $true) $saveAgain.Content
    $planAfter = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$catalogCaseId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E plan: anexa sin machacar el plan previo' ($planAfter.Content -match 'Paso CHAT' -and $planAfter.Content -match 'Anexo TASK') 'contenido no concatenado'

    # --- guardar una respuesta del chat directamente desde el caso ---
    $null = Probe @('seed-remediation-chat', "$companyId", 'CVE-2030-7777')
    $preUnsaved = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E plan: detecta respuestas sin guardar' ($preUnsaved.Content -match 'aún no se han guardado' -and $preUnsaved.Content -match 'data-vm-plan-save') 'no se detecta el aviso'
    $saveUnsaved = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/remediation-save" -Method POST -WebSession $ws `
        -Body @{ csrf_token = $token } -UseBasicParsing -TimeoutSec 60
    Check 'E2E plan: guardado desde el propio caso' ($saveUnsaved.Content -match 'Paso AUTO') 'no aparece el contenido guardado'
    $postUnsaved = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$rawCaseId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E plan: respuesta guardada visible y sin aviso' ($postUnsaved.Content -match 'Paso AUTO' -and $postUnsaved.Content -notmatch 'aún no se han guardado') 'aviso persistente o plan ausente'

    # --- Fase 2: checklist interactiva del plan ---
    $checkSeed = Probe @('seed-plan-checklist', "$companyId", 'CVE-2026-21589')
    Check 'E2E fase2: checklist sembrada' ([int]$checkSeed.task_id -gt 0) "task=$($checkSeed.task_id)"
    $planChecks = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase2: checklist visible y contada' (
        $planChecks.Content -match 'data-plan-check' -and
        $planChecks.Content -match 'Checklist: 0/2'
    ) 'sin checklist o contador'
    $checkKey = [regex]::Match($planChecks.Content, 'data-item-key="([a-f0-9]+)"').Groups[1].Value
    Check 'E2E fase2: clave estable del elemento' ($checkKey -ne '') 'sin clave'
    $toggle = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/plan-check" -Method POST -WebSession $ws `
        -Body @{ task_id = [int]$checkSeed.task_id; item_key = $checkKey; checked = '1'; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase2: marcar elemento devuelve JSON' ($toggle.Content -match '"success":true') $toggle.Content
    $planChecked = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/remediation-plan" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase2: estado de checklist persistido' ($planChecked.Content -match 'Checklist: 1/2') 'el contador no cambia'

    # --- Fase 2: nota fijada como punto clave ---
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/evidence" -Method POST -WebSession $ws `
        -Body @{ case_id = $criticalId; kind = 'note'; comment = 'Nota fijable E2E'; reference = 'E2E-PIN'; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    $casePin = Probe @('case', "$criticalId")
    $noteRow = $casePin.evidence | Where-Object { $_.comment -eq 'Nota fijable E2E' } | Select-Object -Last 1
    Check 'E2E fase2: nota creada' ($null -ne $noteRow) 'sin nota'
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/evidence/pin" -Method POST -WebSession $ws `
        -Body @{ evidence_id = [int]$noteRow.id; pinned = '1'; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    $panelPinned = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/panel" -WebSession $ws -UseBasicParsing -TimeoutSec 30
    Check 'E2E fase2: punto clave visible' (
        $panelPinned.Content -match 'Puntos clave' -and
        $panelPinned.Content -match 'Nota fijable E2E'
    ) 'no aparece la nota fijada'
    $casePin2 = Probe @('case', "$criticalId")
    Check 'E2E fase2: evento de nota fijada' (($casePin2.events | Where-Object { $_.event_type -eq 'evidence_pin' }).Count -ge 1) 'sin evento'

    # --- Fase 2: playbooks auditados ---
    $playbookResp = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/playbook" -Method POST -WebSession $ws `
        -Body @{ playbook = 'patch'; csrf_token = $token } `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Check 'E2E fase2: playbook abre el asistente con el prompt' (
        $playbookResp.StatusCode -eq 200 -and
        $playbookResp.Content -match 'Actúa como analista de vulnerabilidades senior' -and
        $playbookResp.Content -match 'CVE-2026-21589'
    ) "status=$($playbookResp.StatusCode)"
    $casePb = Probe @('case', "$criticalId")
    Check 'E2E fase2: playbook auditado' (
        ($casePb.events | Where-Object { $_.event_type -eq 'ai_prompt' -and $_.new_value -eq 'patch' }).Count -ge 1
    ) 'sin evento ai_prompt'

    # --- hallazgos por activo ---
    $findBase = @{
        source = 'manual'; status = 'detected'; environment = 'Producción';
        first_detected_at = '2026-10-01'; last_detected_at = '2026-10-30';
        notes = ''; csrf_token = $token
    }
    $f1Body = $findBase.Clone()
    $f1Body['finding_id'] = 0
    $f1Body['asset_or_service'] = 'srv-01'
    $f1Body['product'] = 'Apache HTTP Server'
    $f1Body['product_version'] = '2.4.58'
    $f1Body['owner_name'] = 'Sistemas'
    $f1 = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/findings/save" -Method POST -WebSession $ws `
        -Body $f1Body -UseBasicParsing -TimeoutSec 30
    Check 'E2E hallazgos: primer activo guardado' ($f1.Content -match 'srv-01') 'no aparece srv-01'
    $f2Body = $findBase.Clone()
    $f2Body['finding_id'] = 0
    $f2Body['asset_or_service'] = 'api-clientes'
    $f2Body['product'] = 'PHP'
    $f2Body['product_version'] = ''
    $f2Body['owner_name'] = 'Aplicaciones'
    $f2Body['status'] = 'mitigated'
    $f2 = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/findings/save" -Method POST -WebSession $ws `
        -Body $f2Body -UseBasicParsing -TimeoutSec 30
    Check 'E2E hallazgos: segundo activo guardado' ($f2.Content -match 'api-clientes') 'no aparece api-clientes'
    $findingsList = (Probe @('findings', "$criticalId")).findings
    Check 'E2E hallazgos: varios activos por CVE' ($findingsList.Count -eq 3) "n=$($findingsList.Count)"
    $mitigatedFinding = $findingsList | Where-Object { $_.asset_or_service -eq 'api-clientes' }
    Check 'E2E hallazgos: estado propio por activo' ($mitigatedFinding.status -eq 'mitigated') $mitigatedFinding.status

    $badBody = $findBase.Clone()
    $badBody['finding_id'] = 0
    $badBody['asset_or_service'] = 'fecha-mala'
    $badBody['first_detected_at'] = '1900-01-01'
    $badBody['product'] = 'x'
    $badBody['product_version'] = ''
    $badBody['owner_name'] = ''
    $badFinding = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/$criticalId/findings/save" -Method POST -WebSession $ws `
        -Body $badBody -UseBasicParsing -TimeoutSec 30
    Check 'E2E hallazgos: fecha inválida rechazada' ($badFinding.Content -match 'no es válida') 'no se rechazó'
    $afterBad = (Probe @('findings', "$criticalId")).findings
    Check 'E2E hallazgos: el rechazo no crea registros' ($afterBad.Count -eq 3) "n=$($afterBad.Count)"

    # --- excepción completa (aprobador + controles + caducidad) ---
    $future = (Get-Date).AddDays(30).ToString('yyyy-MM-dd')
    $todayIso = (Get-Date).ToString('yyyy-MM-dd')
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/update" -Method POST -WebSession $ws `
        -Body @{
            case_id = [int]$riskCase.id; status = 'risk_accepted'; priority = '';
            due_date = [string]$riskCase.due_date; assignee_name = 'Alex'; external_ticket = '';
            accepted_reason = 'Cambio planificado'; accepted_until = $future;
            accepted_by = 'Alex (CISO)'; accepted_approved_at = $todayIso;
            accepted_controls = 'WAF y segmentación de red'; comment = 'Excepción E2E';
            verification_comment = ''; verification_reference = ''; csrf_token = $token
        } -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
    $excCase = (Probe @('case', [string]$riskCase.id)).case
    Check 'E2E excepción: estado aceptado' ($excCase.status -eq 'risk_accepted') $excCase.status
    Check 'E2E excepción: aprobador y controles guardados' (
        -not [string]::IsNullOrWhiteSpace([string]$excCase.accepted_by) -and
        -not [string]::IsNullOrWhiteSpace([string]$excCase.accepted_controls) -and
        ([string]$excCase.accepted_approved_at) -like "$todayIso*"
    ) "by=$($excCase.accepted_by) controls=$($excCase.accepted_controls) aprobado=$($excCase.accepted_approved_at) esperado=$todayIso"

    # --- estado ampliado del flujo ---
    $assignedOk = $false
    try {
        $assignResp = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/update" -Method POST -WebSession $ws `
            -Body @{
                case_id = [int]$riskCase.id; status = 'assigned'; priority = '';
                due_date = [string]$riskCase.due_date; assignee_name = 'Alex'; external_ticket = '';
                accepted_reason = ''; accepted_until = ''; accepted_by = '';
                accepted_approved_at = ''; accepted_controls = ''; comment = 'Asignada E2E';
                verification_comment = ''; verification_reference = ''; csrf_token = $token
            } -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5
        $assignedCase = (Probe @('case', [string]$riskCase.id)).case
        $assignedOk = ($assignedCase.status -eq 'assigned')
    } catch {
        $assignedOk = $false
    }
    Check 'E2E estados: Asignada aceptada' $assignedOk 'no se guardó el estado assigned'

    # --- Fase 3: acciones en lote ---
    $bulkStatusBody = 'company_id=' + $companyId +
        '&action=status&bulk_status=in_progress' +
        '&csrf_token=' + [uri]::EscapeDataString($token) +
        '&case_ids%5B%5D=' + [int]$riskCase.id +
        '&case_ids%5B%5D=' + [int]$catalogCaseId
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/bulk" -Method POST -WebSession $ws `
        -Body $bulkStatusBody -ContentType 'application/x-www-form-urlencoded' `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $casesBulk = (Probe @('cases', "$companyId")).cases
    $bulkOne = $casesBulk | Where-Object { [int]$_.id -eq [int]$riskCase.id }
    $bulkTwo = $casesBulk | Where-Object { [int]$_.id -eq [int]$catalogCaseId }
    Check 'E2E fase3: estado aplicado en lote' (
        $bulkOne.status -eq 'in_progress' -and $bulkTwo.status -eq 'in_progress'
    ) "uno=$($bulkOne.status) dos=$($bulkTwo.status)"

    $bulkNoteBody = 'company_id=' + $companyId +
        '&action=note&bulk_note=' + [uri]::EscapeDataString('Nota de lote E2E') +
        '&csrf_token=' + [uri]::EscapeDataString($token) +
        '&case_ids%5B%5D=' + [int]$riskCase.id
    $null = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/bulk" -Method POST -WebSession $ws `
        -Body $bulkNoteBody -ContentType 'application/x-www-form-urlencoded' `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Start-Sleep -Milliseconds 300
    $caseBulk = Probe @('case', [string][int]$riskCase.id)
    Check 'E2E fase3: nota común en lote' (
        ($caseBulk.evidence | Where-Object { $_.comment -eq 'Nota de lote E2E' }).Count -ge 1
    ) 'sin evidencia de lote'
    Check 'E2E fase3: evento de cambio en lote' (
        ($caseBulk.events | Where-Object { $_.event_type -eq 'status' -and $_.comment -eq 'Cambio en lote' }).Count -ge 1
    ) 'sin evento de lote'

    $bulkCloseBody = 'company_id=' + $companyId +
        '&action=status&bulk_status=resolved_verified' +
        '&csrf_token=' + [uri]::EscapeDataString($token) +
        '&case_ids%5B%5D=' + [int]$riskCase.id
    $rejectBulk = Invoke-WebRequest -Uri "$base/index.php/modules/cve/vm/bulk" -Method POST -WebSession $ws `
        -Body $bulkCloseBody -ContentType 'application/x-www-form-urlencoded' `
        -UseBasicParsing -TimeoutSec 60 -MaximumRedirection 5
    Check 'E2E fase3: el cierre no se aplica en lote' ($rejectBulk.Content -match 'se hacen caso a caso') 'no se rechazó'
    $afterReject = (Probe @('case', [string][int]$riskCase.id)).case
    Check 'E2E fase3: el estado no cambia tras rechazo' ($afterReject.status -eq 'in_progress') $afterReject.status
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Start-Sleep -Milliseconds 500
    foreach ($name in $names) {
        $dst = Join-Path $storage $name
        if (Test-Path $dst) { Remove-Item $dst -Force }
        $backup = Join-Path $tmp $name
        if (Test-Path $backup) { Copy-Item $backup $dst -Force }
    }
    if (Test-Path $tmp) {
        for ($i = 0; $i -lt 10 -and (Test-Path $tmp); $i++) {
            Start-Sleep -Milliseconds 300
            try {
                Remove-Item $tmp -Recurse -Force -ErrorAction Stop
            } catch {
                # El servidor o el indexador pueden tardar en soltar el CSV.
            }
        }
    }
}

Write-Host ''
if ($fail -gt 0) {
    Write-Host "RESULTADO: $fail comprobación(es) fallidas" -ForegroundColor Red
    exit 1
}
Write-Host 'RESULTADO: OK' -ForegroundColor Green
exit 0
