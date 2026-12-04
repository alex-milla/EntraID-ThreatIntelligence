<?php
/**
 * Vista: CVE — inventario de software (Fase 1).
 * Variables: $isAdmin, $tab, $groups, $software, $stats, $selectedGroup,
 *            $q, $editSoftware, $editGroup, $dbError
 */

$sw = is_array($editSoftware) ? $editSoftware : [];
$swId = (int)($sw['id'] ?? 0);
$showSoftwareForm = $isAdmin && $editSoftware !== null;

$gr = is_array($editGroup) ? $editGroup : [];
$grId = (int)($gr['id'] ?? 0);
$showGroupForm = $isAdmin && $editGroup !== null;
$showImportForm = $isAdmin && $tab === 'software' && !empty($showImportForm);
$autoMatchedCves = is_array($autoMatchedCves ?? null) ? $autoMatchedCves : [];

$criticalityLabels = [
    'critical' => 'Crítica',
    'high'     => 'Alta',
    'medium'   => 'Media',
    'low'      => 'Baja',
    'info'     => 'Informativa',
];
$criticalityClasses = [
    'critical' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
    'high'     => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300',
    'medium'   => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300',
    'low'      => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300',
    'info'     => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300',
];

$dbBytes = (int)($stats['db_size'] ?? 0);
$dbSizeLabel = $dbBytes <= 0
    ? '0 KB'
    : ($dbBytes >= 1048576 ? number_format($dbBytes / 1048576, 1) . ' MB' : number_format($dbBytes / 1024, 1) . ' KB');

$aiReports = is_array($aiReports ?? null) ? $aiReports : [];
$llmProfiles = is_array($llmProfiles ?? null) ? $llmProfiles : [];
$llmConfigured = !empty($llmConfigured);
$aiStatusLabels = [
    'pending' => 'En cola',
    'running' => 'Generando',
    'done'    => 'Listo',
    'error'   => 'Error IA',
];
$aiStatusClasses = [
    'pending' => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300',
    'running' => 'bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-300',
    'done'    => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300',
    'error'   => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
];
?>

<?php
$flashData = flash();
foreach ($flashData as $type => $msg):
    $colors = match($type) {
        'success' => 'text-green-600 bg-green-50 dark:bg-green-900/20',
        'warning' => 'text-amber-600 bg-amber-50 dark:bg-amber-900/20',
        'error'   => 'text-red-600 bg-red-50 dark:bg-red-900/20',
        default   => 'text-blue-600 bg-blue-50 dark:bg-blue-900/20',
    };
?>
    <div class="mb-4 px-4 py-3 rounded-lg text-sm <?= $colors ?>"><?= e($msg) ?></div>
<?php endforeach; ?>

<div class="no-print mb-6 flex items-start justify-between gap-4 flex-wrap">
    <div>
        <h1 class="text-xl font-semibold">CVE</h1>
        <p class="text-sm text-ink-muted mt-1">
            Catálogo público de CVEs e inventario de software de tus entornos. Actualiza el catálogo de forma
            incremental y sincroniza cada producto desde su CPE.
        </p>
    </div>
    <?php if ($isAdmin): ?>
        <a href="<?= base_url('admin/apis') ?>"
           class="inline-flex items-center gap-2 px-3 py-2 border border-line text-sm font-medium rounded-lg hover:bg-muted transition-colors">
            <i class="material-icons icon-16" aria-hidden="true">settings</i>
            Configurar fuentes
        </a>
    <?php endif; ?>
</div>

<?php require __DIR__ . '/_tabs.php'; ?>
<?php
// Empresas y grupos de aplicaciones son dos listas independientes.
$allGroups = is_array($groups ?? null) ? $groups : [];
$companyGroups = array_values(array_filter(
    $allGroups,
    static fn(array $g): bool => (string)($g['kind'] ?? '') === 'company'
));
$applicationGroups = array_values(array_filter(
    $allGroups,
    static fn(array $g): bool => (string)($g['kind'] ?? 'application') !== 'company'
        && (string)($g['kind'] ?? 'application') !== 'root'
));
$companyNamesById = [];
foreach ($companyGroups as $companyRow) {
    $companyNamesById[(int)$companyRow['id']] = (string)$companyRow['name'];
}
?>

<?php if (!empty($dbError)): ?>
    <div class="bg-surface rounded-xl border border-danger-border p-6">
        <h2 class="text-sm font-semibold text-danger mb-2">No se pudo abrir la base de datos de CVEs</h2>
        <p class="text-sm text-ink-muted"><?= e($dbError) ?></p>
        <p class="text-xs text-ink-soft mt-3">
            Comprueba que el directorio <code class="font-mono">storage/</code> tenga permisos de escritura.
            La ruta configurada es <code class="font-mono"><?= e(CVE_DB_PATH) ?></code>.
        </p>
    </div>
<?php elseif ($tab === 'import'): ?>
    <?php require __DIR__ . '/import.php'; ?>
<?php elseif ($tab === 'feed'): ?>
    <?php require __DIR__ . '/feed.php'; ?>
<?php elseif ($tab === 'vm'): ?>
    <?php require __DIR__ . '/vm.php'; ?>
<?php elseif ($tab === 'catalog'): ?>
    <?php
    $syncStatus = (string)($syncState['status'] ?? 'idle');
    $syncRunning = in_array($syncStatus, ['queued', 'running'], true);
    $syncProcessed = (int)($syncState['processed'] ?? 0);
    $syncTotal = (int)($syncState['total'] ?? 0);
    $syncPct = $syncTotal > 0 ? min(100, (int)round($syncProcessed / $syncTotal * 100)) : 0;
    $syncMessage = (string)($syncState['message'] ?? '');
    $syncUpdated = (string)($syncState['updated_at'] ?? '');
    $syncAge = 0;
    if ($syncUpdated !== '') {
        $ts = str_contains($syncUpdated, 'T') ? strtotime($syncUpdated) : strtotime($syncUpdated . ' UTC');
        $syncAge = $ts !== false ? max(0, time() - $ts) : 0;
    }
    $showStep = $isAdmin && $syncRunning && $syncAge > 30;
    $severityClasses = [
        'Critical' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
        'High'     => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300',
        'Medium'   => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300',
        'Low'      => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300',
    ];
    $baseQuery = array_merge($catalogFilters, ['tab' => 'catalog']);
    $hasCatalogFilters = !empty($catalogFilters['q'])
        || !empty($catalogFilters['severity'])
        || !empty($catalogFilters['product'])
        || !empty($catalogFilters['kev'])
        || (string)($catalogFilters['epss_min'] ?? '') !== ''
        || (int)($catalogFilters['software_id'] ?? 0) > 0
        || !empty($catalogFilters['mine'])
        || (string)($catalogFilters['sort'] ?? 'published') !== 'published'
        || !empty($catalogFilters['cves']);
    ?>

    <div id="cve-sync-box" class="card p-5 mb-6">
        <div class="flex items-start justify-between gap-4 flex-wrap">
            <div class="min-w-0">
                <div class="flex items-center gap-2">
                    <h2 class="text-sm font-semibold">Catálogo de CVEs</h2>
                    <span id="cve-sync-status" class="inline-flex px-2 py-0.5 text-[10px] rounded-full <?= $syncRunning ? 'bg-brand-100 text-brand-700 dark:bg-brand-900 dark:text-brand-300' : 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300' ?>">
                        <?= $syncRunning ? 'Sincronizando' : e(ucfirst($syncStatus)) ?>
                    </span>
                </div>
                <p id="cve-sync-message" class="text-xs text-ink-muted mt-1">
                    <?= e($syncMessage !== '' ? $syncMessage : 'Actualiza con CVE.org: delta diario, revalidación y CVEs incompletos.') ?>
                </p>
                <p class="text-xs text-ink-soft mt-1">
                    <?php if (!empty($syncState['last_success_at'])): ?>
                        Última sincronización correcta: <?= e(format_date((string)$syncState['last_success_at'])) ?>.
                    <?php else: ?>
                        Todavía no se ha completado ninguna sincronización.
                    <?php endif; ?>
                    <?php if ($syncRunning && $syncAge > 30): ?>
                        <span class="text-warning">Sin progreso reciente; pulsa «Continuar» para retomar la descarga.</span>
                    <?php endif; ?>
                </p>
            </div>
            <?php if ($isAdmin): ?>
                <div class="flex items-center gap-2 flex-wrap">
                    <button type="button" id="cve-start-btn" onclick="startCveSync('auto')"
                            title="Delta diario de CVE.org + revalidación de una tanda + CVEs incompletos."
                            class="<?= $syncRunning ? 'hidden' : 'inline-flex' ?> items-center gap-2 px-3 py-2 bg-brand-500 hover:bg-brand-600 text-white text-sm font-medium rounded-lg transition-colors">
                        <i class="material-icons icon-16" aria-hidden="true">sync</i>
                        Actualizar catálogo
                    </button>
                    <details class="relative">
                        <summary class="list-none cursor-pointer inline-flex items-center px-2 py-2 text-xs text-gray-400 hover:text-brand-500 transition-colors"
                                 style="list-style:none" title="Otras fuentes y opciones">
                            Avanzado
                            <i class="material-icons icon-14 align-middle" aria-hidden="true">expand_more</i>
                        </summary>
                        <div class="absolute right-0 mt-1 z-30 w-56 card shadow-xl p-1 text-xs">
                            <button type="button" onclick="startCveSync('kev')"
                                    class="w-full text-left px-3 py-2 rounded-lg text-ink-muted hover:bg-muted"
                                    title="Actualiza solo CISA KEV y EPSS.">
                                KEV / EPSS
                            </button>
                            <button type="button" onclick="startCveSync('full')"
                                    class="w-full text-left px-3 py-2 rounded-lg text-ink-muted hover:bg-muted"
                                    title="Vuelve a descargar el catálogo completo desde NVD. Solo si es necesario.">
                                Reconstruir desde NVD
                            </button>
                        </div>
                    </details>
                    <button type="button" id="cve-cancel-btn" onclick="cancelCveSync()"
                            class="<?= $syncRunning ? 'inline-flex' : 'hidden' ?> items-center gap-2 px-3 py-2 bg-red-50 dark:bg-red-900/20 text-red-600 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-900/40 text-sm font-medium rounded-lg transition-colors">
                        Detener
                    </button>
                    <button type="button" id="cve-step-btn" onclick="stepCveSync()"
                            class="<?= $showStep ? 'inline-flex' : 'hidden' ?> items-center gap-2 px-3 py-2 bg-gray-100 dark:bg-gray-800 hover:bg-gray-200 dark:hover:bg-gray-700 text-gray-700 dark:text-gray-300 text-sm font-medium rounded-lg transition-colors"
                            title="Procesa un tramo manualmente si el worker en segundo plano no avanza">
                        Continuar
                    </button>
                </div>
            <?php endif; ?>
        </div>

        <div id="cve-sync-progress-wrap" class="mt-4 <?= $syncRunning ? '' : 'hidden' ?>">
            <div class="h-2 rounded-full bg-muted overflow-hidden">
                <div id="cve-sync-progress" class="h-full bg-brand-500 transition-all" style="width: <?= $syncPct ?>%"></div>
            </div>
            <p id="cve-sync-counts" class="text-[11px] text-ink-soft mt-1">
                <?= number_format($syncProcessed) ?><?= $syncTotal > 0 ? ' / ' . number_format($syncTotal) : '' ?> CVEs procesados
            </p>
            <p class="text-[11px] text-ink-soft mt-1">
                La descarga continua se ejecuta en esta pestaña. Si la cierras, se reanuda desde el último CVE al volver.
            </p>
        </div>
    </div>

    <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 mb-6">
        <div class="card p-4">
            <p class="text-xs text-ink-muted">CVEs</p>
            <p class="text-2xl font-bold mt-1"><?= number_format((int)($stats['catalog'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Críticos</p>
            <p class="text-2xl font-bold mt-1 text-red-500"><?= number_format((int)($stats['critical'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Altos</p>
            <p class="text-2xl font-bold mt-1 text-orange-500"><?= number_format((int)($stats['high'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">KEV</p>
            <p class="text-2xl font-bold mt-1 text-red-500"><?= number_format((int)($stats['kev'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">EPSS ≥ 0,1</p>
            <p class="text-2xl font-bold mt-1 text-amber-500"><?= number_format((int)($stats['epss_high'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Mis CVEs</p>
            <p class="text-2xl font-bold mt-1 text-brand-500"><?= number_format((int)($stats['matched_cves'] ?? 0)) ?></p>
        </div>
    </div>

    <div class="card overflow-hidden">
        <div class="px-5 py-4 border-b border-line flex items-center justify-between gap-3 flex-wrap">
            <h2 class="text-sm font-semibold">CVEs (<?= number_format($catalogTotal) ?>)</h2>
            <?php if ($hasCatalogFilters): ?>
                <span class="inline-flex px-2 py-0.5 text-[10px] rounded-full bg-brand-50 text-brand-700 dark:bg-brand-950/40 dark:text-brand-300">Filtros aplicados</span>
            <?php endif; ?>
        </div>

        <div class="px-5 py-4 border-b border-line bg-muted/60 dark:bg-gray-900/20">
            <form method="GET" action="<?= base_url('modules/cve') ?>" class="space-y-4">
                <input type="hidden" name="tab" value="catalog">

                <div class="flex flex-col sm:flex-row gap-2">
                    <div class="relative flex-1">
                        <i class="material-icons icon-16 absolute left-3 top-1/2 -translate-y-1/2 text-ink-soft" aria-hidden="true">search</i>
                        <input type="text" name="q" value="<?= e($catalogFilters['q'] ?? '') ?>"
                               placeholder="Buscar por CVE o descripción…"
                               class="w-full pl-9 pr-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                    </div>
                    <select name="severity" aria-label="Filtrar por severidad"
                            class="w-full sm:w-48 px-2 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                        <option value="">Todas las severidades</option>
                        <?php foreach (['Critical' => 'Crítica', 'High' => 'Alta', 'Medium' => 'Media', 'Low' => 'Baja'] as $sev => $sevLabel): ?>
                            <option value="<?= e($sev) ?>" <?= ($catalogFilters['severity'] ?? '') === $sev ? 'selected' : '' ?>><?= e($sevLabel) ?></option>
                        <?php endforeach; ?>
                    </select>
                    <div class="flex items-center gap-2">
                        <button type="submit" class="btn">
                            Buscar
                        </button>
                        <?php if ($hasCatalogFilters): ?>
                            <a href="<?= base_url('modules/cve?tab=catalog') ?>" class="px-3 py-2 text-xs text-ink-muted hover:text-red-500">Limpiar</a>
                        <?php endif; ?>
                    </div>
                </div>
                <p class="text-[11px] text-ink-soft">Pulsa Intro o Buscar para aplicar los filtros.</p>

                <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                    <label class="block">
                        <span class="block text-xs font-medium text-ink-muted mb-1">Producto</span>
                        <input type="text" name="product" value="<?= e($catalogFilters['product'] ?? '') ?>" placeholder="vendor / producto"
                               class="w-full px-2 py-2 rounded-lg border border-line-strong bg-surface text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    </label>
                    <label class="block">
                        <span class="block text-xs font-medium text-ink-muted mb-1">EPSS mínimo</span>
                        <input type="number" name="epss_min" min="0" max="1" step="0.01" value="<?= e((string)($catalogFilters['epss_min'] ?? '')) ?>" placeholder="0.10"
                               class="w-full px-2 py-2 rounded-lg border border-line-strong bg-surface text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    </label>
                    <label class="block">
                        <span class="block text-xs font-medium text-ink-muted mb-1">Ordenar por</span>
                        <select name="sort"
                                class="w-full px-2 py-2 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                            <?php $sortValue = (string)($catalogFilters['sort'] ?? 'published'); ?>
                            <option value="published" <?= $sortValue === 'published' ? 'selected' : '' ?>>Más recientes</option>
                            <option value="cvss" <?= $sortValue === 'cvss' ? 'selected' : '' ?>>Mayor CVSS</option>
                            <option value="epss" <?= $sortValue === 'epss' ? 'selected' : '' ?>>Mayor EPSS</option>
                            <option value="kev" <?= $sortValue === 'kev' ? 'selected' : '' ?>>KEV primero</option>
                        </select>
                    </label>
                </div>

                <div>
                    <p class="text-[10px] font-semibold uppercase tracking-wide text-ink-soft mb-2">Inventario</p>
                    <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 items-end">
                        <label class="block sm:col-span-2">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Mi software</span>
                            <select name="software_id"
                                    class="w-full px-2 py-2 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                                <option value="0">Mi software (todos)</option>
                                <?php foreach (($softwareOptions ?? []) as $so): ?>
                                    <option value="<?= (int)$so['id'] ?>" <?= (int)($catalogFilters['software_id'] ?? 0) === (int)$so['id'] ? 'selected' : '' ?>>
                                        <?= e((string)$so['name']) ?><?= !empty($so['version']) ? ' · ' . e((string)$so['version']) : '' ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </label>
                        <label class="flex items-center gap-2 h-[38px] text-xs text-ink-muted">
                            <input type="checkbox" name="mine" value="1" <?= !empty($catalogFilters['mine']) ? 'checked' : '' ?> class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Solo mis productos
                        </label>
                        <label class="flex items-center gap-2 h-[38px] text-xs text-ink-muted">
                            <input type="checkbox" name="kev" value="1" <?= !empty($catalogFilters['kev']) ? 'checked' : '' ?> class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Solo KEV
                        </label>
                    </div>
                </div>

                <details class="text-xs" <?= (string)($catalogFilters['cves'] ?? '') !== '' ? 'open' : '' ?>>
                    <summary class="cursor-pointer text-xs font-medium text-ink-muted hover:text-primary-hover">
                        Filtros avanzados · pegar lista de CVEs
                    </summary>
                    <div class="mt-3">
                        <label class="block">
                            <span class="block text-[10px] font-semibold uppercase tracking-wide text-ink-soft mb-1">
                                Pegar CVEs (separados por comas, espacios o líneas; máximo 200)
                            </span>
                            <textarea name="cves" rows="3" maxlength="6000" placeholder="CVE-2024-38063&#10;CVE-2024-21762, CVE-2023-48795"
                                      class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs font-mono focus:ring-2 focus:ring-brand-500 outline-none"><?= e((string)($catalogFilters['cves'] ?? '')) ?></textarea>
                            <span class="block text-[10px] text-ink-soft mt-1">Se muestran solo los que estén en el catálogo local y tengan formato CVE-AAAA-NNNN.</span>
                        </label>
                    </div>
                </details>
            </form>
        </div>

        <?php if (($cvesMissing ?? []) !== []): ?>
            <div class="px-5 py-3 border-b border-warning-border bg-warning-bg text-xs text-warning">
                <strong>No están en el catálogo local (<?= count($cvesMissing) ?>):</strong>
                <span class="font-mono break-all">
                    <?= e(implode(', ', array_slice($cvesMissing, 0, 20))) ?><?= count($cvesMissing) > 20 ? ' …' : '' ?>
                </span>
                <span class="block mt-1 text-[11px] opacity-80">Sincroniza el catálogo NVD para poder mostrarlos y analizarlos.</span>
            </div>
        <?php endif; ?>

        <?php if ($isAdmin && $catalog !== []): ?>
            <div class="px-5 py-2 border-b border-line flex items-center gap-3 flex-wrap bg-muted/40">
                <span id="catalog-selection-count" class="text-xs font-medium text-ink-muted">0 seleccionados</span>
                <button type="button" id="catalog-send-ai" onclick="catalogSendToAi()" disabled
                        class="px-3 py-1.5 bg-brand-500 hover:bg-brand-600 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-medium rounded-lg transition-colors">
                    Enviar a informe con IA
                </button>
                <span class="text-[11px] text-ink-soft">Máximo <?= (int)CveReportAi::MAX_CVES ?> CVEs por informe.</span>
            </div>
        <?php endif; ?>

        <?php if (empty($catalog)): ?>
            <div class="px-5 py-12 text-center">
                <p class="text-sm text-ink-muted">
                    <?= $catalogTotal === 0 ? 'El catálogo está vacío. Configura las fuentes y pulsa «Actualizar catálogo».' : 'No hay CVEs con estos filtros.' ?>
                </p>
                <?php if ($catalogTotal === 0 && $isAdmin): ?>
                    <button type="button" onclick="startCveSync('auto')" class="inline-block mt-3 text-sm text-primary hover:underline">Descargar catálogo NVD</button>
                <?php endif; ?>
            </div>
        <?php else: ?>
            <div class="overflow-x-auto">
                <table id="catalog-cve-table" class="data-table w-full text-sm">
                    <thead>
                        <tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                            <?php if ($isAdmin): ?>
                                <th class="text-left px-3 py-2 w-8">
                                    <input id="catalog-select-all" type="checkbox" title="Seleccionar todos los CVEs de esta página"
                                           class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                                </th>
                            <?php endif; ?>
                            <th class="text-left px-4 py-2">CVE</th>
                            <th class="text-left px-4 py-2">Severidad</th>
                            <th class="text-left px-4 py-2">CVSS</th>
                            <th class="text-left px-4 py-2">EPSS</th>
                            <th class="text-left px-4 py-2">KEV</th>
                            <th class="text-left px-4 py-2">Mis productos</th>
                            <th class="text-left px-4 py-2">Publicado</th>
                            <th class="text-left px-4 py-2">Productos</th>
                            <th class="text-left px-4 py-2">Descripción</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-line-subtle">
                        <?php $catalogColspan = $isAdmin ? 10 : 9; ?>
                        <?php foreach ($catalog as $cve): ?>
                            <?php
                            $sev = (string)($cve['severity'] ?? '');
                            $sevClass = $severityClasses[$sev] ?? 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300';
                            $products = safe_json_decode($cve['products_json'] ?? '[]', []);
                            $products = is_array($products) ? $products : [];
                            $productLabels = [];
                            foreach (array_slice($products, 0, 3) as $p) {
                                if (is_array($p)) {
                                    $productLabels[] = trim(($p['vendor'] ?? '') . ':' . ($p['product'] ?? ''), ':');
                                }
                            }
                            $extraProducts = max(0, count($products) - 3);
                            ?>
                            <tr class="hover:bg-muted align-top">
                                <?php if ($isAdmin): ?>
                                    <td class="px-3 py-3 align-top">
                                        <input type="checkbox" class="catalog-cve-check rounded border-line-strong text-brand-500 focus:ring-brand-500"
                                               data-cve="<?= e((string)$cve['cve_id']) ?>" value="<?= e((string)$cve['cve_id']) ?>"
                                               title="Seleccionar <?= e((string)$cve['cve_id']) ?>">
                                    </td>
                                <?php endif; ?>
                                <td class="px-4 py-3 whitespace-nowrap">
                                    <button type="button"
                                            class="js-catalog-toggle cursor-pointer inline-flex items-center gap-1.5 font-mono text-xs font-medium text-primary hover:underline"
                                            data-panel-url="<?= e(base_url('modules/cve/detail/' . rawurlencode((string)$cve['cve_id']) . '/catalog-panel')) ?>"
                                            title="Desplegar detalle del CVE"
                                            aria-expanded="false"
                                            aria-controls="catalog-panel-<?= e((string)$cve['cve_id']) ?>">
                                        <i class="material-icons icon-14 js-catalog-chevron text-ink-soft transition-transform" aria-hidden="true">chevron_right</i>
                                        <?= e((string)$cve['cve_id']) ?>
                                    </button>
                                </td>
                                <td class="px-4 py-3">
                                    <span class="inline-flex px-2 py-0.5 text-[10px] rounded-full <?= $sevClass ?>"><?= e($sev !== '' ? $sev : '—') ?></span>
                                </td>
                                <td class="px-4 py-3 text-xs text-ink-muted">
                                    <?php
                                    $cvss = $cve['cvss_v3_score'] !== null
                                        ? (float)$cve['cvss_v3_score']
                                        : ($cve['cvss_v2_score'] !== null ? (float)$cve['cvss_v2_score'] : null);
                                    $epssScore = $cve['epss'] !== null ? (float)$cve['epss'] : null;
                                    $epssPercentile = $cve['epss_percentile'] !== null ? (float)$cve['epss_percentile'] : null;
                                    $isKev = !empty($cve['kev_id']);
                                    ?>
                                    <?= $cvss !== null ? e(number_format($cvss, 1)) : '—' ?>
                                </td>
                                <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                    <?php if ($epssScore !== null): ?>
                                        <span class="font-medium text-ink"><?= e(number_format($epssScore, 3)) ?></span>
                                        <?php if ($epssPercentile !== null): ?><span class="text-ink-soft">(<?= e(number_format($epssPercentile, 2)) ?>)</span><?php endif; ?>
                                    <?php else: ?>
                                        —
                                    <?php endif; ?>
                                </td>
                                <td class="px-4 py-3 text-xs whitespace-nowrap">
                                    <?php if ($isKev): ?>
                                        <span class="dark:bg-red-900/30 dark:text-red-300 status-failed" title="<?= e((string)($cve['kev_date'] ?? '')) ?>">KEV</span>
                                    <?php else: ?>
                                        <span class="text-ink-soft">—</span>
                                    <?php endif; ?>
                                </td>
                                <td class="px-4 py-3 text-xs text-ink-muted max-w-[180px]">
                                    <?php
                                    $matchedCompanies = (string)($cve['matched_companies'] ?? '');
                                    $matchedGroups = (string)($cve['matched_groups'] ?? '');
                                    ?>
                                    <?= e(truncate((string)($cve['matched_software'] ?? ''), 60)) ?: '—' ?>
                                    <?php if ($matchedCompanies !== ''): ?>
                                        <p class="text-[10px] text-ink-soft mt-0.5">Empresas: <?= e(truncate($matchedCompanies, 60)) ?></p>
                                    <?php endif; ?>
                                    <?php if ($matchedGroups !== ''): ?>
                                        <p class="text-[10px] text-ink-soft mt-0.5">Grupos: <?= e(truncate($matchedGroups, 60)) ?></p>
                                    <?php endif; ?>
                                </td>
                                <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap"><?= e(format_date($cve['published_at'] ?? null, 'd/m/Y')) ?></td>
                                <td class="px-4 py-3 text-xs text-ink-muted">
                                    <?= e(implode(', ', $productLabels)) ?: '—' ?>
                                    <?php if ($extraProducts > 0): ?><span class="text-ink-soft"> +<?= $extraProducts ?></span><?php endif; ?>
                                </td>
                                <td class="px-4 py-3 text-xs text-ink-muted max-w-[420px]">
                                    <?= e(truncate((string)($cve['description'] ?? ''), 180)) ?>
                                </td>
                            </tr>
                            <tr id="catalog-panel-<?= e((string)$cve['cve_id']) ?>" class="js-catalog-expand hidden">
                                <td colspan="<?= (int)$catalogColspan ?>" class="p-0"></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>

            <?php if ($catalogPages > 1): ?>
                <div class="px-5 py-3 border-t border-line flex items-center justify-between text-xs text-ink-muted">
                    <span>Página <?= (int)$catalogPage ?> de <?= (int)$catalogPages ?></span>
                    <div class="flex items-center gap-2">
                        <?php if ($catalogPage > 1): ?>
                            <a href="<?= base_url('modules/cve?' . http_build_query(array_merge($baseQuery, ['page' => $catalogPage - 1]))) ?>" class="px-2 py-1 rounded border border-line hover:bg-muted">Anterior</a>
                        <?php endif; ?>
                        <?php if ($catalogPage < $catalogPages): ?>
                            <a href="<?= base_url('modules/cve?' . http_build_query(array_merge($baseQuery, ['page' => $catalogPage + 1]))) ?>" class="px-2 py-1 rounded border border-line hover:bg-muted">Siguiente</a>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>
        <?php endif; ?>
    </div>

    <?php if ($isAdmin): ?>
    <script>
    (function() {
        var STATUS_URL = '<?= base_url('modules/cve/active') ?>';
        var SYNC_URL = '<?= base_url('modules/cve/sync') ?>';
        var STREAM_URL = '<?= base_url('modules/cve/stream') ?>';
        var CANCEL_URL = '<?= base_url('modules/cve/cancel') ?>';
        var STEP_URL = '<?= base_url('modules/cve/step') ?>';
        var wasRunning = <?= $syncRunning ? 'true' : 'false' ?>;
        var pollTimer = null;
        var streaming = false;
        var stopped = false;
        var streamRetries = 0;
        var lastProcessed = <?= (int)$syncProcessed ?>;
        var rateAt = 0;
        var rateProcessed = 0;
        var rateValue = 0;

        function parseDbTime(v) {
            if (!v) return 0;
            if (v.indexOf('T') >= 0) return Date.parse(v);
            return Date.parse(v.replace(' ', 'T') + 'Z');
        }

        function buildCounts(processed, total, phase) {
            var txt = processed.toLocaleString('es-ES') + (total > 0 ? ' / ' + total.toLocaleString('es-ES') : '') + ' CVEs procesados';
            if (rateValue > 0 && total > processed) {
                var left = (total - processed) / rateValue;
                var mins = Math.max(1, Math.round(left / 60));
                txt += ' · ' + rateValue.toFixed(1) + ' CVE/s · ~' + mins + ' min restantes';
            } else if (phase === 'kev' || phase === 'epss') {
                txt += ' · actualizando ' + phase.toUpperCase();
            }
            return txt;
        }

        function applyState(st) {
            if (!st) return;
            var processed = parseInt(st.processed || 0, 10);
            var total = parseInt(st.total || 0, 10);
            var pct = total > 0 ? Math.min(100, Math.round(processed / total * 100)) : 0;
            var bar = document.getElementById('cve-sync-progress');
            var counts = document.getElementById('cve-sync-counts');
            var msg = document.getElementById('cve-sync-message');
            var badge = document.getElementById('cve-sync-status');
            var progress = document.getElementById('cve-sync-progress-wrap');

            var now = Date.now();
            if (rateAt > 0 && processed > rateProcessed) {
                var dt = (now - rateAt) / 1000;
                if (dt > 0.5) { rateValue = (processed - rateProcessed) / dt; }
            }
            if (processed !== rateProcessed) { rateAt = now; rateProcessed = processed; }
            if (processed > lastProcessed) { lastProcessed = processed; streamRetries = 0; }

            if (bar) bar.style.width = pct + '%';
            if (counts) counts.textContent = buildCounts(processed, total, st.phase || '');
            if (msg && st.message) msg.textContent = st.message;
            if (badge) {
                badge.textContent = (st.status === 'queued' || st.status === 'running' || !st.status)
                    ? 'Sincronizando'
                    : (st.status || 'idle');
            }
            if (progress) progress.classList.remove('hidden');
        }

        function setRunningUi(running) {
            var start = document.getElementById('cve-start-btn');
            var cancel = document.getElementById('cve-cancel-btn');
            var progress = document.getElementById('cve-sync-progress-wrap');
            if (start) start.classList.toggle('hidden', running);
            if (cancel) cancel.classList.toggle('hidden', !running);
            if (progress) progress.classList.toggle('hidden', !running);
        }

        function showResumeButton(label) {
            var step = document.getElementById('cve-step-btn');
            if (!step) return;
            step.classList.remove('hidden');
            step.textContent = label || 'Reanudar';
            step.setAttribute('onclick', 'resumeCveSync()');
        }

        function showError(message, errorId) {
            var prefix = errorId ? ('Error #' + errorId + ': ') : 'Error: ';
            toast(prefix + (message || 'La sincronización se detuvo'), 'error');
            var msg = document.getElementById('cve-sync-message');
            if (msg) msg.textContent = prefix + (message || '');
            var badge = document.getElementById('cve-sync-status');
            if (badge) badge.textContent = 'Error';
        }

        window.startCveSync = function(mode) {
            mode = mode || 'auto';
            var message = '';
            if (mode === 'full') {
                message = 'Se reconstruirá el catálogo completo. Puede tardar bastante. ¿Continuar?';
            } else if (mode === 'kev') {
                message = 'Se actualizarán solo CISA KEV y EPSS. ¿Continuar?';
            }

            if (message !== '') {
                appConfirm(message, {
                    title: mode === 'full' ? 'Reconstruir catálogo' : 'Actualizar KEV y EPSS',
                    danger: mode === 'full',
                    confirmText: mode === 'full' ? 'Reconstruir' : 'Actualizar'
                }).then(function(ok) {
                    if (ok) {
                        startCveSyncNow(mode);
                    }
                });
                return;
            }

            startCveSyncNow(mode);
        };

        function startCveSyncNow(mode) {
            var startBtn = document.getElementById('cve-start-btn');
            var badgeEl = document.getElementById('cve-sync-status');
            var msgEl = document.getElementById('cve-sync-message');
            var prevLabel = startBtn ? startBtn.innerHTML : '';

            // Feedback inmediato: el botón no puede quedarse «muerto».
            if (startBtn) {
                startBtn.disabled = true;
                startBtn.innerHTML = '<span class="inline-block w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"></span> Actualizando…';
            }
            if (badgeEl) { badgeEl.textContent = 'Sincronizando'; }
            if (msgEl) { msgEl.textContent = 'Consultando CVE.org y actualizando el catálogo…'; }

            function restore() {
                if (startBtn) {
                    startBtn.disabled = false;
                    startBtn.innerHTML = prevLabel;
                }
            }

            api('POST', SYNC_URL, { mode: mode, stream: true }).then(function(res) {
                if (!res || !res.success) {
                    // Si ya había un job activo, lo retomamos en vez de fallar.
                    var err = (res && res.error) ? String(res.error) : '';
                    if (err.indexOf('Ya hay una sincronización') >= 0) {
                        setRunningUi(true);
                        streamLoop();
                        return;
                    }
                    restore();
                    toast(err || 'No se pudo iniciar', 'error');
                    if (msgEl) { msgEl.textContent = err || 'No se pudo iniciar la actualización.'; }
                    if (badgeEl) { badgeEl.textContent = 'Error'; }
                    return;
                }
                // Fuente CVE.org: el delta se aplica en el servidor y la
                // petición vuelve con el resultado (no hay job que seguir).
                if (res.done_now) {
                    toast(res.message || 'Catálogo actualizado', 'success');
                    if (badgeEl) { badgeEl.textContent = 'Actualizado'; }
                    if (msgEl) { msgEl.textContent = res.message || ''; }
                    restore();
                    setTimeout(function () { location.reload(); }, 900);
                    return;
                }
                // La sonda de novedades no encontró CVEs modificados:
                // no se ha descargado nada y no hay job que seguir.
                if (res.skipped) {
                    toast(res.message || 'No hay CVEs nuevos desde la última sincronización.', 'info');
                    if (badgeEl) { badgeEl.textContent = 'Sin novedades'; }
                    if (msgEl) { msgEl.textContent = res.message || ''; }
                    restore();
                    return;
                }
                toast(res.message || 'Sincronización iniciada', 'success');
                restore();
                setRunningUi(true);
                var step = document.getElementById('cve-step-btn');
                if (step) {
                    step.textContent = 'Continuar';
                    step.setAttribute('onclick', 'stepCveSync()');
                    step.classList.add('hidden');
                }
                stopped = false;
                streamRetries = 0;
                streamLoop();
            }).catch(function() {
                restore();
                toast('Error de conexión', 'error');
                if (badgeEl) { badgeEl.textContent = 'Error'; }
            });
        }

        window.resumeCveSync = function() {
            stopped = false;
            streamRetries = 0;
            window.startCveSync('auto');
        };

        window.cancelCveSync = function() {
            stopped = true;
            api('POST', CANCEL_URL, {}).then(function() {
                toast('Sincronización cancelada', 'success');
                setTimeout(function() { location.reload(); }, 800);
            }).catch(function() { toast('Error de conexión', 'error'); });
        };

        window.stepCveSync = function() {
            var btn = document.getElementById('cve-step-btn');
            if (btn) { btn.disabled = true; btn.textContent = 'Procesando…'; }
            api('POST', STEP_URL, { seconds: 30 }).then(function(res) {
                var r = (res && res.result) ? res.result : {};
                if (r && r.state) { applyState(r.state); }
                if (!res || !res.success) {
                    var err = (res && res.error) || (r && r.error) || '';
                    if (err) {
                        showError(err, (res && res.error_id) || (r && r.error_id) || 0);
                        return;
                    }
                    toast('No se pudo procesar el tramo', 'error');
                    return;
                }
                if (r.done) {
                    toast('Sincronización completada', 'success');
                    setTimeout(function() { location.reload(); }, 900);
                    return;
                }
                streamLoop();
            }).catch(function() { toast('Error de conexión', 'error'); })
              .finally(function() {
                  if (btn) { btn.disabled = false; }
                  var step = document.getElementById('cve-step-btn');
                  if (step && step.textContent === 'Procesando…') step.textContent = 'Continuar';
              });
        };

        function handleEvent(evt) {
            if (!evt || !evt.type) return null;
            if (evt.type === 'start') { applyState(evt.state); return null; }
            if (evt.type === 'progress') {
                applyState({
                    processed: evt.processed,
                    total: evt.total,
                    message: evt.message,
                    phase: evt.phase,
                    status: 'running'
                });
                return null;
            }
            if (evt.type === 'phase') {
                applyState({ processed: evt.processed, total: evt.total, message: evt.message, phase: evt.phase, status: 'running' });
                return null;
            }
            if (evt.type === 'partial') { applyState(evt.state); return 'partial'; }
            if (evt.type === 'done') { applyState(evt.state); return 'done'; }
            if (evt.type === 'idle') {
                applyState(evt.state);
                if (evt.state && evt.state.status === 'error') {
                    showError(evt.state.message || '', 0);
                    return 'error';
                }
                return 'idle';
            }
            if (evt.type === 'error') {
                showError(evt.error || evt.message || '', evt.error_id || 0);
                return 'error';
            }
            return null;
        }

        function streamOnce() {
            return fetch(STREAM_URL, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': getCsrfToken()
                },
                credentials: 'same-origin',
                cache: 'no-store',
                body: '{}'
            }).then(function(res) {
                if (res.status === 401) {
                    window.location.href = (window.APP_URL || '') + '/admin/login';
                    throw new Error('No autorizado');
                }
                if (!res.ok) {
                    throw new Error('HTTP ' + res.status);
                }
                if (!res.body || !res.body.getReader) {
                    return 'fallback';
                }
                var reader = res.body.getReader();
                var decoder = new TextDecoder('utf-8');
                var buffer = '';
                var outcome = 'interrupted';

                function pump() {
                    return reader.read().then(function(r) {
                        if (r.done) { return outcome; }
                        buffer += decoder.decode(r.value, { stream: true });
                        var idx;
                        while ((idx = buffer.indexOf('\n')) >= 0) {
                            var line = buffer.slice(0, idx).trim();
                            buffer = buffer.slice(idx + 1);
                            if (!line) { continue; }
                            var evt;
                            try { evt = JSON.parse(line); } catch (e) { continue; }
                            var result = handleEvent(evt);
                            if (result) {
                                outcome = result;
                                try { reader.cancel(); } catch (e) {}
                                return outcome;
                            }
                        }
                        return pump();
                    });
                }
                return pump();
            });
        }

        function streamLoop() {
            if (stopped) { return; }
            streaming = true;
            streamOnce().then(function(outcome) {
                if (outcome === 'done') {
                    stopped = true;
                    streaming = false;
                    toast('Sincronización completada', 'success');
                    setTimeout(function() { location.reload(); }, 1200);
                    return;
                }
                if (outcome === 'error') { stopped = true; streaming = false; setRunningUi(false); showResumeButton('Reanudar'); return; }
                if (outcome === 'idle') { stopped = true; streaming = false; setTimeout(function() { location.reload(); }, 800); return; }
                if (outcome === 'fallback') { stepFallback(); return; }
                if (outcome === 'partial') {
                    setTimeout(streamLoop, 150);
                    return;
                }
                // Conexión cortada por el hosting: reconectar y seguir desde el cursor.
                streamRetries++;
                if (streamRetries > 6) {
                    streaming = false;
                    toast('La descarga se ha interrumpido. Pulsa «Reanudar» para continuar.', 'error');
                    showResumeButton('Reanudar');
                    return;
                }
                var wait = Math.min(15000, 1000 * Math.pow(2, streamRetries));
                setTimeout(streamLoop, wait);
            }).catch(function() {
                streamRetries++;
                if (streamRetries > 6) {
                    streaming = false;
                    toast('La descarga se ha interrumpido. Pulsa «Reanudar» para continuar.', 'error');
                    showResumeButton('Reanudar');
                    return;
                }
                setTimeout(streamLoop, Math.min(15000, 500 * Math.pow(2, streamRetries)));
            });
        }

        function stepFallback() {
            if (stopped) { return; }
            api('POST', STEP_URL, { seconds: 30 }).then(function(res) {
                var r = (res && res.result) ? res.result : {};
                if (r && r.state) { applyState(r.state); }
                if (!res || !res.success) {
                    var err = (res && res.error) || (r && r.error) || '';
                    if (err) {
                        stopped = true;
                        streaming = false;
                        showError(err, (res && res.error_id) || (r && r.error_id) || 0);
                        showResumeButton('Reanudar');
                        return;
                    }
                }
                if (r.done) {
                    stopped = true;
                    streaming = false;
                    toast('Sincronización completada', 'success');
                    setTimeout(function() { location.reload(); }, 1000);
                    return;
                }
                streamRetries = 0;
                setTimeout(stepFallback, 200);
            }).catch(function() {
                streamRetries++;
                if (streamRetries > 6) {
                    streaming = false;
                    showResumeButton('Reanudar');
                    return;
                }
                setTimeout(stepFallback, Math.min(15000, 1500 * streamRetries));
            });
        }

        function pollCveSync() {
            if (pollTimer) clearTimeout(pollTimer);
            api('GET', STATUS_URL).then(function(res) {
                if (!res || !res.state) return;
                var s = res.state;
                var running = s.status === 'queued' || s.status === 'running';
                applyState(s);
                var start = document.getElementById('cve-start-btn');
                var cancel = document.getElementById('cve-cancel-btn');
                var progress = document.getElementById('cve-sync-progress-wrap');
                if (start) start.classList.toggle('hidden', running);
                if (cancel) cancel.classList.toggle('hidden', !running);
                if (progress) progress.classList.toggle('hidden', !running && s.status !== 'error');
                if (running && !streaming) {
                    var updated = parseDbTime(s.updated_at || '');
                    var stale = !updated || (Date.now() - updated) > 30000;
                    if (stale) { showResumeButton('Continuar'); }
                }
                if (running || streaming) {
                    pollTimer = setTimeout(pollCveSync, 5000);
                }
            }).catch(function() {
                if (wasRunning || streaming) {
                    pollTimer = setTimeout(pollCveSync, 10000);
                }
            });
        }

        if (wasRunning) {
            pollCveSync();
        }
    })();
    </script>
    <?php endif; ?>

    <script>
    (function () {
        'use strict';
        var checks = Array.prototype.slice.call(document.querySelectorAll('.catalog-cve-check'));
        var selectAll = document.getElementById('catalog-select-all');
        var countEl = document.getElementById('catalog-selection-count');
        var sendBtn = document.getElementById('catalog-send-ai');
        var MAX_CVES = <?= (int)CveReportAi::MAX_CVES ?>;
        var REPORTS_URL = <?= json_encode(base_url('modules/cve?tab=reports')) ?>;

        if (!checks.length) {
            return;
        }

        function selectedIds() {
            return checks.filter(function (checkbox) {
                return checkbox.checked;
            }).map(function (checkbox) {
                return checkbox.dataset.cve || checkbox.value;
            });
        }

        function updateSelection() {
            var ids = selectedIds();
            if (countEl) {
                countEl.textContent = ids.length + (ids.length === 1 ? ' seleccionado' : ' seleccionados');
            }
            if (sendBtn) {
                sendBtn.disabled = ids.length === 0;
            }
            if (selectAll) {
                selectAll.checked = ids.length > 0 && ids.length === checks.length;
                selectAll.indeterminate = ids.length > 0 && ids.length < checks.length;
            }
        }

        checks.forEach(function (checkbox) {
            checkbox.addEventListener('change', updateSelection);
        });

        if (selectAll) {
            selectAll.addEventListener('change', function () {
                checks.forEach(function (checkbox) {
                    checkbox.checked = selectAll.checked;
                });
                updateSelection();
            });
        }

        window.catalogSendToAi = function () {
            var ids = selectedIds();
            if (ids.length === 0) {
                return;
            }
            if (ids.length > MAX_CVES) {
                appAlert('Has seleccionado ' + ids.length + ' CVEs. El máximo por informe es ' + MAX_CVES
                    + '. Reduce la selección o divídelos en varios informes.', { title: 'Demasiados CVEs' });
                return;
            }
            window.location.href = REPORTS_URL + '&new_cves=' + encodeURIComponent(ids.join(','));
        };

        updateSelection();
    })();
    </script>

    <script>
    (function () {
        'use strict';
        var table = document.getElementById('catalog-cve-table');
        if (!table) {
            return;
        }

        var currentPanel = null;
        var currentButton = null;

        function setOpen(button, panel, open) {
            if (!button || !panel) {
                return;
            }
            panel.classList.toggle('hidden', !open);
            button.setAttribute('aria-expanded', open ? 'true' : 'false');
            var chevron = button.querySelector('.js-catalog-chevron');
            if (chevron) {
                chevron.classList.toggle('rotate-90', open);
            }
        }

        function closeCurrent() {
            if (currentPanel && currentButton) {
                setOpen(currentButton, currentPanel, false);
            }
            currentPanel = null;
            currentButton = null;
        }

        table.addEventListener('click', function (event) {
            var button = event.target && event.target.closest
                ? event.target.closest('.js-catalog-toggle')
                : null;
            if (!button || !table.contains(button)) {
                return;
            }
            event.preventDefault();

            var row = button.closest('tr');
            var panel = row ? row.nextElementSibling : null;
            if (!panel || !panel.classList.contains('js-catalog-expand')) {
                return;
            }

            if (currentPanel === panel && !panel.classList.contains('hidden')) {
                closeCurrent();
                return;
            }

            closeCurrent();
            currentPanel = panel;
            currentButton = button;
            setOpen(button, panel, true);

            var cell = panel.querySelector('td');
            if (!cell || panel.dataset.loaded === '1' || panel.dataset.loading === '1') {
                return;
            }

            panel.dataset.loading = '1';
            cell.innerHTML = '<div class="p-4 text-xs text-ink-muted">Cargando CVE…</div>';
            var url = button.dataset.panelUrl || '';
            if (!url) {
                delete panel.dataset.loading;
                cell.innerHTML = '<div class="p-4 text-xs text-danger">No se pudo cargar el CVE.</div>';
                return;
            }

            fetch(url, {
                method: 'GET',
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
                credentials: 'same-origin'
            }).then(function (res) {
                if (!res.ok) {
                    throw new Error('HTTP ' + res.status);
                }
                return res.text();
            }).then(function (html) {
                cell.innerHTML = html;
                panel.dataset.loaded = '1';
                delete panel.dataset.loading;
            }).catch(function (err) {
                delete panel.dataset.loading;
                cell.innerHTML = '<div class="p-4 text-xs text-danger">No se pudo cargar el CVE: '
                    + (err && err.message ? err.message : 'error desconocido') + '</div>';
            });
        });
    })();
    </script>
<?php elseif ($tab === 'reports'): ?>

<?php
$aiStatusLabels = [
    'pending'  => 'En cola',
    'running'  => 'Generando',
    'done'     => 'Listo',
    'error'    => 'Error IA',
    'canceled' => 'Cancelado',
];
$aiStatusDots = [
    'pending'  => 'bg-gray-400',
    'running'  => 'bg-blue-500',
    'done'     => 'bg-green-500',
    'error'    => 'bg-red-500',
    'canceled' => 'bg-amber-500',
];
$aiStatusText = [
    'pending'  => 'text-gray-500',
    'running'  => 'text-blue-600 dark:text-blue-400',
    'done'     => 'text-green-600 dark:text-green-400',
    'error'    => 'text-red-600 dark:text-red-400',
    'canceled' => 'text-amber-600 dark:text-amber-400',
];
$pendingAiReports = array_values(array_filter(
    is_array($aiReports ?? null) ? $aiReports : [],
    static fn(array $row): bool => (string)($row['status'] ?? '') === 'pending'
));
$pendingAiCount = count($pendingAiReports);
$assignmentFilter = (string)($assignmentFilter ?? 'unassigned');
if (!in_array($assignmentFilter, ['unassigned', 'assigned', 'all'], true)) {
    $assignmentFilter = 'unassigned';
}
?>

<div class="no-print mb-4 flex items-center justify-between gap-3 flex-wrap">
    <div>
        <h2 class="text-lg font-bold">Informes</h2>
        <p class="text-xs text-ink-soft">Selecciona un informe para verlo aquí mismo, o crea uno nuevo con IA.</p>
    </div>
    <button type="button" onclick="toggleCveAiFullscreen()"
            class="no-print inline-flex items-center gap-2 px-3 py-2 border border-line text-xs font-medium rounded-lg hover:bg-muted transition-colors">
        <i class="material-icons icon-14" aria-hidden="true">open_in_full</i>
        Pantalla completa
    </button>
</div>

<div id="ai-batch-banner" class="hidden no-print mb-4 px-4 py-3 rounded-lg border border-brand-200 dark:border-brand-900 bg-brand-50 dark:bg-brand-950/40 text-sm font-medium text-brand-700 dark:text-brand-300"></div>

<div id="ai-workspace"
     class="ai-workspace card overflow-hidden flex flex-col lg:flex-row"
     style="height: calc(100vh - 215px); min-height: 540px;">

    <!-- Panel izquierdo: lista de informes -->
    <aside class="no-print w-full lg:w-[340px] shrink-0 border-b lg:border-b-0 lg:border-r border-line flex flex-col max-h-[42vh] lg:max-h-none">
        <div class="p-3 border-b border-line">
            <?php if ($isAdmin): ?>
                <button type="button" onclick="cveAiNew()"
                        class="w-full px-3 py-2 bg-brand-500 hover:bg-brand-600 text-white text-xs font-semibold rounded-lg transition-colors">
                    + Nuevo informe con IA
                </button>
                <button type="button" onclick="cveAiDefenderOpen()"
                        class="mt-2 w-full px-3 py-2 border border-line-strong text-ink text-xs font-semibold rounded-lg hover:bg-muted transition-colors">
                    Desde Defender
                </button>
                <button type="button" id="ai-reports-run-pending" onclick="cveAiRunPending(this)"
                        class="<?= $pendingAiCount > 0 ? '' : 'hidden' ?> mt-2 w-full px-3 py-2 border border-amber-300 dark:border-amber-700 text-amber-700 dark:text-amber-300 text-xs font-semibold rounded-lg hover:bg-amber-50 dark:hover:bg-amber-900/20 transition-colors">
                    Generar pendientes (<?= (int)$pendingAiCount ?>)
                </button>
            <?php endif; ?>
            <input id="ai-list-search" type="search" oninput="cveAiFilterList(this.value)"
                   placeholder="Buscar por CVE o título…"
                   class="mt-2 w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
            <div class="mt-2 grid grid-cols-2 gap-2">
                <select id="ai-list-assignment-filter" onchange="cveAiFilterAssignment(this.value)"
                        title="Filtrar por asignación"
                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="unassigned" <?= $assignmentFilter === 'unassigned' ? 'selected' : '' ?>>Sin asignar</option>
                    <option value="all" <?= $assignmentFilter === 'all' ? 'selected' : '' ?>>Todos</option>
                    <option value="assigned" <?= $assignmentFilter === 'assigned' ? 'selected' : '' ?>>Asignados</option>
                </select>
                <select id="ai-list-status-filter" onchange="cveAiFilterStatus(this.value)"
                        title="Filtrar por estado"
                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="">Todos los estados</option>
                    <option value="done">Listos</option>
                    <option value="pending">Pendientes</option>
                    <option value="running">Generando</option>
                    <option value="error">Error</option>
                    <option value="canceled">Cancelados</option>
                </select>
            </div>
            <?php if ($isAdmin): ?>
                <div class="mt-2 flex items-center gap-2 text-[11px] flex-wrap">
                    <label class="inline-flex items-center gap-1.5 text-ink-muted cursor-pointer">
                        <input id="ai-reports-select-all" type="checkbox"
                               class="rounded border-line-strong text-brand-500 focus:ring-brand-500"
                               title="Seleccionar todos los informes visibles">
                        Todos
                    </label>
                    <span id="ai-reports-selected-count" class="text-ink-muted"></span>
                    <button type="button" id="ai-reports-bulk-retry" onclick="cveAiBulkRetryOpen()"
                            class="hidden px-2 py-1 rounded border border-line-strong text-ink font-medium hover:bg-muted transition-colors">
                        Reintentar
                    </button>
                    <button type="button" id="ai-reports-bulk-group" onclick="cveAiBulkGroupOpen()"
                            class="hidden ml-auto px-2 py-1 rounded border border-line-strong text-ink font-medium hover:bg-muted transition-colors">
                        Enviar a grupo
                    </button>
                    <button type="button" id="ai-reports-bulk-delete" onclick="cveAiBulkDelete()"
                            class="hidden px-2 py-1 rounded border border-danger-border text-danger font-medium hover:bg-red-50 dark:hover:bg-red-900/20 transition-colors">
                        Eliminar
                    </button>
                </div>
            <?php endif; ?>
        </div>

        <div id="ai-list-filter-empty" class="hidden px-4 py-3 text-center text-xs text-ink-muted border-b border-line-subtle">
            No hay informes con este filtro.
        </div>

        <div id="ai-report-list" class="flex-1 overflow-y-auto">
            <?php require __DIR__ . '/_ai_report_list.php'; ?>
        </div>
    </aside>

    <!-- Panel derecho: informe seleccionado -->
    <section class="flex-1 min-w-0 flex flex-col">
        <div class="no-print px-4 py-2 border-b border-line flex items-center justify-between gap-2">
            <p id="ai-detail-title" class="text-xs text-ink-muted truncate"></p>
            <div class="flex items-center gap-2 shrink-0 flex-wrap justify-end">
                <?php if ($isAdmin): ?>
                    <span id="ai-selection-count" class="hidden text-[11px] font-medium text-ink-muted"></span>
                    <button type="button" id="ai-select-all-btn" onclick="cveAiSelectAll()"
                            class="hidden px-2 py-1 text-[11px] text-ink-muted hover:text-brand-600 transition-colors">
                        Todos
                    </button>
                    <button type="button" id="ai-tags-btn" onclick="cveAiTagsOpen()"
                            class="hidden px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                        Etiquetar
                    </button>
                    <button type="button" id="ai-items-group-btn" onclick="cveAiItemsGroupOpen()"
                            class="hidden px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                        Enviar seleccionados
                    </button>
                    <button type="button" id="ai-remediation-btn" onclick="cveAiRemediationOpen()"
                            class="px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                        Enviar a Remediación
                    </button>
                <?php endif; ?>
                <?php if ($isAdmin): ?>
                    <button type="button" id="ai-refresh-btn" onclick="cveAiRefresh()"
                            class="hidden px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                        Actualizar
                    </button>
                    <button type="button" id="ai-group-btn" onclick="cveAiAssignOpen()"
                            class="hidden px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                        Enviar informe a grupo
                    </button>
                <?php endif; ?>
                <button type="button" id="ai-copy-btn"
                        data-rd-action="copy-rich" data-rd-target="cve-report-doc" data-rd-md="cve-report-md"
                        data-rd-html="cve-report-word"
                        class="hidden px-3 py-1.5 bg-brand-500 hover:bg-brand-600 text-white text-xs font-medium rounded-lg transition-colors">
                    Copiar informe
                </button>
                <button type="button" id="ai-copy-html-btn"
                        data-rd-action="download-html" data-rd-target="cve-report-doc"
                        data-rd-html="cve-report-word"
                        data-rd-filename="informe-vulnerabilidad.html" data-rd-title="Informe de vulnerabilidad"
                        class="hidden px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                    .html (Word)
                </button>
                <button type="button" id="ai-copy-md-btn"
                        data-rd-action="download-md" data-rd-target="cve-report-doc" data-rd-md="cve-report-md"
                        data-rd-filename="informe-vulnerabilidad.md"
                        class="hidden px-3 py-1.5 border border-line-strong text-ink text-xs font-medium rounded-lg hover:bg-muted transition-colors">
                    .md
                </button>
                <button type="button" id="ai-print-btn" onclick="printCveAiReport()"
                        class="hidden px-3 py-1.5 bg-gray-900 hover:bg-black text-white text-xs font-medium rounded-lg transition-colors">
                    Imprimir / PDF
                </button>
                <?php if ($isAdmin): ?>
                    <button type="button" id="ai-delete-btn" onclick="cveAiDeleteSelected()"
                            class="hidden px-3 py-1.5 border border-danger-border text-danger text-xs font-medium rounded-lg hover:bg-red-50 dark:hover:bg-red-900/20 transition-colors">
                        Eliminar
                    </button>
                <?php endif; ?>
            </div>
        </div>

        <div id="ai-detail-scroll" class="flex-1 overflow-y-auto p-4 lg:p-6 bg-muted dark:bg-gray-950/40">
            <div id="ai-detail">
                <?php if ($selectedAiData !== null): ?>
                    <?php
                    $report = $selectedAiData['report'];
                    $items = $selectedAiData['items'];
                    $aiText = $selectedAiData['aiText'];
                    $sections = $selectedAiData['sections'];
                    $defender = $selectedAiData['defender'] ?? null;
                    $reportMd = (string)($selectedAiData['reportMd'] ?? '');
                    require __DIR__ . '/_ai_report_body.php';
                    ?>
                <?php else: ?>
                    <div id="ai-empty" class="h-full flex items-center justify-center">
                        <div class="text-center max-w-sm">
                            <i class="material-icons icon-18 mx-auto text-gray-300 dark:text-gray-600" aria-hidden="true">description</i>
                            <p class="text-sm font-medium mt-3">Ningún informe seleccionado</p>
                            <p class="text-xs text-ink-muted mt-1">Elige un informe de la lista o crea uno nuevo con IA.</p>
                            <?php if ($isAdmin): ?>
                                <button type="button" onclick="cveAiNew()"
                                        class="mt-4 px-4 py-2 bg-brand-500 hover:bg-brand-600 text-white text-xs font-semibold rounded-lg transition-colors">
                                    + Nuevo informe con IA
                                </button>
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endif; ?>
            </div>

            <!-- Formulario de nuevo informe (oculto) -->
            <div id="ai-new-form" class="hidden">
                <div class="card p-5 max-w-3xl">
                    <div class="flex items-start justify-between gap-3 flex-wrap">
                        <div>
                            <h3 class="text-sm font-semibold">Nuevo informe con IA</h3>
                            <p class="text-xs text-ink-muted mt-1">
                                Introduce uno o varios CVEs (separados por comas). Los datos salen del catálogo local;
                                la IA redacta el análisis.
                            </p>
                        </div>
                        <button type="button" onclick="cveAiCancelNew()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
                    </div>

                    <?php if (!$llmConfigured): ?>
                        <div class="mt-4 px-4 py-3 rounded-lg text-xs bg-warning-bg text-warning">
                            La IA no está configurada todavía.
                            <a href="<?= base_url('admin/apis') ?>" class="font-semibold underline">Configúrala en Admin → APIs</a>
                            o marca «Solo datos locales».
                        </div>
                    <?php endif; ?>

                    <div class="grid grid-cols-1 lg:grid-cols-3 gap-3 mt-4">
                        <label class="block lg:col-span-2">
                            <span class="block text-xs font-medium text-ink-muted mb-1">CVEs</span>
                            <input id="ai-report-cves" type="text" maxlength="500"
                                   placeholder="CVE-2024-38063, CVE-2024-21762, CVE-2023-48795"
                                   class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs font-mono focus:ring-2 focus:ring-brand-500 outline-none">
                        </label>
                        <?php if (!empty($llmProfiles)): ?>
                            <label class="block">
                                <span class="block text-xs font-medium text-ink-muted mb-1">Perfil de IA</span>
                                <select id="ai-report-profile"
                                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                                    <option value="0">Automático (predeterminado)</option>
                                    <?php foreach ($llmProfiles as $profile): ?>
                                        <option value="<?= (int)$profile['id'] ?>">
                                            <?= e((string)$profile['name']) ?> · <?= e((string)$profile['provider']) ?><?= !empty($profile['model']) ? ' · ' . e((string)$profile['model']) : '' ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </label>
                        <?php endif; ?>
                        <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                            <input id="ai-report-local" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Solo datos locales (sin IA)
                        </label>
                    </div>

                    <div class="grid grid-cols-1 lg:grid-cols-3 gap-3 mt-3">
                        <label class="block lg:col-span-2">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Tags / origen</span>
                            <input id="ai-report-tags" type="text" maxlength="500"
                                   placeholder="web, endpoint, cliente-acme (separados por comas)"
                                   class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        </label>
                        <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                            <input id="ai-report-extended" type="checkbox" checked class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Análisis extendido por CVE
                        </label>
                    </div>

                    <div class="mt-4 flex items-center gap-3 flex-wrap">
                        <button type="button" onclick="cveAiGenerate(this)" id="ai-report-button"
                                class="btn disabled:opacity-60 disabled:cursor-not-allowed"
                                <?= !$llmConfigured ? 'disabled' : '' ?>>
                            Generar informe con IA
                        </button>
                        <span id="ai-report-message" class="text-xs text-ink-muted"></span>
                    </div>
                    <p class="text-[11px] text-ink-soft mt-2">
                        Máximo <?= (int)CveReportAi::MAX_CVES ?> CVEs por creación. Se creará un informe individual por CVE.
                        El análisis extendido hace una llamada a la IA por CVE y puede tardar varios minutos; verás el progreso
                        y podrás retomar los pendientes desde la lista.
                    </p>
                </div>
            </div>

            <!-- Nuevo informe desde Defender (oculto) -->
            <div id="ai-defender-form" class="hidden">
                <div class="card p-5">
                    <div class="flex items-start justify-between gap-3 flex-wrap">
                        <div>
                            <h3 class="text-sm font-semibold">Nuevo informe desde Defender</h3>
                            <p class="text-xs text-ink-muted mt-1">
                                Elige CVEs expuestos en tus equipos según Defender for Endpoint. El informe añadirá
                                la exposición real (equipos, productos y KB) a los datos del catálogo.
                            </p>
                        </div>
                        <button type="button" onclick="cveAiDefenderClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
                    </div>

                    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mt-4">
                        <label class="block">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Tenant</span>
                            <select id="ai-def-tenant" class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                                <option value="0">Todos</option>
                            </select>
                        </label>
                        <label class="block">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Severidad</span>
                            <select id="ai-def-severity" class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                                <option value="">Todas</option>
                                <option value="CRITICAL">Crítica</option>
                                <option value="HIGH">Alta</option>
                                <option value="MEDIUM">Media</option>
                                <option value="LOW">Baja</option>
                            </select>
                        </label>
                        <label class="block">
                            <span class="block text-xs font-medium text-ink-muted mb-1">EPSS mínimo</span>
                            <input id="ai-def-epss" type="number" min="0" max="1" step="0.01" placeholder="0.10"
                                   class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        </label>
                        <label class="block">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Equipos mínimos</span>
                            <input id="ai-def-machines" type="number" min="0" step="1" placeholder="1"
                                   class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        </label>
                        <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                            <input id="ai-def-exploited" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Con exploit público
                        </label>
                        <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                            <input id="ai-def-kev" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            En CISA KEV
                        </label>
                        <label class="block lg:col-span-2">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Buscar CVE</span>
                            <div class="flex gap-2">
                                <input id="ai-def-q" type="text" placeholder="CVE-2024-…"
                                       class="flex-1 px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs font-mono focus:ring-2 focus:ring-brand-500 outline-none">
                                <button type="button" onclick="cveAiDefenderFetch()"
                                        class="px-3 py-1.5 bg-gray-900 hover:bg-black text-white text-xs font-medium rounded-lg">
                                    Aplicar
                                </button>
                            </div>
                        </label>
                    </div>

                    <div class="mt-4 flex items-center justify-between gap-2 flex-wrap">
                        <p id="ai-def-summary" class="text-xs text-ink-muted">Cargando…</p>
                        <p id="ai-def-selected" class="text-xs font-medium text-ink-muted">0 seleccionados</p>
                    </div>

                    <div id="ai-def-list" class="mt-2 max-h-72 overflow-y-auto border border-line rounded-lg divide-y divide-line-subtle">
                        <p class="p-4 text-xs text-ink-muted">Cargando vulnerabilidades de Defender…</p>
                    </div>

                    <div class="mt-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <label class="block sm:col-span-2">
                            <span class="block text-xs font-medium text-ink-muted mb-1">Tags / origen</span>
                            <input id="ai-def-tags" type="text" maxlength="500"
                                   placeholder="web, endpoint, cliente-acme (separados por comas)"
                                   class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        </label>
                        <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                            <input id="ai-def-extended" type="checkbox" checked class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Análisis extendido por CVE
                        </label>
                    </div>

                    <div class="mt-3 grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <?php if (!empty($llmProfiles)): ?>
                            <label class="block sm:col-span-1">
                                <span class="block text-xs font-medium text-ink-muted mb-1">Perfil de IA</span>
                                <select id="ai-def-profile"
                                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                                    <option value="0">Automático</option>
                                    <?php foreach ($llmProfiles as $profile): ?>
                                        <option value="<?= (int)$profile['id'] ?>"><?= e((string)$profile['name']) ?> · <?= e((string)$profile['provider']) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </label>
                        <?php endif; ?>
                        <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                            <input id="ai-def-local" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                            Solo datos locales (sin IA)
                        </label>
                        <div class="flex items-end">
                            <button type="button" onclick="cveAiDefenderCreate(this)"
                                    class="btn w-full">
                                Crear informe
                            </button>
                        </div>
                    </div>
                    <p id="ai-def-message" class="text-xs text-ink-muted mt-2"></p>
                </div>
            </div>
        </div>
    </section>

    <!-- Modal: enviar a grupo -->
    <div id="ai-group-modal" class="hidden fixed inset-0 z-50 no-print">
        <div class="absolute inset-0 bg-black/40" onclick="cveAiAssignClose()"></div>
        <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-md card shadow-xl p-5">
            <h3 class="text-sm font-semibold">Enviar informe a una empresa o grupo</h3>
            <p class="text-xs text-ink-muted mt-1">Asigna el informe a una empresa o a un grupo de aplicaciones. Si no existe, se crea.</p>
    
            <label class="block mt-4">
                <span class="block text-xs font-medium text-ink-muted mb-1">Destino existente</span>
                <select id="ai-group-select"
                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="0">— Sin grupo —</option>
                    <?php if ($companyGroups !== []): ?>
                        <optgroup label="Empresas">
                            <?php foreach ($companyGroups as $group): ?>
                                <option value="<?= (int)$group['id'] ?>"><?= e((string)$group['name']) ?></option>
                            <?php endforeach; ?>
                        </optgroup>
                    <?php endif; ?>
                    <?php if ($applicationGroups !== []): ?>
                        <optgroup label="Grupos de aplicaciones">
                            <?php foreach ($applicationGroups as $group): ?>
                                <option value="<?= (int)$group['id'] ?>"><?= str_repeat('— ', (int)($group['depth'] ?? 0)) . e((string)$group['name']) ?></option>
                            <?php endforeach; ?>
                        </optgroup>
                    <?php endif; ?>
                </select>
            </label>
    
            <label class="block mt-3">
                <span class="block text-xs font-medium text-ink-muted mb-1">o crear uno nuevo</span>
                <div class="grid grid-cols-2 gap-2">
                    <input id="ai-group-new" type="text" maxlength="120" placeholder="Nombre"
                           class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <select id="ai-group-new-kind"
                            class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        <option value="application">Grupo de aplicaciones</option>
                        <option value="company">Empresa</option>
                    </select>
                </div>
            </label>
    
            <div class="mt-4 flex items-center justify-end gap-2">
                <button type="button" onclick="cveAiAssignClose()"
                        class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                    Cancelar
                </button>
                <button type="button" onclick="cveAiAssignSubmit(this)"
                        class="btn btn-small">
                    Enviar
                </button>
            </div>
        </div>
    </div>
</div>

<!-- Modal: etiquetar CVEs seleccionados -->
<div id="ai-tags-modal" class="hidden fixed inset-0 z-50 no-print">
    <div class="absolute inset-0 bg-black/40" onclick="cveAiTagsClose()"></div>
    <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-lg card shadow-xl p-5">
        <div class="flex items-start justify-between gap-3">
            <div>
                <h3 class="text-sm font-semibold">Etiquetar CVEs seleccionados</h3>
                <p class="text-xs text-ink-muted mt-1" id="ai-tags-count"></p>
            </div>
            <button type="button" onclick="cveAiTagsClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
        </div>

        <label class="block mt-4">
            <span class="block text-xs font-medium text-ink-muted mb-1">Tags / origen</span>
            <input id="ai-tags-input" type="text" maxlength="500"
                   placeholder="web, endpoint, cliente-acme (separados por comas)"
                   class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
        </label>
        <label class="flex items-center gap-2 mt-2 text-[11px] text-ink-muted">
            <input id="ai-tags-append" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            Añadir sin borrar los tags actuales
        </label>

        <div id="ai-tags-suggestions" class="hidden mt-4 space-y-2">
            <div id="ai-tags-suggestions-tags-wrap">
                <p class="text-[10px] font-semibold uppercase tracking-wide text-ink-soft">Tags usados</p>
                <div id="ai-tags-suggestions-tags" class="flex flex-wrap gap-1.5 mt-1"></div>
            </div>
            <div id="ai-tags-suggestions-groups-wrap">
                <p class="text-[10px] font-semibold uppercase tracking-wide text-ink-soft">Grupos de software detectados</p>
                <div id="ai-tags-suggestions-groups" class="flex flex-wrap gap-1.5 mt-1"></div>
            </div>
        </div>

        <div class="mt-4 flex items-center justify-end gap-2">
            <button type="button" onclick="cveAiTagsClose()"
                    class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                Cancelar
            </button>
            <button type="button" onclick="cveAiTagsSubmit(this)"
                    class="btn btn-small">
                Aplicar tags
            </button>
        </div>
    </div>
</div>

<!-- Modal: enviar CVEs seleccionados a grupo -->
<div id="ai-items-group-modal" class="hidden fixed inset-0 z-50 no-print">
    <div class="absolute inset-0 bg-black/40" onclick="cveAiItemsGroupClose()"></div>
    <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-md card shadow-xl p-5">
        <div class="flex items-start justify-between gap-3">
            <div>
                <h3 class="text-sm font-semibold">Enviar CVEs a una empresa o grupo</h3>
                <p class="text-xs text-ink-muted mt-1" id="ai-items-group-count"></p>
            </div>
            <button type="button" onclick="cveAiItemsGroupClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
        </div>

        <label class="block mt-4">
            <span class="block text-xs font-medium text-ink-muted mb-1">Destino existente</span>
            <select id="ai-items-group-select"
                    class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="0">— Sin grupo —</option>
                <?php if ($companyGroups !== []): ?>
                    <optgroup label="Empresas">
                        <?php foreach ($companyGroups as $group): ?>
                            <option value="<?= (int)$group['id'] ?>"><?= e((string)$group['name']) ?></option>
                        <?php endforeach; ?>
                    </optgroup>
                <?php endif; ?>
                <?php if ($applicationGroups !== []): ?>
                    <optgroup label="Grupos de aplicaciones">
                        <?php foreach ($applicationGroups as $group): ?>
                            <option value="<?= (int)$group['id'] ?>"><?= str_repeat('— ', (int)($group['depth'] ?? 0)) . e((string)$group['name']) ?></option>
                        <?php endforeach; ?>
                    </optgroup>
                <?php endif; ?>
            </select>
        </label>

        <label class="block mt-3">
            <span class="block text-xs font-medium text-ink-muted mb-1">o crear uno nuevo</span>
            <div class="grid grid-cols-2 gap-2">
                <input id="ai-items-group-new" type="text" maxlength="120" placeholder="Nombre"
                       class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                <select id="ai-items-group-new-kind"
                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="application">Grupo de aplicaciones</option>
                    <option value="company">Empresa</option>
                </select>
            </div>
        </label>

        <div class="mt-4 flex items-center justify-end gap-2">
            <button type="button" onclick="cveAiItemsGroupClose()"
                    class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                Cancelar
            </button>
            <button type="button" onclick="cveAiItemsGroupSubmit(this)"
                    class="btn btn-small">
                Enviar
            </button>
        </div>
    </div>
</div>

<!-- Modal: enviar los CVEs seleccionados a Remediación -->
<div id="ai-remediation-modal" class="hidden fixed inset-0 z-50 no-print">
    <div class="absolute inset-0 bg-black/40" onclick="cveAiRemediationClose()"></div>
    <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-md card shadow-xl p-5">
        <div class="flex items-start justify-between gap-3">
            <div>
                <h3 class="text-sm font-semibold">Enviar a Remediación</h3>
                <p class="text-xs text-ink-muted mt-1" id="ai-remediation-count"></p>
            </div>
            <button type="button" onclick="cveAiRemediationClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
        </div>

        <p id="ai-remediation-linked" class="hidden mt-4 px-3 py-2 rounded-lg bg-brand-50 text-brand-700 dark:bg-brand-950/40 dark:text-brand-300 text-xs"></p>

        <label id="ai-remediation-all-wrap" class="hidden flex items-center gap-2 mt-4 text-xs text-ink">
            <input id="ai-remediation-all" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            <span>Enviar todos los CVEs del informe (<span id="ai-remediation-all-count">0</span>)</span>
        </label>

        <label id="ai-remediation-create-wrap" class="hidden flex items-center gap-2 mt-4 text-xs text-ink">
            <input id="ai-remediation-create" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            <span>Crear y vincular la organización «<strong id="ai-remediation-company"></strong>»</span>
        </label>

        <label class="block mt-4">
            <span class="block text-xs font-medium text-ink-muted mb-1">Organización de destino</span>
            <select id="ai-remediation-org"
                    class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="0">— Elegir organización —</option>
                <?php foreach (($aiRemediationOrgs ?? []) as $remOrg): ?>
                    <option value="<?= (int)$remOrg['id'] ?>"><?= e((string)$remOrg['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </label>
        <p id="ai-remediation-empty" class="hidden mt-2 text-[11px] text-warning">
            No hay organizaciones de Remediación. Créala en el módulo Remediación o usa «Crear y vincular».
        </p>

        <div class="mt-4 flex items-center justify-end gap-2">
            <button type="button" onclick="cveAiRemediationClose()"
                    class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                Cancelar
            </button>
            <button type="button" onclick="cveAiRemediationSubmit(this)"
                    class="btn btn-small">
                Enviar a Remediación
            </button>
        </div>
    </div>
</div>

<!-- Modal: enviar informes seleccionados a empresa/grupo -->
<div id="ai-reports-group-modal" class="hidden fixed inset-0 z-50 no-print">
    <div class="absolute inset-0 bg-black/40" onclick="cveAiBulkGroupClose()"></div>
    <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-md card shadow-xl p-5">
        <div class="flex items-start justify-between gap-3">
            <div>
                <h3 class="text-sm font-semibold">Enviar informes a una empresa o grupo</h3>
                <p class="text-xs text-ink-muted mt-1" id="ai-reports-group-count"></p>
            </div>
            <button type="button" onclick="cveAiBulkGroupClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
        </div>

        <p class="mt-3 px-3 py-2 rounded-lg bg-warning-bg text-[11px] text-warning">
            Se asignarán todos los CVEs de los informes seleccionados, incluidos los que ya tuvieran otro grupo.
            Los informes en curso se omitirán.
        </p>

        <label class="block mt-3">
            <span class="block text-xs font-medium text-ink-muted mb-1">Destino existente</span>
            <select id="ai-reports-group-select"
                    class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="0">— Sin grupo —</option>
                <?php if ($companyGroups !== []): ?>
                    <optgroup label="Empresas">
                        <?php foreach ($companyGroups as $group): ?>
                            <option value="<?= (int)$group['id'] ?>"><?= e((string)$group['name']) ?></option>
                        <?php endforeach; ?>
                    </optgroup>
                <?php endif; ?>
                <?php if ($applicationGroups !== []): ?>
                    <optgroup label="Grupos de aplicaciones">
                        <?php foreach ($applicationGroups as $group): ?>
                            <option value="<?= (int)$group['id'] ?>"><?= str_repeat('— ', (int)($group['depth'] ?? 0)) . e((string)$group['name']) ?></option>
                        <?php endforeach; ?>
                    </optgroup>
                <?php endif; ?>
            </select>
        </label>

        <label class="block mt-3">
            <span class="block text-xs font-medium text-ink-muted mb-1">o crear uno nuevo</span>
            <div class="grid grid-cols-2 gap-2">
                <input id="ai-reports-group-new" type="text" maxlength="120" placeholder="Nombre"
                       class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                <select id="ai-reports-group-new-kind"
                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="application">Grupo de aplicaciones</option>
                    <option value="company">Empresa</option>
                </select>
            </div>
        </label>

        <div class="mt-4 flex items-center justify-end gap-2">
            <button type="button" onclick="cveAiBulkGroupClose()"
                    class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                Cancelar
            </button>
            <button type="button" onclick="cveAiBulkGroupSubmit(this)"
                    class="btn btn-small">
                Enviar
            </button>
        </div>
    </div>
</div>

<!-- Modal: CVEs con informe reciente -->
<div id="ai-duplicates-modal" class="hidden fixed inset-0 z-50 no-print">
    <div class="absolute inset-0 bg-black/40" onclick="cveAiDuplicatesCancel()"></div>
    <div class="relative mx-auto mt-20 w-[calc(100%-2rem)] max-w-lg card shadow-xl p-5">
        <div class="flex items-start justify-between gap-3">
            <div>
                <h3 class="text-sm font-semibold">CVEs con informe reciente</h3>
                <p class="text-xs text-ink-muted mt-1" id="ai-duplicates-summary"></p>
            </div>
            <button type="button" onclick="cveAiDuplicatesCancel()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
        </div>

        <div id="ai-duplicates-list" class="mt-3 max-h-64 overflow-y-auto border border-line rounded-lg divide-y divide-line-subtle"></div>

        <div id="ai-duplicates-warning" class="hidden mt-3 px-3 py-2 rounded-lg bg-warning-bg text-[11px] text-warning"></div>

        <p class="mt-3 text-[11px] text-ink-soft">
            «Actualizar existentes» regenera el análisis y conserva la empresa/grupo actual.
            «Crear nuevos» crea entradas nuevas sin asignar para que puedas moverlas a otro grupo.
        </p>

        <div class="mt-5 flex items-center justify-between gap-2 flex-wrap">
            <button type="button" onclick="cveAiDuplicatesCancel()"
                    class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                Cancelar
            </button>
            <div class="flex items-center gap-2">
                <button type="button" id="ai-duplicates-create" onclick="cveAiDuplicatesNew(this)"
                        class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                    Crear nuevos igualmente
                </button>
                <button type="button" id="ai-duplicates-update" onclick="cveAiDuplicatesUpdate(this)"
                        class="btn btn-small">
                    Actualizar existentes
                </button>
            </div>
        </div>
    </div>
</div>

<!-- Modal: reintentar informe con otro perfil de IA -->
<div id="ai-retry-modal" class="hidden fixed inset-0 z-50 no-print">
    <div class="absolute inset-0 bg-black/40" onclick="cveAiRetryClose()"></div>
    <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-md card shadow-xl p-5">
        <div class="flex items-start justify-between gap-3">
            <div>
                <h3 class="text-sm font-semibold"><span id="ai-retry-title">Reintentar informe</span> <span id="ai-retry-id"></span></h3>
                <p class="text-xs text-ink-muted mt-1">Elige el perfil de IA con el que quieres volver a generarlo.</p>
            </div>
            <button type="button" onclick="cveAiRetryClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
        </div>

        <p id="ai-retry-model" class="mt-3 text-xs text-ink-soft"></p>
        <div id="ai-retry-error" class="hidden mt-3 px-3 py-2 rounded-lg bg-danger-bg text-[11px] text-danger max-h-24 overflow-y-auto"></div>
        <div id="ai-retry-bulk-summary" class="hidden mt-3 px-3 py-2 rounded-lg bg-warning-bg text-[11px] text-warning"></div>

        <label class="block mt-4">
            <span class="block text-xs font-medium text-ink-muted mb-1">Perfil de IA</span>
            <select id="ai-retry-profile"
                    class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="0">Automático (predeterminado)</option>
                <?php foreach (($llmProfiles ?? []) as $profile): ?>
                    <option value="<?= (int)$profile['id'] ?>">
                        <?= e((string)$profile['name']) ?> · <?= e((string)$profile['provider']) ?><?= !empty($profile['model']) ? ' · ' . e((string)$profile['model']) : '' ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </label>

        <label class="mt-4 flex items-start gap-2 text-xs text-ink-muted cursor-pointer">
            <input id="ai-retry-all" type="checkbox" class="mt-0.5 rounded border-line-strong text-brand-500 focus:ring-brand-500">
            <span>
                Regenerar también los CVEs completados
                <span class="block text-[10px] text-ink-soft">Si lo dejas desmarcado, solo se reintentan los que fallaron.</span>
            </span>
        </label>

        <div class="mt-5 flex items-center justify-end gap-2">
            <button type="button" onclick="cveAiRetryClose()"
                    class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                Cancelar
            </button>
            <button type="button" onclick="cveAiRetrySubmit(this)"
                    class="btn btn-small">
                Reintentar
            </button>
        </div>
    </div>
</div>

<!-- Informes preventivos (plegados) -->
<details class="no-print mt-6 card overflow-hidden">
    <summary class="px-5 py-4 cursor-pointer text-sm font-semibold flex items-center gap-2">
        <i class="material-icons icon-16 text-ink-soft" aria-hidden="true">chevron_right</i>
        Informes preventivos (inventario de software)
    </summary>
    <div class="p-5 border-t border-line">
        <?php if ($isAdmin): ?>
        <div class="mb-5">
            <div class="flex items-start justify-between gap-4 flex-wrap">
                <div>
                    <h2 class="text-sm font-semibold">Generar informe preventivo</h2>
                    <p class="text-xs text-ink-muted mt-1">
                        Informe de los CVEs que afectan al software identificado, con prioridad KEV &gt; EPSS &gt; CVSS.
                    </p>
                </div>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mt-4">
                <label class="block">
                    <span class="block text-xs font-medium text-ink-muted mb-1">Alcance</span>
                    <select id="report-scope" onchange="syncCveReportScope()"
                            class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        <option value="all">Todo el inventario</option>
                        <option value="group">Un grupo</option>
                        <option value="software">Un software</option>
                    </select>
                </label>
                <label class="block">
                    <span class="block text-xs font-medium text-ink-muted mb-1">Grupo</span>
                    <select id="report-group" disabled
                            class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none disabled:opacity-50">
                        <option value="0">—</option>
                        <?php if ($companyGroups !== []): ?>
                            <optgroup label="Empresas">
                                <?php foreach ($companyGroups as $g): ?>
                                    <option value="<?= (int)$g['id'] ?>"><?= e($g['name']) ?></option>
                                <?php endforeach; ?>
                            </optgroup>
                        <?php endif; ?>
                        <?php if ($applicationGroups !== []): ?>
                            <optgroup label="Grupos de aplicaciones">
                                <?php foreach ($applicationGroups as $g): ?>
                                    <option value="<?= (int)$g['id'] ?>"><?= str_repeat('— ', (int)$g['depth']) . e($g['name']) ?></option>
                                <?php endforeach; ?>
                            </optgroup>
                        <?php endif; ?>
                    </select>
                </label>
                <label class="block">
                    <span class="block text-xs font-medium text-ink-muted mb-1">Software</span>
                    <select id="report-software" disabled
                            class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none disabled:opacity-50">
                        <option value="0">—</option>
                        <?php foreach (($softwareOptions ?? []) as $so): ?>
                            <option value="<?= (int)$so['id'] ?>">
                                <?= e((string)$so['name']) ?><?= !empty($so['version']) ? ' · ' . e((string)$so['version']) : '' ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </label>
                <label class="block">
                    <span class="block text-xs font-medium text-ink-muted mb-1">Periodo</span>
                    <select id="report-period" onchange="syncCveReportPeriod()"
                            class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        <option value="7d">Últimos 7 días</option>
                        <option value="30d" selected>Últimos 30 días</option>
                        <option value="90d">Últimos 90 días</option>
                        <option value="all">Todo el histórico</option>
                    </select>
                </label>
                <label class="block">
                    <span class="block text-xs font-medium text-ink-muted mb-1">Severidad</span>
                    <select id="report-severity"
                            class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                        <option value="">Todas</option>
                        <option value="Critical">Crítica</option>
                        <option value="High">Alta</option>
                        <option value="Medium">Media</option>
                        <option value="Low">Baja</option>
                    </select>
                </label>
                <label class="block">
                    <span class="block text-xs font-medium text-ink-muted mb-1">EPSS mínimo</span>
                    <input id="report-epss" type="number" min="0" max="1" step="0.01" placeholder="0.10"
                           class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                </label>
                <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                    <input id="report-new" type="checkbox" checked class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                    Solo nuevas o recién detectadas
                </label>
                <label class="flex items-center gap-2 text-xs text-ink-muted mt-5">
                    <input id="report-kev" type="checkbox" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                    Solo KEV
                </label>
            </div>

            <div class="mt-4 flex items-center gap-3 flex-wrap">
                <button type="button" onclick="generateCveReport(this)"
                        class="btn">
                    Generar informe
                </button>
                <span id="report-message" class="text-xs text-ink-muted"></span>
            </div>
            <p class="text-[11px] text-ink-soft mt-2">
                Se guardan hasta <?= number_format((int)(defined('CVE_REPORT_MAX_ROWS') ? CVE_REPORT_MAX_ROWS : 5000)) ?> afectaciones por informe.
                Puedes exportar el resultado a CSV o imprimirlo en PDF desde la vista del informe.
            </p>
        </div>
        <?php endif; ?>

        <div class="border border-line rounded-lg overflow-hidden">
            <div class="px-4 py-3 border-b border-line">
                <h4 class="text-xs font-semibold uppercase tracking-wide text-ink-muted">Informes generados</h4>
            </div>
            <?php if (empty($reports)): ?>
                <div class="p-8 text-center text-sm text-ink-muted">Todavía no hay informes preventivos.</div>
            <?php else: ?>
                <div class="overflow-x-auto">
                    <table class="data-table w-full text-sm">
                        <thead>
                            <tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                                <th class="text-left px-4 py-2">Informe</th>
                                <th class="text-left px-4 py-2">Periodo</th>
                                <th class="text-left px-4 py-2">Resumen</th>
                                <th class="text-left px-4 py-2">Generado</th>
                                <th class="text-right px-4 py-2"></th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-line-subtle">
                            <?php foreach ($reports as $reportRow): ?>
                                <?php
                                $rowSummary = safe_json_decode($reportRow['summary_json'] ?? '{}', []);
                                if (!is_array($rowSummary)) {
                                    $rowSummary = [];
                                }
                                $rowPeriod = !empty($reportRow['period_start'])
                                    ? format_date((string)$reportRow['period_start'], 'd/m/Y') . ' — ' . format_date((string)($reportRow['period_end'] ?? ''), 'd/m/Y')
                                    : 'Histórico';
                                ?>
                                <tr class="hover:bg-muted">
                                    <td class="px-4 py-3">
                                        <a href="<?= base_url('modules/cve/report/' . (int)$reportRow['id']) ?>"
                                           class="font-medium text-primary hover:underline">
                                            <?= e((string)$reportRow['title']) ?>
                                        </a>
                                    </td>
                                    <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                        <?= e($rowPeriod !== '' ? $rowPeriod : '—') ?>
                                    </td>
                                    <td class="px-4 py-3 text-xs text-ink-muted">
                                        <?= number_format((int)($rowSummary['unique_cves'] ?? 0)) ?> CVEs ·
                                        <?= number_format((int)($rowSummary['software_count'] ?? 0)) ?> productos ·
                                        <?= number_format((int)($rowSummary['kev'] ?? 0)) ?> KEV
                                    </td>
                                    <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                        <?= e(format_date((string)($reportRow['generated_at'] ?? ''), 'd/m/Y H:i')) ?>
                                    </td>
                                    <td class="px-4 py-3 text-right whitespace-nowrap">
                                        <a href="<?= base_url('modules/cve/report/' . (int)$reportRow['id']) ?>"
                                           class="text-xs text-primary hover:underline">Ver</a>
                                        <a href="<?= base_url('modules/cve/report/' . (int)$reportRow['id'] . '/csv') ?>"
                                           class="text-xs text-ink-muted hover:underline ml-3">CSV</a>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
</details>

<style>
    #ai-workspace:fullscreen {
        height: 100vh !important;
        min-height: 0 !important;
        border-radius: 0;
        border: 0;
    }
    @media print {
        .ai-workspace {
            height: auto !important;
            min-height: 0 !important;
            display: block !important;
            border: 0 !important;
            overflow: visible !important;
        }
        .ai-workspace > aside { display: none !important; }
        .ai-workspace > section { display: block !important; overflow: visible !important; }
        #ai-detail-scroll {
            overflow: visible !important;
            height: auto !important;
            padding: 0 !important;
            background: #fff !important;
        }
        #ai-detail { overflow: visible !important; }
        #ai-detail > * { max-width: none !important; }
    }
</style>

<script>
(function () {
    'use strict';

    var PAGE_URL   = <?= json_encode(base_url('modules/cve?tab=reports')) ?>;
    var PARTIAL    = <?= json_encode(base_url('modules/cve/report-ai')) ?>;
    var START_URL  = <?= json_encode(base_url('modules/cve/reports/ai-start')) ?>;
    var DUPLICATES_URL = <?= json_encode(base_url('modules/cve/reports/ai-duplicates')) ?>;
    var RUN_URL    = <?= json_encode(base_url('modules/cve/reports/ai-run')) ?>;
    var RUN_QUEUE_URL = <?= json_encode(base_url('modules/cve/reports/ai-run-queue')) ?>;
    var RECREATE_BULK_URL = <?= json_encode(base_url('modules/cve/reports/ai-recreate-bulk')) ?>;
    var RETRY_URL  = <?= json_encode(base_url('modules/cve/reports/ai-retry')) ?>;
    var CANCEL_URL = <?= json_encode(base_url('modules/cve/reports/ai-cancel')) ?>;
    var DELETE_URL = <?= json_encode(base_url('modules/cve/reports/ai-delete')) ?>;
    var BULK_DELETE_URL = <?= json_encode(base_url('modules/cve/reports/ai-delete-bulk')) ?>;
    var BULK_GROUP_URL = <?= json_encode(base_url('modules/cve/reports/ai-assign-bulk')) ?>;
    var SPLIT_URL = <?= json_encode(base_url('modules/cve/reports/ai-split')) ?>;
    var LIST_URL = <?= json_encode(base_url('modules/cve/reports/ai-list')) ?>;
    var STATUS_URL = <?= json_encode(base_url('modules/cve/reports/ai-status')) ?>;
    var REFRESH_URL = <?= json_encode(base_url('modules/cve/reports/ai-refresh')) ?>;
    var ASSIGN_URL  = <?= json_encode(base_url('modules/cve/reports/ai-assign')) ?>;
    var ITEM_TAGS_URL = <?= json_encode(base_url('modules/cve/reports/ai-item-tags')) ?>;
    var ITEM_GROUP_URL = <?= json_encode(base_url('modules/cve/reports/ai-assign-items')) ?>;
    var REMEDIATION_URL = <?= json_encode(base_url('modules/cve/reports/ai-remediation')) ?>;
    var REMEDIATION_ORGS = <?= json_encode($aiRemediationOrgs ?? [], JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    var TAG_SUGGEST_URL = <?= json_encode(base_url('modules/cve/reports/ai-tag-suggestions')) ?>;
    var RETRY_ITEM_URL = <?= json_encode(base_url('modules/cve/reports/ai-retry-item')) ?>;
    var DEFENDER_LIST_URL  = <?= json_encode(base_url('modules/cve/reports/defender-list')) ?>;
    var START_DEFENDER_URL = <?= json_encode(base_url('modules/cve/reports/ai-start-defender')) ?>;
    var IS_ADMIN   = <?= $isAdmin ? 'true' : 'false' ?>;

    var detail = document.getElementById('ai-detail');
    var detailScroll = document.getElementById('ai-detail-scroll');
    var list = document.getElementById('ai-report-list');
    var reportsSelectAll = document.getElementById('ai-reports-select-all');
    var reportsSelectedCount = document.getElementById('ai-reports-selected-count');
    var statusFilter = document.getElementById('ai-list-status-filter');
    var assignmentFilter = document.getElementById('ai-list-assignment-filter');
    var filterEmpty = document.getElementById('ai-list-filter-empty');
    var reportsBulkRetry = document.getElementById('ai-reports-bulk-retry');
    var reportsBulkGroup = document.getElementById('ai-reports-bulk-group');
    var reportsBulkDelete = document.getElementById('ai-reports-bulk-delete');
    var newForm = document.getElementById('ai-new-form');
    var printBtn = document.getElementById('ai-print-btn');
    var copyBtns = [
        document.getElementById('ai-copy-btn'),
        document.getElementById('ai-copy-html-btn'),
        document.getElementById('ai-copy-md-btn')
    ];
    var deleteBtn = document.getElementById('ai-delete-btn');
    var refreshBtn = document.getElementById('ai-refresh-btn');
    var groupBtn = document.getElementById('ai-group-btn');
    var tagsBtn = document.getElementById('ai-tags-btn');
    var itemsGroupBtn = document.getElementById('ai-items-group-btn');
    var selectionCount = document.getElementById('ai-selection-count');
    var selectAllBtn = document.getElementById('ai-select-all-btn');
    var titleEl = document.getElementById('ai-detail-title');

    var state = { id: 0, status: '', poll: null, running: false };
    var batchRunning = false;
    var batchQueueIds = {};
    var retryReportId = 0;
    var retryReportIds = [];
    var retryBulkMode = false;
    var pendingCreatePayload = null;
    var pendingCreateButton = null;
    var pendingCreateMessage = null;
    var pendingCreateDuplicates = [];
    var batchBanner = document.getElementById('ai-batch-banner');
    var pendingButton = document.getElementById('ai-reports-run-pending');

    function csrfToken() {
        var el = document.querySelector('input[name="csrf_token"]');
        return el ? el.value : '';
    }

    function parseResponse(res) {
        return res.text().then(function (text) {
            var contentType = (res.headers.get('content-type') || '').toLowerCase();
            var looksHtml = /^\s*</.test(text || '');
            if (res.status >= 500 && (looksHtml || contentType.indexOf('text/html') !== -1)) {
                var htmlErr = new Error(
                    'El servidor no respondió correctamente (HTTP ' + res.status
                    + '). Puede que la operación se haya completado; recarga para comprobarlo.'
                );
                htmlErr.httpStatus = res.status;
                htmlErr.serverHtml = true;
                htmlErr.body = text || '';
                throw htmlErr;
            }

            var payload;
            try {
                payload = text ? JSON.parse(text) : {};
            } catch (e) {
                var snippet = (text || '').replace(/\s+/g, ' ').trim().slice(0, 160);
                var err = new Error('HTTP ' + res.status + (snippet ? ' · ' + snippet : ''));
                err.httpStatus = res.status;
                throw err;
            }
            if (res.status === 401) {
                window.location.href = (window.APP_URL || '') + '/admin/login';
            }
            return payload;
        });
    }

    function postJson(url, data) {
        return fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Requested-With': 'XMLHttpRequest',
                'X-CSRF-Token': csrfToken()
            },
            credentials: 'same-origin',
            body: JSON.stringify(data || {})
        }).then(parseResponse);
    }

    function getJson(url) {
        return fetch(url, {
            headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
            credentials: 'same-origin'
        }).then(parseResponse);
    }

    function errorText(err) {
        return (err && err.message) ? err.message : 'error de red';
    }

    /**
     * Pide al servidor que drene la cola. Con PHP-FPM la respuesta es 202 y el
     * trabajo sigue en el servidor; sin FPM se procesan 2 por petición y se
     * vuelve a pedir. Un 5xx/524 NO es un fallo para el usuario: el servidor
     * puede seguir trabajando.
     */
    function drainQueueLoop(maxCalls) {
        var left = (typeof maxCalls === 'number') ? maxCalls : 30;
        return postJson(RUN_QUEUE_URL, {}).then(function (res) {
            if (!res || res.worker === 'fpm' || res.locked) {
                return res;
            }
            if ((res.pending || 0) > 0 && left > 0) {
                return new Promise(function (resolve) { setTimeout(resolve, 800); })
                    .then(function () { return drainQueueLoop(left - 1); });
            }
            return res;
        }).catch(function (err) {
            // 524/502/504 o corte de red: el trabajo puede seguir en servidor.
            return { success: true, tolerated: true, error: errorText(err) };
        });
    }

    function setBanner(text) {
        var el = document.getElementById('ai-processing-text');
        if (el) {
            el.textContent = text;
        }
    }

    function stopPolling() {
        if (state.poll) {
            clearInterval(state.poll);
            state.poll = null;
        }
    }

    function startPolling() {
        if (!state.id || state.poll) {
            return;
        }
        state.poll = setInterval(function () {
            getJson(STATUS_URL + '/' + state.id).then(function (res) {
                if (!res || !res.success) {
                    return;
                }
                if (res.status === 'running') {
                    state.status = 'running';
                    updateToolbar();
                    var total = parseInt(res.total || 0, 10);
                    var processed = parseInt(res.processed || 0, 10);
                    setReportRowStatus(state.id, 'running', processed, total);
                    if (total > 0) {
                        setBanner('Analizando CVE ' + Math.max(1, Math.min(processed + 1, total)) + ' de ' + total + '…');
                    }
                    var bar = document.getElementById('ai-processing-bar');
                    if (bar) {
                        bar.style.width = (parseInt(res.progress || 0, 10)) + '%';
                    }
                }
                if (res.status === 'done' || res.status === 'error' || res.status === 'canceled') {
                    setReportRowStatus(
                        state.id,
                        res.status,
                        parseInt(res.processed || 0, 10),
                        parseInt(res.total || 0, 10)
                    );
                    stopPolling();
                    load(state.id, false);
                    refreshReportList().catch(function () {});
                }
            }).catch(function () { /* se reintenta */ });
        }, 3000);
    }

    function updateToolbar() {
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        var id = body ? parseInt(body.dataset.reportId, 10) || 0 : 0;
        var status = state.status || (body ? (body.dataset.status || '') : '');
        var processing = status === 'pending' || status === 'running';
        var running = status === 'running';

        if (printBtn) {
            printBtn.classList.toggle('hidden', !body || processing);
        }
        copyBtns.forEach(function (btn) {
            if (btn) {
                btn.classList.toggle('hidden', !body || processing);
            }
        });
        if (refreshBtn) {
            refreshBtn.classList.toggle('hidden', !IS_ADMIN || !id || processing);
        }
        if (groupBtn) {
            groupBtn.classList.toggle('hidden', !IS_ADMIN || !id);
            groupBtn.disabled = running;
            groupBtn.title = running ? 'Espera a que termine la generación para asignar el grupo' : '';
        }
        if (deleteBtn) {
            deleteBtn.classList.toggle('hidden', !IS_ADMIN || !id);
        }
        if (titleEl) {
            titleEl.textContent = body ? ('Informe #' + id) : '';
        }
        updateSelectionUI();
    }

    function selectedItemIds() {
        if (!detail) {
            return [];
        }
        return Array.prototype.slice.call(detail.querySelectorAll('.ai-cve-check:checked')).map(function (el) {
            return parseInt(el.dataset.itemId, 10) || 0;
        }).filter(function (id) {
            return id > 0;
        });
    }

    function updateSelectionUI() {
        var checks = detail ? detail.querySelectorAll('.ai-cve-check') : [];
        var ids = selectedItemIds();
        var count = ids.length;

        if (selectionCount) {
            selectionCount.textContent = count + (count === 1 ? ' seleccionado' : ' seleccionados');
            selectionCount.classList.toggle('hidden', !IS_ADMIN || count === 0);
        }
        if (tagsBtn) {
            tagsBtn.classList.toggle('hidden', !IS_ADMIN || count === 0);
        }
        if (itemsGroupBtn) {
            itemsGroupBtn.classList.toggle('hidden', !IS_ADMIN || count === 0);
        }
        if (selectAllBtn) {
            selectAllBtn.classList.toggle('hidden', !IS_ADMIN || checks.length === 0);
            selectAllBtn.textContent = (checks.length > 0 && count === checks.length) ? 'Ninguno' : 'Todos';
        }
    }

    window.cveAiSelectAll = function () {
        if (!detail) {
            return;
        }
        var checks = Array.prototype.slice.call(detail.querySelectorAll('.ai-cve-check'));
        if (checks.length === 0) {
            return;
        }
        var allSelected = checks.every(function (el) { return el.checked; });
        checks.forEach(function (el) { el.checked = !allSelected; });
        updateSelectionUI();
    };

    function markSelected(id) {
        if (!list) {
            return;
        }
        list.querySelectorAll('.ai-report-item').forEach(function (el) {
            var isSelected = parseInt(el.dataset.id, 10) === id;
            el.classList.toggle('bg-brand-50', isSelected);
            el.classList.toggle('dark:bg-brand-950/40', isSelected);
        });
    }

    function activate() {
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        if (!body) {
            state.id = 0;
            state.status = '';
            updateToolbar();
            return;
        }

        state.id = parseInt(body.dataset.reportId, 10) || 0;
        state.status = body.dataset.status || '';
        markSelected(state.id);
        updateToolbar();

        if (state.status === 'pending') {
            if (batchRunning && batchQueueIds[state.id]) {
                setBatchBanner('Este informe está en cola dentro del lote actual.');
            } else {
                runReport();
            }
        } else if (state.status === 'running') {
            startPolling();
        }
    }

    function load(id, pushUrl) {
        if (!detail) {
            return;
        }
        stopPolling();
        if (newForm) {
            newForm.classList.add('hidden');
        }
        var defenderForm = document.getElementById('ai-defender-form');
        if (defenderForm) {
            defenderForm.classList.add('hidden');
        }
        detail.innerHTML = '<div class="p-8 text-center text-sm text-ink-muted">Cargando informe…</div>';

        fetch(PARTIAL + '/' + id + '?partial=1', {
            headers: {'X-Requested-With': 'XMLHttpRequest'},
            credentials: 'same-origin'
        }).then(function (res) {
            if (!res.ok) {
                throw new Error('HTTP ' + res.status);
            }
            return res.text();
        }).then(function (html) {
            detail.innerHTML = html;
            if (pushUrl !== false && window.history && window.history.replaceState) {
                window.history.replaceState({}, '', PAGE_URL + '&report=' + id);
            }
            if (detailScroll) {
                detailScroll.scrollTop = 0;
            }
            activate();
        }).catch(function (err) {
            detail.innerHTML = '<div class="p-6 text-sm text-danger">No se pudo cargar el informe: ' + errorText(err) + '</div>';
        });
    }

    function runReport() {
        if (!state.id || state.running) {
            return;
        }
        state.status = 'running';
        state.running = true;
        setReportRowStatus(state.id, 'running', 0, 1);
        updateToolbar();
        startPolling();
        setBanner('Preparando el análisis… si la conexión se corta, seguiremos consultando el estado.');

        postJson(RUN_URL + '/' + state.id, {}).then(function (res) {
            if (res && (res.status === 'done' || res.status === 'error' || res.status === 'canceled' || res.url)) {
                var finalStatus = res.status || (res.success ? 'done' : 'error');
                setReportRowStatus(state.id, finalStatus, finalStatus === 'done' ? 1 : 0, 1);
                stopPolling();
                load(state.id, false);
                refreshReportList().catch(function () {});
            } else if (res && res.error) {
                setReportRowStatus(state.id, 'error', 0, 1);
                setBanner(res.error);
            }
        }).catch(function (err) {
            setBanner('No se pudo ejecutar: ' + errorText(err) + '. Seguimos comprobando el estado…');
            startPolling();
        }).then(function () {
            state.running = false;
        });
    }

    function withStateId(fn) {
        if (!state.id) {
            return;
        }
        fn(state.id);
    }

    window.cveAiSelect = function (id) {
        if (state.id === id && detail && detail.querySelector('.ai-report-body')) {
            return;
        }
        load(id);
    };

    window.runCveAiReport = runReport;
    window.cancelCveAiReport = function () {
        withStateId(function (id) {
            appConfirm('¿Cancelar la generación de este informe?', {
                title: 'Cancelar informe',
                danger: true,
                confirmText: 'Cancelar informe'
            }).then(function (ok) {
                if (!ok) {
                    return;
                }
                postJson(CANCEL_URL + '/' + id, {}).then(function (res) {
                    if (!res.success) {
                        appAlert(res.error || 'No se pudo cancelar el informe.', { title: 'No se pudo cancelar' });
                        return;
                    }
                    window.location.href = PAGE_URL + '&report=' + id;
                }).catch(function (err) {
                    appAlert('No se pudo cancelar: ' + errorText(err), { title: 'No se pudo cancelar' });
                });
            });
        });
    };
    window.retryCveAiReport = function () {
        withStateId(function (id) {
            window.cveAiRetry(id);
        });
    };

    window.cveAiCancel = function (id) {
        appConfirm('¿Cancelar la generación de este informe?', {
            title: 'Cancelar informe',
            danger: true,
            confirmText: 'Cancelar informe'
        }).then(function (ok) {
            if (!ok) {
                return;
            }
            postJson(CANCEL_URL + '/' + id, {}).then(function (res) {
                if (!res.success) {
                    appAlert(res.error || 'No se pudo cancelar el informe.', { title: 'No se pudo cancelar' });
                    return;
                }
                window.location.href = PAGE_URL + '&report=' + id;
            }).catch(function (err) {
                appAlert('No se pudo cancelar: ' + errorText(err), { title: 'No se pudo cancelar' });
            });
        });
    };

    function retryProfileLabel(report) {
        var label = report.profileName || (report.profileId > 0 ? 'Perfil #' + report.profileId : 'Automático');
        var model = report.model || report.profileModel || '';
        return label + (model !== '' ? ' · ' + model : '');
    }

    function openRetryModal(reports, skipped, forceBulk) {
        if (!reports.length) {
            return;
        }
        var bulkMode = !!forceBulk || reports.length > 1;
        retryBulkMode = bulkMode;
        retryReportIds = reports.map(function (report) { return report.id; });
        retryReportId = retryReportIds[0];

        var idEl = document.getElementById('ai-retry-id');
        var titleEl = document.getElementById('ai-retry-title');
        var modelEl = document.getElementById('ai-retry-model');
        var errorEl = document.getElementById('ai-retry-error');
        var bulkEl = document.getElementById('ai-retry-bulk-summary');
        var profileEl = document.getElementById('ai-retry-profile');
        var allEl = document.getElementById('ai-retry-all');
        var modal = document.getElementById('ai-retry-modal');
        if (!modal) {
            return;
        }

        var failedCounts = {};
        var failedOrder = [];
        reports.forEach(function (report) {
            var key = String(report.profileId || 0);
            if (!failedCounts[key]) {
                failedCounts[key] = { count: 0, label: retryProfileLabel(report) };
                failedOrder.push(key);
            }
            failedCounts[key].count++;
        });

        if (titleEl) {
            titleEl.textContent = reports.length === 1 ? 'Reintentar informe' : 'Reintentar informes';
        }
        if (idEl) {
            idEl.textContent = reports.length === 1 ? '#' + reports[0].id : '(' + reports.length + ')';
        }

        if (bulkMode) {
            if (bulkEl) {
                bulkEl.textContent = 'Se reintentarán ' + reports.length + ' informes.'
                    + (skipped > 0 ? ' Se omiten ' + skipped + ' por no estar en error/cancelado.' : '');
                bulkEl.classList.remove('hidden');
            }
            if (errorEl) {
                errorEl.classList.add('hidden');
                errorEl.textContent = '';
            }
        } else {
            if (bulkEl) {
                bulkEl.classList.add('hidden');
            }
            if (errorEl) {
                var error = reports[0].error || '';
                errorEl.textContent = error;
                errorEl.classList.toggle('hidden', error === '');
            }
        }

        var onlyFailed = false;
        if (profileEl) {
            Array.prototype.slice.call(profileEl.querySelectorAll('option[data-temp-failed="1"]')).forEach(function (option) {
                option.remove();
            });
            var options = Array.prototype.slice.call(profileEl.options);
            options.forEach(function (option) {
                if (!option.dataset.baseLabel) {
                    option.dataset.baseLabel = option.textContent.trim();
                }
                option.textContent = option.dataset.baseLabel;
            });

            var failedIds = {};
            failedOrder.forEach(function (key) {
                var profileId = parseInt(key, 10) || 0;
                if (profileId <= 0) {
                    return;
                }
                failedIds[profileId] = true;
                var option = options.find(function (candidate) {
                    return parseInt(candidate.value, 10) === profileId;
                });
                if (!option) {
                    option = document.createElement('option');
                    option.value = String(profileId);
                    option.disabled = true;
                    option.dataset.tempFailed = '1';
                    option.dataset.baseLabel = 'Perfil #' + profileId;
                    option.textContent = option.dataset.baseLabel + ' — falló';
                    profileEl.insertBefore(option, profileEl.options[1] || null);
                } else {
                    option.textContent = (option.dataset.baseLabel || option.textContent) + ' — falló';
                }
            });
            options = Array.prototype.slice.call(profileEl.options);

            var candidates = options.filter(function (option) {
                return option.value !== '0'
                    && !option.disabled
                    && !failedIds[parseInt(option.value, 10) || 0];
            });
            if (candidates.length > 0) {
                profileEl.value = candidates[0].value;
            } else {
                var fallback = options.find(function (option) {
                    return !option.disabled && failedIds[parseInt(option.value, 10) || 0];
                });
                profileEl.value = fallback ? fallback.value : '0';
                onlyFailed = Object.keys(failedIds).length > 0;
            }
        }

        if (modelEl) {
            modelEl.className = 'mt-3 text-xs font-medium text-red-600 dark:text-red-400';
            var prefix = (!bulkMode && reports[0].status === 'canceled')
                ? 'Perfil del informe: '
                : 'Perfiles que fallaron: ';
            if (!bulkMode) {
                prefix = reports[0].status === 'canceled' ? 'Perfil del informe: ' : 'Perfil que falló: ';
            }
            modelEl.textContent = prefix + failedOrder.map(function (key) {
                var info = failedCounts[key];
                return info.label + (bulkMode ? ' (' + info.count + ')' : '');
            }).join(' · ')
                + (onlyFailed ? ' · no hay otro perfil disponible' : '');
        }

        if (allEl) { allEl.checked = false; }
        modal.classList.remove('hidden');
    }

    window.cveAiRetry = function (id) {
        if (!id) {
            return;
        }
        var row = list ? list.querySelector('.ai-report-item[data-id="' + id + '"]') : null;
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        var report = {
            id: id,
            status: row ? (row.dataset.status || '') : '',
            profileId: row ? (parseInt(row.dataset.profileId, 10) || 0) : 0,
            profileName: row ? (row.dataset.aiProfileName || '') : '',
            profileModel: row ? (row.dataset.aiProfileModel || '') : '',
            model: row ? (row.dataset.aiModel || '') : '',
            error: row ? (row.dataset.aiError || '') : ''
        };
        if (!row && body) {
            report.status = body.dataset.status || '';
            report.profileId = parseInt(body.dataset.profileId, 10) || 0;
            report.profileName = body.dataset.aiProfileName || '';
            report.profileModel = body.dataset.aiProfileModel || '';
            report.model = body.dataset.aiModel || '';
            report.error = body.dataset.aiError || '';
        }
        openRetryModal([report], 0, false);
    };

    window.cveAiBulkRetryOpen = function () {
        if (batchRunning) {
            appAlert('Espera a que termine la generación actual antes de recrear.', { title: 'Cola activa' });
            return;
        }
        if (!list) {
            return;
        }
        var selectedCount = list.querySelectorAll('.ai-report-check:checked').length;
        var reports = selectedRetryableReports();
        if (!reports.length) {
            appAlert('Selecciona informes que no estén ya en cola.', { title: 'Sin informes que recrear' });
            return;
        }
        openRetryModal(reports, selectedCount - reports.length, true);
    };

    window.cveAiRetryClose = function () {
        var modal = document.getElementById('ai-retry-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
        retryReportIds = [];
        retryReportId = 0;
        retryBulkMode = false;
    };

    window.cveAiRetrySubmit = function (button) {
        var ids = retryReportIds.slice();
        var bulkMode = retryBulkMode || ids.length > 1;
        if (!ids.length) {
            return;
        }
        var profileEl = document.getElementById('ai-retry-profile');
        var allEl = document.getElementById('ai-retry-all');
        var profileId = profileEl ? profileEl.value : 0;
        var regenerateAll = (allEl && allEl.checked) ? 1 : 0;

        if (!bulkMode) {
            if (button) {
                button.disabled = true;
            }
            postJson(RETRY_URL + '/' + ids[0], {
                profile_id: profileId,
                regenerate_all: regenerateAll
            }).then(function (res) {
                if (!res.success) {
                    appAlert(res.error || 'No se pudo reintentar el informe.', { title: 'No se pudo reintentar' });
                    if (button) {
                        button.disabled = false;
                    }
                    return;
                }
                window.cveAiRetryClose();
                // El reencolado deja el informe en `pending`: se pide al
                // servidor que drene la cola (nada de ejecutarlo aquí, que es
                // lo que provocaba los 524 del proxy).
                drainQueueLoop(1).then(function () {
                    window.location.href = PAGE_URL + '&report=' + ids[0];
                });
            }).catch(function (err) {
                appAlert('No se pudo reintentar: ' + errorText(err), { title: 'No se pudo reintentar' });
                if (button) {
                    button.disabled = false;
                }
            });
            return;
        }

        if (button) {
            button.disabled = true;
        }
        window.cveAiRetryClose();
        if (button) {
            button.disabled = false;
        }

        setBatchBanner('Recreando ' + ids.length + ' informe(s)…');
        if (statusFilter) {
            statusFilter.value = '';
        }
        applyReportFilters();

        // Una sola petición: el servidor reencola todos y drena la cola
        // (con FPM responde 202 y sigue trabajando en su proceso).
        postJson(RECREATE_BULK_URL, {
            ids: ids,
            profile_id: profileId,
            regenerate_all: regenerateAll
        }).then(function (res) {
            if (!res || !res.success) {
                setBatchBanner('', false);
                appAlert((res && res.error) || 'No se pudo recrear el lote.', { title: 'No se pudo recrear' });
                return;
            }
            var queued = parseInt(res.queued, 10) || 0;
            var skipped = parseInt(res.skipped, 10) || 0;
            ids.forEach(function (id) { setReportRowStatus(id, 'pending', 0, 1); });
            setBatchBanner('En cola: ' + queued + '. Generando en el servidor…');
            startListReconcile();

            return refreshReportList().catch(function () {}).then(function () {
                // Sin FPM el servidor no puede seguir tras responder: se pide
                // el drenado (cada llamada es corta y encadena).
                if (res.worker === 'none') {
                    return drainQueueLoop(30);
                }
                return res;
            }).then(function () {
                if (skipped > 0) {
                    appAlert('Se recrearon ' + queued + ' informes; ' + skipped
                        + ' se omitieron (ya estaban en cola o no existen).', { title: 'Recreación parcial' });
                }
            });
        }).catch(function (err) {
            setBatchBanner('', false);
            appAlert('No se pudo recrear el lote: ' + errorText(err), { title: 'Error' });
        });
    };

    function removeItem(id) {
        if (!list) {
            return null;
        }
        var el = list.querySelector('.ai-report-item[data-id="' + id + '"]');
        if (!el) {
            return null;
        }
        var nodes = Array.prototype.slice.call(list.querySelectorAll('.ai-report-item'));
        var idx = nodes.indexOf(el);
        var next = nodes[idx + 1] || nodes[idx - 1] || null;
        el.remove();
        updateReportSelection();
        return next ? parseInt(next.dataset.id, 10) : null;
    }

    window.cveAiDelete = function (id) {
        appConfirm('¿Eliminar el informe #' + id + '? Esta acción no se puede deshacer.', {
            title: 'Eliminar informe',
            danger: true,
            confirmText: 'Eliminar'
        }).then(function (ok) {
            if (!ok) {
                return;
            }
            postJson(DELETE_URL + '/' + id, {}).then(function (res) {
                if (!res.success) {
                    appAlert(res.error || 'No se pudo eliminar el informe.', { title: 'No se pudo eliminar' });
                    return;
                }
                var next = removeItem(id);
                if (state.id === id) {
                    if (next) {
                        load(next);
                    } else {
                        state.id = 0;
                        state.status = '';
                        detail.innerHTML = '<div class="h-full flex items-center justify-center"><div class="text-center"><p class="text-sm font-medium">Ningún informe seleccionado</p><p class="text-xs text-ink-muted mt-1">Elige un informe de la lista o crea uno nuevo con IA.</p></div></div>';
                        updateToolbar();
                        if (window.history && window.history.replaceState) {
                            window.history.replaceState({}, '', PAGE_URL);
                        }
                    }
                }
            }).catch(function (err) {
                appAlert('No se pudo eliminar: ' + errorText(err), { title: 'No se pudo eliminar' });
            });
        });
    };

    window.cveAiDeleteSelected = function () {
        withStateId(function (id) {
            window.cveAiDelete(id);
        });
    };

    window.cveAiNew = function () {
        stopPolling();
        if (detail) {
            detail.innerHTML = '';
        }
        var defenderForm = document.getElementById('ai-defender-form');
        if (defenderForm) {
            defenderForm.classList.add('hidden');
        }
        if (newForm) {
            newForm.classList.remove('hidden');
        }
        if (printBtn) {
            printBtn.classList.add('hidden');
        }
        copyBtns.forEach(function (btn) {
            if (btn) {
                btn.classList.add('hidden');
            }
        });
        if (deleteBtn) {
            deleteBtn.classList.add('hidden');
        }
        if (titleEl) {
            titleEl.textContent = 'Nuevo informe';
        }
        var input = document.getElementById('ai-report-cves');
        if (input) {
            input.focus();
        }
    };

    window.cveAiCancelNew = function () {
        if (newForm) {
            newForm.classList.add('hidden');
        }
        if (state.id) {
            load(state.id, false);
        } else {
            window.location.href = PAGE_URL;
        }
    };

    function setBatchBanner(text, visible) {
        if (!batchBanner) {
            return;
        }
        if (text) {
            batchBanner.textContent = text;
        }
        batchBanner.classList.toggle('hidden', visible === false || !text);
    }

    function updatePendingButton() {
        if (!pendingButton || !list) {
            return;
        }
        var count = list.querySelectorAll('.ai-report-item[data-status="pending"]').length;
        pendingButton.classList.toggle('hidden', count === 0);
        pendingButton.textContent = count > 0
            ? 'Generar pendientes (' + count + ')'
            : 'Generar pendientes';
    }

    function setReportRowStatus(id, status, processed, total) {
        if (!list) {
            return;
        }
        var row = list.querySelector('.ai-report-item[data-id="' + id + '"]');
        if (!row) {
            return;
        }
        var dots = {
            pending: 'bg-gray-400',
            running: 'bg-blue-500',
            done: 'bg-green-500',
            error: 'bg-red-500',
            canceled: 'bg-amber-500'
        };
        var textClasses = {
            pending: 'text-gray-500',
            running: 'text-blue-600 dark:text-blue-400',
            done: 'text-green-600 dark:text-green-400',
            error: 'text-red-600 dark:text-red-400',
            canceled: 'text-amber-600 dark:text-amber-400'
        };
        var labels = {
            pending: 'En cola',
            running: 'Generando',
            done: 'Listo',
            error: 'Error IA',
            canceled: 'Cancelado'
        };
        row.dataset.status = status;
        var dot = row.querySelector('.ai-status-dot');
        if (dot) {
            dot.className = 'ai-status-dot w-2 h-2 rounded-full shrink-0 ' + (dots[status] || dots.pending);
        }
        var text = row.querySelector('.ai-status-text');
        if (text) {
            text.className = 'ai-status-text text-[10px] font-medium ' + (textClasses[status] || textClasses.pending);
            text.textContent = labels[status] || status;
        }
        var progress = row.querySelector('.ai-status-progress');
        if (progress && typeof processed === 'number' && typeof total === 'number' && total > 0) {
            progress.textContent = processed + '/' + total;
        }
        updatePendingButton();
        applyReportFilters();
    }

    function refreshReportList(assignment) {
        if (!list) {
            return Promise.resolve();
        }
        var currentAssignment = assignment
            || (assignmentFilter ? assignmentFilter.value : 'unassigned');
        if (assignmentFilter) {
            assignmentFilter.value = currentAssignment;
        }
        var url = LIST_URL + '?assignment=' + encodeURIComponent(currentAssignment);
        return fetch(url, {
            headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'text/html' },
            credentials: 'same-origin'
        }).then(function (res) {
            if (!res.ok) {
                throw new Error('HTTP ' + res.status);
            }
            return res.text();
        }).then(function (html) {
            var scrollTop = list.scrollTop;
            list.innerHTML = html;
            list.scrollTop = scrollTop;
            applyReportFilters();
            markSelected(state.id);
            updatePendingButton();
        });
    }

    function runReportQueue(ids, hooks) {
        hooks = hooks || {};
        return new Promise(function (resolve) {
            var failures = 0;
            var errors = [];
            var errorsMore = 0;
            function collectErrors(res, fallback) {
                var found = (res && Array.isArray(res.item_errors)) ? res.item_errors : [];
                if (!found.length && res && res.error) {
                    found = [{ cve_id: '', error: res.error }];
                }
                if (!found.length && fallback) {
                    found = [{ cve_id: '', error: String(fallback) }];
                }
                found.forEach(function (entry) {
                    var why = entry && entry.error ? String(entry.error).trim() : '';
                    if (!why) {
                        return;
                    }
                    if (errors.length >= 3) {
                        errorsMore++;
                        return;
                    }
                    errors.push({ cve_id: entry.cve_id ? String(entry.cve_id) : '', error: why });
                });
            }
            function next(index) {
                if (index >= ids.length) {
                    resolve({ failures: failures, errors: errors, errorsMore: errorsMore });
                    return;
                }
                var id = ids[index];
                if (typeof hooks.onStart === 'function') {
                    hooks.onStart(index + 1, ids.length, id);
                }
                postJson(RUN_URL + '/' + id, {}).then(function (res) {
                    var itemErrors = (res && Array.isArray(res.item_errors)) ? res.item_errors.length : 0;
                    if (!res || (!res.success && res.status !== 'done') || itemErrors > 0) {
                        if (!res || (!res.success && res.status !== 'done')) {
                            failures++;
                        }
                        collectErrors(res, '');
                    }
                    if (typeof hooks.onResult === 'function') {
                        return hooks.onResult(id, res || {});
                    }
                }).catch(function (err) {
                    failures++;
                    collectErrors(null, (err && err.message) ? err.message : 'Error de conexión');
                    if (typeof hooks.onError === 'function') {
                        return hooks.onError(id, err);
                    }
                }).then(function () {
                    next(index + 1);
                });
            }
            next(0);
        });
    }

    /**
     * Motivo(s) de los análisis que fallaron, en una línea (los diálogos usan
     * textContent, así que no admite saltos de línea).
     */
    function batchFailureDetail(result, maxChars) {
        var errors = (result && Array.isArray(result.errors)) ? result.errors : [];
        var parts = [];
        errors.slice(0, 3).forEach(function (entry) {
            var why = entry && entry.error ? String(entry.error).trim() : '';
            if (!why) {
                return;
            }
            parts.push((entry.cve_id ? entry.cve_id + ': ' : '') + why);
        });
        if (!parts.length) {
            return '';
        }
        var more = (result && result.errorsMore) ? (parseInt(result.errorsMore, 10) || 0) : 0;
        if (more > 0) {
            parts.push('y ' + more + ' más');
        }
        var text = ' ' + parts.join(' · ');
        var limit = maxChars || 240;
        if (text.length > limit) {
            text = text.slice(0, limit).replace(/[ ,;:]+$/, '') + '…';
        }
        return text;
    }

    var listReconcileTimer = null;

    /** ¿Queda trabajo en la lista (en cola o generándose)? */
    function hasActiveReports() {
        if (!list) {
            return false;
        }
        return !!list.querySelector('.ai-report-item[data-status="pending"], .ai-report-item[data-status="running"]');
    }

    function startListReconcile() {
        if (listReconcileTimer) {
            return;
        }
        listReconcileTimer = setInterval(function () {
            // La cola puede estar trabajando en el servidor (sin batch local):
            // se sigue refrescando mientras haya informes en cola o en curso.
            if (!batchRunning && !hasActiveReports()) {
                stopListReconcile();
                return;
            }
            refreshReportList().catch(function () {
                // La reconciliación es una red de seguridad.
            });
        }, 5000);
    }

    function stopListReconcile() {
        if (listReconcileTimer) {
            clearInterval(listReconcileTimer);
            listReconcileTimer = null;
        }
    }

    function beginBatch(ids) {
        if (batchRunning || !Array.isArray(ids) || !ids.length) {
            return false;
        }
        batchRunning = true;
        batchQueueIds = {};
        ids.forEach(function (id) { batchQueueIds[id] = true; });
        if (pendingButton) {
            pendingButton.disabled = true;
        }
        setBatchBanner('Generando 0/' + ids.length + '…');
        startListReconcile();
        return true;
    }

    function executeBatch(ids) {
        return runReportQueue(ids, {
            onStart: function (done, total, id) {
                setBatchBanner('Generando ' + done + '/' + total + '…');
                setReportRowStatus(id, 'running', 0, 1);
            },
            onResult: function (id, res) {
                var status = res && res.status ? res.status : (res && res.success ? 'done' : 'error');
                setReportRowStatus(id, status, status === 'done' ? 1 : 0, 1);
                if (state.id === id) {
                    load(id, false);
                }
                return refreshReportList().catch(function () {
                    // Las filas ya se han actualizado en memoria.
                });
            },
            onError: function (id) {
                setReportRowStatus(id, 'error', 0, 1);
                return refreshReportList().catch(function () {});
            }
        }).then(function (result) {
            batchRunning = false;
            batchQueueIds = {};
            stopListReconcile();
            if (pendingButton) {
                pendingButton.disabled = false;
            }
            return refreshReportList().catch(function () {
                // Si falla el refresco final, las filas ya se han actualizado.
            }).then(function () {
                updatePendingButton();
                if (result.failures > 0) {
                    setBatchBanner('Generación parcial: ' + result.failures + ' con error.'
                        + batchFailureDetail(result, 180));
                } else if (result.errors && result.errors.length) {
                    setBatchBanner('Generación con avisos:' + batchFailureDetail(result, 180));
                } else {
                    setBatchBanner('Generación completada.');
                }
                setTimeout(function () {
                    setBatchBanner('', false);
                }, 5000);
                return result;
            });
        });
    }

    function runBatch(ids) {
        if (!beginBatch(ids)) {
            return Promise.resolve({ failures: 0 });
        }
        return executeBatch(ids);
    }

    function splitCveInput(value) {
        return (value || '').split(/[\s,;]+/)
            .map(function (cve) { return cve.trim().toUpperCase(); })
            .filter(function (cve) { return /^CVE-\d{4}-\d{4,}$/.test(cve); });
    }

    function requestCreateReports(payload) {
        return postJson(START_URL, payload).then(function (res) {
            if (!res || !res.success) {
                throw new Error((res && res.error) ? res.error : 'No se pudo crear el informe.');
            }
            var ids = Array.isArray(res.report_ids) && res.report_ids.length
                ? res.report_ids
                : [res.report_id];
            ids = ids.map(function (id) { return parseInt(id, 10) || 0; })
                .filter(function (id) { return id > 0; });
            if (!ids.length) {
                throw new Error('No se creó ningún informe.');
            }
            return { ids: ids, worker: (res && res.worker) ? String(res.worker) : 'none' };
        });
    }

    function startCreatedReports(ids, worker, button, message, assignment) {
        if (message) {
            message.textContent = 'Informes creados. Generando en el servidor…';
            message.className = 'text-xs text-gray-500';
        }
        if (newForm) {
            newForm.classList.add('hidden');
        }
        if (detail) {
            detail.innerHTML = '<div class="h-full flex items-center justify-center"><p class="text-sm text-ink-muted">Generando informes en el servidor…</p></div>';
        }
        if (titleEl) {
            titleEl.textContent = 'Informes en cola';
        }
        // La cola vive en el servidor: si se cierra la pestaña, sigue.
        setBatchBanner('Informes en cola (' + ids.length + '). Generando en el servidor…');
        startListReconcile();
        if (pendingButton) {
            pendingButton.disabled = true;
        }

        return refreshReportList(assignment).catch(function () {
            // La cola sigue aunque falle el refresco de la lista.
        }).then(function () {
            // Sin PHP-FPM el servidor no puede continuar tras responder: se
            // pide el drenado explícito. La petición sigue trabajando aunque
            // se cierre la pestaña (ignore_user_abort + set_time_limit).
            if (worker === 'none') {
                return postJson(RUN_QUEUE_URL, {}).catch(function () {
                    return {};
                });
            }
            return {};
        }).then(function () {
            return refreshReportList(assignment).catch(function () {
                // Las filas se actualizan igualmente con el sondeo periódico.
            });
        }).then(function () {
            if (button) {
                button.disabled = false;
            }
            if (pendingButton) {
                pendingButton.disabled = false;
            }
            updatePendingButton();
            return { failures: 0 };
        });
    }

    function createReportsFromPayload(payload, button, message, assignment) {
        return requestCreateReports(payload).then(function (res) {
            return startCreatedReports(res.ids, res.worker, button, message, assignment);
        }).catch(function (err) {
            if (message) {
                message.textContent = 'No se pudo crear: ' + errorText(err);
                message.className = 'text-xs text-red-500';
            }
            if (button) {
                button.disabled = false;
            }
            return { failures: 1 };
        });
    }

    function duplicateStatusLabel(status) {
        var labels = {
            pending: 'En cola',
            running: 'Generando',
            done: 'Listo',
            error: 'Error',
            canceled: 'Cancelado'
        };
        return labels[status] || status;
    }

    function renderDuplicates(duplicates, totalCves) {
        var listEl = document.getElementById('ai-duplicates-list');
        var summary = document.getElementById('ai-duplicates-summary');
        var warning = document.getElementById('ai-duplicates-warning');
        var updateButton = document.getElementById('ai-duplicates-update');
        if (!listEl) {
            return;
        }

        listEl.innerHTML = '';
        duplicates.forEach(function (dup) {
            var row = document.createElement('div');
            row.className = 'px-3 py-2 flex items-start justify-between gap-3 text-xs';

            var left = document.createElement('div');
            left.className = 'min-w-0';
            var cve = document.createElement('p');
            cve.className = 'font-mono font-semibold text-gray-700 dark:text-gray-200';
            cve.textContent = dup.cve_id || '';
            var meta = document.createElement('p');
            meta.className = 'text-[10px] text-gray-400 mt-0.5';
            meta.textContent = 'Informe #' + (parseInt(dup.report_id, 10) || 0)
                + ' · ' + (dup.created_at ? String(dup.created_at).slice(0, 16) : '')
                + ' · ' + duplicateStatusLabel(dup.status);
            left.appendChild(cve);
            left.appendChild(meta);

            var right = document.createElement('span');
            right.className = 'shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium '
                + (dup.group_name
                    ? 'bg-blue-50 text-blue-700 dark:bg-blue-900/30 dark:text-blue-300'
                    : 'bg-gray-100 text-gray-500 dark:bg-gray-800 dark:text-gray-400');
            right.textContent = dup.group_name
                ? ((dup.group_kind === 'company' ? 'Empresa' : 'Grupo') + ': ' + dup.group_name)
                : 'Sin asignar';

            row.appendChild(left);
            row.appendChild(right);
            listEl.appendChild(row);
        });

        var pendingCount = duplicates.filter(function (dup) {
            return dup.status === 'pending' || dup.status === 'running';
        }).length;
        var newCount = Math.max(0, totalCves - duplicates.length);
        if (summary) {
            summary.textContent = duplicates.length + ' con informe reciente · ' + newCount + ' nuevos';
        }
        if (updateButton) {
            updateButton.disabled = pendingCount > 0;
        }
        if (warning) {
            warning.classList.toggle('hidden', pendingCount === 0);
            warning.textContent = pendingCount > 0
                ? 'Hay ' + pendingCount + ' informe(s) en cola o generándose. Espera a que terminen o crea informes nuevos.'
                : '';
        }
    }

    window.cveAiDuplicatesCancel = function () {
        var modal = document.getElementById('ai-duplicates-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
        if (pendingCreateButton) {
            pendingCreateButton.disabled = false;
        }
        if (pendingCreateMessage) {
            pendingCreateMessage.textContent = 'Creación cancelada.';
            pendingCreateMessage.className = 'text-xs text-gray-500';
        }
        pendingCreatePayload = null;
        pendingCreateDuplicates = [];
    };

    window.cveAiDuplicatesNew = function () {
        var payload = pendingCreatePayload;
        var button = pendingCreateButton;
        var message = pendingCreateMessage;
        var modal = document.getElementById('ai-duplicates-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
        pendingCreatePayload = null;
        pendingCreateDuplicates = [];
        if (!payload) {
            return;
        }
        createReportsFromPayload(payload, button, message);
    };

    window.cveAiDuplicatesUpdate = function (button) {
        var payload = pendingCreatePayload;
        var createButton = pendingCreateButton;
        var message = pendingCreateMessage;
        var duplicates = pendingCreateDuplicates.slice();
        if (!payload) {
            return;
        }
        if (duplicates.some(function (dup) {
            return dup.status === 'pending' || dup.status === 'running';
        })) {
            return;
        }
        if (button) {
            button.disabled = true;
        }

        var modal = document.getElementById('ai-duplicates-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
        if (button) {
            button.disabled = false;
        }
        pendingCreatePayload = null;
        pendingCreateDuplicates = [];

        var duplicateIds = [];
        var failures = 0;
        var chain = Promise.resolve();
        duplicates.forEach(function (dup) {
            chain = chain.then(function () {
                return postJson(RETRY_URL + '/' + dup.report_id, {
                    profile_id: payload.profile_id,
                    regenerate_all: 1
                }).then(function (res) {
                    if (res && res.success) {
                        duplicateIds.push(parseInt(res.report_id || dup.report_id, 10));
                    } else {
                        failures++;
                    }
                }).catch(function () {
                    failures++;
                });
            });
        });

        chain.then(function () {
            var allCves = splitCveInput(payload.cve_ids);
            var duplicateSet = {};
            duplicates.forEach(function (dup) { duplicateSet[dup.cve_id] = true; });
            var newCves = allCves.filter(function (cve) { return !duplicateSet[cve]; });
            if (newCves.length === 0) {
                return { ids: duplicateIds, failures: failures, worker: 'none' };
            }
            return requestCreateReports(Object.assign({}, payload, {
                cve_ids: newCves.join(',')
            })).then(function (res) {
                return { ids: duplicateIds.concat(res.ids), failures: failures, worker: res.worker };
            }).catch(function () {
                return { ids: duplicateIds, failures: failures + 1, worker: 'none' };
            });
        }).then(function (result) {
            if (result.ids.length === 0) {
                if (createButton) {
                    createButton.disabled = false;
                }
                appAlert('No se pudo actualizar ni crear ningún informe.', { title: 'Sin cambios' });
                return;
            }
            if (result.failures > 0) {
                appAlert('Algunos informes no se pudieron actualizar. Se generarán los que sí se prepararon.',
                    { title: 'Actualización parcial' });
            }
            startCreatedReports(result.ids, result.worker || 'none', createButton, message, 'all');
        }).catch(function (err) {
            if (createButton) {
                createButton.disabled = false;
            }
            appAlert('No se pudieron actualizar los informes: ' + errorText(err), { title: 'Error' });
        });
    };

    window.cveAiGenerate = function (button) {
        var input = document.getElementById('ai-report-cves');
        var profile = document.getElementById('ai-report-profile');
        var local = document.getElementById('ai-report-local');
        var tagsInput = document.getElementById('ai-report-tags');
        var extended = document.getElementById('ai-report-extended');
        var message = document.getElementById('ai-report-message');
        if (!input || !message) {
            return;
        }
        if (batchRunning) {
            message.textContent = 'Espera a que termine la generación actual antes de crear otro lote.';
            message.className = 'text-xs text-amber-600 dark:text-amber-400';
            return;
        }

        var cves = (input.value || '').trim();
        if (cves === '') {
            message.textContent = 'Introduce al menos un CVE.';
            message.className = 'text-xs text-red-500';
            input.focus();
            return;
        }

        var noAi = !!(local && local.checked);
        var payload = {
            cve_ids: cves,
            profile_id: profile ? profile.value : 0,
            no_ai: noAi ? 1 : 0,
            tags: tagsInput ? tagsInput.value : '',
            mode: (extended && extended.checked) ? 'extended' : 'summary'
        };

        pendingCreatePayload = payload;
        pendingCreateButton = button;
        pendingCreateMessage = message;
        pendingCreateDuplicates = [];
        message.textContent = 'Comprobando informes recientes…';
        message.className = 'text-xs text-gray-500';
        if (button) {
            button.disabled = true;
        }

        postJson(DUPLICATES_URL, { cve_ids: cves }).then(function (res) {
            var duplicates = (res && res.success && Array.isArray(res.duplicates))
                ? res.duplicates
                : [];
            if (duplicates.length > 0) {
                pendingCreateDuplicates = duplicates;
                renderDuplicates(duplicates, splitCveInput(cves).length);
                var modal = document.getElementById('ai-duplicates-modal');
                if (modal) {
                    modal.classList.remove('hidden');
                }
                message.textContent = 'Revisa los informes recientes antes de continuar.';
                message.className = 'text-xs text-amber-600 dark:text-amber-400';
                return;
            }
            pendingCreatePayload = null;
            createReportsFromPayload(payload, button, message);
        }).catch(function () {
            // Si falla la comprobación, no bloqueamos la creación.
            pendingCreatePayload = null;
            createReportsFromPayload(payload, button, message);
        });
    };

    window.cveAiRunPending = function (button) {
        if (!list) {
            return;
        }
        var ids = Array.prototype.slice.call(list.querySelectorAll('.ai-report-item[data-status="pending"]'))
            .map(function (el) { return parseInt(el.dataset.id, 10) || 0; })
            .filter(function (id) { return id > 0; });
        if (!ids.length) {
            appAlert('No hay informes pendientes.', { title: 'Sin pendientes' });
            return;
        }
        appConfirm('¿Generar ' + ids.length + (ids.length === 1 ? ' informe pendiente' : ' informes pendientes')
                + '? Se procesarán en el servidor, así que puedes cerrar la pestaña.',
            { title: 'Generar pendientes', confirmText: 'Generar' }).then(function (ok) {
            if (!ok) {
                return;
            }
            if (button) {
                button.disabled = true;
            }
            setBatchBanner('Cola en el servidor: ' + ids.length + ' informe(s)…');
            startListReconcile();

            drainQueueLoop(30).then(function (res) {
                if (res && res.locked) {
                    appAlert('Hay otro trabajo de IA en curso. La cola se reintentará en el próximo barrido.',
                        { title: 'Cola en espera' });
                } else if (res && res.tolerated) {
                    // 524/502/504: el proxy cortó la espera, pero el servidor
                    // sigue trabajando. No es un error para el usuario.
                    toast('La cola sigue trabajando en el servidor. La lista se actualizará sola.', 'info');
                } else if (res && (res.failed || 0) > 0) {
                    appAlert('Se procesaron ' + (res.done || 0) + '; ' + (res.failed || 0)
                        + ' siguen con error. Revisa la lista para ver el motivo.',
                        { title: 'Generación parcial' });
                }
                return refreshReportList().catch(function () {
                    // La lista se refresca igualmente con el sondeo.
                });
            }).then(function () {
                if (button) {
                    button.disabled = false;
                }
                updatePendingButton();
                if (hasActiveReports()) {
                    setBatchBanner('Generando en el servidor… la lista se actualiza sola.');
                } else {
                    stopListReconcile();
                    setBatchBanner('', false);
                }
            });
        });
    };

    window.cveAiSplit = function (id) {
        if (!id) {
            return;
        }
        appConfirm('¿Separar este informe en un informe por CVE? El informe original se archivará y se conservarán los análisis existentes.',
            { title: 'Separar informe', confirmText: 'Separar' }).then(function (ok) {
            if (!ok) {
                return;
            }
            postJson(SPLIT_URL + '/' + id, {}).then(function (res) {
                if (!res || !res.success) {
                    appAlert((res && res.error) ? res.error : 'No se pudo separar el informe.', { title: 'No se pudo separar' });
                    return;
                }
                var message = 'Se crearon ' + (res.count || 0) + ' informes individuales.';
                if (res.pending > 0) {
                    message += ' ' + res.pending + ' quedan pendientes de generar.';
                }
                appAlert(message, { title: 'Informe separado' }).then(function () {
                    window.location.reload();
                });
            }).catch(function (err) {
                appAlert('No se pudo separar: ' + errorText(err), { title: 'No se pudo separar' });
            });
        });
    };

    function visibleReportChecks() {
        if (!list) {
            return [];
        }
        return Array.prototype.slice.call(
            list.querySelectorAll('.ai-report-item:not(.hidden) .ai-report-check')
        );
    }

    function reportSelectedIds() {
        if (!list) {
            return [];
        }
        return Array.prototype.slice.call(list.querySelectorAll('.ai-report-check:checked'))
            .map(function (checkbox) {
                return parseInt(checkbox.dataset.id, 10) || 0;
            })
            .filter(function (id) {
                return id > 0;
            });
    }

    function selectedRetryableReports() {
        if (!list) {
            return [];
        }
        // Cualquier informe seleccionado se puede recrear (Listo, Error o
        // Cancelado): «Recrear» regenera con los datos actuales del catálogo.
        return Array.prototype.slice.call(list.querySelectorAll('.ai-report-check:checked'))
            .map(function (checkbox) {
                var row = checkbox.closest('.ai-report-item');
                if (!row) {
                    return null;
                }
                var status = row.dataset.status || '';
                if (status === 'pending' || status === 'running') {
                    return null; // ya está en cola
                }
                return {
                    id: parseInt(row.dataset.id, 10) || 0,
                    status: status,
                    profileId: parseInt(row.dataset.profileId, 10) || 0,
                    profileName: row.dataset.aiProfileName || '',
                    profileModel: row.dataset.aiProfileModel || '',
                    model: row.dataset.aiModel || '',
                    error: row.dataset.aiError || ''
                };
            })
            .filter(function (row) {
                return row && row.id > 0;
            });
    }

    function updateReportSelection() {
        var ids = reportSelectedIds();
        var visible = visibleReportChecks();
        var visibleSelected = visible.filter(function (checkbox) {
            return checkbox.checked;
        }).length;

        if (reportsSelectedCount) {
            reportsSelectedCount.textContent = ids.length > 0
                ? ids.length + (ids.length === 1 ? ' seleccionado' : ' seleccionados')
                : '';
        }
        var retryableCount = selectedRetryableReports().length;
        if (reportsBulkRetry) {
            reportsBulkRetry.classList.toggle('hidden', retryableCount === 0);
            reportsBulkRetry.textContent = retryableCount > 0
                ? 'Recrear / Reintentar (' + retryableCount + ')'
                : 'Recrear / Reintentar';
        }
        if (reportsBulkGroup) {
            reportsBulkGroup.classList.toggle('hidden', ids.length === 0);
            reportsBulkGroup.textContent = ids.length > 0
                ? 'Enviar a grupo (' + ids.length + ')'
                : 'Enviar a grupo';
        }
        if (reportsBulkDelete) {
            reportsBulkDelete.classList.toggle('hidden', ids.length === 0);
            reportsBulkDelete.textContent = ids.length > 0 ? 'Eliminar (' + ids.length + ')' : 'Eliminar';
        }
        if (reportsSelectAll) {
            reportsSelectAll.checked = visible.length > 0 && visibleSelected === visible.length;
            reportsSelectAll.indeterminate = visibleSelected > 0 && visibleSelected < visible.length;
        }
    }

    window.cveAiBulkDelete = function () {
        var ids = reportSelectedIds();
        if (ids.length === 0) {
            return;
        }
        appConfirm(
            '¿Eliminar ' + ids.length + (ids.length === 1 ? ' informe' : ' informes')
                + '? Se cancelarán los que estén en curso y se borrarán sus análisis.',
            { title: 'Eliminar informes', danger: true, confirmText: 'Eliminar' }
        ).then(function (ok) {
            if (!ok) {
                return;
            }
            if (reportsBulkDelete) {
                reportsBulkDelete.disabled = true;
            }
            postJson(BULK_DELETE_URL, { ids: ids }).then(function (res) {
                if (!res || !res.success) {
                    appAlert((res && res.error) ? res.error : 'No se pudieron eliminar los informes.', { title: 'No se pudo eliminar' });
                    if (reportsBulkDelete) {
                        reportsBulkDelete.disabled = false;
                    }
                    return;
                }
                window.location.href = PAGE_URL;
            }).catch(function (err) {
                appAlert('No se pudieron eliminar: ' + errorText(err), { title: 'No se pudo eliminar' });
                if (reportsBulkDelete) {
                    reportsBulkDelete.disabled = false;
                }
            });
        });
    };

    window.cveAiBulkGroupOpen = function () {
        var ids = reportSelectedIds();
        if (ids.length === 0) {
            appAlert('Selecciona al menos un informe.', { title: 'Sin selección' });
            return;
        }
        var modal = document.getElementById('ai-reports-group-modal');
        var count = document.getElementById('ai-reports-group-count');
        var select = document.getElementById('ai-reports-group-select');
        var input = document.getElementById('ai-reports-group-new');
        var kind = document.getElementById('ai-reports-group-new-kind');
        if (!modal) {
            return;
        }
        if (count) {
            count.textContent = ids.length + (ids.length === 1 ? ' informe seleccionado' : ' informes seleccionados');
        }
        if (select) { select.value = '0'; }
        if (input) { input.value = ''; }
        if (kind) { kind.value = 'application'; }
        modal.classList.remove('hidden');
    };

    window.cveAiBulkGroupClose = function () {
        var modal = document.getElementById('ai-reports-group-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
    };

    window.cveAiBulkGroupSubmit = function (button) {
        var ids = reportSelectedIds();
        if (ids.length === 0) {
            appAlert('Selecciona al menos un informe.', { title: 'Sin selección' });
            return;
        }
        var select = document.getElementById('ai-reports-group-select');
        var input = document.getElementById('ai-reports-group-new');
        var kind = document.getElementById('ai-reports-group-new-kind');
        if (button) {
            button.disabled = true;
        }
        postJson(BULK_GROUP_URL, {
            ids: ids,
            group_id: select ? select.value : 0,
            new_group: input ? input.value.trim() : '',
            new_group_kind: kind ? kind.value : 'application'
        }).then(function (res) {
            if (!res || !res.success) {
                appAlert((res && res.error) ? res.error : 'No se pudieron asignar los informes.', { title: 'No se pudo asignar' });
                if (button) {
                    button.disabled = false;
                }
                return;
            }
            window.cveAiBulkGroupClose();
            var message = 'Informes actualizados: ' + (res.reports || 0)
                + ' · CVEs asignados: ' + (res.cves != null ? res.cves : (res.items || 0)) + '.';
            if (res.skipped && res.skipped.length) {
                message += ' Se omitieron ' + res.skipped.length + ' informe(s) en curso.';
            }
            appAlert(message, { title: 'Grupo asignado' }).then(function () {
                refreshReportList().catch(function () {
                    window.location.reload();
                });
            });
        }).catch(function (err) {
            appAlert('No se pudieron asignar: ' + errorText(err), { title: 'No se pudo asignar' });
            if (button) {
                button.disabled = false;
            }
        });
    };

    function applyReportFilters() {
        if (!list) {
            return;
        }
        var search = document.getElementById('ai-list-search');
        var q = (search && search.value ? search.value : '').toLowerCase().trim();
        var status = statusFilter ? statusFilter.value : '';
        var total = 0;
        var visible = 0;

        list.querySelectorAll('.ai-report-item').forEach(function (el) {
            total++;
            var hay = (el.dataset.search || '').toLowerCase();
            var matchText = q === '' || hay.indexOf(q) !== -1;
            var matchStatus = status === '' || el.dataset.status === status;
            var hidden = !(matchText && matchStatus);
            el.classList.toggle('hidden', hidden);
            if (hidden) {
                var checkbox = el.querySelector('.ai-report-check');
                if (checkbox) {
                    checkbox.checked = false;
                }
            } else {
                visible++;
            }
        });

        if (filterEmpty) {
            filterEmpty.classList.toggle('hidden', !(total > 0 && visible === 0));
        }
        updateReportSelection();
    }

    window.cveAiFilterList = function (query) {
        var search = document.getElementById('ai-list-search');
        if (search && typeof query === 'string') {
            search.value = query;
        }
        applyReportFilters();
    };

    window.cveAiFilterStatus = function (value) {
        if (statusFilter) {
            statusFilter.value = value;
        }
        applyReportFilters();
    };

    window.cveAiFilterAssignment = function (value) {
        if (assignmentFilter) {
            assignmentFilter.value = value;
        }
        refreshReportList(value).catch(function () {
            appAlert('No se pudo cambiar el filtro de asignación.', { title: 'Error de filtro' });
        });
    };

    window.toggleCveAiFullscreen = function () {
        var el = document.getElementById('ai-workspace');
        if (!el) {
            return;
        }
        if (document.fullscreenElement) {
            document.exitFullscreen();
        } else if (el.requestFullscreen) {
            el.requestFullscreen().catch(function () {});
        }
    };

    // La impresión se hace en la página completa del informe, sin la UI del workspace.
    window.printCveAiReport = function () {
        if (!state.id) {
            return;
        }
        window.open(PARTIAL + '/' + state.id + '?print=1', '_blank');
    };

    window.cveAiRefresh = function () {
        withStateId(function (id) {
            appConfirm('¿Actualizar el informe con los datos actuales del catálogo? Si hay cambios se regenerará el análisis.', {
                title: 'Actualizar informe',
                confirmText: 'Actualizar'
            }).then(function (ok) {
                if (!ok) {
                    return;
                }
                postJson(REFRESH_URL + '/' + id, {}).then(function (res) {
                    if (!res.success) {
                        appAlert(res.error || 'No se pudo actualizar el informe.', { title: 'No se pudo actualizar' });
                        return;
                    }
                    if (!res.changed && res.status !== 'pending') {
                        appAlert(res.message || 'Sin cambios desde la última versión.', { title: 'Sin cambios' });
                        return;
                    }
                    window.location.href = PAGE_URL + '&report=' + id;
                }).catch(function (err) {
                    appAlert('No se pudo actualizar: ' + errorText(err), { title: 'No se pudo actualizar' });
                });
            });
        });
    };

    window.cveAiAssignOpen = function () {
        var modal = document.getElementById('ai-group-modal');
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        if (!modal || !body) {
            return;
        }
        if (state.status === 'running' || body.dataset.status === 'running') {
            appAlert('El informe está generando el análisis. Espera a que termine para asignar el grupo.', { title: 'Informe en curso' });
            return;
        }
        var select = document.getElementById('ai-group-select');
        var input = document.getElementById('ai-group-new');
        if (select) {
            select.value = body.dataset.groupId || '0';
        }
        if (input) {
            input.value = '';
        }
        modal.classList.remove('hidden');
    };

    window.cveAiAssignClose = function () {
        var modal = document.getElementById('ai-group-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
    };

    window.cveAiAssignSubmit = function (button) {
        withStateId(function (id) {
            var body = detail ? detail.querySelector('.ai-report-body') : null;
            if (state.status === 'running' || (body && body.dataset.status === 'running')) {
                appAlert('El informe está generando el análisis. Espera a que termine para asignar el grupo.', { title: 'Informe en curso' });
                return;
            }
            var select = document.getElementById('ai-group-select');
            var input = document.getElementById('ai-group-new');
            var kind = document.getElementById('ai-group-new-kind');
            var payload = {
                group_id: select ? select.value : 0,
                new_group: input ? input.value.trim() : '',
                new_group_kind: kind ? kind.value : 'application'
            };
            if (button) {
                button.disabled = true;
            }
            postJson(ASSIGN_URL + '/' + id, payload).then(function (res) {
                if (!res.success) {
                    appAlert(res.error || 'No se pudo asignar el grupo.', { title: 'No se pudo asignar' });
                    if (button) {
                        button.disabled = false;
                    }
                    return;
                }
                window.cveAiAssignClose();
                refreshReportList().then(function () {
                    var row = list ? list.querySelector('.ai-report-item[data-id="' + id + '"]') : null;
                    if (row) {
                        load(id, false);
                    } else if (detail) {
                        detail.innerHTML = '<div class="h-full flex items-center justify-center p-6"><p class="text-sm text-ink-muted text-center">Informe asignado correctamente.<br><span class="text-xs">Ya no aparece en la vista actual. Cambia a «Todos» o «Asignados» para verlo.</span></p></div>';
                    }
                }).catch(function () {
                    load(id, false);
                });
            }).catch(function (err) {
                var status = err && err.httpStatus ? err.httpStatus : 0;
                var uncertain = status >= 500 || status === 0 || !!(err && err.serverHtml);
                var message = uncertain
                    ? 'El servidor no respondió correctamente'
                        + (status ? ' (HTTP ' + status + ')' : '')
                        + '. Puede que el grupo se haya asignado igualmente. Recargaremos el informe para comprobarlo.'
                    : 'No se pudo asignar: ' + errorText(err);
                appAlert(message, { title: uncertain ? 'Asignación sin confirmar' : 'No se pudo asignar' }).then(function () {
                    if (uncertain) {
                        window.cveAiAssignClose();
                        load(id, false);
                    } else if (button) {
                        button.disabled = false;
                    }
                });
            });
        });
    };

    function selectionTags() {
        if (!detail) {
            return [];
        }
        var checks = Array.prototype.slice.call(detail.querySelectorAll('.ai-cve-check:checked'));
        var common = null;
        checks.forEach(function (el) {
            var tags = [];
            try {
                tags = JSON.parse(el.dataset.tags || '[]');
            } catch (e) {
                tags = [];
            }
            if (!Array.isArray(tags)) {
                tags = [];
            }
            if (common === null) {
                common = tags.slice();
            } else {
                common = common.filter(function (tag) {
                    return tags.indexOf(tag) !== -1;
                });
            }
        });
        return common || [];
    }

    window.cveAiTagsOpen = function () {
        var ids = selectedItemIds();
        if (!ids.length) {
            appAlert('Selecciona al menos un CVE.', { title: 'Sin selección' });
            return;
        }
        var modal = document.getElementById('ai-tags-modal');
        var count = document.getElementById('ai-tags-count');
        var input = document.getElementById('ai-tags-input');
        var append = document.getElementById('ai-tags-append');
        var suggestions = document.getElementById('ai-tags-suggestions');
        if (!modal) {
            return;
        }
        if (count) {
            count.textContent = ids.length + (ids.length === 1 ? ' CVE seleccionado' : ' CVEs seleccionados');
        }
        if (input) {
            input.value = selectionTags().join(', ');
        }
        if (append) {
            append.checked = false;
        }
        if (suggestions) {
            suggestions.classList.add('hidden');
        }
        modal.classList.remove('hidden');
        if (input) {
            input.focus();
        }

        getJson(TAG_SUGGEST_URL + '?report_id=' + encodeURIComponent(state.id) + '&item_ids=' + encodeURIComponent(ids.join(',')))
            .then(function (res) {
                if (res && res.success) {
                    renderTagSuggestions(res.tags || [], res.groups || []);
                }
            }).catch(function () { /* sugerencias opcionales */ });
    };

    window.cveAiTagsClose = function () {
        var modal = document.getElementById('ai-tags-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
    };

    function renderTagSuggestions(tags, groups) {
        var wrap = document.getElementById('ai-tags-suggestions');
        var tagsWrap = document.getElementById('ai-tags-suggestions-tags');
        var groupsWrap = document.getElementById('ai-tags-suggestions-groups');
        if (!wrap || !tagsWrap || !groupsWrap) {
            return;
        }
        tagsWrap.innerHTML = '';
        groupsWrap.innerHTML = '';
        var addChip = function (target, value) {
            var button = document.createElement('button');
            button.type = 'button';
            button.className = 'px-2 py-0.5 rounded-full border border-gray-300 dark:border-gray-600 text-[10px] text-gray-600 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-800';
            button.textContent = value;
            button.addEventListener('click', function () {
                var input = document.getElementById('ai-tags-input');
                if (!input) {
                    return;
                }
                var current = (input.value || '').split(',').map(function (t) { return t.trim(); }).filter(Boolean);
                if (current.indexOf(value) === -1) {
                    current.push(value);
                    input.value = current.join(', ');
                }
                input.focus();
            });
            target.appendChild(button);
        };
        tags.forEach(function (tag) { addChip(tagsWrap, tag); });
        groups.forEach(function (group) { addChip(groupsWrap, group); });
        document.getElementById('ai-tags-suggestions-tags-wrap').classList.toggle('hidden', tags.length === 0);
        document.getElementById('ai-tags-suggestions-groups-wrap').classList.toggle('hidden', groups.length === 0);
        wrap.classList.remove('hidden');
    }

    window.cveAiTagsSubmit = function (button) {
        var ids = selectedItemIds();
        var input = document.getElementById('ai-tags-input');
        var append = document.getElementById('ai-tags-append');
        if (!ids.length) {
            appAlert('Selecciona al menos un CVE.', { title: 'Sin selección' });
            return;
        }
        if (button) {
            button.disabled = true;
        }
        postJson(ITEM_TAGS_URL, {
            report_id: state.id,
            item_ids: ids,
            tags: input ? input.value : '',
            append: (append && append.checked) ? 1 : 0
        }).then(function (res) {
            if (!res || !res.success) {
                appAlert((res && res.error) ? res.error : 'No se pudieron aplicar los tags.', { title: 'No se pudo etiquetar' });
                if (button) {
                    button.disabled = false;
                }
                return;
            }
            window.cveAiTagsClose();
            load(state.id, false);
        }).catch(function (err) {
            appAlert('No se pudieron aplicar los tags: ' + errorText(err), { title: 'No se pudo etiquetar' });
            if (button) {
                button.disabled = false;
            }
        });
    };

    window.cveAiItemsGroupOpen = function () {
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        if (state.status === 'running' || (body && body.dataset.status === 'running')) {
            appAlert('El informe está generando el análisis. Espera a que termine para asignar el grupo.', { title: 'Informe en curso' });
            return;
        }
        var ids = selectedItemIds();
        if (!ids.length) {
            appAlert('Selecciona al menos un CVE.', { title: 'Sin selección' });
            return;
        }
        var modal = document.getElementById('ai-items-group-modal');
        var count = document.getElementById('ai-items-group-count');
        var select = document.getElementById('ai-items-group-select');
        var input = document.getElementById('ai-items-group-new');
        if (!modal) {
            return;
        }
        if (count) {
            count.textContent = ids.length + (ids.length === 1 ? ' CVE seleccionado' : ' CVEs seleccionados');
        }
        if (select) {
            select.value = '0';
        }
        if (input) {
            input.value = '';
        }
        modal.classList.remove('hidden');
    };

    window.cveAiItemsGroupClose = function () {
        var modal = document.getElementById('ai-items-group-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
    };

    window.cveAiItemsGroupSubmit = function (button) {
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        if (state.status === 'running' || (body && body.dataset.status === 'running')) {
            appAlert('El informe está generando el análisis. Espera a que termine para asignar el grupo.', { title: 'Informe en curso' });
            return;
        }
        var ids = selectedItemIds();
        var select = document.getElementById('ai-items-group-select');
        var input = document.getElementById('ai-items-group-new');
        var kind = document.getElementById('ai-items-group-new-kind');
        if (!ids.length) {
            appAlert('Selecciona al menos un CVE.', { title: 'Sin selección' });
            return;
        }
        if (button) {
            button.disabled = true;
        }
        postJson(ITEM_GROUP_URL, {
            report_id: state.id,
            item_ids: ids,
            group_id: select ? select.value : 0,
            new_group: input ? input.value.trim() : '',
            new_group_kind: kind ? kind.value : 'application'
        }).then(function (res) {
            if (!res || !res.success) {
                appAlert((res && res.error) ? res.error : 'No se pudo asignar el grupo.', { title: 'No se pudo asignar' });
                if (button) {
                    button.disabled = false;
                }
                return;
            }
            window.cveAiItemsGroupClose();
            load(state.id, false);
            refreshReportList().catch(function () {});
        }).catch(function (err) {
            var status = err && err.httpStatus ? err.httpStatus : 0;
            var uncertain = status >= 500 || status === 0 || !!(err && err.serverHtml);
            var message = uncertain
                ? 'El servidor no respondió correctamente'
                    + (status ? ' (HTTP ' + status + ')' : '')
                    + '. Puede que el grupo se haya asignado igualmente. Recargaremos el informe para comprobarlo.'
                : 'No se pudo asignar el grupo: ' + errorText(err);
            appAlert(message, { title: uncertain ? 'Asignación sin confirmar' : 'No se pudo asignar' }).then(function () {
                if (uncertain) {
                    window.cveAiItemsGroupClose();
                    load(state.id, false);
                } else if (button) {
                    button.disabled = false;
                }
            });
        });
    };

    /* Empresa compartida por los CVEs seleccionados (o vacía si hay varias). */
    function selectedCompany() {
        if (!detail) {
            return { id: 0, name: '' };
        }
        var companies = {};
        var ids = [];
        Array.prototype.slice.call(detail.querySelectorAll('.ai-cve-check:checked')).forEach(function (el) {
            if ((el.dataset.groupKind || '') === 'company' && (el.dataset.groupName || '')) {
                var key = (el.dataset.groupName || '') + '#' + (el.dataset.groupId || '0');
                if (!companies[key]) {
                    companies[key] = { id: parseInt(el.dataset.groupId, 10) || 0, name: el.dataset.groupName };
                }
                ids.push(key);
            }
        });
        var keys = Object.keys(companies);
        return keys.length === 1 ? companies[keys[0]] : { id: 0, name: '' };
    }

    function linkedOrgFor(companyId) {
        for (var i = 0; i < REMEDIATION_ORGS.length; i++) {
            if ((parseInt(REMEDIATION_ORGS[i].software_group_id, 10) || 0) === companyId) {
                return REMEDIATION_ORGS[i];
            }
        }
        return null;
    }

    window.cveAiRemediationOpen = function () {
        var body = detail ? detail.querySelector('.ai-report-body') : null;
        if (state.status === 'running' || (body && body.dataset.status === 'running')) {
            appAlert('El informe está generando el análisis. Espera a que termine.', { title: 'Informe en curso' });
            return;
        }

        var modal = document.getElementById('ai-remediation-modal');
        if (!modal) {
            return;
        }

        var ids = selectedItemIds();
        var allCves = detail ? detail.querySelectorAll('.ai-cve-check').length : 0;
        var count = document.getElementById('ai-remediation-count');
        var linkedBox = document.getElementById('ai-remediation-linked');
        var allWrap = document.getElementById('ai-remediation-all-wrap');
        var allCheck = document.getElementById('ai-remediation-all');
        var allCount = document.getElementById('ai-remediation-all-count');
        var createWrap = document.getElementById('ai-remediation-create-wrap');
        var createCheck = document.getElementById('ai-remediation-create');
        var companyLabel = document.getElementById('ai-remediation-company');
        var select = document.getElementById('ai-remediation-org');
        var empty = document.getElementById('ai-remediation-empty');
        var submit = modal.querySelector('[onclick="cveAiRemediationSubmit(this)"]');

        function resetNotice(text) {
            if (count) { count.textContent = text; }
            [linkedBox, allWrap, createWrap, select, empty].forEach(function (node) {
                if (node) { node.classList.add('hidden'); }
            });
            if (submit) { submit.disabled = true; }
        }

        if (!state.id) {
            resetNotice('Abre un informe de la lista para enviar CVEs a Remediación.');
            modal.classList.remove('hidden');
            return;
        }

        /* Con informe abierto, «todos» y el desplegable están siempre disponibles:
         * enviar a Remediación no exige que el CVE pertenezca a un grupo. */
        if (allWrap) { allWrap.classList.remove('hidden'); }
        if (allCount) { allCount.textContent = String(allCves); }
        if (allCheck) { allCheck.checked = !ids.length; }
        if (select) {
            select.classList.remove('hidden');
            select.disabled = false;
        }
        if (submit) { submit.disabled = !ids.length && allCves === 0; }

        if (count) {
            count.textContent = ids.length
                ? ids.length + (ids.length === 1 ? ' CVE seleccionado' : ' CVEs seleccionados')
                : 'Marca el checkbox del CVE dentro del documento (o pulsa «Todos»).';
        }

        var company = selectedCompany();
        var linked = company.id > 0 ? linkedOrgFor(company.id) : null;

        if (linkedBox) {
            linkedBox.classList.toggle('hidden', linked === null);
            if (linked !== null) {
                linkedBox.textContent = 'Se enviarán a la organización vinculada «' + linked.name + '».';
            }
        }
        if (createWrap) {
            createWrap.classList.toggle('hidden', !(company.id > 0 && linked === null));
        }
        if (companyLabel) { companyLabel.textContent = company.name; }
        if (createCheck) { createCheck.checked = company.id > 0 && linked === null; }
        if (select) {
            select.value = linked !== null ? String(linked.id) : '0';
            select.disabled = linked !== null;
        }
        if (empty) {
            empty.classList.toggle('hidden', REMEDIATION_ORGS.length > 0 || (company.id > 0 && linked === null));
        }

        modal.classList.remove('hidden');
    };
    window.cveAiRemediationClose = function () {
        var modal = document.getElementById('ai-remediation-modal');
        if (modal) {
            modal.classList.add('hidden');
        }
    };

    window.cveAiRemediationSubmit = function (button) {
        var ids = selectedItemIds();
        var allCheck = document.getElementById('ai-remediation-all');
        var sendAll = !!(allCheck && allCheck.checked);
        if (!ids.length && !sendAll) {
            appAlert('Selecciona al menos un CVE o marca «Enviar todos los CVEs del informe».', { title: 'Sin selección' });
            return;
        }
        var select = document.getElementById('ai-remediation-org');
        var createCheck = document.getElementById('ai-remediation-create');
        var orgId = select ? parseInt(select.value, 10) || 0 : 0;

        if (button) {
            button.disabled = true;
        }
        postJson(REMEDIATION_URL + '/' + state.id, {
            item_ids: sendAll ? [] : ids,
            all: sendAll,
            org_id: orgId,
            create_org: !!(createCheck && createCheck.checked)
        }).then(function (res) {
            if (!res || !res.success) {
                appAlert((res && res.error) ? res.error : 'No se pudieron crear las tareas.', { title: 'No se pudo enviar' });
                if (button) {
                    button.disabled = false;
                }
                return;
            }
            window.cveAiRemediationClose();
            var message = res.created + ' tareas creadas';
            if (res.skipped) {
                message += ' · ' + res.skipped + ' ya existían';
            }
            message += ' en «' + (res.org_name || ('organización #' + res.org_id)) + '».';
            if (typeof toast === 'function') {
                toast(message, 'success');
            }
            refreshReportList().catch(function () {});
        }).catch(function (err) {
            appAlert('No se pudo enviar: ' + errorText(err), { title: 'No se pudo enviar' });
            if (button) {
                button.disabled = false;
            }
        });
    };

    function retryAiItem(itemId, button) {
        if (!itemId || !state.id) {
            return;
        }
        if (button) {
            button.disabled = true;
            button.textContent = 'Reintentando…';
        }
        postJson(RETRY_ITEM_URL + '/' + state.id + '/' + itemId, {}).then(function (res) {
            if (res && res.success) {
                load(state.id, false);
                return;
            }
            appAlert((res && res.error) ? res.error : 'No se pudo reintentar el análisis.', { title: 'No se pudo reintentar' });
            if (button) {
                button.disabled = false;
                button.textContent = 'Reintentar';
            }
        }).catch(function (err) {
            appAlert('No se pudo reintentar: ' + errorText(err), { title: 'No se pudo reintentar' });
            if (button) {
                button.disabled = false;
                button.textContent = 'Reintentar';
            }
        });
    }

    if (detail) {
        detail.addEventListener('change', function (event) {
            if (event.target && event.target.classList && event.target.classList.contains('ai-cve-check')) {
                updateSelectionUI();
            }
        });
        detail.addEventListener('click', function (event) {
            var retry = event.target ? event.target.closest('.retry-ai-item') : null;
            if (retry) {
                event.preventDefault();
                retryAiItem(parseInt(retry.dataset.retryItem, 10) || 0, retry);
            }
        });
    }

    function escapeHtml(value) {
        return String(value === null || value === undefined ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    window.cveAiDefenderOpen = function () {
        stopPolling();
        if (detail) {
            detail.innerHTML = '';
        }
        if (newForm) {
            newForm.classList.add('hidden');
        }
        var panel = document.getElementById('ai-defender-form');
        if (!panel) {
            return;
        }
        panel.classList.remove('hidden');
        if (printBtn) printBtn.classList.add('hidden');
        copyBtns.forEach(function (btn) { if (btn) btn.classList.add('hidden'); });
        if (deleteBtn) deleteBtn.classList.add('hidden');
        if (refreshBtn) refreshBtn.classList.add('hidden');
        if (groupBtn) groupBtn.classList.add('hidden');
        if (titleEl) titleEl.textContent = 'Desde Defender';
        window.cveAiDefenderFetch();
    };

    window.cveAiDefenderClose = function () {
        var panel = document.getElementById('ai-defender-form');
        if (panel) {
            panel.classList.add('hidden');
        }
        if (state.id) {
            load(state.id, false);
        } else {
            window.location.href = PAGE_URL;
        }
    };

    window.cveAiDefenderFetch = function () {
        var listEl = document.getElementById('ai-def-list');
        if (listEl) {
            listEl.innerHTML = '<p class="p-4 text-xs text-ink-muted">Cargando vulnerabilidades de Defender…</p>';
        }

        var params = new URLSearchParams();
        var tenant = document.getElementById('ai-def-tenant');
        var severity = document.getElementById('ai-def-severity');
        var epss = document.getElementById('ai-def-epss');
        var machines = document.getElementById('ai-def-machines');
        var exploited = document.getElementById('ai-def-exploited');
        var kev = document.getElementById('ai-def-kev');
        var q = document.getElementById('ai-def-q');
        if (tenant) params.set('tenant_id', tenant.value);
        if (severity) params.set('severity', severity.value);
        if (epss && epss.value !== '') params.set('epss_min', epss.value);
        if (machines && machines.value !== '') params.set('min_machines', machines.value);
        if (exploited && exploited.checked) params.set('exploited', '1');
        if (kev && kev.checked) params.set('kev', '1');
        if (q && q.value.trim() !== '') params.set('q', q.value.trim());

        getJson(DEFENDER_LIST_URL + '?' + params.toString()).then(function (res) {
            if (!res.success) {
                if (listEl) {
                    listEl.innerHTML = '<p class="p-4 text-xs text-danger">' + escapeHtml(res.error || 'No se pudo consultar Defender.') + '</p>';
                }
                return;
            }
            renderDefenderList(res);
        }).catch(function (err) {
            if (listEl) {
                listEl.innerHTML = '<p class="p-4 text-xs text-danger">Error: ' + escapeHtml(errorText(err)) + '</p>';
            }
        });
    };

    function renderDefenderList(data) {
        var listEl = document.getElementById('ai-def-list');
        var summary = document.getElementById('ai-def-summary');
        if (!listEl) {
            return;
        }

        var tenant = document.getElementById('ai-def-tenant');
        if (tenant && tenant.options.length <= 1 && Array.isArray(data.tenants)) {
            data.tenants.forEach(function (t) {
                var opt = document.createElement('option');
                opt.value = t.id;
                opt.textContent = t.name;
                tenant.appendChild(opt);
            });
        }

        var cves = Array.isArray(data.cves) ? data.cves : [];
        if (summary) {
            summary.textContent = cves.length + ' CVEs con exposición' +
                (data.missing_catalog ? ' · ' + data.missing_catalog + ' se descargarán de NVD' : '') +
                (data.nvd_key === false ? ' · sin API key NVD (puede fallar por límite)' : '');
        }

        if (!cves.length) {
            listEl.innerHTML = '<p class="p-4 text-xs text-ink-muted">No hay vulnerabilidades con esos filtros. Comprueba que el módulo Vulnerabilidades de Defender esté sincronizado.</p>';
            window.cveAiDefenderUpdateCount();
            return;
        }

        var html = '';
        cves.forEach(function (c) {
            var badges = '';
            if (c.in_kev) {
                badges += '<span class="px-1.5 py-0.5 rounded bg-danger-bg text-danger text-[10px] font-semibold">KEV</span> ';
            }
            if (c.public_exploit) {
                badges += '<span class="px-1.5 py-0.5 rounded bg-orange-100 text-orange-700 text-[10px] font-semibold">Exploit</span> ';
            }
            if (c.exploit_verified) {
                badges += '<span class="px-1.5 py-0.5 rounded bg-danger-bg text-danger text-[10px] font-semibold">Verificado</span> ';
            }
            if (!c.in_catalog) {
                badges += '<span class="px-1.5 py-0.5 rounded bg-info-bg text-info text-[10px] font-semibold">NVD bajo demanda</span>';
            }

            var meta = [];
            if (c.cvss !== null && c.cvss !== undefined) {
                meta.push('CVSS ' + Number(c.cvss).toFixed(1));
            }
            if (c.epss !== null && c.epss !== undefined) {
                meta.push('EPSS ' + (Number(c.epss) * 100).toFixed(1) + '%');
            }
            meta.push(c.machine_count + ' equipos');
            if (Array.isArray(c.products) && c.products.length) {
                meta.push(c.products.slice(0, 2).join(', '));
            }

            html += '<label class="flex items-start gap-3 p-3 hover:bg-muted">' +
                '<input type="checkbox" class="ai-def-cve mt-0.5 rounded border-line-strong text-brand-500 focus:ring-brand-500" value="' +
                escapeHtml(c.cve_id) + '" onchange="cveAiDefenderUpdateCount()">' +
                '<span class="min-w-0">' +
                '<span class="flex items-center gap-2 flex-wrap">' +
                '<span class="font-mono text-xs font-semibold">' + escapeHtml(c.cve_id) + '</span>' +
                '<span class="text-[10px] uppercase font-semibold text-ink-muted">' + escapeHtml(c.severity) + '</span>' +
                badges +
                '</span>' +
                '<span class="block text-[11px] text-ink-muted mt-0.5">' + escapeHtml(meta.join(' · ')) + '</span>' +
                (!c.in_catalog ? '<span class="block text-[11px] text-info mt-0.5">Se descargará de NVD al crear el informe.</span>' : '') +
                '</span></label>';
        });

        listEl.innerHTML = html;
        window.cveAiDefenderUpdateCount();
    }

    window.cveAiDefenderUpdateCount = function () {
        var selected = document.querySelectorAll('.ai-def-cve:checked').length;
        var el = document.getElementById('ai-def-selected');
        if (el) {
            el.textContent = selected + ' seleccionados';
        }
    };

    window.cveAiDefenderCreate = function (button) {
        var selected = Array.prototype.slice.call(document.querySelectorAll('.ai-def-cve:checked')).map(function (el) {
            return el.value;
        });
        var message = document.getElementById('ai-def-message');
        if (!selected.length) {
            if (message) {
                message.textContent = 'Selecciona al menos un CVE.';
                message.className = 'text-xs text-red-500 mt-2';
            }
            return;
        }

        var profile = document.getElementById('ai-def-profile');
        var local = document.getElementById('ai-def-local');
        var tenant = document.getElementById('ai-def-tenant');
        var tagsInput = document.getElementById('ai-def-tags');
        var extended = document.getElementById('ai-def-extended');
        if (message) {
            message.textContent = 'Creando informe…';
            message.className = 'text-xs text-gray-500 mt-2';
        }
        if (button) {
            button.disabled = true;
        }

        postJson(START_DEFENDER_URL, {
            cve_ids: selected,
            profile_id: profile ? profile.value : 0,
            no_ai: (local && local.checked) ? 1 : 0,
            tenant_id: tenant ? tenant.value : 0,
            tags: tagsInput ? tagsInput.value : '',
            mode: (extended && extended.checked) ? 'extended' : 'summary'
        }).then(function (res) {
            if (!res.success) {
                if (message) {
                    message.textContent = res.error || 'No se pudo crear el informe.';
                    message.className = 'text-xs text-red-500 mt-2';
                }
                if (button) {
                    button.disabled = false;
                }
                return;
            }
            window.location.href = PAGE_URL + '&report=' + res.report_id;
        }).catch(function (err) {
            if (message) {
                message.textContent = 'Error: ' + errorText(err);
                message.className = 'text-xs text-red-500 mt-2';
            }
            if (button) {
                button.disabled = false;
            }
        });
    };

    if (list) {
        list.addEventListener('change', function (event) {
            if (event.target && event.target.classList && event.target.classList.contains('ai-report-check')) {
                updateReportSelection();
            }
        });
    }

    if (reportsSelectAll) {
        reportsSelectAll.addEventListener('change', function () {
            visibleReportChecks().forEach(function (checkbox) {
                checkbox.checked = reportsSelectAll.checked;
            });
            updateReportSelection();
        });
    }

    function ready(fn) {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', fn);
        } else {
            fn();
        }
    }

    ready(function () {
        activate();
        updateReportSelection();
        updatePendingButton();
        applyReportFilters();

        if (state.status === 'pending' || state.status === 'running') {
            setTimeout(function () {
                if (document.getElementById('ai-processing-banner')) {
                    setBanner('Está tardando más de lo normal. Pulsa «Ejecutar ahora» o revisa Admin → Logs (canal cve_ai).');
                }
            }, 45000);
        }
    });
})();

function syncCveReportScope() {
    var scope = document.getElementById('report-scope').value;
    document.getElementById('report-group').disabled = scope !== 'group';
    document.getElementById('report-software').disabled = scope !== 'software';
}

function syncCveReportPeriod() {
    var all = document.getElementById('report-period').value === 'all';
    document.getElementById('report-new').disabled = all;
}

function generateCveReport(button) {
    var message = document.getElementById('report-message');
    var payload = {
        scope: document.getElementById('report-scope').value,
        group_id: document.getElementById('report-group').value,
        software_id: document.getElementById('report-software').value,
        period: document.getElementById('report-period').value,
        severity: document.getElementById('report-severity').value,
        epss_min: document.getElementById('report-epss').value,
        new_only: document.getElementById('report-new').checked,
        only_kev: document.getElementById('report-kev').checked
    };
    message.textContent = 'Generando informe…';
    message.className = 'text-xs text-gray-500';
    if (button) button.disabled = true;
    api('POST', <?= json_encode(base_url('modules/cve/reports/generate')) ?>, payload).then(function (res) {
        if (!res.success) {
            message.textContent = res.error || 'No se pudo generar el informe.';
            message.className = 'text-xs text-red-500';
            if (button) button.disabled = false;
            return;
        }
        window.location.href = res.url;
    }).catch(function () {
        message.textContent = 'Error de conexión al generar el informe.';
        message.className = 'text-xs text-red-500';
        if (button) button.disabled = false;
    });
}

syncCveReportScope();
syncCveReportPeriod();
</script>
<?php if (($newCves ?? '') !== ''): ?>
<script>
(function () {
    'use strict';
    function openPrefilled() {
        if (typeof cveAiNew !== 'function') {
            return;
        }
        cveAiNew();
        var input = document.getElementById('ai-report-cves');
        if (input) {
            input.value = <?= json_encode($newCves) ?>;
            input.focus();
        }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', openPrefilled);
    } else {
        openPrefilled();
    }
})();
</script>
<?php endif; ?>
<?php else: ?>

    <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-7 gap-3 mb-6">
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Empresas</p>
            <p class="text-2xl font-bold mt-1"><?= number_format((int)($stats['companies'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Grupos de aplicaciones</p>
            <p class="text-2xl font-bold mt-1"><?= number_format((int)($stats['application_groups'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Software</p>
            <p class="text-2xl font-bold mt-1"><?= number_format((int)($stats['software'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">Matches</p>
            <p class="text-2xl font-bold mt-1"><?= number_format((int)($stats['matches'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">KEV míos</p>
            <p class="text-2xl font-bold mt-1 text-red-500"><?= number_format((int)($stats['my_kev'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">EPSS ≥ 0,1 míos</p>
            <p class="text-2xl font-bold mt-1 text-amber-500"><?= number_format((int)($stats['my_epss_high'] ?? 0)) ?></p>
        </div>
        <div class="card p-4">
            <p class="text-xs text-ink-muted">DB CVE</p>
            <p class="text-lg font-bold mt-1"><?= e($dbSizeLabel) ?></p>
        </div>
    </div>

    <?php
    $selectedGroupRow = null;
    foreach ($groups as $groupRow) {
        if ((int)$groupRow['id'] === $selectedGroup) {
            $selectedGroupRow = $groupRow;
            break;
        }
    }
    $selectedGroupKind = (string)($selectedGroupRow['kind'] ?? '');
    $selectedGroupIsCompany = $selectedGroupKind === 'company';
    $selectedGroupIsApplication = $selectedGroupKind === 'application';
    $selectedGroupName = (string)($selectedGroupRow['name'] ?? '');
    $assignedCves = is_array($assignedCves ?? null) ? $assignedCves : [];
    $newGroupParentId = $selectedGroupIsApplication ? $selectedGroup : 0;
    ?>

    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <!-- Grupos -->
        <div class="space-y-4">
            <div class="card overflow-hidden">
                <div class="px-5 py-4 border-b border-line flex items-center justify-between gap-2 flex-wrap">
                    <h2 class="text-sm font-semibold">Empresas</h2>
                    <?php if ($isAdmin): ?>
                        <a href="<?= base_url('modules/cve?tab=software&new_group=1&kind=company') ?>"
                           class="text-xs text-primary hover:underline">Nueva empresa</a>
                    <?php endif; ?>
                </div>
                <p class="px-5 pt-3 text-[11px] text-ink-soft">
                    Organizaciones a las que puedes asignar software, CVEs e informes. No dependen de ningún grupo.
                </p>
                <?php if ($companyGroups === []): ?>
                    <p class="px-5 py-6 text-sm text-ink-muted">Todavía no hay empresas.</p>
                <?php else: ?>
                    <div class="py-2">
                        <?php foreach ($companyGroups as $g): ?>
                            <div class="group flex items-center gap-2 pr-3 py-1.5 hover:bg-muted"
                                 style="padding-left: 12px">
                                <i class="material-icons icon-14 text-blue-400" aria-hidden="true">business</i>
                                <a href="<?= base_url('modules/cve?tab=software&group=' . (int)$g['id']) ?>"
                                   class="text-sm truncate <?= $selectedGroup === (int)$g['id'] ? 'font-semibold text-brand-600 dark:text-brand-300' : 'text-gray-700 dark:text-gray-300' ?>">
                                    <?= e($g['name']) ?>
                                </a>
                                <span class="text-[10px] text-ink-soft whitespace-nowrap" title="CVEs asignados · software inventariado">
                                    <?= (int)($g['assigned_cve_count'] ?? 0) ?> CVEs · <?= (int)($g['software_count'] ?? 0) ?> sw
                                </span>
                                <?php if ($isAdmin): ?>
                                    <span class="ml-auto flex items-center gap-1">
                                        <a href="<?= base_url('modules/cve?tab=software&edit_group=' . (int)$g['id']) ?>" class="p-1 text-ink-soft hover:text-brand-500" title="Editar empresa">
                                            <i class="material-icons icon-14" aria-hidden="true">edit</i>
                                        </a>
                                        <form method="POST" action="<?= base_url('modules/cve/groups/delete') ?>" class="inline" data-confirm="¿Eliminar la empresa «<?= e($g['name']) ?>»? Sus grupos se conservarán sin empresa." data-confirm-danger>
                                            <?= Csrf::field() ?>
                                            <input type="hidden" name="id" value="<?= (int)$g['id'] ?>">
                                            <button type="submit" class="p-1 text-ink-soft hover:text-red-500" title="Eliminar">
                                                <i class="material-icons icon-14" aria-hidden="true">delete</i>
                                            </button>
                                        </form>
                                    </span>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>

            <div class="card overflow-hidden">
                <div class="px-5 py-4 border-b border-line flex items-center justify-between gap-2 flex-wrap">
                    <h2 class="text-sm font-semibold">Grupos de aplicaciones</h2>
                    <?php if ($isAdmin): ?>
                        <a href="<?= base_url('modules/cve?tab=software&new_group=1&kind=application' . ($newGroupParentId > 0 ? '&parent=' . $newGroupParentId : '')) ?>"
                           class="text-xs text-primary hover:underline">Nuevo grupo</a>
                    <?php endif; ?>
                </div>
                <p class="px-5 pt-3 text-[11px] text-ink-soft">
                    Agrupaciones de software independientes. Pueden vincularse opcionalmente a una empresa.
                </p>
                <?php if ($applicationGroups === []): ?>
                    <p class="px-5 py-6 text-sm text-ink-muted">Todavía no hay grupos de aplicaciones.</p>
                <?php else: ?>
                    <div class="py-2">
                        <?php foreach ($applicationGroups as $g): ?>
                            <?php
                            $gCompanyId = (int)($g['company_id'] ?? 0);
                            $gCompanyName = $companyNamesById[$gCompanyId] ?? '';
                            ?>
                            <div class="group flex items-center gap-2 pr-3 py-1.5 hover:bg-muted"
                                 style="padding-left: <?= 12 + ((int)$g['depth'] * 18) ?>px">
                                <i class="material-icons icon-14 text-ink-soft" aria-hidden="true">folder</i>
                                <a href="<?= base_url('modules/cve?tab=software&group=' . (int)$g['id']) ?>"
                                   class="text-sm truncate <?= $selectedGroup === (int)$g['id'] ? 'font-semibold text-brand-600 dark:text-brand-300' : 'text-gray-700 dark:text-gray-300' ?>">
                                    <?= e($g['name']) ?>
                                </a>
                                <?php if ($gCompanyName !== ''): ?>
                                    <span class="px-1.5 py-0.5 rounded bg-muted text-ink-muted text-[9px] font-medium truncate max-w-[120px]" title="Empresa vinculada"><?= e($gCompanyName) ?></span>
                                <?php endif; ?>
                                <span class="text-[10px] text-ink-soft whitespace-nowrap" title="CVEs asignados · software inventariado">
                                    <?= (int)($g['assigned_cve_count'] ?? 0) ?> CVEs · <?= (int)($g['software_count'] ?? 0) ?> sw
                                </span>
                                <?php if ($isAdmin): ?>
                                    <span class="ml-auto flex items-center gap-1">
                                        <a href="<?= base_url('modules/cve?tab=software&edit_group=' . (int)$g['id']) ?>" class="p-1 text-ink-soft hover:text-brand-500" title="Editar grupo">
                                            <i class="material-icons icon-14" aria-hidden="true">edit</i>
                                        </a>
                                        <form method="POST" action="<?= base_url('modules/cve/groups/delete') ?>" class="inline" data-confirm="¿Eliminar el grupo «<?= e($g['name']) ?>»? El software quedará sin grupo." data-confirm-danger>
                                            <?= Csrf::field() ?>
                                            <input type="hidden" name="id" value="<?= (int)$g['id'] ?>">
                                            <button type="submit" class="p-1 text-ink-soft hover:text-red-500" title="Eliminar">
                                                <i class="material-icons icon-14" aria-hidden="true">delete</i>
                                            </button>
                                        </form>
                                    </span>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>

            <?php if ($showGroupForm): ?>
                <?php
                $grKind = (string)($gr['kind'] ?? 'application');
                if (!in_array($grKind, ['company', 'application'], true)) {
                    $grKind = 'application';
                }
                $grCompanyId = (int)($gr['company_id'] ?? 0);
                $grIsCompany = $grKind === 'company';
                ?>
                <form method="POST" action="<?= base_url('modules/cve/groups/save') ?>"
                      class="card p-5 space-y-3">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="id" value="<?= $grId ?>">
                    <div class="flex items-center justify-between">
                        <h2 class="text-sm font-semibold">
                            <?= $grId
                                ? ($grIsCompany ? 'Editar empresa' : 'Editar grupo de aplicaciones')
                                : ($grIsCompany ? 'Nueva empresa' : 'Nuevo grupo de aplicaciones') ?>
                        </h2>
                        <a href="<?= base_url('modules/cve?tab=software') ?>" class="text-xs text-ink-soft hover:underline">Cancelar</a>
                    </div>
                    <p class="text-[11px] text-ink-soft">
                        <?= $grIsCompany
                            ? 'Las empresas son independientes de los grupos de aplicaciones.'
                            : 'Los grupos de aplicaciones no dependen de una empresa; puedes vincularlos opcionalmente.' ?>
                    </p>
                    <div>
                        <label class="block text-xs text-ink-muted mb-1">Tipo</label>
                        <?php if ($grId): ?>
                            <input type="hidden" name="kind" value="<?= e($grKind) ?>">
                            <p class="px-3 py-2 rounded-lg bg-muted text-sm text-ink-muted">
                                <?= $grIsCompany ? 'Empresa' : 'Grupo de aplicaciones' ?>
                            </p>
                        <?php else: ?>
                            <select name="kind" id="cve-group-kind" onchange="cveGroupKindChanged()"
                                    class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                                <option value="company" <?= $grIsCompany ? 'selected' : '' ?>>Empresa</option>
                                <option value="application" <?= $grIsCompany ? '' : 'selected' ?>>Grupo de aplicaciones</option>
                            </select>
                        <?php endif; ?>
                    </div>
                    <div>
                        <label class="block text-xs text-ink-muted mb-1">Nombre</label>
                        <input type="text" name="name" required maxlength="120" value="<?= e($gr['name'] ?? '') ?>"
                               class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                    </div>
                    <div id="cve-group-company-wrap" class="<?= $grIsCompany ? 'hidden' : '' ?>">
                        <label class="block text-xs text-ink-muted mb-1">Empresa vinculada (opcional)</label>
                        <select name="company_id"
                                class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                            <option value="0">— Sin empresa —</option>
                            <?php foreach ($companyGroups as $company): ?>
                                <option value="<?= (int)$company['id'] ?>" <?= $grCompanyId === (int)$company['id'] ? 'selected' : '' ?>>
                                    <?= e($company['name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div id="cve-group-parent-wrap" class="<?= $grIsCompany ? 'hidden' : '' ?>">
                        <label class="block text-xs text-ink-muted mb-1">Dentro de (grupo de aplicaciones)</label>
                        <select name="parent_id"
                                class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                            <option value="0">— Sin grupo padre —</option>
                            <?php foreach ($applicationGroups as $g): ?>
                                <?php if ((int)$g['id'] === $grId) continue; ?>
                                <option value="<?= (int)$g['id'] ?>" <?= (int)($gr['parent_id'] ?? 0) === (int)$g['id'] ? 'selected' : '' ?>>
                                    <?= str_repeat('— ', (int)$g['depth']) . e($g['name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div>
                        <label class="block text-xs text-ink-muted mb-1">Posición</label>
                        <input type="number" name="position" value="<?= (int)($gr['position'] ?? 0) ?>" min="0" max="9999"
                               class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                    </div>
                    <button type="submit" class="btn w-full">
                        <?= $grIsCompany ? 'Guardar empresa' : 'Guardar grupo' ?>
                    </button>
                </form>
                <?php if (!$grId): ?>
                <script>
                function cveGroupKindChanged() {
                    var kind = document.getElementById('cve-group-kind');
                    var isCompany = kind && kind.value === 'company';
                    var companyWrap = document.getElementById('cve-group-company-wrap');
                    var parentWrap = document.getElementById('cve-group-parent-wrap');
                    if (companyWrap) { companyWrap.classList.toggle('hidden', isCompany); }
                    if (parentWrap) { parentWrap.classList.toggle('hidden', isCompany); }
                    if (isCompany) {
                        var company = companyWrap ? companyWrap.querySelector('select') : null;
                        var parent = parentWrap ? parentWrap.querySelector('select') : null;
                        if (company) { company.value = '0'; }
                        if (parent) { parent.value = '0'; }
                    }
                }
                </script>
                <?php endif; ?>
            <?php endif; ?>
        </div>

        <!-- Software -->
        <div class="lg:col-span-2 space-y-4">
            <?php if ($selectedGroup > 0 && $selectedGroupRow !== null): ?>
                <?php
                $assignedSeverityClasses = [
                    'Critical' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
                    'High'     => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300',
                    'Medium'   => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300',
                    'Low'      => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300',
                ];
                $selectedGroupEntity = $selectedGroupIsCompany ? 'empresa' : 'grupo de aplicaciones';
                $autoMatchedLastSync = (string)($stats['last_sync'] ?? '');
                $autoMatchedIds = array_values(array_filter(array_map(
                    static fn(array $row): string => (string)($row['cve_id'] ?? ''),
                    $autoMatchedCves
                )));
                $autoReportIds = array_slice($autoMatchedIds, 0, 100);
                $autoReportUrl = base_url('modules/cve?tab=reports&new_cves=' . rawurlencode(implode(',', $autoReportIds)));
                ?>
                <div class="card overflow-hidden">
                    <div class="px-5 py-4 border-b border-line flex items-center justify-between gap-3 flex-wrap">
                        <div class="flex items-center gap-2">
                            <button type="button" onclick="cveToggleCard('auto-matched-body', this)"
                                    aria-expanded="false" aria-controls="auto-matched-body"
                                    title="Mostrar u ocultar los CVEs detectados automáticamente"
                                    class="inline-flex items-center justify-center w-7 h-7 rounded-lg border border-line text-ink-muted hover:text-brand-600 hover:bg-muted transition-colors">
                                <i class="material-icons icon-16 transition-transform" aria-hidden="true">chevron_right</i>
                            </button>
                            <div>
                                <h2 class="text-sm font-semibold">CVEs detectados automáticamente</h2>
                                <p class="text-xs text-ink-muted mt-1">
                                    <?= $selectedGroupIsCompany ? 'Empresa' : 'Grupo de aplicaciones' ?>
                                    «<?= e($selectedGroupName) ?>» ·
                                    <?= count($autoMatchedCves) ?> <?= count($autoMatchedCves) === 1 ? 'CVE' : 'CVEs' ?>
                                    por inventario de software
                                </p>
                            </div>
                        </div>
                        <div class="flex items-center gap-3">
                            <?php if ($isAdmin && $autoReportIds !== []): ?>
                                <a href="<?= $autoReportUrl ?>"
                                   class="inline-flex items-center gap-1.5 btn btn-small transition-colors"
                                   title="Abre Informes con estos CVEs precargados (máximo 100)">
                                    Preparar informe
                                </a>
                            <?php endif; ?>
                            <a href="<?= base_url('modules/cve?tab=catalog&mine=1') ?>"
                               class="text-xs text-primary hover:underline">Ver todos mis CVEs en Catálogo</a>
                        </div>
                    </div>
                    <div id="auto-matched-body" class="hidden">
                        <?php if ($autoMatchedCves === []): ?>
                            <div class="px-5 py-8 text-center">
                                <p class="text-sm text-ink-muted">Todavía no hay CVEs detectados para este <?= e($selectedGroupEntity) ?>.</p>
                                <p class="text-xs text-ink-soft mt-1">
                                    Añade software con CPE (o importa una lista) y ejecuta una sincronización.
                                    Cada CVE nuevo se mostrará aquí automáticamente.
                                </p>
                            </div>
                        <?php else: ?>
                        <p class="px-5 pt-3 text-[11px] text-ink-soft">
                            Coincidencias de CPE detectadas durante las sincronizaciones.
                            <strong>Nuevo</strong> = aparece desde la última sincronización completada.
                            Se muestran hasta 300.
                        </p>
                        <div class="overflow-x-auto mt-2">
                            <table class="data-table w-full text-sm">
                                <thead>
                                    <tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                                        <th class="text-left px-4 py-2">CVE</th>
                                        <th class="text-left px-4 py-2">Severidad</th>
                                        <th class="text-left px-4 py-2">CVSS / EPSS</th>
                                        <th class="text-left px-4 py-2">KEV</th>
                                        <th class="text-left px-4 py-2">Software</th>
                                        <th class="text-left px-4 py-2">Detectado</th>
                                    </tr>
                                </thead>
                                <tbody class="divide-y divide-line-subtle">
                                    <?php foreach ($autoMatchedCves as $autoCve): ?>
                                        <?php
                                        $autoCveId = (string)($autoCve['cve_id'] ?? '');
                                        $autoSeverity = (string)($autoCve['severity'] ?? '');
                                        $autoSeverityClass = $assignedSeverityClasses[$autoSeverity] ?? 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300';
                                        $autoCvss = $autoCve['cvss_v3_score'] ?? $autoCve['cvss_v2_score'] ?? null;
                                        $autoEpss = $autoCve['epss'] ?? null;
                                        $autoSoftware = (string)($autoCve['software_names'] ?? '');
                                        $autoFirstSeen = (string)($autoCve['first_seen_at'] ?? '');
                                        $autoIsNew = $autoMatchedLastSync !== '' && $autoFirstSeen > $autoMatchedLastSync;
                                        ?>
                                        <tr class="hover:bg-muted">
                                            <td class="px-4 py-3 text-xs font-mono whitespace-nowrap">
                                                <a href="<?= base_url('modules/cve/detail/' . rawurlencode($autoCveId)) ?>"
                                                   class="text-primary hover:underline"><?= e($autoCveId) ?></a>
                                                <?php if ($autoIsNew): ?>
                                                    <span class="ml-1 px-1.5 py-0.5 rounded bg-brand-100 dark:bg-brand-900/40 text-brand-700 dark:text-brand-300 text-[9px] font-semibold uppercase">Nuevo</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3">
                                                <?php if ($autoSeverity !== ''): ?>
                                                    <span class="inline-flex px-2 py-0.5 text-xs rounded-full <?= $autoSeverityClass ?>"><?= e($autoSeverity) ?></span>
                                                <?php else: ?>
                                                    <span class="text-xs text-ink-soft">—</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                                <span class="font-mono"><?= $autoCvss !== null ? e(number_format((float)$autoCvss, 1)) : '—' ?></span>
                                                <span class="mx-1 text-gray-300">/</span>
                                                <span class="font-mono <?= ($autoEpss !== null && (float)$autoEpss >= 0.1) ? 'text-amber-500 font-semibold' : '' ?>">
                                                    <?= $autoEpss !== null ? e(number_format((float)$autoEpss, 3)) : '—' ?>
                                                </span>
                                            </td>
                                            <td class="px-4 py-3 text-xs">
                                                <?php if (!empty($autoCve['kev_id'])): ?>
                                                    <span class="dark:bg-red-900/30 dark:text-red-300 font-semibold status-failed">KEV</span>
                                                <?php else: ?>
                                                    <span class="text-ink-soft">—</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs text-ink-muted max-w-[220px]" title="<?= e($autoSoftware) ?>">
                                                <?= e(truncate($autoSoftware, 60)) ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                                <?= e(format_date($autoFirstSeen, 'd/m/Y H:i')) ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="card overflow-hidden">
                    <div class="px-5 py-4 border-b border-line flex items-center justify-between gap-3 flex-wrap">
                        <div class="flex items-center gap-2">
                            <button type="button" id="assigned-cves-toggle"
                                    onclick="cveToggleCard('assigned-cves-body', this)"
                                    aria-expanded="false" aria-controls="assigned-cves-body"
                                    title="Mostrar u ocultar los CVEs asignados"
                                    class="inline-flex items-center justify-center w-7 h-7 rounded-lg border border-line text-ink-muted hover:text-brand-600 hover:bg-muted transition-colors">
                                <i class="material-icons icon-16 transition-transform" aria-hidden="true">chevron_right</i>
                            </button>
                            <div>
                                <h2 class="text-sm font-semibold">CVEs asignados</h2>
                                <p class="text-xs text-ink-muted mt-1">
                                    <?= $selectedGroupIsCompany ? 'Empresa' : 'Grupo de aplicaciones' ?>
                                    «<?= e($selectedGroupName) ?>» ·
                                    <?= count($assignedCves) ?> <?= count($assignedCves) === 1 ? 'CVE' : 'CVEs' ?>
                                </p>
                            </div>
                        </div>
                        <div class="flex items-center gap-3">
                            <?php if ($isAdmin && $assignedCves !== []): ?>
                                <button type="button" onclick="cvePriorityOpen(<?= (int)$selectedGroup ?>)"
                                        class="inline-flex items-center gap-1.5 btn btn-small transition-colors">
                                    Analizar prioridad con IA
                                </button>
                            <?php endif; ?>
                            <a href="<?= base_url('modules/cve?tab=reports') ?>"
                               class="text-xs text-primary hover:underline">Ir a Informes</a>
                        </div>
                    </div>

                    <div id="assigned-cves-body" class="hidden">
                    <?php if ($assignedCves === []): ?>
                        <div class="px-5 py-8 text-center">
                            <p class="text-sm text-ink-muted">
                                No hay CVEs asignados directamente a este <?= e($selectedGroupEntity) ?>.
                            </p>
                            <p class="text-xs text-ink-soft mt-1">
                                Asígnalos desde Informes con «Enviar informe a grupo» o «Enviar seleccionados».
                            </p>
                        </div>
                    <?php else: ?>
                        <p class="px-5 pt-3 text-[11px] text-ink-soft">
                            Pulsa un CVE o un informe para verlo aquí debajo. <strong>KEV</strong> = explotación confirmada por CISA;
                            <strong>Exploit</strong> = PoC/exploit público en la caché de fuentes.
                        </p>
                        <div class="overflow-x-auto mt-2">
                            <table id="assigned-cve-table" class="data-table w-full text-sm">
                                <thead>
                                    <tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                                        <th class="text-left px-4 py-2">
                                            <button type="button" class="js-sort inline-flex items-center gap-1 hover:text-primary-hover" data-sort-key="cve" data-sort-type="number">
                                                CVE <span class="js-sort-arrow text-[9px]"></span>
                                            </button>
                                        </th>
                                        <th class="text-left px-4 py-2">
                                            <button type="button" class="js-sort inline-flex items-center gap-1 hover:text-primary-hover" data-sort-key="severity" data-sort-type="number">
                                                Severidad <span class="js-sort-arrow text-[9px]"></span>
                                            </button>
                                        </th>
                                        <th class="text-left px-4 py-2">
                                            <div class="flex flex-col gap-0.5">
                                                <span>CVSS / EPSS</span>
                                                <span class="flex items-center gap-2 text-[10px] normal-case">
                                                    <button type="button" class="js-sort hover:text-primary-hover" data-sort-key="cvss" data-sort-type="number">CVSS <span class="js-sort-arrow text-[9px]"></span></button>
                                                    <button type="button" class="js-sort hover:text-primary-hover" data-sort-key="epss" data-sort-type="number">EPSS <span class="js-sort-arrow text-[9px]"></span></button>
                                                </span>
                                            </div>
                                        </th>
                                        <th class="text-left px-4 py-2">
                                            <button type="button" class="js-sort inline-flex items-center gap-1 hover:text-primary-hover" data-sort-key="kev" data-sort-type="number">
                                                KEV <span class="js-sort-arrow text-[9px]"></span>
                                            </button>
                                        </th>
                                        <th class="text-left px-4 py-2">
                                            <button type="button" class="js-sort inline-flex items-center gap-1 hover:text-primary-hover" data-sort-key="exploit" data-sort-type="number">
                                                Exploit <span class="js-sort-arrow text-[9px]"></span>
                                            </button>
                                        </th>
                                        <th class="text-left px-4 py-2">
                                            <button type="button" class="js-sort inline-flex items-center gap-1 hover:text-primary-hover" data-sort-key="reports" data-sort-type="number">
                                                Informes <span class="js-sort-arrow text-[9px]"></span>
                                            </button>
                                        </th>
                                        <th class="text-left px-4 py-2">
                                            <button type="button" class="js-sort inline-flex items-center gap-1 hover:text-primary-hover" data-sort-key="assigned" data-sort-type="text">
                                                Asignado <span class="js-sort-arrow text-[9px]"></span>
                                            </button>
                                        </th>
                                        <th class="text-right px-4 py-2"></th>
                                    </tr>
                                </thead>
                                <tbody class="divide-y divide-line-subtle">
                                    <?php
                                    $severityRanks = ['Critical' => 4, 'High' => 3, 'Medium' => 2, 'Low' => 1];
                                    $exploitSourceLabels = ['github' => 'GitHub', 'nuclei' => 'Nuclei', 'exploitdb' => 'Exploit-DB', 'metasploit' => 'Metasploit'];
                                    ?>
                                    <?php foreach ($assignedCves as $assignedCve): ?>
                                        <?php
                                        $assignedCveId = (string)($assignedCve['cve_id'] ?? '');
                                        $assignedSeverity = (string)($assignedCve['severity'] ?? '');
                                        $assignedSeverityClass = $assignedSeverityClasses[$assignedSeverity] ?? 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300';
                                        $assignedCvss = $assignedCve['cvss_v3_score'] ?? $assignedCve['cvss_v2_score'] ?? null;
                                        $assignedEpss = $assignedCve['epss'] ?? null;
                                        $assignedReports = is_array($assignedCve['reports'] ?? null) ? $assignedCve['reports'] : [];
                                        $assignedTags = is_array($assignedCve['tags'] ?? null) ? $assignedCve['tags'] : [];
                                        $assignedAt = (string)($assignedCve['assigned_at'] ?? '');
                                        $assignedExploitTotal = (int)($assignedCve['exploit_total'] ?? 0);
                                        $assignedExploitSources = is_array($assignedCve['exploit_sources'] ?? null) ? $assignedCve['exploit_sources'] : [];
                                        $assignedExploitParts = [];
                                        foreach ($exploitSourceLabels as $sourceKey => $sourceLabel) {
                                            $sourceCount = (int)($assignedExploitSources[$sourceKey] ?? 0);
                                            if ($sourceCount > 0) {
                                                $assignedExploitParts[] = $sourceLabel . ' ' . $sourceCount;
                                            }
                                        }
                                        $assignedExploitTitle = $assignedExploitParts !== []
                                            ? implode(' · ', $assignedExploitParts) . ' (caché actual)'
                                            : 'Sin exploits en la caché actual';
                                        $cveSortValue = $assignedCveId;
                                        if (preg_match('/^CVE-(\d{4})-(\d+)$/', $assignedCveId, $cveParts)) {
                                            $cveSortValue = sprintf('%04d%010d', (int)$cveParts[1], (int)$cveParts[2]);
                                        }
                                        $cvePanelUrl = base_url('modules/cve/detail/' . rawurlencode($assignedCveId) . '/panel');
                                        ?>
                                        <tr class="js-assigned-row hover:bg-muted"
                                            data-cve-id="<?= e($assignedCveId) ?>"
                                            data-sort-cve="<?= e($cveSortValue) ?>"
                                            data-sort-severity="<?= (int)($severityRanks[$assignedSeverity] ?? 0) ?>"
                                            data-sort-cvss="<?= $assignedCvss !== null ? e((string)(float)$assignedCvss) : '-1' ?>"
                                            data-sort-epss="<?= $assignedEpss !== null ? e((string)(float)$assignedEpss) : '-1' ?>"
                                            data-sort-kev="<?= !empty($assignedCve['kev_id']) ? '1' : '0' ?>"
                                            data-sort-exploit="<?= $assignedExploitTotal ?>"
                                            data-sort-reports="<?= count($assignedReports) ?>"
                                            data-sort-assigned="<?= e($assignedAt) ?>">
                                            <td class="px-4 py-3">
                                                <a href="<?= base_url('modules/cve/detail/' . rawurlencode($assignedCveId)) ?>"
                                                   class="js-inline-cve font-mono text-xs font-semibold text-primary hover:underline"
                                                   data-panel-url="<?= e($cvePanelUrl) ?>"
                                                   title="Ver la ficha aquí debajo">
                                                    <?= e($assignedCveId) ?>
                                                </a>
                                                <?php if ($assignedTags !== []): ?>
                                                    <p class="text-[10px] text-ink-soft mt-0.5">
                                                        <?php foreach ($assignedTags as $assignedTag): ?>
                                                            #<?= e((string)$assignedTag) ?>
                                                        <?php endforeach; ?>
                                                    </p>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3">
                                                <?php if ($assignedSeverity !== ''): ?>
                                                    <span class="inline-flex px-2 py-0.5 text-[10px] rounded-full <?= $assignedSeverityClass ?>">
                                                        <?= e($assignedSeverity) ?>
                                                    </span>
                                                <?php else: ?>
                                                    <span class="text-xs text-ink-soft">—</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                                <?= $assignedCvss !== null ? 'CVSS ' . number_format((float)$assignedCvss, 1) : 'CVSS —' ?>
                                                <span class="text-gray-300 dark:text-gray-600">·</span>
                                                <?= $assignedEpss !== null ? 'EPSS ' . number_format((float)$assignedEpss * 100, 1) . ' %' : 'EPSS —' ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs whitespace-nowrap">
                                                <?php if (!empty($assignedCve['kev_id'])): ?>
                                                    <span class="dark:bg-red-900/30 dark:text-red-300 status-failed"
                                                          title="<?= e((string)($assignedCve['kev_date'] ?? '')) ?>">KEV</span>
                                                <?php else: ?>
                                                    <span class="text-ink-soft">—</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs whitespace-nowrap">
                                                <?php if ($assignedExploitTotal > 0): ?>
                                                    <span class="inline-flex px-2 py-0.5 text-[10px] rounded-full bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300"
                                                          title="<?= e($assignedExploitTitle) ?>">
                                                        Sí (<?= $assignedExploitTotal ?>)
                                                    </span>
                                                <?php else: ?>
                                                    <span class="inline-flex px-2 py-0.5 text-[10px] rounded-full bg-muted text-ink-muted dark:bg-gray-800 dark:text-gray-400"
                                                          title="<?= e($assignedExploitTitle) ?>">No</span>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs text-ink-muted">
                                                <?php if ($assignedReports === []): ?>
                                                    —
                                                <?php else: ?>
                                                    <div class="flex flex-col gap-0.5">
                                                        <?php foreach ($assignedReports as $assignedReport): ?>
                                                            <a href="<?= base_url('modules/cve?tab=reports&report=' . (int)$assignedReport['id']) ?>"
                                                               class="js-inline-report text-primary hover:underline truncate max-w-[220px]"
                                                               data-panel-url="<?= e(base_url('modules/cve/report-ai/' . (int)$assignedReport['id'] . '/panel')) ?>"
                                                               title="<?= e((string)($assignedReport['title'] ?? '')) ?>">
                                                                Informe #<?= (int)$assignedReport['id'] ?>
                                                            </a>
                                                        <?php endforeach; ?>
                                                    </div>
                                                <?php endif; ?>
                                            </td>
                                            <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                                <?= $assignedAt !== '' ? e(format_db_date($assignedAt, 'd/m/Y H:i')) : '—' ?>
                                            </td>
                                            <td class="px-4 py-3 text-right whitespace-nowrap">
                                                <form method="POST" action="<?= base_url('modules/cve/reports/ai-unassign-cve') ?>"
                                                      class="inline"
                                                      data-confirm="¿Quitar <?= e($assignedCveId) ?> de este <?= e($selectedGroupEntity) ?>? El informe no se borra."
                                                      data-confirm-danger>
                                                    <?= Csrf::field() ?>
                                                    <input type="hidden" name="group_id" value="<?= (int)$selectedGroup ?>">
                                                    <input type="hidden" name="cve_id" value="<?= e($assignedCveId) ?>">
                                                    <button type="submit" class="text-xs text-ink-soft hover:text-red-500">Quitar</button>
                                                </form>
                                            </td>
                                        </tr>
                                        <tr class="js-assigned-expand hidden">
                                            <td colspan="8" class="p-0"></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                    </div><!-- /#assigned-cves-body -->
                </div>

                <?php require __DIR__ . '/_group_priority_analysis.php'; ?>
            <?php endif; ?>

            <?php if ($showImportForm): ?>
                <div class="card overflow-hidden">
                    <form method="POST" action="<?= base_url('modules/cve/software/import') ?>" class="p-5 space-y-4">
                        <?= Csrf::field() ?>
                        <div class="flex items-center justify-between gap-3">
                            <div>
                                <h2 class="text-sm font-semibold">Importar lista de software</h2>
                                <p class="text-[11px] text-ink-soft mt-0.5">
                                    Define el software estándar de una empresa o grupo. La sincronización
                                    detectará automáticamente los CVEs nuevos de cada producto.
                                </p>
                            </div>
                            <a href="<?= base_url('modules/cve?tab=software' . ($selectedGroup > 0 ? '&group=' . (int)$selectedGroup : '')) ?>"
                               class="text-xs text-ink-soft hover:underline">Cancelar</a>
                        </div>

                        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                            <div>
                                <label class="block text-xs text-ink-muted mb-1">Empresa o grupo destino *</label>
                                <select name="group_id" required
                                        class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                                    <option value="">Selecciona un destino…</option>
                                    <?php if ($companyGroups !== []): ?>
                                        <optgroup label="Empresas">
                                            <?php foreach ($companyGroups as $g): ?>
                                                <option value="<?= (int)$g['id'] ?>" <?= (int)$selectedGroup === (int)$g['id'] ? 'selected' : '' ?>>
                                                    <?= e($g['name']) ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                    <?php endif; ?>
                                    <?php if ($applicationGroups !== []): ?>
                                        <optgroup label="Grupos de aplicaciones">
                                            <?php foreach ($applicationGroups as $g): ?>
                                                <option value="<?= (int)$g['id'] ?>" <?= (int)$selectedGroup === (int)$g['id'] ? 'selected' : '' ?>>
                                                    <?= str_repeat('— ', (int)$g['depth']) . e($g['name']) ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                    <?php endif; ?>
                                </select>
                            </div>
                            <div class="flex items-end">
                                <label class="inline-flex items-start gap-2 cursor-pointer">
                                    <input type="checkbox" name="auto_cpe" value="1" checked
                                           class="mt-0.5 rounded border-line-strong text-brand-500 focus:ring-brand-500">
                                    <span class="text-xs text-ink-muted">
                                        Resolver CPE automáticamente
                                        <span class="block text-[11px] text-ink-soft">
                                            El mejor resultado de NVD. Los productos sin resolver quedan pendientes de revisión.
                                        </span>
                                    </span>
                                </label>
                            </div>
                        </div>

                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Lista de software *</label>
                            <textarea name="software_list" rows="8" required
                                      placeholder="Teams Classic&#10;Chrome | Google&#10;Windows 11 | Microsoft&#10;Office 2016 | Microsoft&#10;7-Zip | 7-zip&#10;&#10;También puedes pegar una tabla con Nombre, Plataforma y Fabricante."
                                      class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm font-mono focus:ring-2 focus:ring-brand-500 outline-none"></textarea>
                            <p class="text-[11px] text-ink-soft mt-1">
                                Un producto por línea. Separadores admitidos: <code>|</code>, <code>;</code> o tabulador.
                                Máximo 80 líneas. Los duplicados del mismo grupo se omiten.
                            </p>
                        </div>

                        <div class="flex items-center gap-3">
                            <button type="submit"
                                    class="inline-flex items-center gap-1.5 btn">
                                <i class="material-icons icon-16" aria-hidden="true">download</i>
                                Importar lista
                            </button>
                            <a href="<?= base_url('modules/cve?tab=software' . ($selectedGroup > 0 ? '&group=' . (int)$selectedGroup : '')) ?>"
                               class="text-sm text-ink-muted hover:underline">Cancelar</a>
                        </div>

                        <p class="text-[11px] text-ink-soft">
                            Los CVEs históricos no se descargan al importar: usa «Sincronizar» en cada fila
                            (o espera a la próxima sincronización). Los CVEs nuevos aparecerán automáticamente
                            en «CVEs detectados automáticamente».
                        </p>
                    </form>
                </div>
            <?php endif; ?>

            <div class="card overflow-hidden">
                <div class="px-5 py-4 border-b border-line flex items-center justify-between gap-3 flex-wrap">
                    <h2 class="text-sm font-semibold">Software identificado</h2>
                    <div class="flex items-center gap-2">
                        <form method="GET" action="<?= base_url('modules/cve') ?>" class="flex items-center gap-2">
                            <input type="hidden" name="tab" value="software">
                            <select name="group" onchange="this.form.submit()"
                                    class="px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                                <option value="0">Todas las empresas y grupos</option>
                                <?php if ($companyGroups !== []): ?>
                                    <optgroup label="Empresas">
                                        <?php foreach ($companyGroups as $g): ?>
                                            <option value="<?= (int)$g['id'] ?>" <?= $selectedGroup === (int)$g['id'] ? 'selected' : '' ?>>
                                                <?= e($g['name']) ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endif; ?>
                                <?php if ($applicationGroups !== []): ?>
                                    <optgroup label="Grupos de aplicaciones">
                                        <?php foreach ($applicationGroups as $g): ?>
                                            <option value="<?= (int)$g['id'] ?>" <?= $selectedGroup === (int)$g['id'] ? 'selected' : '' ?>>
                                                <?= str_repeat('— ', (int)$g['depth']) . e($g['name']) ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endif; ?>
                            </select>
                            <input type="text" name="q" value="<?= e($q) ?>" placeholder="Buscar software..."
                                   class="w-40 px-2 py-1.5 rounded-lg border border-line-strong bg-surface text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                            <button type="submit" class="px-2.5 py-1.5 bg-muted hover:bg-surface-3 text-ink text-xs font-medium rounded-lg transition-colors">Filtrar</button>
                        </form>
                        <?php if ($isAdmin): ?>
                            <a href="<?= base_url('modules/cve?tab=software&import=1' . ($selectedGroup > 0 ? '&group=' . (int)$selectedGroup : '')) ?>"
                               class="inline-flex items-center gap-1.5 px-3 py-1.5 border border-line-strong hover:bg-muted text-ink text-xs font-medium rounded-lg transition-colors">
                                <i class="material-icons icon-14" aria-hidden="true">download</i>
                                Importar lista
                            </a>
                            <a href="<?= base_url('modules/cve?tab=software&new_software=1') ?>"
                               class="inline-flex items-center gap-1.5 px-3 py-1.5 bg-brand-500 hover:bg-brand-600 text-white text-xs font-medium rounded-lg transition-colors">
                                <i class="material-icons icon-14" aria-hidden="true">add</i>
                                Nuevo software
                            </a>
                        <?php endif; ?>
                    </div>
                </div>

                <?php if (empty($software)): ?>
                    <div class="px-5 py-10 text-center">
                        <p class="text-sm text-ink-muted">No hay software en el inventario con estos filtros.</p>
                        <?php if ($isAdmin): ?>
                            <a href="<?= base_url('modules/cve?tab=software&new_software=1') ?>" class="inline-block mt-3 text-sm text-primary hover:underline">Añadir el primero</a>
                        <?php endif; ?>
                    </div>
                <?php else: ?>
                    <div class="overflow-x-auto">
                        <table class="data-table w-full text-sm">
                            <thead>
                                <tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                                    <th class="text-left px-4 py-2">Software</th>
                                    <th class="text-left px-4 py-2">Grupo</th>
                                    <th class="text-left px-4 py-2">Versión</th>
                                    <th class="text-left px-4 py-2">Criticidad</th>
                                    <th class="text-left px-4 py-2">CPE</th>
                                    <th class="text-left px-4 py-2">CVEs</th>
                                    <th class="text-left px-4 py-2">KEV</th>
                                    <th class="text-left px-4 py-2">EPSS ≥ 0,1</th>
                                    <th class="text-right px-4 py-2"></th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-line-subtle">
                                <?php foreach ($software as $s): ?>
                                    <?php
                                    $crit = (string)($s['criticality'] ?? 'medium');
                                    $critClass = $criticalityClasses[$crit] ?? $criticalityClasses['medium'];
                                    ?>
                                    <tr class="hover:bg-muted">
                                        <td class="px-4 py-3">
                                            <p class="font-medium"><?= e($s['name']) ?></p>
                                            <p class="text-xs text-ink-soft">
                                                <?= e(trim(($s['vendor'] ?? '') . ' ' . ($s['product'] ?? ''))) ?: '—' ?>
                                                <?php if (!empty($s['environment'])): ?> · <?= e($s['environment']) ?><?php endif; ?>
                                                <?php if (!empty($s['asset_count'])): ?> · <?= number_format((int)$s['asset_count']) ?> activos<?php endif; ?>
                                            </p>
                                        </td>
                                        <td class="px-4 py-3 text-xs text-ink-muted">
                                            <?php
                                            $softwareCompany = (string)($s['company_name'] ?? '');
                                            $softwareGroup = (string)($s['group_name'] ?? '');
                                            if ($softwareGroup !== '') {
                                                $softwareGroupLabel = ($softwareCompany !== '' && $softwareCompany !== $softwareGroup)
                                                    ? $softwareCompany . ' · ' . $softwareGroup
                                                    : $softwareGroup;
                                            } else {
                                                $softwareGroupLabel = $softwareCompany !== '' ? $softwareCompany : '—';
                                            }
                                            ?>
                                            <?= e($softwareGroupLabel) ?>
                                        </td>
                                        <td class="px-4 py-3 text-xs font-mono text-ink-muted"><?= e(!empty($s['version']) ? $s['version'] : '—') ?></td>
                                        <td class="px-4 py-3">
                                            <span class="inline-flex px-2 py-0.5 text-xs rounded-full <?= $critClass ?>"><?= e($criticalityLabels[$crit] ?? $crit) ?></span>
                                        </td>
                                        <td class="px-4 py-3 text-xs font-mono text-ink-soft max-w-[260px] truncate" title="<?= e($s['cpe_name'] ?? '') ?>">
                                            <?php if (trim((string)($s['cpe_name'] ?? '')) === ''): ?>
                                                <span class="dark:bg-amber-900/30 dark:text-amber-300 font-medium status-pending">Pendiente de CPE</span>
                                            <?php else: ?>
                                                <?= e($s['cpe_name']) ?>
                                                <?php if ((int)($s['cpe_count'] ?? 0) > 1): ?>
                                                    <span class="text-ink-muted"> +<?= (int)$s['cpe_count'] - 1 ?></span>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                        </td>
                                        <td class="px-4 py-3 text-xs text-ink-muted whitespace-nowrap">
                                            <?= number_format((int)($s['match_count'] ?? 0)) ?>
                                            <?php if ((int)($s['match_count'] ?? 0) > 0): ?>
                                                <a href="<?= base_url('modules/cve?tab=catalog&software_id=' . (int)$s['id']) ?>" class="text-primary hover:underline ml-1">Ver</a>
                                            <?php endif; ?>
                                        </td>
                                        <td class="px-4 py-3 text-xs font-medium <?= (int)($s['kev_count'] ?? 0) > 0 ? 'text-red-500' : 'text-gray-400' ?>">
                                            <?= number_format((int)($s['kev_count'] ?? 0)) ?>
                                        </td>
                                        <td class="px-4 py-3 text-xs font-medium <?= (int)($s['epss_high_count'] ?? 0) > 0 ? 'text-amber-500' : 'text-gray-400' ?>">
                                            <?= number_format((int)($s['epss_high_count'] ?? 0)) ?>
                                        </td>
                                        <td class="px-4 py-3 text-right whitespace-nowrap">
                                            <?php if ($isAdmin): ?>
                                                <a href="<?= base_url('modules/cve/software/' . (int)$s['id'] . '/diagnostic') ?>" class="text-xs text-ink-soft hover:text-brand-500 mr-2" title="EOL y diagnóstico de matching">Diagnóstico</a>
                                                <a href="<?= base_url('modules/cve?tab=software&edit_software=' . (int)$s['id']) ?>" class="text-xs text-ink-soft hover:text-brand-500 mr-2">Editar</a>
                                                <?php if ((int)($s['cpe_count'] ?? 0) > 0): ?>
                                                    <form method="POST" action="<?= base_url('modules/cve/software/backfill') ?>" class="inline mr-2">
                                                        <?= Csrf::field() ?>
                                                        <input type="hidden" name="id" value="<?= (int)$s['id'] ?>">
                                                        <button type="submit" class="text-xs text-ink-soft hover:text-brand-500">Sincronizar</button>
                                                    </form>
                                                <?php endif; ?>
                                                <form method="POST" action="<?= base_url('modules/cve/software/delete') ?>" class="inline" data-confirm="¿Eliminar «<?= e($s['name']) ?>» del inventario?" data-confirm-danger>
                                                    <?= Csrf::field() ?>
                                                    <input type="hidden" name="id" value="<?= (int)$s['id'] ?>">
                                                    <button type="submit" class="text-xs text-ink-soft hover:text-red-500">Eliminar</button>
                                                </form>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>

            <?php if ($showSoftwareForm): ?>
                <?php
                $cpeValue = (string)($sw['cpe_list'] ?? $sw['cpe_name'] ?? '');
                ?>
                <form method="POST" action="<?= base_url('modules/cve/software/save') ?>"
                      class="card p-6 space-y-4">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="id" value="<?= $swId ?>">
                    <div class="flex items-center justify-between">
                        <h2 class="text-lg font-semibold"><?= $swId ? 'Editar software' : 'Nuevo software' ?></h2>
                        <a href="<?= base_url('modules/cve?tab=software') ?>" class="text-sm text-ink-muted hover:underline">Cancelar</a>
                    </div>

                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Nombre *</label>
                            <input type="text" name="name" required maxlength="160" value="<?= e($sw['name'] ?? '') ?>"
                                   placeholder="Google Chrome"
                                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Grupo</label>
                            <select name="group_id"
                                    class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                                <option value="0">— Sin grupo —</option>
                                <?php if ($companyGroups !== []): ?>
                                    <optgroup label="Empresas">
                                        <?php foreach ($companyGroups as $g): ?>
                                            <option value="<?= (int)$g['id'] ?>" <?= (int)($sw['group_id'] ?? 0) === (int)$g['id'] ? 'selected' : '' ?>>
                                                <?= e($g['name']) ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endif; ?>
                                <?php if ($applicationGroups !== []): ?>
                                    <optgroup label="Grupos de aplicaciones">
                                        <?php foreach ($applicationGroups as $g): ?>
                                            <option value="<?= (int)$g['id'] ?>" <?= (int)($sw['group_id'] ?? 0) === (int)$g['id'] ? 'selected' : '' ?>>
                                                <?= str_repeat('— ', (int)$g['depth']) . e($g['name']) ?>
                                            </option>
                                        <?php endforeach; ?>
                                    </optgroup>
                                <?php endif; ?>
                            </select>
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Vendor</label>
                            <input type="text" name="vendor" maxlength="120" value="<?= e($sw['vendor'] ?? '') ?>"
                                   placeholder="Google"
                                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Producto</label>
                            <input type="text" name="product" maxlength="120" value="<?= e($sw['product'] ?? '') ?>"
                                   placeholder="Chrome"
                                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Versión</label>
                            <input type="text" name="version" maxlength="120" value="<?= e($sw['version'] ?? '') ?>"
                                   placeholder="120.0.6099.109"
                                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm font-mono focus:ring-2 focus:ring-brand-500 outline-none">
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Entorno</label>
                            <input type="text" name="environment" maxlength="120" value="<?= e($sw['environment'] ?? '') ?>"
                                   placeholder="Corporativo / Producción"
                                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Criticidad</label>
                            <select name="criticality"
                                    class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                                <?php foreach ($criticalityLabels as $val => $label): ?>
                                    <option value="<?= e($val) ?>" <?= (string)($sw['criticality'] ?? 'medium') === $val ? 'selected' : '' ?>><?= e($label) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div>
                            <label class="block text-xs text-ink-muted mb-1">Nº de activos</label>
                            <input type="number" name="asset_count" min="0" max="1000000" value="<?= e((string)($sw['asset_count'] ?? '')) ?>"
                                   placeholder="0"
                                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                        </div>
                    </div>

                    <div>
                        <label class="block text-xs text-ink-muted mb-1">CPEs (uno por línea)</label>
                        <textarea name="cpe_list" id="cve-cpe-list" rows="3"
                                  placeholder="cpe:2.3:a:google:chrome&#10;cpe:2.3:a:google:chrome_os"
                                  class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm font-mono focus:ring-2 focus:ring-brand-500 outline-none"><?= e($cpeValue) ?></textarea>
                        <div class="flex items-center gap-2 mt-2">
                            <input type="text" id="cve-cpe-query" placeholder="Buscar en NVD: Chrome, Adobe Acrobat…"
                                   class="flex-1 px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none"
                                   onkeydown="if (event.key === 'Enter') { event.preventDefault(); cveSearchCpe(); }">
                            <button type="button" onclick="cveSearchCpe()"
                                    class="px-3 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">
                                Buscar CPE
                            </button>
                        </div>
                        <div id="cve-cpe-results" class="mt-2 space-y-1"></div>
                        <p class="text-xs text-ink-soft mt-1">
                            Formato NVD: <code class="font-mono">cpe:2.3:a:vendor:product</code>. Puedes añadir varios CPE; el primero será el principal.
                        </p>
                    </div>

                    <div>
                        <label class="block text-xs text-ink-muted mb-1">Notas</label>
                        <textarea name="notes" rows="2"
                                  class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none"><?= e($sw['notes'] ?? '') ?></textarea>
                    </div>

                    <div class="flex items-center gap-3 pt-2 border-t border-line-subtle">
                        <button type="submit" class="btn">
                            Guardar software
                        </button>
                        <a href="<?= base_url('modules/cve?tab=software') ?>" class="text-sm text-ink-muted hover:underline">Cancelar</a>
                    </div>
                </form>
            <?php endif; ?>
        </div>
    </div>

    <!-- Modal: análisis de prioridad de parcheo por empresa/grupo -->
    <div id="cve-priority-modal" class="hidden fixed inset-0 z-50 no-print">
        <div class="absolute inset-0 bg-black/40" onclick="cvePriorityClose()"></div>
        <div class="relative mx-auto mt-24 w-[calc(100%-2rem)] max-w-md card shadow-xl p-5">
            <div class="flex items-start justify-between gap-3">
                <div>
                    <h3 class="text-sm font-semibold">Análisis de prioridad de parcheo</h3>
                    <p class="text-xs text-ink-muted mt-1" id="cve-priority-scope"></p>
                </div>
                <button type="button" onclick="cvePriorityClose()" class="text-xs text-ink-soft hover:text-gray-600">Cerrar</button>
            </div>

            <p class="mt-3 px-3 py-2 rounded-lg bg-brand-50 dark:bg-brand-950/40 text-[11px] text-brand-700 dark:text-brand-300">
                Solo se usarán los CVEs asignados a esta empresa/grupo. No se incluirán CVEs de otras fichas.
            </p>

            <label class="block mt-4">
                <span class="block text-xs font-medium text-ink-muted mb-1">Perfil de IA</span>
                <select id="cve-priority-profile"
                        class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="0">Automático (predeterminado)</option>
                    <?php foreach (($llmProfiles ?? []) as $profile): ?>
                        <option value="<?= (int)$profile['id'] ?>">
                            <?= e((string)$profile['name']) ?> · <?= e((string)$profile['provider']) ?><?= !empty($profile['model']) ? ' · ' . e((string)$profile['model']) : '' ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </label>

            <p id="cve-priority-message" class="mt-3 text-xs text-ink-muted"></p>

            <div class="mt-4 flex items-center justify-end gap-2">
                <button type="button" onclick="cvePriorityClose()"
                        class="px-3 py-1.5 border border-line-strong text-xs font-medium rounded-lg hover:bg-muted">
                    Cancelar
                </button>
                <button type="button" id="cve-priority-submit" onclick="cvePrioritySubmit(this)"
                        class="px-3 py-1.5 bg-brand-500 hover:bg-brand-600 disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-semibold rounded-lg">
                    Analizar
                </button>
            </div>
        </div>
    </div>

    <script>
    (function () {
        'use strict';
        var PRIORITY_URL = <?= json_encode(base_url('modules/cve/reports/ai-priority')) ?>;
        var priorityGroupId = <?= (int)$selectedGroup ?>;
        var priorityGroupLabel = <?= json_encode($selectedGroupIsCompany ? 'Empresa' : 'Grupo de aplicaciones') ?>;
        var priorityGroupName = <?= json_encode($selectedGroupName, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
        var priorityCount = <?= (int)count($assignedCves) ?>;
        var priorityBusy = false;

        window.cveToggleCard = function (bodyId, button) {
            var body = document.getElementById(bodyId);
            if (!body) {
                return;
            }
            var hidden = body.classList.toggle('hidden');
            if (button) {
                button.setAttribute('aria-expanded', hidden ? 'false' : 'true');
                var icon = button.querySelector('svg');
                if (icon) {
                    icon.classList.toggle('rotate-90', !hidden);
                }
            }
        };

        window.cvePriorityOpen = function (groupId) {
            if (groupId) {
                priorityGroupId = parseInt(groupId, 10) || priorityGroupId;
            }
            var modal = document.getElementById('cve-priority-modal');
            var scope = document.getElementById('cve-priority-scope');
            var message = document.getElementById('cve-priority-message');
            var profile = document.getElementById('cve-priority-profile');
            var submit = document.getElementById('cve-priority-submit');
            if (!modal) {
                return;
            }
            if (scope) {
                scope.textContent = priorityGroupLabel + ' «' + priorityGroupName + '» · '
                    + priorityCount + (priorityCount === 1 ? ' CVE asignado' : ' CVEs asignados');
            }
            if (message) {
                if (priorityBusy) {
                    message.textContent = 'Analizando prioridad con IA. Puede tardar un momento…';
                    message.className = 'mt-3 text-xs text-blue-600 dark:text-blue-400';
                } else {
                    message.textContent = '';
                    message.className = 'mt-3 text-xs text-gray-500';
                }
            }
            if (profile) {
                profile.disabled = priorityBusy;
                if (!priorityBusy) {
                    profile.value = '0';
                }
            }
            if (submit) {
                submit.disabled = priorityBusy;
                submit.textContent = priorityBusy ? 'Analizando…' : 'Analizar';
                submit.classList.toggle('opacity-50', priorityBusy);
                submit.classList.toggle('cursor-not-allowed', priorityBusy);
                if (priorityBusy) {
                    submit.setAttribute('aria-busy', 'true');
                } else {
                    submit.removeAttribute('aria-busy');
                }
            }
            modal.classList.remove('hidden');
        };

        window.cvePriorityClose = function () {
            var modal = document.getElementById('cve-priority-modal');
            if (modal) {
                modal.classList.add('hidden');
            }
        };

        window.cvePrioritySubmit = function (button) {
            if (!priorityGroupId || priorityBusy) {
                return;
            }
            priorityBusy = true;

            var profile = document.getElementById('cve-priority-profile');
            var message = document.getElementById('cve-priority-message');
            var submit = button || document.getElementById('cve-priority-submit');
            if (submit) {
                submit.disabled = true;
                submit.textContent = 'Analizando…';
                submit.classList.add('opacity-50', 'cursor-not-allowed');
                submit.setAttribute('aria-busy', 'true');
            }
            if (profile) {
                profile.disabled = true;
            }
            if (message) {
                message.textContent = 'Analizando prioridad con IA. Puede tardar un momento…';
                message.className = 'mt-3 text-xs text-blue-600 dark:text-blue-400';
            }
            fetch(PRIORITY_URL, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': (document.querySelector('input[name="csrf_token"]') || {}).value || ''
                },
                credentials: 'same-origin',
                body: JSON.stringify({
                    group_id: priorityGroupId,
                    profile_id: profile ? profile.value : 0
                })
            }).then(function (res) {
                return res.json().then(function (body) {
                    if (!res.ok || !body.success) {
                        throw new Error(body && body.error ? body.error : 'HTTP ' + res.status);
                    }
                    return body;
                });
            }).then(function () {
                try {
                    sessionStorage.setItem('cvePriorityExpand', '1');
                } catch (e) {
                    // Sin sessionStorage: se recarga igualmente.
                }
                window.cvePriorityClose();
                window.location.reload();
            }).catch(function (err) {
                priorityBusy = false;
                if (message) {
                    message.textContent = 'No se pudo generar el análisis: '
                        + (err && err.message ? err.message : 'error desconocido');
                    message.className = 'mt-3 text-xs text-red-500';
                }
                if (submit) {
                    submit.disabled = false;
                    submit.textContent = 'Analizar';
                    submit.classList.remove('opacity-50', 'cursor-not-allowed');
                    submit.removeAttribute('aria-busy');
                }
                if (profile) {
                    profile.disabled = false;
                }
            });
        };

        try {
            if (sessionStorage.getItem('cvePriorityExpand') === '1') {
                sessionStorage.removeItem('cvePriorityExpand');
                var priorityBody = document.getElementById('cve-priority-body');
                var priorityToggle = document.getElementById('cve-priority-toggle');
                if (priorityBody && priorityBody.classList.contains('hidden')) {
                    window.cveToggleCard('cve-priority-body', priorityToggle);
                }
            }
        } catch (e) {
            // Sin sessionStorage: no se autoexpande.
        }
    })();
    </script>

    <script>
    (function () {
        var searchUrl = '<?= base_url('modules/cve/cpe-search') ?>';
        var input = document.getElementById('cve-cpe-query');
        var results = document.getElementById('cve-cpe-results');
        var list = document.getElementById('cve-cpe-list');

        function esc(s) {
            var d = document.createElement('div');
            d.textContent = s || '';
            return d.innerHTML;
        }

        function addCpe(cpe) {
            if (!list || !cpe) return;
            var lines = list.value.split(/\r?\n/).map(function (v) { return v.trim(); }).filter(Boolean);
            if (lines.indexOf(cpe) === -1) {
                lines.push(cpe);
                list.value = lines.join('\n');
            }
        }

        window.cveSearchCpe = function () {
            var q = input ? input.value.trim() : '';
            if (!results || q.length < 2) return;
            results.innerHTML = '<p class="text-xs text-ink-soft">Buscando en NVD…</p>';
            api('GET', searchUrl + '?q=' + encodeURIComponent(q)).then(function (res) {
                if (!res || !res.success) {
                    results.innerHTML = '<p class="text-xs text-red-500">' + esc((res && res.error) ? res.error : 'Error al buscar CPE.') + '</p>';
                    return;
                }
                var items = res.results || [];
                if (!items.length) {
                    results.innerHTML = '<p class="text-xs text-ink-soft">Sin resultados. Puedes escribir el CPE manualmente.</p>';
                    return;
                }
                results.innerHTML = items.map(function (item) {
                    return '<button type="button" class="block w-full text-left px-3 py-2 rounded-lg border border-line hover:bg-muted" data-cpe="' + esc(item.cpe) + '">'
                        + '<span class="block text-xs font-medium">' + esc(item.title || item.cpe) + '</span>'
                        + '<span class="block text-[10px] font-mono text-ink-soft">' + esc(item.cpe) + '</span>'
                        + '</button>';
                }).join('');
                results.querySelectorAll('button[data-cpe]').forEach(function (btn) {
                    btn.addEventListener('click', function () {
                        addCpe(btn.getAttribute('data-cpe') || '');
                    });
                });
            }).catch(function () {
                results.innerHTML = '<p class="text-xs text-red-500">Error de conexión al buscar CPE.</p>';
            });
        };
    })();
    </script>

    <script>
    (function () {
        'use strict';

        var table = document.getElementById('assigned-cve-table');
        if (!table) {
            return;
        }

        var tbody = table.querySelector('tbody');
        var refreshUrl = <?= json_encode(base_url('modules/cve/exploits/refresh')) ?>;
        var currentSort = { key: 'assigned', type: 'text', dir: -1 };
        var sourceLabels = {
            github: 'GitHub',
            nuclei: 'Nuclei',
            exploitdb: 'Exploit-DB',
            metasploit: 'Metasploit'
        };

        function csrfToken() {
            var el = document.querySelector('input[name="csrf_token"]');
            return el ? el.value : '';
        }

        function expandRowFor(row) {
            var next = row ? row.nextElementSibling : null;
            return next && next.classList.contains('js-assigned-expand') ? next : null;
        }

        function closeExpansions(except) {
            tbody.querySelectorAll('tr.js-assigned-expand').forEach(function (row) {
                if (except && row === except) {
                    return;
                }
                row.classList.add('hidden');
                row.dataset.loadId = '';
                var cell = row.querySelector('td');
                if (cell) {
                    cell.innerHTML = '';
                }
            });
        }

        function loadPanel(expand, url, fallbackUrl) {
            closeExpansions(expand);
            var cell = expand.querySelector('td');
            var loadId = String(Date.now()) + '-' + Math.random();
            expand.dataset.loadId = loadId;
            expand.dataset.panelUrl = url;
            expand.classList.remove('hidden');
            cell.textContent = '';
            var loading = document.createElement('div');
            loading.className = 'p-4 text-xs text-gray-500';
            loading.textContent = 'Cargando…';
            cell.appendChild(loading);

            fetch(url, {
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
                credentials: 'same-origin'
            }).then(function (res) {
                if (!res.ok) {
                    throw new Error('HTTP ' + res.status);
                }
                return res.text();
            }).then(function (html) {
                if (expand.dataset.loadId !== loadId || expand.classList.contains('hidden')) {
                    return;
                }
                cell.innerHTML = html;
            }).catch(function () {
                if (expand.dataset.loadId !== loadId) {
                    return;
                }
                cell.textContent = '';
                var error = document.createElement('div');
                error.className = 'p-4 text-xs text-red-500';
                error.textContent = 'No se pudo cargar el contenido. ';
                var link = document.createElement('a');
                link.href = fallbackUrl;
                link.className = 'underline';
                link.textContent = 'Abrir en una página';
                error.appendChild(link);
                cell.appendChild(error);
            });
        }

        function updateExploitCell(cveId, total, sources) {
            var row = tbody.querySelector('tr.js-assigned-row[data-cve-id="' + cveId.replace(/"/g, '') + '"]');
            if (!row) {
                return;
            }
            row.dataset.sortExploit = String(total);
            var cell = row.children[4];
            if (!cell) {
                return;
            }
            cell.textContent = '';
            var parts = [];
            Object.keys(sourceLabels).forEach(function (key) {
                var count = parseInt(sources && sources[key] ? sources[key] : 0, 10) || 0;
                if (count > 0) {
                    parts.push(sourceLabels[key] + ' ' + count);
                }
            });
            var title = parts.length ? parts.join(' · ') + ' (caché actual)' : 'Sin exploits en la caché actual';
            var badge = document.createElement('span');
            badge.title = title;
            badge.className = total > 0
                ? 'inline-flex px-2 py-0.5 text-[10px] rounded-full bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300'
                : 'inline-flex px-2 py-0.5 text-[10px] rounded-full bg-gray-100 text-gray-500 dark:bg-gray-800 dark:text-gray-400';
            badge.textContent = total > 0 ? 'Sí (' + total + ')' : 'No';
            cell.appendChild(badge);
        }

        function refreshExploits(button) {
            var cveId = button.dataset.cveId || '';
            var expand = button.closest('tr.js-assigned-expand');
            if (!cveId || !expand) {
                return;
            }
            var panelUrl = expand.dataset.panelUrl || '';
            button.disabled = true;
            button.textContent = 'Buscando…';

            fetch(refreshUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': csrfToken()
                },
                credentials: 'same-origin',
                body: JSON.stringify({ cve_id: cveId })
            }).then(function (res) {
                return res.json().then(function (body) {
                    if (!res.ok || !body.success) {
                        throw new Error(body && body.error ? body.error : 'HTTP ' + res.status);
                    }
                    return body;
                });
            }).then(function (body) {
                updateExploitCell(cveId, body.total || 0, body.sources || {});
                if (panelUrl) {
                    return fetch(panelUrl, {
                        headers: { 'X-Requested-With': 'XMLHttpRequest' },
                        credentials: 'same-origin'
                    }).then(function (res) { return res.text(); }).then(function (html) {
                        var cell = expand.querySelector('td');
                        if (cell) {
                            cell.innerHTML = html;
                        }
                    });
                }
            }).catch(function (err) {
                appAlert('No se pudieron buscar los exploits: ' + (err && err.message ? err.message : 'error desconocido'), { title: 'No se pudo buscar' });
                button.disabled = false;
                button.textContent = 'Buscar ahora';
            });
        }

        function sortValue(row, key) {
            var map = {
                cve: 'sortCve',
                severity: 'sortSeverity',
                cvss: 'sortCvss',
                epss: 'sortEpss',
                kev: 'sortKev',
                exploit: 'sortExploit',
                reports: 'sortReports',
                assigned: 'sortAssigned'
            };
            return row.dataset[map[key]] || '';
        }

        function sortRows(key, type, dir) {
            closeExpansions();
            var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr.js-assigned-row'));
            rows.sort(function (a, b) {
                var av = sortValue(a, key);
                var bv = sortValue(b, key);
                var result;
                if (type === 'number') {
                    result = (parseFloat(av) || 0) - (parseFloat(bv) || 0);
                } else {
                    result = String(av).localeCompare(String(bv));
                }
                if (result === 0) {
                    result = (parseFloat(a.dataset.sortCve) || 0) - (parseFloat(b.dataset.sortCve) || 0);
                }
                return result * dir;
            });
            rows.forEach(function (row) {
                var expand = expandRowFor(row);
                tbody.appendChild(row);
                if (expand) {
                    tbody.appendChild(expand);
                }
            });
        }

        function updateArrows(activeButton) {
            table.querySelectorAll('.js-sort-arrow').forEach(function (arrow) {
                arrow.textContent = '';
            });
            table.querySelectorAll('.js-sort').forEach(function (button) {
                button.classList.remove('text-brand-600', 'dark:text-brand-400');
            });
            if (activeButton) {
                var arrow = activeButton.querySelector('.js-sort-arrow');
                if (arrow) {
                    arrow.textContent = currentSort.dir > 0 ? '▲' : '▼';
                }
                activeButton.classList.add('text-brand-600', 'dark:text-brand-400');
            }
        }

        table.addEventListener('click', function (event) {
            var sortButton = event.target.closest('.js-sort');
            if (sortButton) {
                event.preventDefault();
                var key = sortButton.dataset.sortKey || 'assigned';
                var type = sortButton.dataset.sortType || 'text';
                if (currentSort.key === key) {
                    currentSort.dir = currentSort.dir * -1;
                } else {
                    currentSort = { key: key, type: type, dir: key === 'cve' ? 1 : -1 };
                }
                sortRows(currentSort.key, currentSort.type, currentSort.dir);
                updateArrows(sortButton);
                return;
            }

            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) {
                return;
            }

            var inlineLink = event.target.closest('.js-inline-cve, .js-inline-report');
            if (inlineLink) {
                event.preventDefault();
                var row = inlineLink.closest('tr.js-assigned-row');
                var expand = expandRowFor(row);
                if (!expand || !inlineLink.dataset.panelUrl) {
                    return;
                }
                var isOpen = !expand.classList.contains('hidden') && expand.dataset.panelUrl === inlineLink.dataset.panelUrl;
                if (isOpen) {
                    closeExpansions();
                    return;
                }
                loadPanel(expand, inlineLink.dataset.panelUrl, inlineLink.href);
                return;
            }

            var refreshButton = event.target.closest('.js-cve-exploits-refresh');
            if (refreshButton) {
                event.preventDefault();
                refreshExploits(refreshButton);
            }
        });

        sortRows(currentSort.key, currentSort.type, currentSort.dir);
        updateArrows(table.querySelector('.js-sort[data-sort-key="assigned"]'));
    })();
    </script>
<?php endif; ?>
