<?php
/**
 * Vista: Panel de APIs / perfiles de IA.
 * Variables: $profiles, $editProfile, $tasks, $taskProfiles, $success, $error
 */
$pageTitle = 'APIs';
$providers = [
    ''          => '— Selecciona proveedor —',
    'openai'    => 'OpenAI',
    'anthropic' => 'Anthropic',
    'azure'     => 'Azure OpenAI',
    'ollama'    => 'Ollama o compatible (local)',
    'ollama_cloud' => 'Ollama Cloud (API)',
    'gemini'    => 'Google Gemini',
    'mistral'   => 'Mistral',
    'nvidia'    => 'NVIDIA (NIM / Build)',
    'meta'      => 'Meta Muse',
    'custom'    => 'Personalizado (compatible OpenAI)',
];
$editId = (int)($editProfile['id'] ?? 0);
?>
<?php
$flashData = flash();
/* El controlador consume 'success' y 'error' antes de pintar: se reinyectan
   para que el panel muestre el resultado de guardar (APIs, CVE, ThreatFox). */
if (!empty($success)) { $flashData['success'] = $success; }
if (!empty($error)) { $flashData['error'] = $error; }
foreach ($flashData as $type => $msg):
    $colors = match($type) {
        'success' => 'text-green-600 bg-green-50 dark:bg-green-900/20',
        'error'   => 'text-red-600 bg-red-50 dark:bg-red-900/20',
        default   => 'text-blue-600 bg-blue-50 dark:bg-blue-900/20',
    };
?>
    <div class="mb-4 px-4 py-3 rounded-lg text-sm <?= $colors ?>"><?= e($msg) ?></div>
<?php endforeach; ?>

<div class="mb-6">
    <h1 class="text-xl font-semibold">Configuración de APIs</h1>
    <p class="text-sm text-ink-muted mt-1">Guarda varios proveedores de IA a la vez. Marca uno como <strong>predeterminado</strong> y, si quieres, asigna un modelo distinto a cada tarea.</p>
</div>

<!-- Perfiles -->
<div class="card overflow-hidden mb-6">
    <div class="px-5 py-4 border-b border-line">
        <h2 class="text-sm font-semibold">Perfiles de IA (<?= count($profiles) ?>)</h2>
    </div>
    <?php if (empty($profiles)): ?>
        <p class="px-5 py-6 text-sm text-ink-muted">No hay perfiles todavía. Crea el primero abajo.</p>
    <?php else: ?>
        <table class="data-table w-full text-sm">
            <thead>
                <tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                    <th class="text-left px-4 py-2">Nombre</th>
                    <th class="text-left px-4 py-2">Proveedor</th>
                    <th class="text-left px-4 py-2">Modelo</th>
                    <th class="text-left px-4 py-2">Estado</th>
                    <th class="text-right px-4 py-2">Acciones</th>
                </tr>
            </thead>
            <tbody class="divide-y divide-line-subtle">
                <?php foreach ($profiles as $p): ?>
                    <tr class="hover:bg-muted">
                        <td class="px-4 py-2 font-medium"><?= e($p['name']) ?></td>
                        <td class="px-4 py-2 text-xs text-ink-muted"><?= e($p['provider'] ?: '—') ?></td>
                        <td class="px-4 py-2 text-xs font-mono text-ink-muted"><?= e($p['model'] ?: '—') ?></td>
                        <td class="px-4 py-2">
                            <?php if (!empty($p['is_default'])): ?>
                                <span class="inline-flex px-2 py-0.5 text-xs rounded-full bg-brand-100 dark:bg-brand-900 text-brand-700 dark:text-brand-300">Predeterminado</span>
                            <?php endif; ?>
                        </td>
                        <td class="px-4 py-2 text-right whitespace-nowrap">
                            <button type="button" onclick="testProfile(<?= (int)$p['id'] ?>)" class="text-xs text-ink-soft hover:text-brand-500 mr-2">Probar</button>
                            <a href="<?= base_url('admin/apis?edit=' . (int)$p['id']) ?>" class="text-xs text-ink-soft hover:text-brand-500 mr-2">Editar</a>
                            <?php if (empty($p['is_default'])): ?>
                                <form method="POST" action="<?= base_url('admin/apis/default') ?>" class="inline">
                                    <?= Csrf::field() ?>
                                    <input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
                                    <button type="submit" class="text-xs text-ink-soft hover:text-brand-500 mr-2">Usar por defecto</button>
                                </form>
                            <?php endif; ?>
                            <form method="POST" action="<?= base_url('admin/apis/delete') ?>" class="inline" data-confirm="¿Eliminar el perfil «<?= e($p['name']) ?>»?" data-confirm-danger>
                                <?= Csrf::field() ?>
                                <input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
                                <button type="submit" class="text-xs text-ink-soft hover:text-red-500">Eliminar</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>
</div>

<!-- Formulario perfil -->
<form method="POST" action="<?= base_url('admin/apis/save') ?>" class="card p-6 space-y-4 mb-6">
    <?= Csrf::field() ?>
    <input type="hidden" name="id" value="<?= $editId ?>">
    <h2 class="text-lg font-semibold"><?= $editId ? 'Editar perfil' : 'Nuevo perfil' ?></h2>

    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Nombre</label>
            <input type="text" name="name" value="<?= e($editProfile['name'] ?? '') ?>" placeholder="Mistral prod / OpenAI…"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Proveedor</label>
            <select name="provider" id="provider"
                    class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <?php foreach ($providers as $val => $label): ?>
                    <option value="<?= e($val) ?>" <?= ($editProfile['provider'] ?? '') === $val ? 'selected' : '' ?>><?= e($label) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
    </div>

    <div>
        <label class="block text-sm font-medium text-ink mb-1">Base URL <span class="text-ink-soft font-normal">(opcional)</span></label>
        <input type="text" name="api_url" value="<?= e($editProfile['api_url'] ?? '') ?>" placeholder="Raíz del servidor: https://host (la app añade /v1/chat/completions)"
               class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        <p class="text-xs text-ink-soft mt-1" id="api-url-hint">Vacío = endpoint por defecto del proveedor.</p>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Modelo</label>
            <input type="text" name="model" id="model-input" value="<?= e($editProfile['model'] ?? '') ?>" placeholder="mistral-large-latest / gpt-4o-mini" list="model-suggestions" autocomplete="off"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <datalist id="model-suggestions"></datalist>
            <div id="model-picker" class="hidden mt-2">
                <select id="model-picker-select" aria-label="Modelos del servidor"
                        class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none"></select>
            </div>
            <p class="text-xs text-ink-soft mt-1">El modelo debe ser válido para el proveedor elegido. Usa «Listar modelos» para copiar el identificador exacto que sirve el servidor.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Max tokens (salida)</label>
            <input type="number" name="max_tokens" value="<?= (int)($editProfile['max_tokens'] ?? 2048) ?>" min="1" max="128000"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <p class="text-xs text-ink-soft mt-1">Tope de cada respuesta. Las tareas nunca pedirán más de esto.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Ventana de contexto</label>
            <div class="flex gap-2">
                <input type="number" name="context_tokens" id="context-tokens" value="<?= (int)($editProfile['context_tokens'] ?? 0) ?>" min="0" max="1048576"
                       class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <button type="button" onclick="useDetectedContext()" title="Leer la ventana real del servidor (GET /props)"
                        class="shrink-0 px-3 py-2 bg-muted hover:bg-surface-3 text-ink text-xs font-medium rounded-lg transition-colors">Detectar</button>
            </div>
            <p class="text-xs text-ink-soft mt-1">0 = desconocida (se intenta leer de <code>/props</code> o de la ventana conocida del modelo). Ej.: 4.096 en servidores pequeños.</p>
        </div>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Timeout por llamada (s)</label>
            <input type="number" name="timeout" value="<?= (int)($editProfile['timeout'] ?? 120) ?>" min="10" max="3600"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <p class="text-xs text-ink-soft mt-1">Modelos locales: 300 s (120 s se queda corto). Cloud con razonamiento (NVIDIA, Gemini, Muse): 180 s o más.</p>
        </div>
    </div>

    <div>
        <label class="block text-sm font-medium text-ink mb-1">API Key</label>
        <input type="password" name="api_key" autocomplete="new-password"
               placeholder="<?= !empty($editProfile['api_key']) ? '•••••••• (ya configurada — deja vacío para mantenerla)' : 'Pega aquí tu API key (vacío si el servidor no la exige: Ollama o servidor propio)' ?>"
               class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
    </div>

    <label class="inline-flex items-center gap-2 text-sm">
        <input type="checkbox" name="is_default" value="1" <?= !empty($editProfile['is_default']) || $editId === 0 ? 'checked' : '' ?> class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
        Usar como perfil predeterminado
    </label>

    <div class="flex items-center gap-3 pt-2 border-t border-line-subtle">
        <button type="submit" class="btn">Guardar perfil</button>
        <button type="button" id="btn-test-conn" onclick="testForm()" class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Probar conexión</button>
        <button type="button" id="btn-list-models" onclick="listModelsForm()" class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Listar modelos</button>
        <button type="button" id="btn-verify-key" onclick="verifyForm()" class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Verificar clave</button>
        <?php if ($editId): ?>
            <a href="<?= base_url('admin/apis') ?>" class="text-sm text-ink-muted hover:underline">Cancelar edición</a>
        <?php endif; ?>
    </div>
</form>

<!-- Modelo por tarea -->
<form method="POST" action="<?= base_url('admin/apis/tasks') ?>" class="card p-6 mb-6">
    <?= Csrf::field() ?>
    <h2 class="text-lg font-semibold mb-1">Modelo por tarea</h2>
    <p class="text-xs text-ink-muted mb-4">Elige qué perfil usar en cada tarea (o deja «Predeterminado»).</p>
    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <?php foreach ($tasks as $key => $label): ?>
            <div>
                <label class="block text-sm font-medium text-ink mb-1"><?= e($label) ?></label>
                <select name="tasks[<?= e($key) ?>]" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                    <option value="0" <?= empty($taskProfiles[$key]) ? 'selected' : '' ?>>Predeterminado</option>
                    <?php foreach ($profiles as $p): ?>
                        <option value="<?= (int)$p['id'] ?>" <?= (int)($taskProfiles[$key] ?? 0) === (int)$p['id'] ? 'selected' : '' ?>><?= e($p['name']) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
        <?php endforeach; ?>
    </div>
    <div class="pt-4">
        <button type="submit" class="btn">Guardar tareas</button>
    </div>
</form>

<?php
$cve = is_array($cve ?? null) ? $cve : [];
$cveCounts = is_array($cveCounts ?? null) ? $cveCounts : [];
$cveState = is_array($cveState ?? null) ? $cveState : [];
$cveError = $cveError ?? null;
$cveLog = is_array($cveLog ?? null) ? $cveLog : [];
$cvePage = is_array($cvePage ?? null) ? $cvePage : [];
$cveScope = (string)($cve['scope'] ?? 'full');
?>
<!-- Fuentes públicas de CVEs -->
<form method="POST" action="<?= base_url('admin/apis/cve-save') ?>" class="card p-6 mb-6 space-y-4">
    <?= Csrf::field() ?>
    <div class="flex items-start justify-between gap-4 flex-wrap">
        <div>
            <h2 class="text-lg font-semibold">Fuentes públicas de CVEs</h2>
            <p class="text-xs text-ink-muted mt-1">
                Catálogo NVD + CISA KEV + EPSS. Son fuentes gratuitas; solo NVD usa API key (opcional pero muy recomendable).
            </p>
        </div>
        <a href="https://nvd.nist.gov/developers/request-an-api-key" target="_blank" rel="noopener noreferrer"
           class="text-xs text-primary hover:underline">Solicitar API key de NVD ↗</a>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Fuente del catálogo</label>
            <?php $cveSource = (string)($cve['source'] ?? 'cvelist'); ?>
            <select name="source" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="cvelist" <?= $cveSource === 'cvelist' ? 'selected' : '' ?>>CVE.org (CVE List V5) — recomendado</option>
                <option value="both" <?= $cveSource === 'both' ? 'selected' : '' ?>>CVE.org + NVD (respaldo)</option>
                <option value="nvd" <?= $cveSource === 'nvd' ? 'selected' : '' ?>>Solo NVD</option>
            </select>
            <p class="text-xs text-ink-soft mt-1">
                CVE.org publica los datos del fabricante (CVSS, CWE, referencias y productos) sin clave ni
                límites de peticiones. NVD se usa como respaldo y para los CPEs del inventario.
            </p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">NVD API Key</label>
            <input type="password" name="nvd_api_key" autocomplete="new-password"
                   placeholder="<?= !empty($cve['nvd_key_set']) ? '•••••••• (ya configurada — deja vacío para mantenerla)' : 'Pega aquí tu API key de NVD' ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <label class="inline-flex items-center gap-2 text-xs text-ink-muted mt-2">
                <input type="checkbox" name="clear_nvd_key" value="1" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                Borrar la API key guardada
            </label>
            <p class="text-xs text-ink-soft mt-1">Sin key: 5 peticiones/30 s (≈6 s entre páginas). Con key: 50/30 s (≈0,6 s).</p>
            <p class="text-xs text-ink-soft mt-1">La primera carga completa baja de ~20 min a ~3-4 min con API key y página de 2.000.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Alcance de la primera carga</label>
            <select name="scope" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="full" <?= $cveScope === 'full' ? 'selected' : '' ?>>Completo — todos los CVEs de NVD</option>
                <option value="recent" <?= $cveScope === 'recent' ? 'selected' : '' ?>>Reciente — últimos años</option>
                <option value="kev" <?= $cveScope === 'kev' ? 'selected' : '' ?>>Solo KEV + EPSS (sin NVD)</option>
            </select>
            <p class="text-xs text-ink-soft mt-1">Se usa cuando aún no hay catálogo. Después, «Actualizar catálogo» usa el incremental.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">URL de NVD</label>
            <input type="text" name="nvd_url" value="<?= e((string)($cve['nvd_url'] ?? CVE_NVD_URL)) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Tamaño de página</label>
            <select name="nvd_page_size" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <?php foreach ([500, 1000, 2000] as $size): ?>
                    <option value="<?= $size ?>" <?= (int)($cve['nvd_page_size'] ?? 2000) === $size ? 'selected' : '' ?>><?= number_format($size) ?> CVEs/petición<?= $size === 2000 ? ' — recomendado' : '' ?></option>
                <?php endforeach; ?>
            </select>
            <?php
            $cvePageEffective = (int)($cvePage['effective'] ?? 0);
            $cvePageMemory = (int)($cvePage['memory'] ?? 0);
            $cveRate = (int)($cvePage['rate_max'] ?? 5) . '/' . (int)($cvePage['rate_window'] ?? 30) . ' s';
            ?>
            <p class="text-xs text-ink-soft mt-1">
                En uso: <?= number_format($cvePageEffective) ?> CVEs/petición · rate limit <?= e($cveRate) ?>
                <?php if (!empty($cvePage['degraded'])): ?>
                    <span class="text-warning">(reducido a <?= number_format($cvePageEffective) ?> por memory_limit de <?= number_format(max(1, (int)round($cvePageMemory / 1048576))) ?> MB)</span>
                <?php endif; ?>
            </p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Años recientes</label>
            <input type="number" name="recent_years" min="1" max="10" value="<?= (int)($cve['recent_years'] ?? 3) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <p class="text-xs text-ink-soft mt-1">Solo se usa con alcance “Reciente”.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">CVSS mínimo</label>
            <input type="number" name="min_cvss" min="0" max="10" step="0.1" value="<?= e((string)($cve['min_cvss'] ?? 0)) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <p class="text-xs text-ink-soft mt-1">0 = guardar todos. Un valor alto reduce el tamaño.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">URL de CISA KEV</label>
            <input type="text" name="kev_url" value="<?= e((string)($cve['kev_url'] ?? CVE_KEV_URL)) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">URL de respaldo KEV (GitHub)</label>
            <input type="text" name="kev_fallback_url" value="<?= e((string)($cve['kev_fallback_url'] ?? CVE_KEV_FALLBACK_URL)) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <p class="text-xs text-ink-soft mt-1">Se usa si CISA bloquea la IP del hosting (403). Mirror oficial de CISA.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">URL del CSV de EPSS</label>
            <input type="text" name="epss_url" value="<?= e((string)($cve['epss_url'] ?? CVE_EPSS_CSV_URL)) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Sincronización automática</label>
            <label class="inline-flex items-center gap-2 text-sm mt-2">
                <input type="checkbox" name="auto_sync" value="1" <?= !empty($cve['auto_sync']) ? 'checked' : '' ?> class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                Activar sincronización automática (requiere cron)
            </label>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Intervalo (horas)</label>
            <input type="number" name="interval_hours" min="1" max="168" value="<?= (int)($cve['interval_hours'] ?? 24) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
    </div>

    <div class="flex items-center gap-3 pt-2 border-t border-line-subtle flex-wrap">
        <button type="submit" class="btn">Guardar fuentes</button>
        <button type="button" onclick="testCveSources()" class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Probar fuentes</button>
        <button type="button" onclick="startCveSyncFromAdmin('auto')" title="Incremental si ya hay catálogo; primera carga completa si está vacío."
                class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Actualizar catálogo</button>
        <button type="button" onclick="startCveSyncFromAdmin('full')" title="Reconstruye el catálogo completo desde cero."
                class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink-muted text-sm font-medium rounded-lg transition-colors">Reconstruir</button>
        <button type="button" onclick="startCveSyncFromAdmin('kev')" title="Actualiza solo CISA KEV y EPSS, sin descargar NVD."
                class="px-4 py-2 bg-muted hover:bg-surface-3 text-ink-muted text-sm font-medium rounded-lg transition-colors">KEV / EPSS</button>
    </div>

    <div id="cve-test-result" class="text-xs text-ink-muted space-y-1"></div>
    <p class="text-xs text-ink-soft">
        El progreso de la descarga se muestra en <strong>Seguridad → CVE → Catálogo</strong>.
    </p>

    <?php if (!empty($cveError)): ?>
        <div class="px-4 py-3 rounded-lg text-sm text-danger bg-danger-bg">
            No se pudo abrir la base de datos de CVEs: <?= e($cveError) ?>
        </div>
    <?php else: ?>
        <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 pt-3 border-t border-line-subtle">
            <div><p class="text-xs text-ink-soft">Catálogo</p><p class="text-sm font-semibold"><?= number_format((int)($cveCounts['catalog'] ?? 0)) ?></p></div>
            <div><p class="text-xs text-ink-soft">KEV</p><p class="text-sm font-semibold"><?= number_format((int)($cveCounts['kev'] ?? 0)) ?></p></div>
            <div><p class="text-xs text-ink-soft">EPSS</p><p class="text-sm font-semibold"><?= number_format((int)($cveCounts['epss'] ?? 0)) ?></p></div>
            <div><p class="text-xs text-ink-soft">Grupos</p><p class="text-sm font-semibold"><?= number_format((int)($cveCounts['groups'] ?? 0)) ?></p></div>
            <div><p class="text-xs text-ink-soft">Software</p><p class="text-sm font-semibold"><?= number_format((int)($cveCounts['software'] ?? 0)) ?></p></div>
            <div><p class="text-xs text-ink-soft">Matches</p><p class="text-sm font-semibold"><?= number_format((int)($cveCounts['matches'] ?? 0)) ?></p></div>
        </div>
        <p class="text-xs text-ink-soft">
            Estado: <strong><?= e((string)($cveState['status'] ?? 'idle')) ?></strong>
            <?php if (!empty($cveState['last_success_at'])): ?> · última sync: <?= e((string)$cveState['last_success_at']) ?><?php endif; ?>
        </p>
    <?php endif; ?>
    <p class="text-xs text-ink-soft">
        La API key de NVD se guarda cifrada (AES-256-GCM) y nunca se muestra ni se envía al navegador.
    </p>
</form>

<!-- ThreatFox (abuse.ch) -->
<form method="POST" action="<?= base_url('admin/apis/threatfox-save') ?>" class="card p-6 mb-6 space-y-4" id="threatfox">
    <?= Csrf::field() ?>
    <div class="flex items-start justify-between gap-4 flex-wrap">
        <div>
            <h2 class="text-lg font-semibold">IOCs de abuse.ch (ThreatFox)</h2>
            <p class="text-xs text-ink-muted mt-1">
                Base local de indicadores de compromiso del módulo <strong>IOCs ThreatFox</strong>.
                Solo la consulta en vivo y la ingesta usan la Auth-Key.
            </p>
        </div>
        <a href="https://auth.abuse.ch/" target="_blank" rel="noopener noreferrer"
           class="text-xs text-primary hover:underline">Solicitar Auth-Key ↗</a>
    </div>

    <?php if (!empty($threatfox['key_from_env'])): ?>
        <div class="px-4 py-3 rounded-lg text-sm text-info bg-info-bg">
            La Auth-Key está definida en <code>THREATFOX_AUTH_KEY</code> (.env) y tiene prioridad
            sobre este formulario.
        </div>
    <?php endif; ?>

    <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Auth-Key de abuse.ch</label>
            <input type="password" name="threatfox_auth_key" autocomplete="new-password"
                   placeholder="<?= !empty($threatfox['key_set']) ? '•••••••• (ya configurada — deja vacío para mantenerla)' : 'Pega aquí tu Auth-Key de abuse.ch' ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <label class="inline-flex items-center gap-2 text-xs text-ink-muted mt-2">
                <input type="checkbox" name="clear_threatfox_key" value="1" class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
                Borrar la Auth-Key guardada
            </label>
            <p class="text-xs text-ink-soft mt-1">
                Gratuita en auth.abuse.ch. Se guarda cifrada (AES-256) y nunca se envía al navegador.
            </p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Base de datos local</label>
            <input type="text" value="<?= e((string)$threatfox['db_path']) ?>" readonly
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm outline-none">
            <p class="text-xs text-ink-soft mt-1">
                <?php if (!empty($threatfox['db_exists'])): ?>
                    <?= number_format((int)$threatfox['total'], 0, ',', '.') ?> IOCs ·
                    <?= number_format(((int)$threatfox['size']) / 1048576, 1, ',', '.') ?> MB
                <?php else: ?>
                    Todavía no existe: se crea con la primera ingesta.
                <?php endif; ?>
            </p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Última ingesta</label>
            <input type="text" readonly
                   value="<?= e((string)($threatfox['last_full'] !== '' ? $threatfox['last_full'] : ($threatfox['last_daily'] !== '' ? $threatfox['last_daily'] : 'Sin ingestas registradas'))) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm outline-none">
            <p class="text-xs text-ink-soft mt-1">La ingesta se lanza desde el propio módulo o por cron.</p>
        </div>
        <div>
            <label class="block text-sm font-medium text-ink mb-1">Cron diario</label>
            <input type="text" readonly
                   value="php <?= e(ROOT_PATH) ?>/cron/threatfox-ingest.php --days=1"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink font-mono text-sm outline-none">
            <p class="text-xs text-ink-soft mt-1">Idempotente: reingestar nunca duplica.</p>
        </div>
    </div>

    <div class="flex items-center gap-3 pt-2 border-t border-line-subtle flex-wrap">
        <button type="submit" class="btn">Guardar</button>
        <button type="button" onclick="testThreatfox()" class="btn-outline btn">Probar conexión</button>
    </div>
    <div id="threatfox-test-result" class="text-xs text-ink-muted"></div>
</form>

<form method="POST" action="<?= base_url('admin/apis/cve-defender-report-save') ?>" class="card p-6 mb-6 space-y-4">
    <?= Csrf::field() ?>
    <div class="flex items-start justify-between gap-4 flex-wrap">
        <div>
            <h2 class="text-lg font-semibold">Informe automático desde Defender</h2>
            <p class="text-xs text-ink-muted mt-1">
                Genera un informe con los CVEs de mayor exposición según Defender y lo asigna al grupo elegido.
                Requiere el módulo <strong>Vulnerabilidades</strong> sincronizado.
            </p>
        </div>
        <label class="inline-flex items-center gap-2 text-sm font-medium text-ink">
            <input type="checkbox" name="def_enabled" value="1" <?= !empty($defReport['enabled']) ? 'checked' : '' ?>
                   class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            Activo en el cron
        </label>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <label class="block">
            <span class="block text-sm font-medium text-ink mb-1">CVEs por informe</span>
            <input type="number" name="def_limit" min="1" max="50" value="<?= (int)($defReport['limit'] ?? 10) ?>"
                   class="w-full px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </label>
        <label class="block">
            <span class="block text-sm font-medium text-ink mb-1">Tenant</span>
            <select name="def_tenant" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="0">Todos</option>
                <?php foreach (($tenants ?? []) as $tenant): ?>
                    <option value="<?= (int)$tenant['id'] ?>" <?= (int)($defReport['tenant_id'] ?? 0) === (int)$tenant['id'] ? 'selected' : '' ?>>
                        <?= e((string)$tenant['name']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </label>
        <label class="block">
            <span class="block text-sm font-medium text-ink mb-1">Grupo destino</span>
            <select name="def_group" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="0">Sin grupo</option>
                <?php foreach (($cveGroups ?? []) as $group): ?>
                    <option value="<?= (int)$group['id'] ?>" <?= (int)($defReport['group_id'] ?? 0) === (int)$group['id'] ? 'selected' : '' ?>>
                        <?= e((string)$group['name']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </label>
        <label class="block">
            <span class="block text-sm font-medium text-ink mb-1">Severidad mínima</span>
            <select name="def_severity" class="w-full px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
                <option value="">Todas</option>
                <option value="Critical" <?= ($defReport['severity'] ?? '') === 'Critical' ? 'selected' : '' ?>>Crítica</option>
                <option value="High" <?= ($defReport['severity'] ?? '') === 'High' ? 'selected' : '' ?>>Alta</option>
                <option value="Medium" <?= ($defReport['severity'] ?? '') === 'Medium' ? 'selected' : '' ?>>Media</option>
                <option value="Low" <?= ($defReport['severity'] ?? '') === 'Low' ? 'selected' : '' ?>>Baja</option>
            </select>
        </label>
        <label class="flex items-center gap-2 text-sm text-ink-muted">
            <input type="checkbox" name="def_exploited" value="1" <?= !empty($defReport['exploited']) ? 'checked' : '' ?>
                   class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            Solo con exploit público
        </label>
        <label class="flex items-center gap-2 text-sm text-ink-muted">
            <input type="checkbox" name="def_kev" value="1" <?= !empty($defReport['kev']) ? 'checked' : '' ?>
                   class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            Solo en CISA KEV
        </label>
        <label class="flex items-center gap-2 text-sm text-ink-muted">
            <input type="checkbox" name="def_no_ai" value="1" <?= !empty($defReport['no_ai']) ? 'checked' : '' ?>
                   class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            Solo datos (sin IA)
        </label>
    </div>

    <div class="flex items-center gap-3 pt-2 border-t border-line-subtle flex-wrap">
        <button type="submit" class="btn">Guardar</button>
        <button type="button" onclick="runCveDefenderReportNow(this)"
                class="px-4 py-2 bg-gray-900 hover:bg-black text-white text-sm font-medium rounded-lg transition-colors">
            Generar ahora
        </button>
        <span id="def-report-message" class="text-xs text-ink-muted"></span>
    </div>
    <p class="text-xs text-ink-soft">
        Cron recomendado: <code class="font-mono">php public_html/cron/cve-defender-report.php</code> · el envío por email/Teams sigue pendiente.
    </p>
    <p class="text-xs text-ink-soft">
        Sin API key de NVD, los CVEs que falten en el catálogo pueden no descargarse por el límite de peticiones.
    </p>
</form>

<script>
function runCveDefenderReportNow(button) {
    var message = document.getElementById('def-report-message');
    if (message) {
        message.textContent = 'Generando informe…';
        message.className = 'text-xs text-gray-500';
    }
    if (button) {
        button.disabled = true;
    }
    api('POST', <?= json_encode(base_url('modules/cve/reports/ai-scheduled-defender')) ?>, {}).then(function (res) {
        if (res && res.created && res.url) {
            window.location.href = res.url;
            return;
        }
        if (!res || !res.success) {
            if (message) {
                message.textContent = (res && res.error) ? res.error : 'No se pudo generar el informe.';
                message.className = 'text-xs text-red-500';
            }
            if (button) {
                button.disabled = false;
            }
            return;
        }
        if (message) {
            message.textContent = res.message || 'Sin CVEs que cumplan los filtros.';
            message.className = 'text-xs text-amber-600';
        }
        if (button) {
            button.disabled = false;
        }
    }).catch(function (err) {
        if (message) {
            message.textContent = 'Error: ' + ((err && err.message) ? err.message : 'de red');
            message.className = 'text-xs text-red-500';
        }
        if (button) {
            button.disabled = false;
        }
    });
}
</script>

<div class="card mb-6 overflow-hidden">
    <div class="px-5 py-4 border-b border-line">
        <h2 class="text-sm font-semibold">Log de sincronización CVE</h2>
        <p class="text-xs text-ink-muted mt-1">
            Últimos 15 eventos (cierres y errores). El número de error (#ID) es el que se muestra al detener una descarga.
        </p>
    </div>
    <?php if (empty($cveLog)): ?>
        <p class="px-5 py-6 text-xs text-ink-soft">Todavía no hay eventos registrados.</p>
    <?php else: ?>
        <div class="overflow-x-auto">
            <table class="data-table w-full text-xs">
                <thead>
                    <tr class="border-b border-line bg-muted text-ink-muted uppercase">
                        <th class="text-left px-4 py-2">#</th>
                        <th class="text-left px-4 py-2">Fecha</th>
                        <th class="text-left px-4 py-2">Fuente</th>
                        <th class="text-left px-4 py-2">Modo</th>
                        <th class="text-left px-4 py-2">Estado</th>
                        <th class="text-right px-4 py-2">Registros</th>
                        <th class="text-left px-4 py-2">Detalle</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($cveLog as $entry): ?>
                        <?php
                        $entryStatus = (string)($entry['status'] ?? '');
                        $statusClass = $entryStatus === 'error'
                            ? 'text-red-600 dark:text-red-400'
                            : ($entryStatus === 'warning' ? 'text-amber-600 dark:text-amber-400' : 'text-green-600 dark:text-green-400');
                        ?>
                        <tr class="border-b border-line-subtle align-top">
                            <td class="px-4 py-2 text-ink-soft">#<?= (int)($entry['id'] ?? 0) ?></td>
                            <td class="px-4 py-2 whitespace-nowrap text-ink-muted"><?= e((string)($entry['finished_at'] ?? $entry['started_at'] ?? '')) ?></td>
                            <td class="px-4 py-2 uppercase text-ink-muted"><?= e((string)($entry['source'] ?? '')) ?></td>
                            <td class="px-4 py-2 text-ink-muted"><?= e((string)($entry['mode'] ?? '—')) ?></td>
                            <td class="px-4 py-2 font-medium <?= $statusClass ?>"><?= e($entryStatus) ?></td>
                            <td class="px-4 py-2 text-right text-ink-muted"><?= number_format((int)($entry['records'] ?? 0)) ?></td>
                            <td class="px-4 py-2 text-ink-muted break-all max-w-[520px]"><?= e((string)($entry['error'] ?? '')) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</div>

<div class="bg-warning-bg border border-warning-border rounded-xl p-4">
    <p class="text-xs text-warning">
        <strong>Sobre los perfiles de IA:</strong> la API key se guarda <strong>cifrada (AES-256-GCM)</strong> y nunca se muestra ni se envía al navegador.
        Consejo: el <strong>nombre del modelo debe ser válido para el proveedor</strong> elegido; si no, la prueba de conexión indicará «Invalid model».
        Mistral no entrena con tus prompts (zero-retention).
    </p>
</div>

<script>
// Sugerencias de modelos por proveedor (se vuelcan en el <datalist>).
var MODEL_SUGGESTIONS = {
    openai:    ['gpt-4o-mini', 'gpt-4o', 'gpt-4.1-mini', 'gpt-4.1'],
    mistral:   ['mistral-large-latest', 'mistral-small-latest', 'open-mistral-nemo', 'codestral-latest'],
    anthropic: ['claude-3-5-sonnet-20241022', 'claude-3-5-haiku-20241022', 'claude-3-opus-20240229'],
    gemini:    ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.5-flash-lite', 'gemini-2.0-flash'],
    nvidia:    ['meta/llama-3.3-70b-instruct', 'deepseek-ai/deepseek-r1', 'qwen/qwen3-235b-a22b', 'nvidia/llama-3.3-nemotron-super-49b-v1', 'google/gemma-3-27b-it'],
    meta:      ['muse-spark-1.3', 'muse-ember-1.1', 'muse-wonder-1.0'],
    azure:     ['gpt-4o-mini', 'gpt-4o'],
    ollama:    ['llama3.1', 'qwen2.5', 'mistral', 'phi3'],
    ollama_cloud: ['gpt-oss:120b', 'gpt-oss:20b', 'gemma4:31b'],
    custom:    []
};
function updateModelSuggestions() {
    var list = document.getElementById('model-suggestions');
    var prov = document.getElementById('provider');
    if (!list || !prov) return;
    list.innerHTML = '';
    (MODEL_SUGGESTIONS[prov.value] || []).forEach(function(m) {
        var o = document.createElement('option');
        o.value = m;
        list.appendChild(o);
    });
    updateBaseUrlHint();
}
var BASE_URL_HINTS = {
    ollama: 'Raíz del servidor: https://host. La app prueba la API nativa de Ollama (/api/chat) y, si no existe, la compatible con OpenAI (/v1/chat/completions).',
    ollama_cloud: 'Vacío = https://ollama.com.',
    openai: 'Vacío = https://api.openai.com. Para un proxy compatible, la raíz: la app añade /v1/chat/completions.',
    mistral: 'Vacío = https://api.mistral.ai.',
    gemini: 'Vacío = endpoint compatible OpenAI de Gemini (la app normaliza a /v1beta/openai).',
    nvidia: 'Vacío = https://integrate.api.nvidia.com/v1. La app añade /chat/completions.',
    meta: 'Vacío = https://api.meta.ai/v1 (Meta Muse). Usa timeout 180 s o más.',
    anthropic: 'Vacío = https://api.anthropic.com/v1/messages.',
    azure: 'Base URL del recurso: https://recurso.openai.azure.com (sin ruta).',
    custom: 'Raíz del servidor (p. ej. https://host o https://host/v1). La app añade /v1/chat/completions; también acepta el endpoint completo.'
};
function updateBaseUrlHint() {
    var hint = document.getElementById('api-url-hint');
    var prov = document.getElementById('provider');
    if (!hint) return;
    hint.textContent = (prov && BASE_URL_HINTS[prov.value]) ? BASE_URL_HINTS[prov.value] : 'Vacío = endpoint por defecto del proveedor.';
}
function fillModels(models, suggested) {
    var input = document.getElementById('model-input');
    // No pisar un modelo que el usuario ya haya escrito.
    if (input && suggested && !input.value.trim()) { input.value = suggested; }
    var list = document.getElementById('model-suggestions');
    if (!list) return;
    list.innerHTML = '';
    models.forEach(function(m) {
        var o = document.createElement('option');
        o.value = m;
        list.appendChild(o);
    });

    // Selector explícito: el <datalist> del navegador filtra por lo escrito en
    // el input, así que con un modelo ya puesto "desaparecían" los demás.
    var wrap = document.getElementById('model-picker');
    var sel = document.getElementById('model-picker-select');
    if (!wrap || !sel) return;
    sel.innerHTML = '';
    if (!models || !models.length) {
        wrap.classList.add('hidden');
        return;
    }
    var head = document.createElement('option');
    head.value = '';
    head.textContent = '— Elegir entre ' + models.length + ' modelos del servidor —';
    sel.appendChild(head);
    models.forEach(function(m) {
        var o = document.createElement('option');
        o.value = m;
        o.textContent = m;
        sel.appendChild(o);
    });
    sel.value = '';
    sel.onchange = function() {
        if (sel.value && input) { input.value = sel.value; }
    };
    wrap.classList.remove('hidden');
}
function startCveSyncFromAdmin(mode) {
    mode = mode || 'auto';
    var msg = mode === 'full'
        ? 'Se reconstruirá el catálogo completo desde cero. Puede tardar bastante. ¿Continuar?'
        : (mode === 'kev'
            ? 'Se actualizarán solo CISA KEV y EPSS. ¿Continuar?'
            : 'Se actualizará el catálogo NVD en segundo plano. ¿Continuar?');
    appConfirm(msg, {
        title: mode === 'full' ? 'Reconstruir catálogo' : (mode === 'kev' ? 'Actualizar KEV y EPSS' : 'Actualizar catálogo'),
        danger: mode === 'full',
        confirmText: mode === 'full' ? 'Reconstruir' : 'Actualizar'
    }).then(function(ok) {
        if (!ok) return;
        api('POST', '<?= base_url('modules/cve/sync') ?>', { mode: mode })
            .then(function(res) {
                if (!res || !res.success) {
                    toast((res && res.error) ? res.error : 'No se pudo iniciar la sincronización', 'error');
                    return;
                }
                toast(res.message || 'Sincronización iniciada', res.worker_started ? 'success' : 'info');
            })
            .catch(function() { toast('Error de conexión', 'error'); });
    });
}
function testCveSources() {
    var box = document.getElementById('cve-test-result');
    if (box) { box.textContent = 'Probando fuentes…'; }
    api('POST', '<?= base_url('admin/apis/cve-test') ?>', {})
        .then(function(res) {
            if (!res || !res.sources) {
                if (box) { box.textContent = (res && res.error) ? res.error : 'Error al probar las fuentes.'; }
                toast((res && res.error) ? res.error : 'Error al probar las fuentes', 'error');
                return;
            }
            var labels = {nvd: 'NVD', kev: 'CISA KEV', epss: 'EPSS'};
            var html = '';
            var hasProblem = false;
            ['nvd', 'kev', 'epss'].forEach(function(k) {
                var s = res.sources[k] || {};
                var status = s.status || (s.ok ? 'ok' : 'error');
                if (status !== 'ok') { hasProblem = true; }
                var color = status === 'ok'
                    ? 'text-green-600 dark:text-green-400'
                    : (status === 'warning' ? 'text-amber-600 dark:text-amber-400' : 'text-red-600 dark:text-red-400');
                var label = labels[k];
                if (k === 'kev' && s.source === 'github') { label = 'CISA KEV (mirror GitHub)'; }
                html += '<div><span class="font-medium ' + color + '">' + label + ':</span> ' + escHtml(s.message || '') + '</div>';
            });
            if (box) { box.innerHTML = html; }
            if (!res.success) {
                toast('Hay fuentes con error', 'error');
            } else if (hasProblem) {
                toast('Fuentes comprobadas con avisos', 'warning');
            } else {
                toast('Fuentes comprobadas correctamente', 'success');
            }
        })
        .catch(function() {
            if (box) { box.textContent = 'Error de conexión.'; }
            toast('Error de conexión', 'error');
        });
}
function escHtml(s) {
    var d = document.createElement('div');
    d.textContent = s || '';
    return d.innerHTML;
}
function testThreatfox() {
    var box = document.getElementById('threatfox-test-result');
    if (box) { box.textContent = 'Probando la Auth-Key…'; }
    api('POST', '<?= base_url('admin/apis/threatfox-test') ?>', {})
        .then(function(res) {
            if (res && res.success) {
                if (box) { box.textContent = (res.message || 'Conexión correcta.') + (res.types ? ' Tipos: ' + res.types + '.' : ''); }
                toast(res.message || 'Conexión correcta', 'success');
                return;
            }
            if (box) { box.textContent = (res && res.error) ? res.error : 'Error al probar la conexión.'; }
            toast((res && res.error) ? res.error : 'Error al probar la conexión', 'error');
        })
        .catch(function() {
            if (box) { box.textContent = 'Error de conexión.'; }
            toast('Error de conexión', 'error');
        });
}
function testProfile(id) {
    api('POST', '<?= base_url('admin/apis/test') ?>', { profile_id: id })
        .then(function(res) { toast(res.success ? (res.message || 'OK') : ('Error: ' + (res.error || 'desconocido')), res.success ? 'success' : 'error'); })
        .catch(function() { toast('Error de conexión', 'error'); });
}
function formPayload() {
    var idInput = document.querySelector('input[name="id"]');
    var ctx = document.querySelector('input[name="context_tokens"]');
    var tmo = document.querySelector('input[name="timeout"]');
    return {
        id: idInput ? idInput.value : '0',
        provider: document.getElementById('provider').value,
        api_url: document.querySelector('input[name="api_url"]').value,
        model: document.querySelector('input[name="model"]').value,
        api_key: document.querySelector('input[name="api_key"]').value,
        max_tokens: document.querySelector('input[name="max_tokens"]').value,
        context_tokens: ctx ? ctx.value : '0',
        timeout: tmo ? tmo.value : '120'
    };
}
function useDetectedContext() {
    var input = document.getElementById('context-tokens');
    if (!input) return;
    api('POST', '<?= base_url('admin/apis/verify') ?>', formPayload())
        .then(function (res) {
            if (res && res.success && res.context > 0) {
                input.value = String(res.context);
                toast('Ventana detectada: ' + Number(res.context).toLocaleString('es-ES') + ' tokens. Guarda el perfil para aplicarla.', 'success');
                return;
            }
            toast((res && res.error) ? res.error : 'El servidor no publica la ventana de contexto (/props).', 'warning');
        })
        .catch(function () { toast('Error de conexión', 'error'); });
}
// Estado de un botón mientras dura la petición: evita dobles clics y
// peticiones en cola (y deja claro que algo está pasando).
function busyStart(id, label) {
    var btn = document.getElementById(id);
    if (!btn || btn.disabled) { return null; }
    var original = btn.textContent;
    btn.disabled = true;
    btn.textContent = label;
    return function () { btn.disabled = false; btn.textContent = original; };
}
function testForm() {
    var done = busyStart('btn-test-conn', 'Probando…');
    if (!done) return;
    api('POST', '<?= base_url('admin/apis/test') ?>', formPayload())
        .then(function(res) { toast(res.success ? (res.message || 'OK') : ('Error: ' + (res.error || 'desconocido')), res.success ? 'success' : 'error'); done(); })
        .catch(function() { toast('Error de conexión', 'error'); done(); });
}
function listModelsForm() {
    var done = busyStart('btn-list-models', 'Listando…');
    if (!done) return;
    api('POST', '<?= base_url('admin/apis/models') ?>', formPayload())
        .then(function(res) {
            if (!res || !res.success) {
                toast((res && res.error) ? res.error : 'No se pudieron listar los modelos', 'error');
                done();
                return;
            }
            fillModels(res.models || [], res.suggested || '');
            var extra = (res.context > 0) ? ' Ventana de contexto: ' + Number(res.context).toLocaleString('es-ES') + ' tokens.' : '';
            toast('Modelos del servidor: ' + (res.models || []).length + '. Elige uno en el desplegable o en el campo Modelo.' + extra, 'success');
            done();
        })
        .catch(function() { toast('Error de conexión', 'error'); done(); });
}
function verifyForm() {
    var done = busyStart('btn-verify-key', 'Verificando…');
    if (!done) return;
    api('POST', '<?= base_url('admin/apis/verify') ?>', formPayload())
        .then(function(res) { toast(res.success ? (res.message || 'OK') : ('Error: ' + (res.error || 'desconocido')), res.success ? 'success' : 'error'); done(); })
        .catch(function() { toast('Error de conexión', 'error'); done(); });
}

(function() {
    var prov = document.getElementById('provider');
    if (prov) { prov.addEventListener('change', updateModelSuggestions); }
    updateModelSuggestions();
})();
</script>
