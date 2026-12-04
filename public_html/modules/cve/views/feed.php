<?php
/**
 * Vista: CVE - Novedades / Breaking Feed (v0.4.29.8).
 * Variables: $feedRows, $feedFilters, $feedStats, $isAdmin
 */
$feedRows = is_array($feedRows ?? null) ? $feedRows : [];
$feedFilters = array_merge(['kind'=>'','scope'=>'all','q'=>'','days'=>14], is_array($feedFilters ?? null) ? $feedFilters : []);
$feedStats = array_merge(['total'=>0,'kev'=>0,'exploit'=>0,'critical'=>0,'mine'=>0], is_array($feedStats ?? null) ? $feedStats : []);

$kindLabels = [
    'kev_added' => ['label' => 'Añadido a CISA KEV', 'class' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300'],
    'exploit_metasploit' => ['label' => 'Exploit Metasploit', 'class' => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300'],
    'exploit_public' => ['label' => 'Exploit público', 'class' => 'bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300'],
    'new_critical' => ['label' => 'CVE crítico nuevo', 'class' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300'],
    'epss_spike' => ['label' => 'Subida de EPSS', 'class' => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300'],
    'score_band_up' => ['label' => 'Sube de banda', 'class' => 'bg-fuchsia-100 text-fuchsia-700 dark:bg-fuchsia-900/30 dark:text-fuchsia-300'],
];

$scope = (string)$feedFilters['scope'];
$kind = (string)$feedFilters['kind'];
$days = (int)$feedFilters['days'];
$q = (string)$feedFilters['q'];

$baseFeed = static function (array $over) use ($feedFilters): string {
    $p = array_merge(['tab' => 'feed'], $feedFilters, $over);
    return base_url('modules/cve?' . http_build_query($p));
};

$scopeTabs = [
    ['key' => 'all',  'label' => 'Todo'],
    ['key' => 'mine', 'label' => 'Afecta a mi inventario/tenant'],
    ['key' => 'kev',  'label' => 'Nuevos en KEV'],
];

$fmtAgo = static function (?string $ts): string {
    $ts = trim((string)$ts);
    if ($ts === '') return '—';
    $t = strtotime($ts);
    if ($t === false) return $ts;
    $diff = max(0, time() - $t);
    if ($diff < 60) return 'hace ' . $diff . ' s';
    if ($diff < 3600) return 'hace ' . (int)floor($diff / 60) . ' min';
    if ($diff < 86400) return 'hace ' . (int)floor($diff / 3600) . ' h';
    return 'hace ' . (int)floor($diff / 86400) . ' d';
};
?>

<div class="mb-4 flex items-start justify-between gap-3 flex-wrap">
    <div>
        <h2 class="text-lg font-bold">Novedades</h2>
        <p class="text-[11px] text-ink-soft">
            Cambios detectados al sincronizar KEV y los índices de exploits. Sirve para ver qué ha empeorado o qué ha aparecido.
        </p>
    </div>
    <div class="flex items-center gap-2 flex-wrap text-[11px]">
        <span class="px-2 py-1 rounded bg-muted text-ink-muted">Total <?= (int)$feedStats['total'] ?></span>
        <span class="px-2 py-1 rounded bg-red-50 text-red-700 dark:bg-red-900/20 dark:text-red-300">KEV <?= (int)$feedStats['kev'] ?></span>
        <span class="px-2 py-1 rounded bg-orange-50 text-orange-700 dark:bg-orange-900/20 dark:text-orange-300">Exploits <?= (int)$feedStats['exploit'] ?></span>
        <span class="px-2 py-1 rounded bg-blue-50 text-blue-700 dark:bg-blue-900/20 dark:text-blue-300">Afectan a mi entorno <?= (int)$feedStats['mine'] ?></span>
    </div>
</div>

<div class="flex items-center gap-1 border-b border-line mb-4">
    <?php foreach ($scopeTabs as $st): ?>
        <?php $active = $scope === $st['key'] || ($st['key'] === 'all' && $scope === ''); ?>
        <a href="<?= e($baseFeed(['scope' => $st['key'], 'kind' => ''])) ?>"
           class="px-3 py-2 -mb-px text-xs font-medium border-b-2 transition-colors <?= $active
               ? 'border-brand-500 text-brand-600 dark:text-brand-300'
               : 'border-transparent text-ink-soft hover:text-ink' ?>">
            <?= e($st['label']) ?>
        </a>
    <?php endforeach; ?>
</div>

<div class="card p-4 mb-4">
    <form method="get" action="<?= e(base_url('modules/cve')) ?>" class="flex items-end gap-3 flex-wrap">
        <input type="hidden" name="tab" value="feed">
        <input type="hidden" name="feed_scope" value="<?= e($scope) ?>">
        <label class="block">
            <span class="block text-[10px] font-semibold uppercase tracking-wide text-ink-soft mb-1">Tipo</span>
            <select name="feed_kind" class="px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs">
                <option value="">Todos</option>
                <option value="kev_added" <?= $kind === 'kev_added' ? 'selected' : '' ?>>Añadido a KEV</option>
                <option value="exploit_metasploit" <?= $kind === 'exploit_metasploit' ? 'selected' : '' ?>>Metasploit</option>
                <option value="exploit_public" <?= $kind === 'exploit_public' ? 'selected' : '' ?>>Exploit público</option>
            </select>
        </label>
        <label class="block">
            <span class="block text-[10px] font-semibold uppercase tracking-wide text-ink-soft mb-1">Ventana</span>
            <select name="feed_days" class="px-2 py-1.5 rounded-lg border border-line-strong bg-input text-ink text-xs">
                <?php foreach ([7, 14, 30, 60, 90] as $d): ?>
                    <option value="<?= $d ?>" <?= $days === $d ? 'selected' : '' ?>><?= $d ?> días</option>
                <?php endforeach; ?>
            </select>
        </label>
        <label class="block flex-1 min-w-[180px]">
            <span class="block text-[10px] font-semibold uppercase tracking-wide text-ink-soft mb-1">Buscar CVE / texto</span>
            <input type="search" name="feed_q" value="<?= e($q) ?>" placeholder="CVE-2024-..." class="w-full px-2 py-1.5 rounded-lg border border-line-strong bg-surface text-ink text-xs">
        </label>
        <button type="submit" class="px-3 py-1.5 bg-gray-900 hover:bg-black text-white text-xs font-medium rounded-lg">Filtrar</button>
    </form>
</div>

<?php if ($feedRows === []): ?>
    <div class="card p-6">
        <p class="text-sm text-ink-muted m-0">No hay novedades en esta ventana.</p>
        <p class="text-[11px] text-ink-soft mt-2 m-0">
            Los eventos se generan al sincronizar KEV y al refrescar los índices de exploits (Exploit-DB / Metasploit).
            Si acabas de actualizar, ejecuta una sincronización desde el catálogo para poblar el feed.
        </p>
    </div>
<?php else: ?>
    <div class="space-y-2">
        <?php foreach ($feedRows as $ev): ?>
            <?php
            $evKind = (string)($ev['kind'] ?? '');
            $meta = $kindLabels[$evKind] ?? ['label' => $evKind, 'class' => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300'];
            $evCve = (string)($ev['cve_id'] ?? '');
            $evTitle = trim((string)($ev['title'] ?? ''));
            $evDetail = trim((string)($ev['detail'] ?? ''));
            $evSeen = (string)($ev['seen_at'] ?? '');
            $inCases = !empty($ev['in_cases']);
            $inExposed = !empty($ev['in_exposed']);
            $inKev = !empty($ev['in_kev']);
            $cvss = $ev['catalog_cvss'] ?? null;
            ?>
            <article class="card p-4">
                <div class="flex items-start justify-between gap-3 flex-wrap">
                    <div class="min-w-0">
                        <div class="flex items-center gap-2 flex-wrap">
                            <span class="inline-flex px-1.5 py-0.5 rounded text-[10px] font-semibold <?= e($meta['class']) ?>"><?= e($meta['label']) ?></span>
                            <a href="<?= e(base_url('modules/cve/detail/' . urlencode($evCve))) ?>" class="font-mono text-sm font-semibold text-brand-600 dark:text-brand-300 hover:underline"><?= e($evCve) ?></a>
                            <?php if ($inKev): ?>
                                <span class="inline-flex px-1 py-0.5 rounded text-[9px] font-semibold bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300">KEV</span>
                            <?php endif; ?>
                            <?php if ($cvss !== null && $cvss !== ''): ?>
                                <span class="text-[10px] text-ink-soft">CVSS <?= e(number_format((float)$cvss, 1)) ?></span>
                            <?php endif; ?>
                        </div>
                        <?php if ($evTitle !== '' || $evDetail !== ''): ?>
                            <p class="text-xs text-ink mt-1 m-0">
                                <?= e($evTitle !== '' ? $evTitle : $evDetail) ?>
                                <?php if ($evTitle !== '' && $evDetail !== '' && $evDetail !== $evTitle): ?>
                                    <span class="text-ink-soft">· <?= e($evDetail) ?></span>
                                <?php endif; ?>
                            </p>
                        <?php endif; ?>
                        <div class="mt-1 flex items-center gap-2 flex-wrap text-[10px] text-ink-soft">
                            <?php if ($inCases): ?><span class="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 dark:bg-blue-900/20 dark:text-blue-300">En seguimiento</span><?php endif; ?>
                            <?php if ($inExposed): ?><span class="px-1.5 py-0.5 rounded bg-violet-50 text-violet-700 dark:bg-violet-900/20 dark:text-violet-300">En consola expuestos</span><?php endif; ?>
                            <?php if (!$inCases && !$inExposed): ?><span>No visto en tu inventario/tenant</span><?php endif; ?>
                        </div>
                    </div>
                    <div class="text-[10px] text-ink-soft whitespace-nowrap"><?= e($fmtAgo($evSeen)) ?></div>
                </div>
            </article>
        <?php endforeach; ?>
    </div>
    <p class="text-[10px] text-ink-soft mt-3">Mostrando hasta 200 eventos. Los eventos se deduplican por CVE+tipo.</p>
<?php endif; ?>
