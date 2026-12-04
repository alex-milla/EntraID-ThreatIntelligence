<?php
/**
 * Vista: Diagnóstico de software (Fase 4) — EOL + "por qué no cruza".
 * Variables: $sw, $eol, $eolAssess, $whyNot, $matchedCount, $candidatesCount, $vendor, $product, $version
 */
$sw = is_array($sw ?? null) ? $sw : [];
$eol = is_array($eol ?? null) ? $eol : [];
$eolAssess = is_array($eolAssess ?? null) ? $eolAssess : [];
$whyNot = is_array($whyNot ?? null) ? $whyNot : [];
$matchedCount = (int)($matchedCount ?? 0);
$candidatesCount = (int)($candidatesCount ?? 0);
$vendor = (string)($vendor ?? '');
$product = (string)($product ?? '');
$version = (string)($version ?? '');
$name = (string)($sw['name'] ?? '');
$slug = (string)($eol['slug_resolved'] ?? $eol['slug'] ?? '');
?>
<div class="mb-4 flex items-start justify-between gap-3 flex-wrap">
    <div>
        <a href="<?= e(base_url('modules/cve?tab=software')) ?>" class="text-[11px] text-brand-600 dark:text-brand-300 hover:underline inline-flex items-center gap-1 mb-1">
            <i class="material-icons icon-14" aria-hidden="true">arrow_back</i> Volver a Mis CVE
        </a>
        <h2 class="text-lg font-bold">Diagnóstico de inventario</h2>
        <p class="text-[11px] text-ink-soft">
            <?= e($name !== '' ? $name : trim($vendor . ' ' . $product)) ?>
            <?php if ($version !== ''): ?> · versión <span class="font-mono"><?= e($version) ?></span><?php endif; ?>
            <?php if ($vendor !== '' || $product !== ''): ?> · <span class="font-mono"><?= e(trim($vendor . ':' . $product, ':')) ?></span><?php endif; ?>
        </p>
    </div>
</div>

<div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
    <div class="card p-5">
        <h3 class="text-sm font-semibold mb-2">Fin de soporte (EOL)</h3>
        <p class="text-[11px] text-ink-soft mb-3">Fuente: endoflife.date (cacheada). No modifica el matching; es una señal de higiene.</p>

        <div class="flex items-center gap-2 flex-wrap mb-2">
            <span class="inline-flex px-2 py-0.5 rounded text-xs font-semibold <?= e((string)($eolAssess['class'] ?? 'bg-gray-100 text-gray-600')) ?>">
                <?= e((string)($eolAssess['label'] ?? 'EOL sin datos')) ?>
            </span>
            <?php if ($slug !== ''): ?>
                <span class="text-[10px] text-ink-soft">slug: <span class="font-mono"><?= e($slug) ?></span></span>
            <?php endif; ?>
        </div>

        <?php if (!empty($eolAssess['detail'])): ?>
            <p class="text-xs text-ink-muted mb-2"><?= e((string)$eolAssess['detail']) ?></p>
        <?php endif; ?>

        <?php if (empty($eol['ok'])): ?>
            <p class="text-xs text-ink-muted">
                <?= !empty($eol['error']) ? e('No se pudo obtener EOL: ' . (string)$eol['error']) : 'Sin datos EOL.' ?>
                <?php if ($slug !== ''): ?>
                    <span class="block mt-1 text-[10px] text-ink-soft">Puedes revisar manualmente: https://endoflife.date/<?= e(rawurlencode($slug)) ?></span>
                <?php endif; ?>
            </p>
        <?php else: ?>
            <p class="text-[10px] text-ink-soft mb-2">Ciclos recientes (endoflife.date):</p>
            <div class="overflow-x-auto">
                <table class="data-table w-full text-xs">
                    <thead><tr class="text-[10px] uppercase text-ink-soft border-b border-line"><th class="text-left px-2 py-1">Ciclo</th><th class="text-left px-2 py-1">Última</th><th class="text-left px-2 py-1">EOL</th></tr></thead>
                    <tbody class="divide-y divide-line-subtle">
                        <?php foreach (array_slice((array)($eol['cycles'] ?? []), 0, 8) as $cycle): ?>
                            <?php
                            $ceol = $cycle['eol'] ?? null;
                            $ceolTxt = $ceol === false ? 'No (soportado)' : ($ceol === true ? 'Sí' : (is_string($ceol) ? $ceol : '—'));
                            ?>
                            <tr>
                                <td class="px-2 py-1 font-mono"><?= e((string)($cycle['cycle'] ?? '')) ?></td>
                                <td class="px-2 py-1 font-mono"><?= e((string)($cycle['latest'] ?? '—')) ?></td>
                                <td class="px-2 py-1"><?= e($ceolTxt) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

    <div class="card p-5">
        <h3 class="text-sm font-semibold mb-2">Por qué cruza / por qué no cruza</h3>
        <p class="text-[11px] text-ink-soft mb-3">
            Comparación local contra el catálogo (CPE NVD). No sustituye la validación del fabricante.
        </p>

        <div class="grid grid-cols-2 gap-3 mb-3 text-xs">
            <div class="rounded-lg bg-muted/50 px-3 py-2">
                <div class="text-[10px] text-ink-soft">CVEs que sí cruzan (este item)</div>
                <div class="text-lg font-semibold"><?= $matchedCount ?></div>
            </div>
            <div class="rounded-lg bg-muted/50 px-3 py-2">
                <div class="text-[10px] text-ink-soft">CVEs del mismo producto en catálogo</div>
                <div class="text-lg font-semibold"><?= $candidatesCount ?></div>
            </div>
        </div>

        <?php if ($vendor === '' || $product === ''): ?>
            <p class="text-xs text-ink-muted">Este item no tiene <code>vendor</code>/<code>product</code> CPE definidos, así que no se puede explicar el matching por CPE.</p>
        <?php elseif ($whyNot === []): ?>
            <p class="text-xs text-ink-muted">No hay CVEs candidatos del mismo producto que queden fuera del matching (o todos los candidatos ya cruzan).</p>
        <?php else: ?>
            <p class="text-[10px] text-ink-soft mb-2">Muestra hasta 40 CVEs del mismo producto que <strong>no</strong> están cruzados con este item:</p>
            <div class="space-y-2 max-h-[420px] overflow-auto pr-1">
                <?php foreach ($whyNot as $wn): ?>
                    <div class="border border-line-subtle rounded-lg px-3 py-2">
                        <div class="flex items-center gap-2 flex-wrap">
                            <a href="<?= e(base_url('modules/cve/detail/' . urlencode((string)$wn['cve_id']))) ?>" class="font-mono text-xs font-semibold text-brand-600 dark:text-brand-300 hover:underline"><?= e((string)$wn['cve_id']) ?></a>
                            <?php if (!empty($wn['severity'])): ?><span class="text-[10px] text-ink-soft"><?= e((string)$wn['severity']) ?></span><?php endif; ?>
                            <?php if ($wn['cvss'] !== null && $wn['cvss'] !== ''): ?><span class="text-[10px] text-ink-soft">CVSS <?= e(number_format((float)$wn['cvss'], 1)) ?></span><?php endif; ?>
                        </div>
                        <p class="text-[11px] text-ink mt-1 m-0"><?= e((string)$wn['reason']) ?></p>
                        <?php if (!empty($wn['detail'])): ?><p class="text-[10px] text-ink-soft mt-0.5 m-0"><?= e((string)$wn['detail']) ?></p><?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <p class="text-[10px] text-ink-soft mt-3">
            Nota: el matching actual usa rangos CPE de NVD. La precedencia por advisories CNA (CVE.org JSON 5 <code>affected.versions</code>) queda preparada para la siguiente iteración cuando se persistan rangos CNA.
        </p>
    </div>
</div>
