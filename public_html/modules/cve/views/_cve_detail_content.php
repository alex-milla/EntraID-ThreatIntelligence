<?php
/**
 * Parcial: contenido de la ficha de un CVE.
 * Variables: $cveId, $cve, $products, $references, $cwes, $kev, $epss.
 * Opcional: $isInline (panel desplegable del catálogo).
 */

$isInline = $isInline ?? false;
$ssvc = $ssvc ?? null;
$priority = $priority ?? null;
$priorityClasses = [
    'A+' => 'bg-red-600 text-white',
    'A'  => 'bg-red-500 text-white',
    'B'  => 'bg-amber-500 text-white',
    'C'  => 'bg-blue-500 text-white',
    'D'  => 'bg-emerald-500 text-white',
];
$decisionClasses = [
    'act'        => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
    'attend'     => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300',
    'track_star' => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300',
    'track'      => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300',
];
$severity = (string)($cve['severity'] ?? '');
$severityClasses = [
    'Critical' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300',
    'High'     => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300',
    'Medium'   => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300',
    'Low'      => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300',
];
$severityClass = $severityClasses[$severity] ?? 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300';

$remediationActive = false;
try {
    $remediationActive = (bool)(Database::fetchOne(
        "SELECT is_active FROM modules WHERE module_key = 'remediation'"
    )['is_active'] ?? 0);
} catch (Throwable $e) {
    $remediationActive = false;
}
?>
<div class="bg-white dark:bg-surface-dark rounded-xl border border-gray-200 dark:border-gray-700 <?= $isInline ? 'p-5 mb-4' : 'p-6 mb-6' ?>">
    <div class="flex items-start justify-between gap-4 flex-wrap">
        <div>
            <div class="flex items-center gap-3 flex-wrap">
                <h1 class="<?= $isInline ? 'text-xl' : 'text-2xl' ?> font-bold font-mono"><?= e((string)$cve['cve_id']) ?></h1>
                <span class="inline-flex px-2.5 py-0.5 text-xs rounded-full <?= $severityClass ?>"><?= e($severity !== '' ? $severity : 'Sin severidad') ?></span>
                <?php if (!empty($kev)): ?>
                    <span class="text-xs dark:bg-red-900/30 dark:text-red-300 status-failed">KEV</span>
                <?php endif; ?>
            </div>
            <p class="text-xs text-ink-soft mt-2">
                Publicado: <?= e(format_date($cve['published_at'] ?? null, 'd/m/Y')) ?>
                · Modificado: <?= e(format_date($cve['last_modified_at'] ?? null, 'd/m/Y')) ?>
                · Estado: <?= e((string)($cve['vuln_status'] ?? '—')) ?>
                <?php if (!empty($cve['source_identifier'])): ?> · Fuente: <?= e((string)$cve['source_identifier']) ?><?php endif; ?>
            </p>
        </div>
        <div class="flex items-center gap-2 flex-wrap justify-end">
            <?php if ($isInline): ?>
                <a href="<?= base_url('modules/cve/detail/' . rawurlencode((string)$cve['cve_id'])) ?>"
                   target="_blank" rel="noopener noreferrer"
                   class="inline-flex items-center gap-1.5 px-3 py-2 border border-line text-sm font-medium rounded-lg hover:bg-muted transition-colors">
                    Abrir ficha completa ↗
                </a>
            <?php endif; ?>
            <?php if (Auth::isAdmin()): ?>
                <a href="<?= base_url('modules/cve?tab=reports&new_cves=' . rawurlencode((string)$cve['cve_id'])) ?>"
                   title="Abre Informes con este CVE preparado. Al terminar podrás enviarlo a una empresa o grupo."
                   class="inline-flex items-center gap-1.5 px-3 py-2 bg-brand-500 hover:bg-brand-600 text-white text-sm font-medium rounded-lg transition-colors">
                    Enviar a Análisis de CVE de Informes
                </a>
            <?php endif; ?>
            <?php if ($remediationActive): ?>
                <a href="<?= base_url('modules/remediation?tab=tasks&new_cve=' . urlencode((string)$cve['cve_id'])) ?>"
                   class="inline-flex items-center gap-1.5 px-3 py-2 bg-brand-500 hover:bg-brand-600 text-white text-sm font-medium rounded-lg transition-colors">
                    Crear tarea de remediación
                </a>
                <a href="<?= base_url('modules/remediation?tab=assistant&cve=' . urlencode((string)$cve['cve_id'])) ?>"
                   class="inline-flex items-center gap-1.5 px-3 py-2 border border-line text-sm font-medium rounded-lg hover:bg-muted transition-colors">
                    Preguntar a la IA
                </a>
            <?php endif; ?>
            <a href="https://www.cve.org/CVERecord?id=<?= e(rawurlencode((string)$cve['cve_id'])) ?>"
               target="_blank" rel="noopener noreferrer"
               class="inline-flex items-center gap-1.5 px-3 py-2 bg-brand-500 hover:bg-brand-600 text-white text-sm font-medium rounded-lg transition-colors">
                Ver en CVE.org ↗
            </a>
            <a href="<?= e((string)($cve['nvd_url'] ?? ('https://nvd.nist.gov/vuln/detail/' . $cve['cve_id']))) ?>"
               target="_blank" rel="noopener noreferrer"
               class="inline-flex items-center gap-1.5 px-3 py-2 border border-line text-sm font-medium rounded-lg hover:bg-muted transition-colors">
                Ver en NVD ↗
            </a>
            <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer"
               class="inline-flex items-center gap-1.5 px-3 py-2 border border-line text-sm font-medium rounded-lg hover:bg-muted transition-colors">
                CISA KEV ↗
            </a>
        </div>
    </div>
</div>

<div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
    <div class="lg:col-span-2 space-y-6">
        <div class="card p-6">
            <h2 class="text-sm font-semibold mb-3">Descripción</h2>
            <?php if (!empty($cve['description_display'])): ?>
                <p class="text-sm text-ink whitespace-pre-line leading-relaxed"><?= e((string)$cve['description_display']) ?></p>
                <?php if (($cve['description_display_lang'] ?? '') !== 'es'): ?>
                    <p class="text-xs text-ink-soft mt-3">Descripción original en inglés; se traducirá al generar un informe con IA.</p>
                <?php endif; ?>
            <?php else: ?>
                <p class="text-sm text-ink-muted">CVE.org y NVD no devolvieron descripción para este CVE.</p>
            <?php endif; ?>
        </div>

        <div class="card p-6">
            <h2 class="text-sm font-semibold mb-3">Productos afectados (CPE)</h2>
            <?php if (empty($products)): ?>
                <p class="text-sm text-ink-muted">NVD no devolvió productos CPE para este CVE.</p>
            <?php else: ?>
                <div class="flex flex-wrap gap-2">
                    <?php foreach ($products as $product): ?>
                        <span class="inline-flex px-2.5 py-1 text-xs rounded-lg bg-muted text-ink font-mono">
                            <?= e(trim(($product['vendor'] ?? '') . ':' . ($product['product'] ?? ''), ':')) ?>
                        </span>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>

        <div class="card p-6">
            <h2 class="text-sm font-semibold mb-3">Referencias</h2>
            <?php if (empty($references)): ?>
                <p class="text-sm text-ink-muted">Sin referencias.</p>
            <?php else: ?>
                <ul class="space-y-2">
                    <?php foreach ($references as $url): ?>
                        <?php if (is_string($url) && $url !== ''): ?>
                            <li class="text-sm break-all">
                                <a href="<?= e($url) ?>" target="_blank" rel="noopener noreferrer" class="text-primary hover:underline"><?= e($url) ?></a>
                            </li>
                        <?php endif; ?>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </div>
    </div>

    <div class="space-y-6">
        <div class="card p-6">
            <h2 class="text-sm font-semibold mb-3">Puntuación</h2>
            <dl class="space-y-3 text-sm">
                <div class="flex justify-between gap-3">
                    <dt class="text-ink-muted">CVSS v3</dt>
                    <dd class="font-semibold"><?= $cve['cvss_v3_score'] !== null ? e(number_format((float)$cve['cvss_v3_score'], 1)) : '—' ?></dd>
                </div>
                <div class="flex justify-between gap-3">
                    <dt class="text-ink-muted">Severidad</dt>
                    <dd><span class="inline-flex px-2 py-0.5 text-xs rounded-full <?= $severityClass ?>"><?= e($severity !== '' ? $severity : '—') ?></span></dd>
                </div>
                <?php if (!empty($cve['cvss_v3_vector'])): ?>
                    <div>
                        <dt class="text-ink-muted mb-1">Vector</dt>
                        <dd class="font-mono text-xs break-all text-ink-muted"><?= e((string)$cve['cvss_v3_vector']) ?></dd>
                    </div>
                <?php endif; ?>
                <?php if ($cve['cvss_v2_score'] !== null): ?>
                    <div class="flex justify-between gap-3">
                        <dt class="text-ink-muted">CVSS v2</dt>
                        <dd class="font-semibold"><?= e(number_format((float)$cve['cvss_v2_score'], 1)) ?></dd>
                    </div>
                <?php endif; ?>
                <?php if (!empty($epss)): ?>
                    <div class="flex justify-between gap-3">
                        <dt class="text-ink-muted">EPSS</dt>
                        <dd class="font-semibold text-right">
                            <?= e(number_format((float)$epss['epss'], 3)) ?>
                            <span class="text-xs text-ink-soft">(<?= e(number_format((float)$epss['percentile'], 2)) ?>)</span>
                            <?php if (!empty($epss['score_date'])): ?>
                                <span class="block text-[10px] text-ink-soft font-normal"><?= e((string)$epss['score_date']) ?></span>
                            <?php endif; ?>
                        </dd>
                    </div>
                <?php endif; ?>
                <?php if (!empty($priority)): ?>
                    <div class="flex justify-between items-center gap-3">
                        <dt class="text-ink-muted">Prioridad de parcheo</dt>
                        <dd>
                            <span class="inline-flex px-2 py-0.5 text-[10px] font-semibold rounded <?= e($priorityClasses[$priority] ?? 'bg-gray-200 text-gray-700') ?>">
                                <?= e($priority) ?>
                            </span>
                        </dd>
                    </div>
                <?php endif; ?>
            </dl>
        </div>

        <?php if (!empty($score) && is_array($score)): ?>
            <?php
            $scoreBand = (string)($score['band'] ?? 'low');
            $scoreBadge = CveScore::badge($scoreBand);
            $scoreFinal = (int)($score['final'] ?? 0);
            $scoreSteps = is_array($score['steps'] ?? null) ? $score['steps'] : [];
            $scoreFixed = is_array($score['fixed'] ?? null) ? $score['fixed'] : [];
            ?>
            <div class="card p-6">
                <div class="flex items-start justify-between gap-3 mb-3">
                    <div>
                        <h2 class="text-sm font-semibold">Score contextual</h2>
                        <p class="text-[10px] text-ink-soft mt-0.5">Desglose auditable (base CVSS + exposición + explotación + EPSS, tope 100).</p>
                    </div>
                    <div class="text-right">
                        <span class="inline-flex items-center justify-center min-w-[3rem] px-2 py-1 rounded-lg text-sm font-bold <?= e((string)($scoreBadge['class'] ?? 'bg-gray-200 text-gray-700')) ?>">
                            <?= $scoreFinal ?>
                        </span>
                        <p class="text-[10px] text-ink-soft mt-1"><?= e((string)($score['band_label'] ?? $scoreBand)) ?></p>
                    </div>
                </div>
                <ol class="space-y-1.5 text-xs">
                    <?php foreach ($scoreSteps as $step): ?>
                        <?php
                        $prefix = (string)($step['prefix'] ?? '');
                        $val = $step['value'] ?? 0;
                        $valText = is_numeric($val) ? CveScore::fmtNum($val) : (string)$val;
                        ?>
                        <li class="flex items-start justify-between gap-3">
                            <span class="text-ink-muted">
                                <span class="font-semibold text-ink"><?= e($prefix . $valText) ?></span>
                                <span class="ml-1"><?= e((string)($step['label'] ?? '')) ?></span>
                                <span class="text-ink-soft">· <?= e((string)($step['detail'] ?? '')) ?></span>
                            </span>
                        </li>
                    <?php endforeach; ?>
                    <li class="flex items-start justify-between gap-3 border-t border-line-subtle pt-2 mt-2">
                        <span class="text-ink-muted">
                            <span class="font-semibold text-ink"><?= e(CveScore::fmtNum($score['raw'] ?? $scoreFinal)) ?> → <?= $scoreFinal ?></span>
                            <span class="ml-1"><?= !empty($score['capped']) ? '(tope 100)' : '(sin tope)' ?></span>
                            <span class="text-ink-soft">· SLA orientativo <?= (int)($score['sla_days'] ?? 0) ?> días</span>
                        </span>
                    </li>
                </ol>
                <?php if (!empty($scoreFixed['version'])): ?>
                    <p class="text-[11px] text-ink-muted mt-3">
                        <span class="font-medium">Corrección:</span> actualizar a <span class="font-mono"><?= e((string)$scoreFixed['version']) ?></span>
                        <span class="text-ink-soft">(<?= e((string)($scoreFixed['source'] ?? 'detectado')) ?>)</span>
                    </p>
                <?php endif; ?>
                <?php if (!empty($score['cvss_missing'])): ?>
                    <p class="text-[10px] text-amber-700 dark:text-amber-300 mt-2">CVSS ausente: se usa 5.0 provisional hasta que NVD/CVE.org publique la puntuación.</p>
                <?php endif; ?>
            </div>
        <?php endif; ?>

        <?php if (!empty($ssvc) && !empty($ssvc['points'])): ?>
            <div class="card p-6">
                <div class="flex items-start justify-between gap-2 mb-2">
                    <h2 class="text-sm font-semibold">Decisión SSVC</h2>
                    <span class="inline-flex px-2 py-0.5 text-[10px] font-semibold rounded-full <?= e($decisionClasses[(string)($ssvc['decision'] ?? '')] ?? 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300') ?>">
                        <?= e(CveVulnrichment::decisionLabel($ssvc['decision'] ?? null)) ?>
                    </span>
                </div>
                <p class="text-xs text-ink-muted"><?= e(CveVulnrichment::decisionDescription($ssvc['decision'] ?? null)) ?></p>
                <dl class="mt-4 space-y-3 text-sm">
                    <div class="flex justify-between gap-3">
                        <dt class="text-ink-muted">Explotación</dt>
                        <dd class="font-medium text-right"><?= e(CveVulnrichment::exploitationLabel($ssvc['points']['exploitation'] ?? null)) ?></dd>
                    </div>
                    <div class="flex justify-between gap-3">
                        <dt class="text-ink-muted">Automatizable</dt>
                        <dd class="font-medium text-right"><?= e(CveVulnrichment::automatableLabel($ssvc['points']['automatable'] ?? null)) ?></dd>
                    </div>
                    <div class="flex justify-between gap-3">
                        <dt class="text-ink-muted">Impacto técnico</dt>
                        <dd class="font-medium text-right"><?= e(CveVulnrichment::impactLabel($ssvc['points']['technical_impact'] ?? null)) ?></dd>
                    </div>
                    <div class="flex justify-between gap-3">
                        <dt class="text-ink-muted">Contexto (criticidad)</dt>
                        <dd class="font-medium text-right"><?= e(CveVulnrichment::mwiLabel($ssvc['mwi'] ?? null)) ?></dd>
                    </div>
                </dl>
                <p class="text-[10px] text-ink-soft mt-4">
                    <?php if (!empty($ssvc['estimated'])): ?>
                        Estimado a partir de KEV, exploits y CVSS: CISA no ha enriquecido este CVE.
                    <?php else: ?>
                        <?= e(CveVulnrichment::sourceLabel($ssvc['source'] ?? null)) ?>
                        <?php if (!empty($ssvc['points']['ssvc_version'])): ?> · SSVC <?= e((string)$ssvc['points']['ssvc_version']) ?><?php endif; ?>
                        <?php if (!empty($ssvc['points']['provider_updated_at'])): ?> · <?= e(format_date((string)$ssvc['points']['provider_updated_at'], 'd/m/Y')) ?><?php endif; ?>
                    <?php endif; ?>
                </p>
                <p class="text-[10px] text-ink-soft mt-1">
                    Tabla CISA 2.0.3. La decisión usa la criticidad de tu inventario; sin contexto no se calcula.
                </p>
            </div>
        <?php endif; ?>

        <div class="card p-6">
            <h2 class="text-sm font-semibold mb-3">CWE</h2>
            <?php if (empty($cwes)): ?>
                <p class="text-sm text-ink-muted">Sin CWE.</p>
            <?php else: ?>
                <div class="flex flex-wrap gap-2">
                    <?php foreach ($cwes as $cwe): ?>
                        <span class="inline-flex px-2 py-0.5 text-xs rounded-full bg-muted text-ink-muted font-mono"><?= e((string)$cwe) ?></span>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>

        <?php $attackTechniques = is_array($attackTechniques ?? null) ? $attackTechniques : []; ?>
        <div class="card p-6">
            <div class="flex items-start justify-between gap-2 mb-3">
                <div>
                    <h2 class="text-sm font-semibold">MITRE ATT&amp;CK</h2>
                    <p class="text-[10px] text-ink-soft mt-0.5">Mapeo CTID cuando existe; si no, derivado (CWE/CVSS).</p>
                </div>
            </div>
            <?php if ($attackTechniques === []): ?>
                <p class="text-sm text-ink-muted">Sin mapeo ATT&amp;CK disponible.</p>
            <?php else: ?>
                <div class="space-y-2">
                    <?php foreach ($attackTechniques as $t): ?>
                        <?php
                        $tid = (string)($t['technique'] ?? '');
                        $tname = (string)($t['name'] ?? $tid);
                        $tsrc = (string)($t['source'] ?? 'derived');
                        $treason = (string)($t['reason'] ?? '');
                        $tactic = (string)($t['tactic'] ?? '');
                        $srcClass = $tsrc === 'ctid'
                            ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300'
                            : 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300';
                        ?>
                        <div class="flex items-start gap-2 text-xs">
                            <span class="inline-flex px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-700 dark:bg-indigo-900/30 dark:text-indigo-300 font-mono text-[10px] font-semibold whitespace-nowrap"><?= e($tid) ?></span>
                            <div class="min-w-0">
                                <p class="text-ink m-0"><?= e($tname) ?><?php if ($tactic !== ''): ?> <span class="text-ink-soft">(<?= e($tactic) ?>)</span><?php endif; ?></p>
                                <p class="text-[10px] text-ink-soft m-0">
                                    <span class="inline-flex px-1 py-0 rounded <?= $srcClass ?>"><?= $tsrc === 'ctid' ? 'CTID verificado' : 'Derivado' ?></span>
                                    <?php if ($treason !== ''): ?> <span class="ml-1"><?= e($treason) ?></span><?php endif; ?>
                                </p>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>

        <div class="card p-6">
            <h2 class="text-sm font-semibold mb-3">Explotación</h2>
            <?php if (!empty($kev)): ?>
                <p class="text-sm text-danger font-medium">En CISA KEV</p>
                <p class="text-xs text-ink-muted mt-1">Añadido: <?= e((string)($kev['date_added'] ?? '—')) ?> · Vence: <?= e((string)($kev['due_date'] ?? '—')) ?></p>
                <p class="text-xs text-ink-muted mt-1">Ransomware: <?= e((string)($kev['known_ransomware'] ?? '—')) ?></p>
                <?php if (!empty($kev['required_action'])): ?>
                    <p class="text-xs text-ink-muted mt-2 line-clamp-4"><?= e((string)$kev['required_action']) ?></p>
                <?php endif; ?>
            <?php else: ?>
                <p class="text-sm text-ink-muted">No consta en CISA KEV.</p>
            <?php endif; ?>
        </div>
    </div>
</div>
