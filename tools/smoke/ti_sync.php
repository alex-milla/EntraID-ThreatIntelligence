<?php
/**
 * ti_sync.php — Pruebas puras de la sincronización de Threat Intelligence
 * (v0.4.29.27): backoff con Retry-After y configuración del presupuesto.
 *
 *   php tools/smoke/ti_sync.php
 *
 * No toca BD ni red.
 */

declare(strict_types=1);

require dirname(__DIR__, 2) . '/public_html/config/bootstrap.php';

$fail = 0;
$total = 0;
function check(string $label, bool $ok, string $detail = ''): void
{
    global $fail, $total;
    $total++;
    if ($ok) {
        echo "OK   {$label}\n";
        return;
    }
    $fail++;
    echo "FALLO {$label}" . ($detail !== '' ? ' — ' . $detail : '') . "\n";
}

try {
    check('Retry-After segundos: 3', GraphClient::retryDelaySeconds('3', 10) === 3);
    check('Retry-After decimal: 2.4 → 3', GraphClient::retryDelaySeconds('2.4', 10) === 3);
    check('Retry-After 0 respeta 0', GraphClient::retryDelaySeconds('0', 10) === 0);
    check('Retry-After enorme se acota a 30', GraphClient::retryDelaySeconds('120', 10) === 30);
    check('Retry-After ausente usa defecto', GraphClient::retryDelaySeconds(null, 5) === 5);
    check('Retry-After basura usa defecto', GraphClient::retryDelaySeconds('mañana', 7) === 7);
    $httpDate = gmdate('D, d M Y H:i:s \G\M\T', time() + 10);
    $wait = GraphClient::retryDelaySeconds($httpDate, 5);
    check('Retry-After fecha HTTP', $wait >= 8 && $wait <= 10, (string)$wait);
    $past = gmdate('D, d M Y H:i:s \G\M\T', time() - 60);
    check('Retry-After fecha pasada → 0', GraphClient::retryDelaySeconds($past, 5) === 0);

    check('SYNC_JOB_BUDGET: 45 s por defecto', defined('SYNC_JOB_BUDGET') && (int)SYNC_JOB_BUDGET === 45, (string)(defined('SYNC_JOB_BUDGET') ? SYNC_JOB_BUDGET : 'no'));
    check('GraphClient::graphGetAll admite tope', (new ReflectionMethod('GraphClient', 'graphGetAll'))->getNumberOfParameters() === 4);
} catch (Throwable $e) {
    check('excepción inesperada: ' . $e->getMessage(), false, $e->getFile() . ':' . $e->getLine());
}

echo PHP_EOL . ($total - $fail) . '/' . $total . ' OK' . PHP_EOL;
exit($fail === 0 ? 0 : 1);
