<?php
/**
 * cve_stream.php — Pruebas del streaming JSON de páginas NVD y del tamaño de
 * página adaptativo a memory_limit (v0.4.29.25).
 *
 *   php tools/smoke/cve_stream.php
 *
 * No toca la BD ni la red.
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
    // --- CveJsonStream: página NVD sintética con objetos anidados ---
    $payload = [
        'resultsPerPage' => 3,
        'startIndex'     => 0,
        'totalResults'   => 1234,
        'format'         => 'NVD_API',
        'timestamp'      => '2026-12-29T10:00:00.000',
        'vulnerabilities' => [
            [
                'cve' => [
                    'id' => 'CVE-2026-0001',
                    'descriptions' => [
                        ['lang' => 'en', 'value' => 'Braces } and ] and "quotes" \\ inside'],
                    ],
                ],
            ],
            [
                'cve' => [
                    'id' => 'CVE-2026-0002',
                    'metrics' => ['cvssMetricV31' => [['cvssData' => ['baseScore' => 9.8]]]],
                ],
            ],
            [
                'cve' => [
                    'id' => 'CVE-2026-0003',
                    'configurations' => [
                        ['nodes' => [
                            ['cpeMatch' => [
                                ['criteria' => 'cpe:2.3:a:test:app:*:*:*:*:*:*:*:*'],
                            ]],
                        ]],
                    ],
                ],
            ],
        ],
        'extra' => ['nested' => [1, 2, ['a' => 'b]']]],
    ];
    $file = tempnam(sys_get_temp_dir(), 'cvestream');
    file_put_contents($file, json_encode($payload, JSON_UNESCAPED_SLASHES));
    $ids = [];
    $meta = CveJsonStream::items($file, 'vulnerabilities', static function (array $vuln) use (&$ids): void {
        $ids[] = $vuln['cve']['id'] ?? '?';
    });
    check('stream: 3 elementos', $meta['count'] === 3 && count($ids) === 3, json_encode($meta));
    check('stream: orden conservado', $ids === ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003'], implode(',', $ids));
    check('stream: totalResults escalar', (int)($meta['scalars']['totalResults'] ?? 0) === 1234);
    check('stream: timestamp escalar', ($meta['scalars']['timestamp'] ?? '') === '2026-12-29T10:00:00.000');
    check('stream: raíz extra sin romper', isset($meta['scalars']['extra']['nested'][2]['a']));
    @unlink($file);

    // Matriz vacía.
    $empty = tempnam(sys_get_temp_dir(), 'cvestream');
    file_put_contents($empty, '{"totalResults":0,"vulnerabilities":[]}');
    $metaEmpty = CveJsonStream::items($empty, 'vulnerabilities', static function (array $v): void {});
    check('stream: matriz vacía', $metaEmpty['count'] === 0 && (int)$metaEmpty['scalars']['totalResults'] === 0);
    @unlink($empty);

    // JSON truncado → excepción (no cuelga ni devuelve basura silenciosa).
    $bad = tempnam(sys_get_temp_dir(), 'cvestream');
    file_put_contents($bad, '{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-9999"');
    $threw = false;
    try {
        CveJsonStream::items($bad, 'vulnerabilities', static function (array $v): void {});
    } catch (Throwable $e) {
        $threw = true;
    }
    check('stream: JSON truncado lanza excepción', $threw);
    @unlink($bad);

    // --- Tamaño de página adaptativo a memory_limit ---
    check('página: <128 MB → 100', CveSync::pageSizeForMemory(2000, 96 * 1048576) === 100);
    check('página: <256 MB → 250', CveSync::pageSizeForMemory(2000, 200 * 1048576) === 250);
    check('página: 256 MB exactos → 500', CveSync::pageSizeForMemory(2000, 256 * 1048576) === 500);
    check('página: <512 MB → 500', CveSync::pageSizeForMemory(2000, 400 * 1048576) === 500);
    check('página: ≥512 MB → lo configurado', CveSync::pageSizeForMemory(2000, 512 * 1048576) === 2000);
    check('página: respeta un valor menor configurado', CveSync::pageSizeForMemory(500, 512 * 1048576) === 500);
    check('página: memory_limit ilimitado (-1) → sin tope', CveSync::pageSizeForMemory(2000, 0) === 2000);
    check('página: nunca por encima del máximo', CveSync::pageSizeForMemory(9999, 1024 * 1048576) === 2000);
} catch (Throwable $e) {
    check('excepción inesperada: ' . $e->getMessage(), false, $e->getFile() . ':' . $e->getLine());
}

echo PHP_EOL . ($total - $fail) . '/' . $total . ' OK' . PHP_EOL;
exit($fail === 0 ? 0 : 1);
