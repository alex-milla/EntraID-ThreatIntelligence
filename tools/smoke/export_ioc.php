<?php
/**
 * export_ioc.php — pruebas del asistente de extracción/exportación de IOCs.
 *
 *   php tools/smoke/export_ioc.php
 *
 * Cubre los builders puros (sobre listas explícitas), las opciones ampliadas
 * de STIX/MISP, el extractor genérico de texto y los puntos de entrada.
 */

declare(strict_types=1);

require dirname(__DIR__, 2) . '/public_html/config/bootstrap.php';
require __DIR__ . '/css_guard.php';

$fail = 0;
$total = 0;

function check(string $label, bool $ok, string $detail = ''): void
{
    global $fail, $total;
    $total++;
    echo ($ok ? 'OK   ' : 'FALLO ') . $label . (!$ok && $detail !== '' ? ' - ' . $detail : '') . PHP_EOL;
    if (!$ok) { $fail++; }
}

$exporter = new Module_Export();
$sha256 = str_repeat('a', 64);
$iocs = [
    ['type' => 'ipv4-addr',  'value' => '45.83.1.2', 'description' => 'C2'],
    ['type' => 'domain-name', 'value' => 'evil.example.net', 'description' => 'Dominio'],
    ['type' => 'file',       'value' => $sha256, 'description' => 'Hash'],
    ['type' => 'url',        'value' => 'http://evil.example.net/a,b', 'description' => 'URL con coma'],
];

// --- TXT y CSV ---
$txt = $exporter->buildTxtContent($iocs);
check('TXT: un valor por línea', substr_count($txt, "\n") === 3 && str_contains($txt, '45.83.1.2'));
$csv = $exporter->buildCsvContent($iocs);
check('CSV: cabecera', str_starts_with($csv, '#,Type,Value,Description,Source,Severity,Fetched At'));
check('CSV: escapa comas', str_contains($csv, '"http://evil.example.net/a,b"'));
check('CSV: conserva descripción', str_contains($csv, 'Dominio'));

// --- STIX ---
$stix = $exporter->buildStixIndicators($iocs, [
    'tlp' => 'amber', 'confidence' => 42, 'valid_days' => 30,
    'source' => 'Prueba', 'indicator_type' => 'attribution',
    'threat_actor' => 'APT28', 'labels' => ['c2', 'banking'],
]);
check('STIX: 4 indicators', count($stix) === 4);
check('STIX: patrón IPv4', ($stix[0]['pattern'] ?? '') === "[ipv4-addr:value = '45.83.1.2']");
check('STIX: patrón SHA-256', str_contains((string)($stix[2]['pattern'] ?? ''), "file:hashes.'SHA-256'"));
check('STIX: TLP ámbar', ($stix[0]['object_marking_refs'][0] ?? '') === 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82');
check('STIX: confianza configurable', ($stix[0]['confidence'] ?? 0) === 42);
check('STIX: indicator_type configurable', ($stix[0]['indicator_types'] ?? []) === ['attribution']);
check('STIX: actor de amenaza', ($stix[0]['threat_actor_names'] ?? []) === ['APT28']);
check('STIX: etiquetas', ($stix[0]['labels'] ?? []) === ['c2', 'banking']);
check('STIX: descripción del IOC', ($stix[0]['description'] ?? '') === 'C2');
check('STIX: validez', str_contains((string)($stix[0]['valid_until'] ?? ''), date('Y', time() + 30 * 86400)));

$default = $exporter->buildStixIndicators([['ioc_type' => 'domain-name', 'ioc_value' => 'x.example.com', 'description' => 'd']]);
check('STIX: defaults intactos (catálogo)', ($default[0]['indicator_types'] ?? []) === ['malicious-activity']
    && ($default[0]['lang'] ?? '') === 'es'
    && str_contains((string)($default[0]['name'] ?? ''), 'EntraID TI'));

$split = $exporter->buildStixResult($iocs, ['format' => 'split']);
check('STIX: split agrupa por tipo', ($split['format'] ?? '') === 'split'
    && count($split['files'] ?? []) === 4
    && isset($split['files']['ipv4-addr'], $split['files']['domain-name'], $split['files']['file'], $split['files']['url']));
$merged = $exporter->buildStixResult($iocs, []);
check('STIX: merged, un bundle', ($merged['format'] ?? '') === 'merged'
    && str_contains((string)($merged['content'] ?? ''), '"type": "bundle"'));

/* --- Formato Microsoft (array plano) y conformidad de patrones --- */
$ms = $exporter->buildStixResult($iocs, ['microsoft_array' => true, 'threat_actor' => 'APT28']);
$msData = json_decode((string)($ms['content'] ?? ''), true);
check('MS: array plano', is_array($msData) && array_is_list($msData));
check('MS: solo indicators', count(array_filter((array)$msData, static fn($o) => ($o['type'] ?? '') === 'indicator')) === count((array)$msData));
check('MS: sin threat_actor_names (actor en labels)', !isset($msData[0]['threat_actor_names'])
    && in_array('threat-actor:APT28', (array)($msData[0]['labels'] ?? []), true));
$msUnsupported = $exporter->buildStixResult(
    [['type' => 'mac-addr', 'value' => 'aa:bb:cc:dd:ee:ff'], ['type' => 'domain-name', 'value' => 'ok.example.net']],
    ['microsoft_array' => true]
);
$msUnsupportedData = json_decode((string)($msUnsupported['content'] ?? ''), true);
check('MS: descarta SCOs no soportados', count((array)$msUnsupportedData) === 1
    && str_contains((string)($msUnsupportedData[0]['pattern'] ?? ''), 'domain-name'));

check('STIX: user-account usa account_login', str_contains((string)$exporter->generateStixPattern('user-account', 'DOMAIN\\user'), 'user-account:account_login'));
check('STIX: ASN numérico sin comillas', $exporter->generateStixPattern('autonomous-system', 'AS123') === '[autonomous-system:number = 123]');
check('STIX: escapa comilla simple', str_contains((string)$exporter->generateStixPattern('url', "http://x/?q='a'"), "\\'a\\'"));

$aged = Module_Export::filterIocsByAge([
    ['value' => 'old', 'last_seen' => gmdate('Y-m-d H:i:s', time() - 10 * 86400)],
    ['value' => 'new', 'last_seen' => gmdate('Y-m-d H:i:s')],
    ['value' => 'nodate'],
], 5);
check('Tope: descarta antiguos y conserva recientes/sin fecha',
    array_column($aged, 'value') === ['new', 'nodate']);

// --- MISP ---
$misp = $exporter->buildMispEvent($iocs, [
    'tlp' => 'red', 'ip_direction' => 'both',
    'threat_actor' => 'APT28', 'labels' => ['c2'],
]);
$attrs = $misp['Event']['Attribute'] ?? [];
$ips = array_values(array_filter($attrs, static fn(array $a): bool => in_array($a['type'], ['ip-src', 'ip-dst'], true)));
check('MISP: IP en ambas direcciones', count($ips) === 2);
check('MISP: comment = descripción', ($attrs[0]['comment'] ?? '') === 'C2');
check('MISP: distribution por TLP', ($misp['Event']['distribution'] ?? '') === '0');
$tagNames = array_column($misp['Event']['Tag'] ?? [], 'name');
check('MISP: tags TLP + actor', in_array('tlp:red', $tagNames, true) && in_array('threat-actor:APT28', $tagNames, true));
$hashes = array_values(array_filter($attrs, static fn(array $a): bool => $a['type'] === 'sha256'));
check('MISP: hash por longitud', count($hashes) === 1);
$mispSplit = $exporter->buildMispResult($iocs, ['format' => 'split']);
check('MISP: split agrupa por atributo', ($mispSplit['format'] ?? '') === 'split' && count($mispSplit['files'] ?? []) >= 4);

// --- Extractor genérico de texto ---
require_once dirname(__DIR__, 2) . '/public_html/includes/ioc_text_extract.php';
$extracted = ioc_extract_text(
    "El dominio malicious[.]example.net y la IP 45.83.1.2. "
    . "También hxxp://evil.example.net/path y microsoft.com. "
    . "Versión 1.2.3.4 del producto."
);
$values = array_column($extracted['iocs'], 'value');
check('Texto: refang de dominio', in_array('malicious.example.net', $values, true));
check('Texto: refang de URL', in_array('http://evil.example.net/path', $values, true));
check('Texto: descarta dominio benigno', !in_array('microsoft.com', $values, true));
check('Texto: stats coherentes', ($extracted['stats']['unique'] ?? -1) === count($extracted['iocs']));
check('Texto: cuenta duplicados', isset($extracted['stats']['duplicates'], $extracted['stats']['categories']));

// --- Endpoints y puntos de entrada ---
$moduleSrc = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/export/module.php');
foreach (['extract', 'generate', 'iocs/save', 'u42-articles'] as $route) {
    check('Ruta POST/GET ' . $route, str_contains($moduleSrc, "'pattern' => '$route'"));
}
check('Endpoint genera sin descargar', str_contains($moduleSrc, 'function generateEndpoint')
    && !str_contains(substr($moduleSrc, strpos($moduleSrc, 'function generateEndpoint'), 900), 'Content-Disposition'));
check('Endpoint guarda correcciones', str_contains($moduleSrc, 'edited = 1'));

$cols = [];
foreach (Database::fetchAll('PRAGMA table_info(u42_iocs)') as $c) {
    $cols[(string)$c['name']] = true;
}
check('BD: u42_iocs.edited', isset($cols['edited']));

$footer = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/views/layout/footer.php');
check('Layout: parcial del asistente', str_contains($footer, 'partials/ioc_extractor.php'));
check('Layout: JS del asistente', str_contains($footer, 'js/ioc-extractor.js'));
check('Layout: solo autenticados', str_contains($footer, '<?php if (Auth::check()): ?>'));

$panel = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/unit42/views/_unit42_panel.php');
check('Unit 42: sin enlaces directos', !str_contains($panel, 'modules/export/download'));
check('Unit 42: botón Extraer IOCs', str_contains($panel, 'Extraer IOCs')
    && str_contains($panel, "IOCExtractor.open({source:'u42'"));

$exportIndex = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/export/views/index.php');
check('Exportación: botones abren el asistente', str_contains($exportIndex, 'function openIocExtractor')
    && substr_count($exportIndex, 'openIocExtractor(') >= 5);

// --- Guardia de CSS compilado (v0.4.28.8) ---
$missing = smoke_css_missing_classes(
    ['views/partials/ioc_extractor.php'],
    ['text-green-500', 'text-gray-400', 'text-amber-400', 'text-gray-300',
     'dark:text-gray-600', 'material-icons', 'icon-16']
);
check('CSS: clases del asistente compiladas', $missing === [], implode(', ', $missing));

// --- Precarga del artículo desde la ficha (v0.4.28.9) ---
$js = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/assets/js/ioc-extractor.js');
check('JS: extract conserva la precarga', str_contains($js, 'S.selectionEdited || !S.articleIds.length')
    && !preg_match('/if \(S\.source === \'u42\'\) \{\s*syncArticleIds\(\);/', $js));
check('JS: precarga marca la selección y lista artículos', str_contains($js, 'setSelectedLabel(true)')
    && str_contains($js, 'searchArticles();')
    && str_contains($js, 'S.selectionEdited = false'));
check('JS: el usuario puede editar la selección', str_contains($js, "classList.contains('iocz-article')")
    && str_contains($js, 'S.selectionEdited = true'));

// --- Salto directo al paso 2 cuando el origen ya está determinado (v0.4.28.10) ---
check('JS: extrae automaticamente al abrir con articulo', str_contains($js, "if (S.source === 'u42' && S.articleIds.length)")
    && str_contains($js, "} else if (S.source === 'tenant') {\n            extract();"));
check('JS: goto con guarda y sin IOCs', str_contains($js, 'function goto(step)')
    && str_contains($js, "Primero extrae los IOCs")
    && str_contains($js, 'goto: goto'));
check('JS: muestra el origen en el paso 2', str_contains($js, 'function setOrigin(res)')
    && str_contains($js, "'Origen: ' + parts.join"));
check('JS: extraccion vacia vuelve al paso 1', str_contains($js, 'No se encontraron IOCs en esa fuente'));
check('Endpoint: responde con titulos de origen', str_contains((string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/export/module.php'), "'articles' => \$articles"));
$partial = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/views/partials/ioc_extractor.php');
check('Vista: pasos clicables y origen', str_contains($partial, 'IOCExtractor.goto(')
    && str_contains($partial, 'id="iocz-origin"'));
check('Vista: etiquetas del paso 4 en naranja de marca',
    substr_count($partial, 'tracking-wide text-brand-500') === 10);

// --- Origen Seguimiento TI TF en el asistente (v0.4.28.21) ------------------
$exportModule = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/export/module.php');
$runView = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/ti_tracker/views/run.php');
$indexView = (string)@file_get_contents(dirname(__DIR__, 2) . '/public_html/modules/ti_tracker/views/index.php');

check('Backend: origen ti_tracker en extract', str_contains($exportModule, "\$source === 'ti_tracker'")
    && str_contains($exportModule, 'tiTrackerExtraction'));
check('Backend: mapeo de filas ThreatFox', str_contains($exportModule, 'function mapThreatFoxIoc'));
check('Backend: historial al generar', str_contains($exportModule, '$searchId > 0')
    && str_contains($exportModule, 'logExport('));

$refMap = new ReflectionMethod(Module_Export::class, 'mapThreatFoxIoc');
$refMap->setAccessible(true);
$mappedDomain = $refMap->invoke(null, [
    'ioc' => 'gate-fender.lufribke.workers.dev', 'ioc_type' => 'domain',
    'malware_printable' => 'Lumma', 'tags' => 'c2', 'reference' => 'https://example.org/ref',
]);
check('Mapa: dominio', is_array($mappedDomain)
    && ($mappedDomain['type'] ?? '') === 'domain-name'
    && ($mappedDomain['value'] ?? '') === 'gate-fender.lufribke.workers.dev'
    && str_contains((string)($mappedDomain['description'] ?? ''), 'Lumma'));

$mappedPort = $refMap->invoke(null, [
    'ioc' => '45.83.1.2:8443', 'ioc_type' => 'ip:port', 'malware' => 'Cobalt Strike',
]);
check('Mapa: ip:port → IPv4 + puerto', is_array($mappedPort)
    && ($mappedPort['type'] ?? '') === 'ipv4-addr'
    && ($mappedPort['value'] ?? '') === '45.83.1.2'
    && str_contains((string)($mappedPort['description'] ?? ''), '8443'));

$mappedUnknown = $refMap->invoke(null, ['ioc' => '', 'ioc_type' => 'domain']);
check('Mapa: IOC vacío se descarta', $mappedUnknown === null);

check('JS: fuente ti_tracker', str_contains($js, "S.source === 'ti_tracker'")
    && str_contains($js, "payload.search_id = S.searchId"));
check('JS: precarga metadatos de la búsqueda', str_contains($js, 'function applySearchConfig')
    && str_contains($js, "set('iocz-cfg-tlp', search.tlp"));
check('JS: novedades al abrir el asistente', str_contains($js, "payload.new_iocs = S.newIocs")
    && str_contains($runView, 'opts.newIocs = JSON.parse('));
check('Vista: selector de Seguimiento TI', str_contains($partial, 'value="ti_tracker"'));
check('Vista: botones abren el asistente', str_contains($runView, 'data-tt-search=')
    && str_contains($runView, 'IOCExtractor.open(opts)')
    && str_contains($indexView, 'IOCExtractor.open({')
    && str_contains($runView, 'data-tt-scope="new"'));

echo PHP_EOL . ($total - $fail) . '/' . $total . ' OK' . PHP_EOL;
exit($fail === 0 ? 0 : 1);
