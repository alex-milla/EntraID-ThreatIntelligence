<?php
/**
 * CveSync — sincronización del catálogo público de CVEs (NVD API 2.0).
 *
 * Modos: full/recent (carga inicial o reconstrucción), incremental (lastMod)
 * y backfill (virtualMatchString por producto). Incluye índice de productos,
 * matching local y reconciliación de matches.
 */

declare(strict_types=1);

class CveSync
{
    private ?CveClient $client;
    private ?CveClient $resolvedClient = null;
    private ?array $watchlistMap = null;
    private float $minCvss = 0.0;

    /** Catálogo KEV completo, cacheado una vez por proceso. */
    private static ?array $kevCatalogCache = null;

    public function __construct(?CveClient $client = null)
    {
        $this->client = $client;
    }

    private function client(): CveClient
    {
        if ($this->client !== null) {
            return $this->client;
        }
        if ($this->resolvedClient === null) {
            $this->resolvedClient = CveClient::fromSettings();
        }
        return $this->resolvedClient;
    }

    // ============================================================
    // Estado / control
    // ============================================================

    public function state(): ?array
    {
        return CveDatabase::fetchOne("SELECT * FROM cve_sync_state WHERE id = 1") ?: null;
    }

    public function counts(): array
    {
        $row = CveDatabase::fetchOne(
            "SELECT COUNT(*) AS total,
                    SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical,
                    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high
             FROM cve_catalog"
        ) ?: [];
        return [
            'catalog'  => (int)($row['total'] ?? 0),
            'critical' => (int)($row['critical'] ?? 0),
            'high'     => (int)($row['high'] ?? 0),
            'products' => (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_product")['c'] ?? 0),
            'matches'  => (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_watchlist_match")['c'] ?? 0),
            'software' => (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM software_watchlist")['c'] ?? 0),
            'groups'   => (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM software_groups")['c'] ?? 0),
            'kev'      => (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_kev")['c'] ?? 0),
            'epss'     => (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_epss")['c'] ?? 0),
        ];
    }

    public function status(): array
    {
        $state = $this->publicState($this->state());
        $running = $state && in_array((string)$state['status'], ['queued', 'running'], true);
        return [
            'success' => true,
            'state'   => $state,
            'counts'  => $running ? [] : $this->counts(),
        ];
    }

    /**
     * Estado ligero para el badge global y el polling de la página CVE.
     * No ejecuta COUNT(*): solo lee cve_sync_state.
     */
    public function activeStatus(): array
    {
        $state = $this->publicState($this->state());
        $active = $state !== null && in_array((string)$state['status'], ['queued', 'running'], true);
        return [
            'success' => true,
            'active'  => $active,
            'state'   => $state,
        ];
    }

    /**
     * Elimina secretos internos (token del worker, base_url) antes de enviar
     * el estado al navegador.
     */
    public function publicState(?array $state): ?array
    {
        if ($state === null) {
            return null;
        }
        unset($state['token'], $state['base_url']);
        return $state;
    }

    /**
     * Inicia una sincronización global. Solo un job a la vez.
     *
     * @param string|null $mode          Modo solicitado (auto, full, recent, incremental, kev).
     * @param bool        $launchWorker  Si es false, no lanza el worker HTTP; el llamante
     *                                   procesa los tramos con runChunk()/runScheduled().
     */
    public function start(?string $mode = null, bool $launchWorker = true): array
    {
        $cfg = CveClient::config();
        if (!CveClient::isSafeUrl((string)($cfg['nvd_url'] ?? ''))) {
            return ['success' => false, 'error' => 'La URL de NVD no es válida. Revísala en Admin → APIs.'];
        }
        $requested = strtolower(trim((string)($mode ?? 'auto')));
        if ($requested === '') {
            $requested = 'auto';
        }

        $state = $this->state();
        if ($requested === 'auto') {
            $catalogCount = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_catalog")['c'] ?? 0);
            $lastSuccess = $state['last_success_at'] ?? null;
            $initialized = (string)setting_get('cve_catalog_initialized', '0') === '1';
            if (!$initialized && !empty($lastSuccess) && in_array((string)($state['mode'] ?? ''), ['full', 'recent', 'incremental'], true)) {
                // Instalaciones de v0.2.7.x que ya hicieron una carga completa.
                $initialized = true;
            }
            if ($catalogCount > 0 && $initialized && !empty($lastSuccess)) {
                $requested = 'incremental';
            } else {
                $scope = (string)($cfg['scope'] ?? 'full');
                $requested = $scope === 'kev' ? 'kev' : ($scope === 'recent' ? 'recent' : 'full');
            }
        }

        if (!in_array($requested, ['full', 'recent', 'incremental', 'kev'], true)) {
            return ['success' => false, 'error' => 'Modo de sincronización no válido.'];
        }
        $mode = $requested;

        if ($mode === 'incremental' && empty($state['last_success_at'])) {
            return ['success' => false, 'error' => 'No hay una sincronización previa; usa Full o Reciente para la primera carga.'];
        }

        $state = $this->state();
        $resume = false;
        $cursor = 0;
        $total = 0;
        $processed = 0;
        $inserted = 0;
        $updatedCount = 0;
        $windowStart = null;
        $windowEnd = null;
        $expectedNew = null;

        $currentStatus = $state !== null ? (string)($state['status'] ?? '') : '';
        if ($state && in_array($currentStatus, ['queued', 'running', 'error'], true)) {
            $lastUpdate = $this->dbTime($state['updated_at'] ?? null);
            if ($currentStatus !== 'error' && $lastUpdate > 0 && (time() - $lastUpdate) < (int)CVE_SYNC_STALE) {
                return ['success' => false, 'error' => 'Ya hay una sincronización en curso.'];
            }
            // Reanudar el mismo modo/fase en vez de empezar de cero. También
            // tras un error reanudable (429, timeout, 5xx) para no repetir la
            // descarga completa desde el principio.
            $statePhase = (string)($state['phase'] ?? '');
            $canResumePhase = ($statePhase === 'nvd' && (int)($state['cursor'] ?? 0) > 0)
                || in_array($statePhase, ['kev', 'epss'], true);
            if ((string)($state['mode'] ?? '') === $mode && $canResumePhase) {
                $resume = true;
                $cursor = (int)($state['cursor'] ?? 0);
                $total = (int)($state['total'] ?? 0);
                $processed = (int)($state['processed'] ?? 0);
                $inserted = (int)($state['inserted'] ?? 0);
                $updatedCount = (int)($state['updated'] ?? 0);
                $windowStart = $state['window_start'] ?? null;
                $windowEnd = $state['window_end'] ?? null;
            }
        }

        if (!$resume && $mode === 'recent') {
            $years = max(1, min(10, (int)($cfg['recent_years'] ?? 3)));
            $startTs = time() - ($years * 365 * 86400);
            $endTs = min($startTs + (119 * 86400), time());
            $windowStart = gmdate('Y-m-d\TH:i:s\Z', $startTs);
            $windowEnd = gmdate('Y-m-d\TH:i:s\Z', $endTs);
        }
        if (!$resume && $mode === 'full') {
            // Reconstrucción completa por ventanas de fecha (mismo esquema que
            // "reciente" pero desde el primer CVE): cada ventana es un conjunto
            // pequeño y estable, inmune a los desplazamientos de paginación de
            // un catálogo que cambia durante un crawl largo.
            $startTs = (int)strtotime('1988-01-01T00:00:00Z');
            $endTs = min($startTs + (119 * 86400), time());
            $windowStart = gmdate('Y-m-d\TH:i:s\Z', $startTs);
            $windowEnd = gmdate('Y-m-d\TH:i:s\Z', $endTs);
        }
        if (!$resume && $mode === 'incremental') {
            $lastTs = $this->dbTime($state['last_success_at'] ?? null);
            if ($lastTs <= 0) {
                return ['success' => false, 'error' => 'No se pudo leer la fecha de la última sincronización.'];
            }

            // Sonda de novedades: una sola petición (~5 KB) sobre la ventana
            // estricta [último éxito, ahora]. Si no hay ningún CVE modificado,
            // no se crea el job: se evita descargar y reprocesar el catálogo
            // completo (la ventana de trabajo lleva 7 días de solape).
            $newCves = $this->probeNewCves($lastTs, time());
            if ($newCves === 0) {
                $this->rememberProbe(0);
                return [
                    'success' => true,
                    'skipped' => true,
                    'total'   => 0,
                    'state'   => $this->publicState($state),
                    'message' => 'No hay CVEs nuevos desde la última sincronización ('
                        . date('d/m/Y H:i', $lastTs) . '). No se ha descargado nada.',
                ];
            }
            if ($newCves !== null) {
                $expectedNew = $newCves;
                $this->rememberProbe($newCves);
            }

            $startTs = $lastTs - (7 * 86400);
            // NVD limita lastMod a 120 días; si hace mucho que no se sincroniza,
            // acotamos la ventana y el usuario puede usar Reconstruir si hace falta.
            $startTs = max($startTs, time() - (119 * 86400));
            $endTs = time();
            $windowStart = gmdate('Y-m-d\TH:i:s\Z', $startTs);
            $windowEnd = gmdate('Y-m-d\TH:i:s\Z', $endTs);
        }

        if (in_array($mode, ['full', 'recent'], true)) {
            try {
                setting_set('cve_catalog_initialized', '0');
            } catch (Throwable $e) {
                // No bloquear el arranque por un fallo de settings.
            }
        } elseif ($mode === 'incremental') {
            try {
                setting_set('cve_catalog_initialized', '1');
            } catch (Throwable $e) {
                // No bloquear el arranque por un fallo de settings.
            }
        }

        $token = bin2hex(random_bytes(32));
        $baseUrl = $this->baseUrl();
        $pageSize = $this->resolvePageSize($cfg);
        $initialPhase = $mode === 'kev' ? 'kev' : 'nvd';
        if ($resume && in_array((string)($state['phase'] ?? ''), ['kev', 'epss'], true)) {
            $initialPhase = (string)$state['phase'];
        }

        // Guardar el tamaño de página elegido para este job.
        setting_set('cve_job_page_size', (string)$pageSize);

        $startMessage = $resume
            ? 'Reanudando la sincronización de NVD…'
            : ($mode === 'kev'
                ? 'Actualizando KEV y EPSS…'
                : ($mode === 'incremental'
                    ? ($expectedNew !== null && $expectedNew > 0
                        ? 'Preparando actualización incremental (' . number_format($expectedNew) . ' CVEs nuevos)…'
                        : 'Preparando actualización incremental…')
                    : ($mode === 'recent' ? 'Preparando descarga reciente…' : 'Preparando reconstrucción completa…')));

        CveDatabase::query(
            "UPDATE cve_sync_state
             SET status = 'queued', mode = ?, phase = ?, cursor = ?, total = ?,
                 processed = ?, inserted = ?, updated = ?, token = ?, base_url = ?,
                 message = ?, window_start = ?, window_end = ?, target_watchlist_id = NULL,
                 target_cpes = NULL, target_index = 0, started_at = datetime('now'),
                 finished_at = NULL, updated_at = datetime('now')
             WHERE id = 1",
            [
                $mode,
                $initialPhase,
                $cursor,
                $total,
                $processed,
                $inserted,
                $updatedCount,
                $token,
                $baseUrl,
                $startMessage,
                $windowStart,
                $windowEnd,
            ]
        );

        $workerStarted = false;
        if ($launchWorker && $baseUrl !== '') {
            $workerStarted = background_request(
                rtrim($baseUrl, '/') . '/cve-worker.php?token=' . rawurlencode($token)
            );
        }
        if (!$launchWorker) {
            CveDatabase::query(
                "UPDATE cve_sync_state
                 SET message = ?, updated_at = datetime('now')
                 WHERE id = 1 AND token = ?",
                ['Sincronización programada en curso…', $token]
            );
        } elseif (!$workerStarted) {
            CveDatabase::query(
                "UPDATE cve_sync_state
                 SET message = ?, updated_at = datetime('now')
                 WHERE id = 1 AND token = ?",
                ['No se pudo lanzar el worker en segundo plano; pulsa «Continuar» para procesar tramos.', $token]
            );
        }

        $suffixNew = ($expectedNew !== null && $expectedNew > 0)
            ? ' (' . number_format($expectedNew) . ' CVEs nuevos)'
            : '';

        return [
            'success'        => true,
            'state'          => $this->publicState($this->state()),
            'worker_started' => $workerStarted,
            'expected'       => $expectedNew,
            'message'        => (!$launchWorker
                ? 'Sincronización programada iniciada.'
                : ($workerStarted
                    ? 'Sincronización iniciada en segundo plano.'
                    : 'No se pudo lanzar el worker. Usa «Continuar» para procesar tramos manualmente.'))
                . $suffixNew,
        ];
    }

    /**
     * Ejecuta una sincronización completa o reanuda la activa desde cron/CLI.
     *
     * No lanza el worker HTTP: procesa los tramos en el propio proceso hasta
     * terminar o agotar $maxSeconds. $maxSeconds = 0 significa sin límite:
     * descarga hasta que el catálogo esté completo, respetando el rate limit
     * de NVD. Si se agota un tope, deja el job reanudable para la siguiente
     * ejecución.
     */
    public function runScheduled(?string $mode = null, int $maxSeconds = 0): array
    {
        $maxSeconds = $maxSeconds <= 0 ? 0 : max(30, min(3600, $maxSeconds));
        $deadline = $maxSeconds > 0 ? microtime(true) + $maxSeconds : PHP_FLOAT_MAX;

        $state = $this->state();
        $resumed = $state !== null && in_array((string)($state['status'] ?? ''), ['queued', 'running'], true);

        if ($resumed) {
            $lastUpdate = $this->dbTime((string)($state['updated_at'] ?? ''));
            $grace = defined('CVE_CRON_ACTIVE_GRACE') ? (int)CVE_CRON_ACTIVE_GRACE : 45;
            if ($lastUpdate > 0 && (time() - $lastUpdate) < max(10, $grace)) {
                return [
                    'success' => true,
                    'done'    => false,
                    'partial' => true,
                    'skipped' => true,
                    'reason'  => 'active',
                    'error'   => null,
                    'chunks'  => 0,
                    'state'   => $this->publicState($state),
                ];
            }
        }

        if (!$resumed) {
            $start = $this->start($mode ?? 'auto', false);
            if (empty($start['success'])) {
                return [
                    'success' => false,
                    'error'   => (string)($start['error'] ?? 'No se pudo iniciar la sincronización.'),
                    'done'    => false,
                    'chunks'  => 0,
                    'state'   => $start['state'] ?? null,
                ];
            }
            // La sonda de novedades no encontró CVEs modificados: no hay job
            // que procesar y no es un error.
            if (!empty($start['skipped'])) {
                return [
                    'success' => true,
                    'done'    => false,
                    'partial' => false,
                    'skipped' => true,
                    'reason'  => 'no-changes',
                    'error'   => null,
                    'chunks'  => 0,
                    'state'   => $start['state'] ?? null,
                    'message' => (string)($start['message'] ?? ''),
                ];
            }
            $state = $this->state();
        }

        if ($state === null || empty($state['token'])) {
            return [
                'success' => false,
                'error'   => 'No hay una sincronización activa que procesar.',
                'done'    => false,
                'chunks'  => 0,
                'state'   => $this->publicState($state),
            ];
        }

        $token = (string)$state['token'];
        $chunks = 0;
        $done = false;

        while (microtime(true) < $deadline) {
            try {
                // Si hay tope, se lo pasamos al tramo; 0 = sin límite interno.
                $remaining = $maxSeconds > 0 ? max(1.0, $deadline - microtime(true)) : 0.0;
                $chunk = $this->runChunk($token, $remaining);
            } catch (Throwable $e) {
                return [
                    'success' => false,
                    'error'   => $e->getMessage(),
                    'done'    => false,
                    'chunks'  => $chunks,
                    'state'   => $this->publicState($this->state()),
                ];
            }
            $chunks++;
            $state = $this->state();

            if (!empty($chunk['error'])) {
                return [
                    'success' => false,
                    'error'   => (string)$chunk['error'],
                    'done'    => false,
                    'chunks'  => $chunks,
                    'state'   => $this->publicState($state),
                ];
            }
            if (!empty($chunk['done'])) {
                $done = true;
                break;
            }
            if ($state === null || !hash_equals((string)($state['token'] ?? ''), $token)) {
                break;
            }
        }

        $state = $this->state();
        $status = (string)($state['status'] ?? '');
        if (in_array($status, ['error', 'cancelled'], true)) {
            return [
                'success' => false,
                'error'   => (string)($state['message'] ?? 'La sincronización no terminó correctamente.'),
                'done'    => true,
                'chunks'  => $chunks,
                'state'   => $this->publicState($state),
            ];
        }

        $done = $done
            || ($state !== null
                && (string)($state['status'] ?? '') === 'idle'
                && (string)($state['phase'] ?? '') === 'done');

        return [
            'success' => true,
            'done'    => $done,
            'partial' => !$done,
            'resumed' => $resumed,
            'chunks'  => $chunks,
            'mode'    => $state['mode'] ?? null,
            'phase'   => $state['phase'] ?? null,
            'state'   => $this->publicState($state),
            'counts'  => $done ? $this->counts() : [],
        ];
    }

    /**
     * Backfill de un producto: descarga sus CVEs con virtualMatchString y
     * crea/actualiza los matches del inventario.
     */
    public function startBackfill(int $watchlistId): array
    {
        $software = CveDatabase::fetchOne(
            "SELECT id, name FROM software_watchlist WHERE id = ?",
            [$watchlistId]
        );
        if (!$software) {
            return ['success' => false, 'error' => 'El software no existe.'];
        }

        $rows = CveDatabase::fetchAll(
            "SELECT cpe_name FROM software_cpe WHERE watchlist_id = ? ORDER BY is_primary DESC, id ASC",
            [$watchlistId]
        );
        $cpes = [];
        foreach ($rows as $row) {
            $parsed = $this->parseCpe((string)($row['cpe_name'] ?? ''));
            if ($parsed === null) {
                continue;
            }
            $base = 'cpe:2.3:' . $parsed['part'] . ':' . $parsed['vendor'] . ':' . $parsed['product'];
            $cpes[$base] = true;
        }
        if (empty($cpes)) {
            return ['success' => false, 'error' => 'Ese software no tiene CPE válidos. Añade al menos uno.'];
        }
        $cpeList = array_keys($cpes);
        $targetJson = json_encode($cpeList, JSON_UNESCAPED_SLASHES);

        $state = $this->state();
        $resume = false;
        $cursor = 0;
        $total = 0;
        $processed = 0;
        $inserted = 0;
        $updatedCount = 0;
        $targetIndex = 0;

        $currentStatus = $state !== null ? (string)($state['status'] ?? '') : '';
        if ($state && in_array($currentStatus, ['queued', 'running', 'error'], true)) {
            $lastUpdate = $this->dbTime($state['updated_at'] ?? null);
            if ($currentStatus !== 'error' && $lastUpdate > 0 && (time() - $lastUpdate) < (int)CVE_SYNC_STALE) {
                return ['success' => false, 'error' => 'Hay una sincronización en curso. Inténtalo cuando termine.'];
            }
            if (
                (string)($state['mode'] ?? '') === 'backfill'
                && (int)($state['target_watchlist_id'] ?? 0) === $watchlistId
                && (string)($state['target_cpes'] ?? '') === $targetJson
                && (string)($state['phase'] ?? '') === 'nvd'
            ) {
                $resume = true;
                $cursor = (int)($state['cursor'] ?? 0);
                $total = (int)($state['total'] ?? 0);
                $processed = (int)($state['processed'] ?? 0);
                $inserted = (int)($state['inserted'] ?? 0);
                $updatedCount = (int)($state['updated'] ?? 0);
                $targetIndex = (int)($state['target_index'] ?? 0);
            }
        }

        $cfg = CveClient::config();
        $token = bin2hex(random_bytes(32));
        $baseUrl = $this->baseUrl();
        $pageSize = $this->resolvePageSize($cfg);
        setting_set('cve_job_page_size', (string)$pageSize);

        CveDatabase::query(
            "UPDATE cve_sync_state
             SET status = 'queued', mode = 'backfill', phase = 'nvd', cursor = ?, total = ?,
                 processed = ?, inserted = ?, updated = ?, token = ?, base_url = ?,
                 message = ?, window_start = NULL, window_end = NULL,
                 target_watchlist_id = ?, target_cpes = ?, target_index = ?,
                 started_at = datetime('now'), finished_at = NULL, updated_at = datetime('now')
             WHERE id = 1",
            [
                $cursor,
                $total,
                $processed,
                $inserted,
                $updatedCount,
                $token,
                $baseUrl,
                $resume
                    ? 'Reanudando backfill de ' . (string)$software['name'] . '…'
                    : 'Preparando backfill de ' . (string)$software['name'] . '…',
                $watchlistId,
                $targetJson,
                $targetIndex,
            ]
        );

        $workerStarted = false;
        if ($baseUrl !== '') {
            $workerStarted = background_request(
                rtrim($baseUrl, '/') . '/cve-worker.php?token=' . rawurlencode($token)
            );
        }
        if (!$workerStarted) {
            CveDatabase::query(
                "UPDATE cve_sync_state
                 SET message = ?, updated_at = datetime('now')
                 WHERE id = 1 AND token = ?",
                ['No se pudo lanzar el worker; pulsa «Continuar» para procesar tramos.', $token]
            );
        }

        return [
            'success'        => true,
            'state'          => $this->publicState($this->state()),
            'worker_started' => $workerStarted,
            'message'        => $workerStarted
                ? 'Backfill de ' . (string)$software['name'] . ' iniciado.'
                : 'No se pudo lanzar el worker; usa «Continuar».',
        ];
    }

    public function cancel(): array
    {
        CveDatabase::query(
            "UPDATE cve_sync_state
             SET status = 'cancelled', token = '', message = 'Cancelado por el usuario.',
                 target_watchlist_id = NULL, target_cpes = NULL, target_index = 0,
                 finished_at = datetime('now'), updated_at = datetime('now')
             WHERE id = 1 AND status IN ('queued', 'running')"
        );
        return ['success' => true, 'state' => $this->publicState($this->state())];
    }

    /**
     * Sincroniza CISA KEV (directo o mirror) en cve_kev y crea stubs para
     * CVEs que aún no estén en NVD.
     */
    public function syncKev(): array
    {
        $catalog = $this->client()->fetchKevCatalog();
        $vulns = $catalog['data']['vulnerabilities'] ?? [];
        if (!is_array($vulns)) {
            $vulns = [];
        }

        $db = CveDatabase::getInstance();
        $db->beginTransaction();
        try {
            $existingKev = [];
            try {
                foreach ($db->query("SELECT cve_id FROM cve_kev") as $r) {
                    $existingKev[(string)$r['cve_id']] = true;
                }
            } catch (Throwable $e) {
                $existingKev = [];
            }

            $upsert = $db->prepare(
                "INSERT INTO cve_kev
                 (cve_id, vendor_project, product, vulnerability_name, date_added,
                  short_description, required_action, due_date, known_ransomware, notes,
                  cwes, forensic_triage, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(cve_id) DO UPDATE SET
                    vendor_project = excluded.vendor_project,
                    product = excluded.product,
                    vulnerability_name = excluded.vulnerability_name,
                    date_added = excluded.date_added,
                    short_description = excluded.short_description,
                    required_action = excluded.required_action,
                    due_date = excluded.due_date,
                    known_ransomware = excluded.known_ransomware,
                    notes = excluded.notes,
                    cwes = excluded.cwes,
                    forensic_triage = excluded.forensic_triage,
                    updated_at = datetime('now')"
            );
            $stub = $db->prepare(
                "INSERT INTO cve_catalog
                 (cve_id, description, description_lang, published_at, vuln_status,
                  source_identifier, products_json, nvd_url, fetched_at, updated_at)
                 VALUES (?, ?, 'en', ?, 'KEV', 'CISA', ?, ?, datetime('now'), datetime('now'))
                 ON CONFLICT(cve_id) DO NOTHING"
            );
            $product = $db->prepare(
                "INSERT OR IGNORE INTO cve_product (cve_id, vendor, product) VALUES (?, ?, ?)"
            );
            $evt = $db->prepare(
                "INSERT INTO cve_events (cve_id, kind, title, detail, severity, score, payload_json, source, seen_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))"
            );
            $hasEvent = $db->prepare(
                "SELECT 1 FROM cve_events WHERE cve_id = ? AND kind = ? LIMIT 1"
            );

            $count = 0;
            $newKev = 0;
            foreach ($vulns as $v) {
                if (!is_array($v)) {
                    continue;
                }
                $cveId = strtoupper(trim((string)($v['cveID'] ?? '')));
                if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
                    continue;
                }
                $vendor = trim((string)($v['vendorProject'] ?? ''));
                $productName = trim((string)($v['product'] ?? ''));
                $name = trim((string)($v['vulnerabilityName'] ?? ''));
                $short = trim((string)($v['shortDescription'] ?? ''));
                $cwes = is_array($v['cwes'] ?? null) ? $v['cwes'] : [];
                $products = [];
                if ($vendor !== '' || $productName !== '') {
                    $products[] = ['vendor' => $vendor, 'product' => $productName];
                }

                $upsert->execute([
                    $cveId,
                    $vendor !== '' ? $vendor : null,
                    $productName !== '' ? $productName : null,
                    $name !== '' ? $name : null,
                    (string)($v['dateAdded'] ?? '') !== '' ? (string)$v['dateAdded'] : null,
                    $short !== '' ? $short : null,
                    (string)($v['requiredAction'] ?? '') !== '' ? (string)$v['requiredAction'] : null,
                    (string)($v['dueDate'] ?? '') !== '' ? (string)$v['dueDate'] : null,
                    (string)($v['knownRansomwareCampaignUse'] ?? '') !== '' ? (string)$v['knownRansomwareCampaignUse'] : null,
                    (string)($v['notes'] ?? '') !== '' ? (string)$v['notes'] : null,
                    json_encode($cwes, JSON_UNESCAPED_SLASHES),
                    (string)($v['forensicTriage'] ?? '') !== '' ? (string)$v['forensicTriage'] : null,
                ]);

                $stub->execute([
                    $cveId,
                    $short !== '' ? $short : $name,
                    (string)($v['dateAdded'] ?? '') !== '' ? (string)$v['dateAdded'] : null,
                    json_encode($products, JSON_UNESCAPED_SLASHES),
                    'https://nvd.nist.gov/vuln/detail/' . $cveId,
                ]);

                if ($vendor !== '' && $productName !== '') {
                    $product->execute([$cveId, $vendor, $productName]);
                }

                if (!isset($existingKev[$cveId])) {
                    $hasEvent->execute([$cveId, 'kev_added']);
                    $already = $hasEvent->fetchColumn();
                    $hasEvent->closeCursor();
                    if ($already === false) {
                        $title = $name !== '' ? $name : $cveId;
                        $detail = trim($vendor . ' ' . $productName);
                        $payload = json_encode([
                            'vendor' => $vendor,
                            'product' => $productName,
                            'date_added' => (string)($v['dateAdded'] ?? ''),
                            'due_date' => (string)($v['dueDate'] ?? ''),
                            'ransomware' => (string)($v['knownRansomwareCampaignUse'] ?? ''),
                        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                        $evt->execute([
                            $cveId,
                            'kev_added',
                            $title,
                            $detail !== '' ? $detail : null,
                            'critical',
                            null,
                            $payload !== false ? $payload : null,
                            'cisa-kev',
                        ]);
                        $newKev++;
                    }
                }
                $count++;
            }

            $db->commit();
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $e;
        }

        return [
            'count'    => $count,
            'new'      => $newKev,
            'source'   => (string)$catalog['source'],
            'version'  => (string)($catalog['version'] ?? ''),
            'released' => (string)($catalog['released'] ?? ''),
        ];
    }

    /**
     * Sincroniza el CSV diario de EPSS en cve_epss.
     */
    public function syncEpss(): array
    {
        if (!is_dir(CACHE_PATH)) {
            mkdir(CACHE_PATH, 0750, true);
        }
        $tmp = CACHE_PATH . '/epss_scores-current.csv.part';
        $this->client()->downloadEpssToFile($tmp);

        // Detectar gzip por los bytes mágicos y dejar el fichero con su extensión.
        $fhMagic = @fopen($tmp, 'rb');
        $magic = $fhMagic !== false ? (string)fread($fhMagic, 2) : '';
        if ($fhMagic !== false) {
            fclose($fhMagic);
        }
        $isGzip = $magic === "\x1f\x8b";
        $file = CACHE_PATH . ($isGzip ? '/epss_scores-current.csv.gz' : '/epss_scores-current.csv');
        if (!@rename($tmp, $file)) {
            throw new RuntimeException('No se pudo escribir el CSV de EPSS en caché.');
        }

        $handle = $isGzip ? @gzopen($file, 'rb') : @fopen($file, 'rb');
        if ($handle === false) {
            throw new RuntimeException('No se pudo abrir el CSV de EPSS.');
        }

        $db = CveDatabase::getInstance();
        $db->beginTransaction();
        try {
            $db->exec("DELETE FROM cve_epss");
            $stmt = $db->prepare(
                "INSERT OR REPLACE INTO cve_epss (cve_id, epss, percentile, score_date) VALUES (?, ?, ?, ?)"
            );

            $scoreDate = null;
            $count = 0;
            $headerSeen = false;
            $read = $isGzip ? 'gzgets' : 'fgets';

            while (($line = $read($handle)) !== false) {
                $line = trim((string)$line);
                if ($line === '') {
                    continue;
                }
                if (str_starts_with($line, '#')) {
                    if (preg_match('/score_date:([^,]+)/', $line, $m)) {
                        $scoreDate = trim($m[1]);
                    }
                    continue;
                }
                if (!$headerSeen && str_starts_with($line, 'cve,')) {
                    $headerSeen = true;
                    continue;
                }

                $parts = explode(',', $line);
                if (count($parts) < 3) {
                    continue;
                }
                $cveId = strtoupper(trim($parts[0]));
                if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
                    continue;
                }
                $epss = is_numeric($parts[1]) ? (float)$parts[1] : null;
                $percentile = is_numeric($parts[2]) ? (float)$parts[2] : null;
                $stmt->execute([$cveId, $epss, $percentile, $scoreDate ?? gmdate('Y-m-d')]);
                $count++;
            }

            $db->commit();
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $e;
        } finally {
            if ($isGzip) {
                @gzclose($handle);
            } else {
                @fclose($handle);
            }
        }

        return ['count' => $count, 'score_date' => $scoreDate ?? gmdate('Y-m-d')];
    }

    /**
     * Procesa un tramo del job. Devuelve done/token/base_url para el worker.
     */
    public function runChunk(string $token, ?float $budgetSeconds = null, ?callable $onProgress = null): array
    {
        $state = $this->state();
        if (!$state || !hash_equals((string)($state['token'] ?? ''), $token)) {
            return ['done' => true, 'error' => 'Token de sincronización inválido.'];
        }
        if (in_array((string)$state['status'], ['cancelled', 'error'], true)) {
            return ['done' => true, 'state' => $state];
        }
        if ((string)$state['status'] === 'idle' && (string)$state['phase'] === 'done') {
            return ['done' => true, 'state' => $state];
        }

        CveDatabase::query(
            "UPDATE cve_sync_state
             SET status = 'running', started_at = COALESCE(started_at, datetime('now')),
                 updated_at = datetime('now')
             WHERE id = 1 AND token = ?",
            [$token]
        );

        $state = $this->state();
        if (!$state || !hash_equals((string)($state['token'] ?? ''), $token)) {
            return ['done' => true, 'error' => 'La sincronización fue reemplazada por otra ejecución.'];
        }

        $cfg = CveClient::config();
        $pageSize = $this->resolvePageSize($cfg);
        $this->minCvss = max(0.0, min(10.0, (float)($cfg['min_cvss'] ?? 0)));
        $jobPageSize = (int)(setting_get('cve_job_page_size', (string)$pageSize));
        if ($jobPageSize >= 1 && $jobPageSize <= (int)CVE_NVD_MAX_PAGE_SIZE) {
            $pageSize = $this->clampPageSize($jobPageSize);
        }

        $this->watchlistMap = $this->watchlistCpeMap();
        if (empty($this->watchlistMap)) {
            // No hay inventario con CPE: no puede haber matches vigentes.
            if ((string)$state['status'] === 'running' && (int)$state['processed'] === 0) {
                $fresh = $this->state();
                if ($fresh && hash_equals((string)($fresh['token'] ?? ''), $token)) {
                    CveDatabase::query("DELETE FROM cve_watchlist_match");
                }
            }
        }

        $budget = $budgetSeconds === null ? (float)CVE_SYNC_BUDGET : (float)$budgetSeconds;
        $deadline = $budget > 0 ? microtime(true) + $budget : PHP_FLOAT_MAX;

        try {
            while (microtime(true) < $deadline) {
                $state = $this->state();
                if (!$state) {
                    return ['done' => true, 'error' => 'Estado de sincronización no disponible.'];
                }
                if (!hash_equals((string)($state['token'] ?? ''), $token)) {
                    return ['done' => true, 'error' => 'La sincronización fue reemplazada por otra ejecución.'];
                }
                if ((string)$state['status'] === 'cancelled') {
                    return ['done' => true, 'state' => $state];
                }
                if ((string)$state['phase'] === 'done') {
                    $this->finish((int)$state['processed'], $token);
                    return ['done' => true, 'state' => $this->state()];
                }

                if ((string)$state['phase'] === 'kev') {
                    $kevStatus = 'ok';
                    try {
                        $kev = $this->syncKev();
                        $message = 'KEV actualizado: ' . number_format((int)$kev['count']) . ' CVEs'
                            . (!empty($kev['version']) ? ' (catálogo ' . $kev['version'] . ')' : '')
                            . ' · fuente: ' . ($kev['source'] ?? 'cisa') . '.';
                        $kevRecords = (int)$kev['count'];
                    } catch (Throwable $e) {
                        $message = 'KEV no disponible: ' . substr($e->getMessage(), 0, 300);
                        $kevStatus = 'warning';
                        $kevRecords = 0;
                    }
                    $this->logEvent('kev', $kevStatus, $kevRecords, $kevStatus === 'ok' ? null : $message, (string)($state['mode'] ?? ''));
                    $this->updateState(['phase' => 'epss', 'message' => $message], $token);
                    $this->emitProgress($onProgress, [
                        'type'      => 'phase',
                        'phase'     => 'epss',
                        'message'   => $message,
                        'processed' => (int)$state['processed'],
                        'total'     => (int)$state['total'],
                        'cursor'    => (int)$state['cursor'],
                    ]);
                    continue;
                }

                if ((string)$state['phase'] === 'epss') {
                    $kevMessage = (string)($state['message'] ?? '');
                    $epssStatus = 'ok';
                    try {
                        $epss = $this->syncEpss();
                        $epssMessage = 'EPSS actualizado: ' . number_format((int)$epss['count'])
                            . ' CVEs (score ' . $epss['score_date'] . ').';
                        $epssRecords = (int)$epss['count'];
                    } catch (Throwable $e) {
                        $epssMessage = 'EPSS no disponible: ' . substr($e->getMessage(), 0, 300);
                        $epssStatus = 'warning';
                        $epssRecords = 0;
                    }
                    $this->logEvent('epss', $epssStatus, $epssRecords, $epssStatus === 'ok' ? null : $epssMessage, (string)($state['mode'] ?? ''));
                    $finalMessage = trim($kevMessage . ' ' . $epssMessage);
                    $this->updateState(['phase' => 'done', 'message' => $finalMessage], $token);
                    $this->finish((int)$state['processed'], $token, $finalMessage);
                    $this->emitProgress($onProgress, [
                        'type'      => 'phase',
                        'phase'     => 'done',
                        'message'   => $finalMessage,
                        'processed' => (int)$state['processed'],
                        'total'     => (int)$state['total'],
                        'cursor'    => (int)$state['cursor'],
                    ]);
                    return ['done' => true, 'state' => $this->state()];
                }

                $mode = (string)($state['mode'] ?? 'full');
                $pubStart = in_array($mode, ['recent', 'full'], true) ? ($state['window_start'] ?? null) : null;
                $pubEnd = in_array($mode, ['recent', 'full'], true) ? ($state['window_end'] ?? null) : null;
                $lastModStart = ($mode === 'incremental') ? ($state['window_start'] ?? null) : null;
                $lastModEnd = ($mode === 'incremental') ? ($state['window_end'] ?? null) : null;

                $virtual = null;
                $targetCpes = [];
                $targetIndex = (int)($state['target_index'] ?? 0);
                if ($mode === 'backfill') {
                    $targetCpes = json_decode((string)($state['target_cpes'] ?? '[]'), true);
                    if (!is_array($targetCpes) || empty($targetCpes)) {
                        $this->finish((int)$state['processed'], $token);
                        return ['done' => true, 'state' => $this->state()];
                    }
                    $virtual = $targetCpes[$targetIndex] ?? null;
                    if ($virtual === null) {
                        $this->finish((int)$state['processed'], $token);
                        return ['done' => true, 'state' => $this->state()];
                    }
                }

                // En tramos web acotados limitamos el timeout por petición al
                // presupuesto restante (+15 s de holgura). Así, si NVD está
                // lento, la petición falla pronto y el siguiente tramo reanuda
                // desde el cursor en lugar de bloquear la conexión web
                // durante minutos (120 s × reintentos + backoff).
                $stepClient = $this->client();
                if ($deadline < PHP_FLOAT_MAX) {
                    $stepRemaining = $deadline - microtime(true);
                    $stepClient = $stepClient
                        ->withNvdTimeout(
                            (int)max(30, min((float)CVE_NVD_TIMEOUT, $stepRemaining + 15.0))
                        )
                        // En tramos acotados el reintento fino lo hace el
                        // bucle exterior (degradación de página), no el
                        // backoff interno, que tardaría minutos en agotarse.
                        ->withMaxRetries(2);
                }

                $pageTotal = 0;
                $pageCount = 0;
                $pageStats = ['inserted' => 0, 'updated' => 0, 'skipped' => 0];
                $batch = [];
                $batchSize = 50;
                $flushBatch = function () use (&$batch, &$pageStats): void {
                    if ($batch === []) {
                        return;
                    }
                    $stats = CveDatabase::transaction(function (PDO $db) use ($batch): array {
                        return $this->processPage($db, $batch);
                    });
                    $pageStats['inserted'] += (int)$stats['inserted'];
                    $pageStats['updated']  += (int)$stats['updated'];
                    $pageStats['skipped']  += (int)$stats['skipped'];
                    $batch = [];
                };

                try {
                    // Streaming a fichero + elementos uno a uno: la página de
                    // NVD ya no se decodifica entera en memoria (un array de
                    // 2.000 CVEs puede superar 200 MB en hosting compartido).
                    $pageMeta = $stepClient->streamNvdPage(
                        (int)$state['cursor'],
                        $pageSize,
                        $pubStart !== null ? (string)$pubStart : null,
                        $pubEnd !== null ? (string)$pubEnd : null,
                        $lastModStart !== null ? (string)$lastModStart : null,
                        $lastModEnd !== null ? (string)$lastModEnd : null,
                        $virtual !== null ? (string)$virtual : null,
                        function (array $vuln) use (&$batch, $flushBatch, $batchSize): void {
                            $batch[] = $vuln;
                            if (count($batch) >= $batchSize) {
                                $flushBatch();
                            }
                        }
                    );
                    $flushBatch();
                    $pageTotal = (int)($pageMeta['total'] ?? 0);
                    $pageCount = (int)($pageMeta['count'] ?? 0);
                } catch (Throwable $e) {
                    // Timeout de transferencia: bien por tope de tiempo
                    // ("timed out ... with N bytes received") o bien por
                    // estancamiento real ("Operation too slow"). En los dos
                    // casos NVD iba descargando pero la página no cabe en el
                    // tramo: reducimos el tamaño de página, lo persistimos para
                    // los tramos siguientes y reintentamos el mismo cursor (la
                    // página no llegó a completarse, así que no se ha movido
                    // nada).
                    $msgText = $e->getMessage();
                    $timeoutSig = preg_match('/timed out after \d+ milliseconds with \d+ bytes/', $msgText) === 1
                        || str_contains($msgText, 'Operation too slow');
                    $minPage = defined('CVE_NVD_MIN_PAGE_SIZE') ? (int)CVE_NVD_MIN_PAGE_SIZE : 100;
                    if (!$timeoutSig || $pageSize <= $minPage) {
                        throw $e;
                    }
                    $oldSize = $pageSize;
                    $newSize = max($minPage, (int)floor($pageSize / 2));
                    try {
                        setting_set('cve_job_page_size', (string)$newSize);
                    } catch (Throwable $settingError) {
                        // Persistir es best-effort: seguimos con el tamaño
                        // reducido aunque falle el setting.
                    }
                    $pageSize = $this->clampPageSize($newSize);
                    $message = sprintf(
                        'NVD tarda demasiado: reduciendo la página a %s CVEs y reintentando…',
                        number_format($pageSize)
                    );
                    // Trazabilidad en cve_sync_log: cada degradación deja rastro
                    // con el motivo exacto, el cursor y los tamaños implicados.
                    $this->logEvent(
                        'nvd',
                        'warning',
                        0,
                        sprintf(
                            'NVD lento: timeout con página de %s CVEs (cursor %s); se reintenta con %s CVEs. %s',
                            number_format($oldSize),
                            number_format((int)$state['cursor']),
                            number_format($pageSize),
                            substr($msgText, 0, 300)
                        ),
                        (string)($state['mode'] ?? '')
                    );
                    $this->updateState(['message' => $message], $token);
                    $this->emitProgress($onProgress, [
                        'type'      => 'progress',
                        'phase'     => (string)$state['phase'],
                        'cursor'    => (int)$state['cursor'],
                        'total'     => (int)$state['total'],
                        'processed' => (int)$state['processed'],
                        'message'   => $message,
                    ]);
                    continue;
                }

                $cursor = (int)$state['cursor'] + $pageCount;
                $total = $pageTotal;
                $processed = (int)$state['processed'] + $pageCount;
                $inserted = (int)$state['inserted'] + (int)$pageStats['inserted'];
                $updated = (int)$state['updated'] + (int)$pageStats['updated'];
                $phase = (string)$state['phase'];
                $windowStart = $state['window_start'] ?? null;
                $windowEnd = $state['window_end'] ?? null;
                $done = false;

                if ($pageCount === 0 || ($total > 0 && $cursor >= $total) || ($total === 0 && $pageCount === 0)) {
                    if (in_array($mode, ['recent', 'full'], true)) {
                        $next = $this->nextWindow($windowEnd !== null ? (string)$windowEnd : null);
                        if ($next !== null) {
                            $windowStart = $next['start'];
                            $windowEnd = $next['end'];
                            $cursor = 0;
                            $total = 0;
                        } else {
                            $phase = 'kev';
                            $done = false;
                        }
                    } elseif ($mode === 'backfill') {
                        $targetIndex++;
                        $cursor = 0;
                        $total = 0;
                        if ($targetIndex >= count($targetCpes)) {
                            $phase = 'done';
                            $done = true;
                        }
                    } else {
                        $phase = 'kev';
                        $done = false;
                    }
                }

                if ($mode === 'recent') {
                    $message = sprintf('NVD (ventana %s → %s): %s CVEs procesados', (string)$windowStart, (string)$windowEnd, number_format($processed));
                } elseif ($mode === 'full') {
                    $message = sprintf('Reconstrucción (ventana %s → %s): %s CVEs procesados', (string)$windowStart, (string)$windowEnd, number_format($processed));
                } elseif ($mode === 'incremental') {
                    $message = sprintf('NVD incremental: %s CVEs procesados', number_format($processed));
                } elseif ($mode === 'backfill') {
                    $message = sprintf(
                        'Backfill %s (%d/%d): %s CVEs',
                        (string)$virtual,
                        min($targetIndex + 1, count($targetCpes)),
                        count($targetCpes),
                        number_format($processed)
                    );
                } else {
                    $message = sprintf('NVD: %s CVEs procesados', number_format($processed));
                }

                $this->updateState([
                    'phase'        => $phase,
                    'cursor'       => $cursor,
                    'total'        => $total,
                    'processed'    => $processed,
                    'inserted'     => $inserted,
                    'updated'      => $updated,
                    'window_start' => $windowStart,
                    'window_end'   => $windowEnd,
                    'target_index' => $targetIndex,
                    'message'      => $message,
                ], $token);

                $this->emitProgress($onProgress, [
                    'type'      => 'progress',
                    'phase'     => $phase,
                    'cursor'    => $cursor,
                    'total'     => $total,
                    'processed' => $processed,
                    'inserted'  => $inserted,
                    'updated'   => $updated,
                    'message'   => $message,
                ]);

                if ($done) {
                    $this->finish($processed, $token);
                    return ['done' => true, 'state' => $this->state()];
                }
            }

            $state = $this->state();
            return [
                'done'      => false,
                'state'     => $state,
                'token'     => $token,
                'base_url'  => (string)($state['base_url'] ?? ''),
            ];
        } catch (Throwable $e) {
            $stateNow = $this->state();
            // Contexto completo en el log y en pantalla: con qué página se
            // descargaba, en qué cursor, fase, modo y ventana temporal, para
            // poder diagnosticar el Error # sin reproducir a ciegas.
            $window = !empty($stateNow['window_start'])
                ? ', ventana=' . (string)$stateNow['window_start'] . ' → ' . (string)($stateNow['window_end'] ?? '')
                : '';
            $context = sprintf(
                ' [contexto: página=%s, cursor=%s/%s, fase=%s, modo=%s%s]',
                number_format($pageSize),
                number_format((int)($stateNow['cursor'] ?? 0)),
                number_format((int)($stateNow['total'] ?? 0)),
                ((string)($stateNow['phase'] ?? '')) !== '' ? (string)$stateNow['phase'] : '—',
                ((string)($stateNow['mode'] ?? '')) !== '' ? (string)$stateNow['mode'] : '—',
                $window
            );
            $message = substr($e->getMessage(), 0, 700) . $context;
            $errorId = $this->logEvent(
                'nvd',
                'error',
                (int)($stateNow['processed'] ?? 0),
                $message,
                (string)($stateNow['mode'] ?? '')
            );
            $display = $errorId > 0 ? 'Error #' . $errorId . ': ' . $message : $message;
            CveDatabase::query(
                "UPDATE cve_sync_state
                 SET status = 'error', message = ?, finished_at = datetime('now'), updated_at = datetime('now')
                 WHERE id = 1 AND token = ?",
                [$display, $token]
            );
            $this->emitProgress($onProgress, [
                'type'      => 'error',
                'error'     => $message,
                'error_id'  => $errorId,
                'processed' => (int)($stateNow['processed'] ?? 0),
                'total'     => (int)($stateNow['total'] ?? 0),
                'cursor'    => (int)($stateNow['cursor'] ?? 0),
                'phase'     => (string)($stateNow['phase'] ?? ''),
                'message'   => $display,
            ]);
            return [
                'done'     => true,
                'error'    => $message,
                'error_id' => $errorId,
                'state'    => $this->state(),
            ];
        }
    }

    // ============================================================
    // Procesamiento de una página
    // ============================================================

    /**
     * Aplica un lote de vulnerabilidades ya descargado (import de feeds NVD).
     *
     * Reutiliza exactamente el mismo upsert que la sincronización por API
     * (catálogo, productos, matches del inventario), dentro de una transacción.
     *
     * @param array<int, array> $vulns Elementos del feed: ['cve' => [...]]
     * @return array{inserted:int,updated:int,skipped:int}
     */
    public function applyBatch(array $vulns): array
    {
        // La sincronización por API inicializa el mapa de inventario en
        // runChunk(); el import de feeds no pasa por ahí, así que se carga
        // aquí para que los matches de "Mis CVE" se calculen igual.
        if ($this->watchlistMap === null) {
            $this->watchlistMap = $this->watchlistCpeMap();
        }
        return CveDatabase::transaction(function (PDO $db) use ($vulns): array {
            return $this->processPage($db, $vulns);
        });
    }

    private function processPage(PDO $db, array $vulns): array
    {
        $stmts = $this->prepareStatements($db);
        $inserted = 0;
        $updated = 0;
        $skipped = 0;

        foreach ($vulns as $v) {
            $cve = $v['cve'] ?? null;
            if (!is_array($cve)) {
                $skipped++;
                continue;
            }
            $result = $this->upsertCve($db, $cve, $stmts);
            if ($result === 'inserted') {
                $inserted++;
            } elseif ($result === 'updated') {
                $updated++;
            } else {
                $skipped++;
            }
        }

        return ['inserted' => $inserted, 'updated' => $updated, 'skipped' => $skipped];
    }

    private function prepareStatements(PDO $db): array
    {
        return [
            'exists' => $db->prepare("SELECT 1 FROM cve_catalog WHERE cve_id = ?"),
            'upsert' => $db->prepare(
                "INSERT INTO cve_catalog
                 (cve_id, description, description_lang, published_at, last_modified_at, vuln_status,
                  source_identifier, severity, cvss_v3_score, cvss_v3_vector, cvss_v2_score,
                  cwe_ids, references_json, products_json, nvd_url, fetched_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))
                 ON CONFLICT(cve_id) DO UPDATE SET
                    description = excluded.description,
                    description_lang = excluded.description_lang,
                    published_at = excluded.published_at,
                    last_modified_at = excluded.last_modified_at,
                    vuln_status = excluded.vuln_status,
                    source_identifier = excluded.source_identifier,
                    severity = excluded.severity,
                    cvss_v3_score = excluded.cvss_v3_score,
                    cvss_v3_vector = excluded.cvss_v3_vector,
                    cvss_v2_score = excluded.cvss_v2_score,
                    cwe_ids = excluded.cwe_ids,
                    references_json = excluded.references_json,
                    products_json = excluded.products_json,
                    nvd_url = excluded.nvd_url,
                    fetched_at = datetime('now'),
                    updated_at = datetime('now')"
            ),
            'del_products' => $db->prepare("DELETE FROM cve_product WHERE cve_id = ?"),
            'ins_product'  => $db->prepare("INSERT OR IGNORE INTO cve_product (cve_id, vendor, product) VALUES (?, ?, ?)"),
            'sel_matches'  => $db->prepare("SELECT watchlist_id FROM cve_watchlist_match WHERE cve_id = ?"),
            'del_match'    => $db->prepare("DELETE FROM cve_watchlist_match WHERE cve_id = ? AND watchlist_id = ?"),
            'upsert_match' => $db->prepare(
                "INSERT INTO cve_watchlist_match
                 (watchlist_id, cve_id, matched_cpe, matched_by, version_match, affected_versions, first_seen_at, last_seen_at)
                 VALUES (?, ?, ?, 'cpe', ?, ?, datetime('now'), datetime('now'))
                 ON CONFLICT(watchlist_id, cve_id) DO UPDATE SET
                    matched_cpe = excluded.matched_cpe,
                    matched_by = excluded.matched_by,
                    version_match = excluded.version_match,
                    affected_versions = excluded.affected_versions,
                    last_seen_at = datetime('now')"
            ),
            'upsert_kev_nvd' => $db->prepare(
                "INSERT INTO cve_kev
                 (cve_id, date_added, due_date, required_action, vulnerability_name, updated_at)
                 VALUES (?, ?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(cve_id) DO UPDATE SET
                    date_added = excluded.date_added,
                    due_date = excluded.due_date,
                    required_action = excluded.required_action,
                    vulnerability_name = excluded.vulnerability_name,
                    updated_at = datetime('now')"
            ),
        ];
    }

    /**
     * Descarga y guarda un CVE concreto bajo demanda.
     *
     * CVE.org es la fuente primaria (datos del fabricante + ADP de CISA) y NVD
     * se usa como respaldo/complemento (CPEs y métricas normalizadas). Así un
     * CVE recién publicado funciona aunque NVD aún no lo haya analizado.
     */
    public function fetchAndStoreCve(string $cveId, bool $withEnrichment = true): array
    {
        $cveId = strtoupper(trim($cveId));
        if (!preg_match('/^CVE-\d{4}-\d{4,7}$/', $cveId)) {
            throw new RuntimeException('Identificador CVE no válido.');
        }

        $client = CveClient::fromSettings();

        $orgParsed = null;
        $orgError = '';
        try {
            $orgRaw = $client->fetchCveOrg($cveId);
            if ($orgRaw !== null) {
                $orgParsed = $this->parseCveOrgRecord($orgRaw);
            }
        } catch (Throwable $e) {
            $orgError = $e->getMessage();
        }

        $nvdParsed = null;
        $nvdError = '';
        try {
            $nvdRaw = $client->fetchCve($cveId);
            if ($nvdRaw !== null) {
                $nvdParsed = $this->parseCve($nvdRaw);
            }
        } catch (Throwable $e) {
            $nvdError = $e->getMessage();
        }

        $merged = $this->mergeCveSources($orgParsed, $nvdParsed);
        if ($merged === null) {
            $detail = trim(implode(' | ', array_filter([$orgError, $nvdError])));
            throw new RuntimeException(
                'Ni CVE.org ni NVD devolvieron datos utilizables para ' . $cveId . '.'
                . ($detail !== '' ? ' (' . $detail . ')' : '')
            );
        }

        $db = CveDatabase::getInstance();
        $stmts = $this->prepareStatements($db);
        $result = $this->storeParsed($db, $merged, $stmts, true);
        if ($result === 'skipped') {
            throw new RuntimeException('Los datos de ' . $cveId . ' no son utilizables (rechazado o sin métricas).');
        }

        $hasEpss = false;
        $hasKev = false;

        // El enriquecimiento (EPSS + KEV) es opcional: al completar muchos CVEs
        // de golpe se omite para no encadenar peticiones ni descargar el KEV
        // entero varias veces.
        if (!$withEnrichment) {
            app_log('info', 'cve', 'CVE descargado bajo demanda', [
                'cve'      => $cveId,
                'result'   => $result,
                'has_epss' => false,
                'has_kev'  => false,
                'source'   => 'cve.org',
            ]);
            return [
                'success'  => true,
                'cve_id'   => $cveId,
                'result'   => $result,
                'has_epss' => false,
                'has_kev'  => false,
            ];
        }

        $epss = $client->fetchEpss($cveId);
        if ($epss !== null) {
            CveDatabase::query(
                "INSERT OR REPLACE INTO cve_epss (cve_id, epss, percentile, score_date) VALUES (?, ?, ?, ?)",
                [$cveId, $epss['epss'], $epss['percentile'], $epss['date']]
            );
            $hasEpss = true;
        }

        try {
            $already = CveDatabase::fetchOne("SELECT cve_id FROM cve_kev WHERE cve_id = ?", [$cveId]);
            if ($already === null) {
                // El catálogo KEV completo se descarga una sola vez por proceso.
                if (self::$kevCatalogCache === null) {
                    self::$kevCatalogCache = $client->fetchKevCatalog();
                }
                $kev = self::$kevCatalogCache;
                foreach ((array)($kev['data']['vulnerabilities'] ?? []) as $entry) {
                    if (!is_array($entry) || strcasecmp((string)($entry['cveID'] ?? ''), $cveId) !== 0) {
                        continue;
                    }
                    CveDatabase::query(
                        "INSERT OR REPLACE INTO cve_kev
                         (cve_id, vendor_project, product, vulnerability_name, date_added,
                          short_description, required_action, due_date, known_ransomware,
                          notes, cwes, forensic_triage, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, datetime('now'))",
                        [
                            $cveId,
                            (string)($entry['vendorProject'] ?? ''),
                            (string)($entry['product'] ?? ''),
                            (string)($entry['vulnerabilityName'] ?? ''),
                            (string)($entry['dateAdded'] ?? ''),
                            (string)($entry['shortDescription'] ?? ''),
                            (string)($entry['requiredAction'] ?? ''),
                            (string)($entry['dueDate'] ?? ''),
                            (string)($entry['knownRansomwareCampaignUse'] ?? 'Unknown'),
                            (string)($entry['notes'] ?? ''),
                            json_encode($entry['cwes'] ?? []),
                        ]
                    );
                    $hasKev = true;
                    break;
                }
            } else {
                $hasKev = true;
            }
        } catch (Throwable $e) {
            app_log('warning', 'cve', 'KEV no disponible para el CVE bajo demanda', [
                'cve'   => $cveId,
                'error' => $e->getMessage(),
            ]);
        }

        app_log('info', 'cve', 'CVE descargado bajo demanda', [
            'cve'      => $cveId,
            'result'   => $result,
            'has_epss' => $hasEpss,
            'has_kev'  => $hasKev,
        ]);

        return [
            'success'  => true,
            'cve_id'   => $cveId,
            'result'   => $result,
            'has_epss' => $hasEpss,
            'has_kev'  => $hasKev,
        ];
    }

    /**
     * Asegura que un CVE esté en el catálogo con datos utilizables.
     *
     * Si no existe, o existe pero llegó incompleto de NVD (sin descripción, sin
     * severidad y sin CVSS), se descarga desde CVE.org (con NVD de respaldo).
     * Devuelve true si queda utilizable.
     */
    public function ensureCve(string $cveId, bool $allowNetwork = true): bool
    {
        $cveId = strtoupper(trim($cveId));
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
            return false;
        }

        $row = CveDatabase::fetchOne(
            "SELECT description, severity, cvss_v3_score, cvss_v2_score FROM cve_catalog WHERE cve_id = ?",
            [$cveId]
        );
        $complete = $row !== null
            && trim((string)($row['description'] ?? '')) !== ''
            && (trim((string)($row['severity'] ?? '')) !== '' || $row['cvss_v3_score'] !== null || $row['cvss_v2_score'] !== null);
        if ($complete) {
            return true;
        }
        if (!$allowNetwork) {
            return $row !== null;
        }

        try {
            $this->fetchAndStoreCve($cveId, false);
        } catch (Throwable $e) {
            app_log('warning', 'cve', 'No se pudo completar el CVE desde CVE.org', [
                'cve'   => $cveId,
                'error' => $e->getMessage(),
            ]);
            return $row !== null;
        }

        $after = CveDatabase::fetchOne(
            "SELECT description FROM cve_catalog WHERE cve_id = ?",
            [$cveId]
        );
        return $after !== null && trim((string)($after['description'] ?? '')) !== '';
    }

    private function upsertCve(PDO $db, array $cve, array $stmts, bool $force = false): string
    {
        $parsed = $this->parseCve($cve);
        if ($parsed === null) {
            return 'skipped';
        }
        return $this->storeParsed($db, $parsed, $stmts, $force);
    }

    /**
     * Guarda un CVE ya parseado (NVD o CVE.org). Idempotente.
     *
     * @param array<string,mixed> $parsed
     */
    private function storeParsed(PDO $db, array $parsed, array $stmts, bool $force = false): string
    {
        if (!$force && $this->minCvss > 0) {
            $score = $parsed['cvss_v3_score'] ?? $parsed['cvss_v2_score'];
            if ($score !== null && (float)$score < $this->minCvss) {
                return 'skipped';
            }
        }

        $id = $parsed['cve_id'];
        $stmts['exists']->execute([$id]);
        $isUpdate = $stmts['exists']->fetchColumn() !== false;
        $stmts['exists']->closeCursor();

        $stmts['upsert']->execute([
            $id,
            $parsed['description'],
            $parsed['description_lang'],
            $parsed['published_at'],
            $parsed['last_modified_at'],
            $parsed['vuln_status'],
            $parsed['source_identifier'],
            $parsed['severity'],
            $parsed['cvss_v3_score'],
            $parsed['cvss_v3_vector'],
            $parsed['cvss_v2_score'],
            $parsed['cwe_ids'],
            $parsed['references_json'],
            $parsed['products_json'],
            $parsed['nvd_url'],
        ]);

        $stmts['del_products']->execute([$id]);
        foreach ($parsed['products'] as $product) {
            $stmts['ins_product']->execute([$id, $product['vendor'], $product['product']]);
        }

        if (!empty($parsed['kev_date'])) {
            $stmts['upsert_kev_nvd']->execute([
                $id,
                $parsed['kev_date'],
                $parsed['kev_due_date'],
                $parsed['kev_action'],
                $parsed['kev_name'],
            ]);
        }

        if (!empty($this->watchlistMap)) {
            $this->matchWatchlist($id, $parsed['cpe_matches'], $stmts);
        }

        return $isUpdate ? 'updated' : 'inserted';
    }

    private function parseCve(array $cve): ?array
    {
        $id = strtoupper(trim((string)($cve['id'] ?? '')));
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $id)) {
            return null;
        }
        if (strtolower((string)($cve['vulnStatus'] ?? '')) === 'rejected') {
            return null;
        }

        $description = '';
        $descriptionLang = 'en';
        foreach (($cve['descriptions'] ?? []) as $desc) {
            if (is_array($desc) && ($desc['lang'] ?? '') === 'es') {
                $description = (string)($desc['value'] ?? '');
                $descriptionLang = 'es';
                break;
            }
        }
        if ($description === '') {
            foreach (($cve['descriptions'] ?? []) as $desc) {
                if (is_array($desc) && ($desc['lang'] ?? '') === 'en') {
                    $description = (string)($desc['value'] ?? '');
                    $descriptionLang = 'en';
                    break;
                }
            }
        }

        $metrics = is_array($cve['metrics'] ?? null) ? $cve['metrics'] : [];
        $v31 = $this->pickMetric($metrics['cvssMetricV31'] ?? []);
        $v30 = $this->pickMetric($metrics['cvssMetricV30'] ?? []);
        $v2  = $this->pickMetric($metrics['cvssMetricV2'] ?? []);
        $v3 = $v31 ?? $v30;

        $cvssV3Score = null;
        $cvssV3Vector = null;
        $cvssV2Score = null;
        $severity = '';

        if ($v3 !== null) {
            $data = is_array($v3['cvssData'] ?? null) ? $v3['cvssData'] : [];
            $cvssV3Score = isset($data['baseScore']) ? (float)$data['baseScore'] : null;
            $cvssV3Vector = isset($data['vectorString']) ? (string)$data['vectorString'] : null;
            $severity = (string)($data['baseSeverity'] ?? $v3['baseSeverity'] ?? '');
        }
        if ($v2 !== null) {
            $data2 = is_array($v2['cvssData'] ?? null) ? $v2['cvssData'] : [];
            $cvssV2Score = isset($data2['baseScore']) ? (float)$data2['baseScore'] : null;
            if ($severity === '') {
                $severity = (string)($data2['baseSeverity'] ?? $v2['baseSeverity'] ?? '');
            }
        }

        $severity = $severity !== '' ? ucfirst(strtolower($severity)) : null;
        $scoreForSeverity = $cvssV3Score ?? $cvssV2Score;
        if ($severity === null && $scoreForSeverity !== null) {
            $severity = $scoreForSeverity >= 9.0 ? 'Critical' : ($scoreForSeverity >= 7.0 ? 'High' : ($scoreForSeverity >= 4.0 ? 'Medium' : 'Low'));
        }

        $cwes = [];
        foreach (($cve['weaknesses'] ?? []) as $weakness) {
            foreach (($weakness['description'] ?? []) as $desc) {
                $value = (string)($desc['value'] ?? '');
                if (preg_match('/^CWE-\d+$/', $value)) {
                    $cwes[$value] = true;
                }
            }
        }

        $references = [];
        foreach (($cve['references'] ?? []) as $ref) {
            $url = trim((string)($ref['url'] ?? ''));
            if ($url !== '' && filter_var($url, FILTER_VALIDATE_URL)) {
                $references[$url] = true;
                if (count($references) >= 5) {
                    break;
                }
            }
        }

        $cpeMatches = [];
        foreach (($cve['configurations'] ?? []) as $config) {
            foreach (($config['nodes'] ?? []) as $node) {
                if (is_array($node)) {
                    $this->collectCpeMatches($node, $cpeMatches);
                }
            }
        }
        $cpeMatches = array_values(array_filter(
            $cpeMatches,
            static fn(array $match): bool => !empty($match['vulnerable'])
        ));
        $cpeMatches = array_slice($cpeMatches, 0, 200);

        $products = [];
        foreach ($cpeMatches as $match) {
            $parsedCpe = $this->parseCpe((string)($match['criteria'] ?? ''));
            if ($parsedCpe === null) {
                continue;
            }
            $key = $parsedCpe['vendor'] . ':' . $parsedCpe['product'];
            $products[$key] = ['vendor' => $parsedCpe['vendor'], 'product' => $parsedCpe['product']];
        }

        return [
            'cve_id'            => $id,
            'description'       => $description,
            'description_lang'  => $descriptionLang,
            'published_at'      => isset($cve['published']) ? (string)$cve['published'] : null,
            'last_modified_at'  => isset($cve['lastModified']) ? (string)$cve['lastModified'] : null,
            'vuln_status'       => isset($cve['vulnStatus']) ? (string)$cve['vulnStatus'] : null,
            'source_identifier' => isset($cve['sourceIdentifier']) ? (string)$cve['sourceIdentifier'] : null,
            'severity'          => $severity,
            'cvss_v3_score'     => $cvssV3Score,
            'cvss_v3_vector'    => $cvssV3Vector,
            'cvss_v2_score'     => $cvssV2Score,
            'cwe_ids'           => json_encode(array_keys($cwes), JSON_UNESCAPED_SLASHES),
            'references_json'   => json_encode(array_keys($references), JSON_UNESCAPED_SLASHES),
            'products_json'     => json_encode(array_values($products), JSON_UNESCAPED_SLASHES),
            'nvd_url'           => 'https://nvd.nist.gov/vuln/detail/' . $id,
            'kev_date'          => !empty($cve['cisaExploitAdd']) ? (string)$cve['cisaExploitAdd'] : null,
            'kev_due_date'      => !empty($cve['cisaActionDue']) ? (string)$cve['cisaActionDue'] : null,
            'kev_action'        => !empty($cve['cisaRequiredAction']) ? (string)$cve['cisaRequiredAction'] : null,
            'kev_name'          => !empty($cve['cisaVulnerabilityName']) ? (string)$cve['cisaVulnerabilityName'] : null,
            'cpe_matches'       => $cpeMatches,
            'products'          => array_values($products),
        ];
    }

    /**
     * Parsea un registro oficial de CVE.org (CVE JSON 5.1).
     *
     * Fuente primaria por CVE: el contenedor `cna` lo publica el fabricante y
     * el `adp` de CISA Vulnrichment añade CVSS/CWE/CPE cuando el CNA no los
     * incluye. Devuelve la misma forma que parseCve() para poder guardarlo con
     * el mismo upsert.
     *
     * @param array<string,mixed> $record
     * @return array<string,mixed>|null
     */
    public function parseCveOrgRecord(array $record): ?array
    {
        $meta = is_array($record['cveMetadata'] ?? null) ? $record['cveMetadata'] : [];
        $id = strtoupper(trim((string)($meta['cveId'] ?? '')));
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $id)) {
            return null;
        }
        $state = strtoupper(trim((string)($meta['state'] ?? 'PUBLISHED')));
        if ($state === 'REJECTED') {
            return null;
        }

        $cna = is_array($record['containers']['cna'] ?? null) ? $record['containers']['cna'] : [];
        $adp = [];
        foreach ((array)($record['containers']['adp'] ?? []) as $container) {
            if (is_array($container)) {
                $adp[] = $container;
            }
        }
        $containers = array_merge([$cna], $adp);

        // Descripción: español si existe; si no, inglés del CNA y del ADP.
        // Los idiomas reales llegan como `en-US`, `es-ES`, etc.
        $description = '';
        $descriptionLang = 'en';
        foreach (['es', 'en'] as $wanted) {
            foreach ($containers as $container) {
                foreach ((array)($container['descriptions'] ?? []) as $desc) {
                    if (!is_array($desc)) {
                        continue;
                    }
                    $lang = strtolower(trim((string)($desc['lang'] ?? '')));
                    if ($lang !== $wanted && !str_starts_with($lang, $wanted . '-')) {
                        continue;
                    }
                    $value = trim((string)($desc['value'] ?? ''));
                    if ($value !== '') {
                        $description = $value;
                        $descriptionLang = $wanted;
                        break 3;
                    }
                }
            }
        }

        // CVSS: se prefiere v3.1 → v3.0 → v4.0 → v2.0.
        $scores = ['v31' => null, 'v30' => null, 'v4' => null, 'v2' => null];
        $metricKeys = ['cvssV3_1' => 'v31', 'cvssV3_0' => 'v30', 'cvssV4_0' => 'v4', 'cvssV2_0' => 'v2'];
        foreach ($containers as $container) {
            foreach ((array)($container['metrics'] ?? []) as $metric) {
                if (!is_array($metric)) {
                    continue;
                }
                foreach ($metricKeys as $key => $slot) {
                    if ($scores[$slot] !== null || !is_array($metric[$key] ?? null)) {
                        continue;
                    }
                    $data = $metric[$key];
                    $scores[$slot] = [
                        'score'    => isset($data['baseScore']) ? (float)$data['baseScore'] : null,
                        'vector'   => (string)($data['vectorString'] ?? ''),
                        'severity' => (string)($data['baseSeverity'] ?? ''),
                    ];
                }
            }
        }

        $primary = $scores['v31'] ?? $scores['v30'] ?? $scores['v4'];
        $cvssV3Score = $primary['score'] ?? null;
        $cvssV3Vector = $primary['vector'] ?? null;
        $cvssV2Score = $scores['v2']['score'] ?? null;
        $severity = (string)($primary['severity'] ?? ($scores['v2']['severity'] ?? ''));
        $severity = $severity !== '' ? ucfirst(strtolower($severity)) : null;
        $scoreForSeverity = $cvssV3Score ?? $cvssV2Score;
        if ($severity === null && $scoreForSeverity !== null) {
            $severity = $scoreForSeverity >= 9.0 ? 'Critical' : ($scoreForSeverity >= 7.0 ? 'High' : ($scoreForSeverity >= 4.0 ? 'Medium' : 'Low'));
        }

        // CWE (CNA + ADP).
        $cwes = [];
        foreach ($containers as $container) {
            foreach ((array)($container['problemTypes'] ?? []) as $problemType) {
                foreach ((array)($problemType['descriptions'] ?? []) as $desc) {
                    $value = (string)($desc['cweId'] ?? ($desc['description'] ?? ''));
                    if (preg_match('/CWE-\d+/i', $value, $m) === 1) {
                        $cwes[strtoupper($m[0])] = true;
                    }
                }
            }
        }

        // Referencias.
        $references = [];
        foreach ($containers as $container) {
            foreach ((array)($container['references'] ?? []) as $ref) {
                $url = trim((string)($ref['url'] ?? ''));
                if ($url !== '' && filter_var($url, FILTER_VALIDATE_URL)) {
                    $references[$url] = true;
                }
                if (count($references) >= 10) {
                    break 2;
                }
            }
        }

        // Productos y versiones afectadas (fabricante + producto) y CPEs del ADP.
        $products = [];
        $cpeMatches = [];
        foreach ($containers as $container) {
            foreach ((array)($container['affected'] ?? []) as $affected) {
                if (!is_array($affected)) {
                    continue;
                }
                $vendor = trim((string)($affected['vendor'] ?? ''));
                $product = trim((string)($affected['product'] ?? ''));
                if ($product !== '') {
                    $key = ($vendor !== '' ? $vendor : '?') . ':' . $product;
                    $products[$key] = ['vendor' => $vendor, 'product' => $product];
                }
                foreach ((array)($affected['cpes'] ?? []) as $cpe) {
                    if (is_string($cpe) && str_starts_with($cpe, 'cpe:2.3:')) {
                        $cpeMatches[] = ['criteria' => $cpe, 'vulnerable' => true, 'matchCriteriaId' => ''];
                    }
                }
            }
        }

        $published = isset($meta['datePublished']) ? (string)$meta['datePublished'] : null;
        $modified = isset($meta['dateUpdated']) ? (string)$meta['dateUpdated'] : null;
        if ($modified === null) {
            foreach ($containers as $container) {
                $stamp = (string)($container['providerMetadata']['dateUpdated'] ?? '');
                if ($stamp !== '') {
                    $modified = $stamp;
                    break;
                }
            }
        }

        $assigner = trim((string)($meta['assignerShortName'] ?? ''));

        return [
            'cve_id'            => $id,
            'description'       => $description,
            'description_lang'  => $descriptionLang,
            'published_at'      => $published,
            'last_modified_at'  => $modified,
            'vuln_status'       => $state !== '' ? ucfirst(strtolower($state)) : null,
            'source_identifier' => $assigner !== '' ? $assigner : null,
            'severity'          => $severity,
            'cvss_v3_score'     => $cvssV3Score,
            'cvss_v3_vector'    => $cvssV3Vector,
            'cvss_v2_score'     => $cvssV2Score,
            'cwe_ids'           => json_encode(array_keys($cwes), JSON_UNESCAPED_SLASHES),
            'references_json'   => json_encode(array_keys($references), JSON_UNESCAPED_SLASHES),
            'products_json'     => json_encode(array_values($products), JSON_UNESCAPED_SLASHES),
            'nvd_url'           => 'https://nvd.nist.gov/vuln/detail/' . $id,
            'kev_date'          => null,
            'kev_due_date'      => null,
            'kev_action'        => null,
            'kev_name'          => null,
            'cpe_matches'       => $cpeMatches,
            'products'          => array_values($products),
        ];
    }

    /**
     * Fusiona el registro de CVE.org con el que ya había.
     *
     * Dos políticas:
     *  - `fill` (por defecto): CVE.org solo rellena huecos (delta diario,
     *    enriquecimiento). Se conserva lo que ya hubiera.
     *  - `refresh` (revalidación): CVE.org **manda** en descripción, severidad,
     *    CVSS, estado, fechas, CWE, referencias y productos. NVD solo aporta
     *    lo que CVE.org no trae (p. ej. sus CPEs para el matching).
     *
     * @param array<string,mixed>|null $org
     * @param array<string,mixed>|null $nvd
     * @return array<string,mixed>|null
     */
    private function mergeCveSources(?array $org, ?array $nvd, string $policy = 'fill'): ?array
    {
        if ($org === null) {
            return $nvd;
        }
        if ($nvd === null) {
            return $org;
        }

        $refresh = ($policy === 'refresh');
        $out = $nvd;

        if (trim((string)($org['description'] ?? '')) !== '') {
            $out['description'] = (string)$org['description'];
            $out['description_lang'] = (string)($org['description_lang'] ?? 'en');
        }

        $orgScore = $org['cvss_v3_score'] ?? null;
        if ($orgScore !== null && ($refresh || ($out['cvss_v3_score'] ?? null) === null)) {
            $out['cvss_v3_score'] = $orgScore;
            $out['cvss_v3_vector'] = $org['cvss_v3_vector'];
        }
        $orgV2 = $org['cvss_v2_score'] ?? null;
        if ($orgV2 !== null && ($refresh || ($out['cvss_v2_score'] ?? null) === null)) {
            $out['cvss_v2_score'] = $orgV2;
        }

        $orgSeverity = trim((string)($org['severity'] ?? ''));
        if ($orgSeverity !== '' && ($refresh || trim((string)($out['severity'] ?? '')) === '')) {
            $out['severity'] = $orgSeverity;
        }

        if ($refresh && trim((string)($org['vuln_status'] ?? '')) !== '') {
            $out['vuln_status'] = (string)$org['vuln_status'];
        }
        if ($refresh && trim((string)($org['source_identifier'] ?? '')) !== '') {
            $out['source_identifier'] = (string)$org['source_identifier'];
        }

        foreach (['published_at', 'last_modified_at'] as $dateKey) {
            if ($refresh && !empty($org[$dateKey])) {
                $out[$dateKey] = $org[$dateKey];
            } elseif (trim((string)($out[$dateKey] ?? '')) === '' && !empty($org[$dateKey])) {
                $out[$dateKey] = $org[$dateKey];
            }
        }

        $orgCwes = (array)json_decode((string)($org['cwe_ids'] ?? '[]'), true);
        $dbCwes = (array)json_decode((string)($out['cwe_ids'] ?? '[]'), true);
        $cwes = $refresh ? array_merge($orgCwes, $dbCwes) : array_merge($dbCwes, $orgCwes);
        $out['cwe_ids'] = json_encode(array_values(array_unique($cwes)), JSON_UNESCAPED_SLASHES);

        $orgRefs = (array)json_decode((string)($org['references_json'] ?? '[]'), true);
        $dbRefs = (array)json_decode((string)($out['references_json'] ?? '[]'), true);
        $refs = $refresh ? array_merge($orgRefs, $dbRefs) : array_merge($dbRefs, $orgRefs);
        $out['references_json'] = json_encode(array_slice(array_values(array_unique($refs)), 0, 10), JSON_UNESCAPED_SLASHES);

        $products = [];
        $orgProducts = (array)($org['products'] ?? []);
        $dbProducts = (array)($out['products'] ?? []);
        foreach (array_merge($orgProducts, $dbProducts) as $product) {
            if (!is_array($product) || trim((string)($product['product'] ?? '')) === '') {
                continue;
            }
            $key = (string)($product['vendor'] ?? '') . ':' . (string)$product['product'];
            $products[$key] = ['vendor' => (string)($product['vendor'] ?? ''), 'product' => (string)$product['product']];
        }
        $out['products'] = array_slice(array_values($products), 0, 200);
        $out['products_json'] = json_encode($out['products'], JSON_UNESCAPED_SLASHES);

        if (empty($out['cpe_matches']) && !empty($org['cpe_matches'])) {
            $out['cpe_matches'] = $org['cpe_matches'];
        }

        return $out;
    }

    /**
     * Aplica registros CVE JSON 5.1 (CVE List V5 / CVE.org) al catálogo.
     *
     * Con `$policy = 'fill'` solo rellena huecos (delta diario); con
     * `'refresh'` CVE.org manda en los datos (revalidación). El upsert es por
     * cve_id, así que aplicar el mismo delta dos veces no duplica nada.
     *
     * @param iterable<array<string,mixed>> $records
     * @return array{checked:int,inserted:int,updated:int,skipped:int,errors:int,ids:string[]}
     */
    public function applyCveListRecords(iterable $records, ?callable $onProgress = null, string $policy = 'fill'): array
    {
        $policy = $policy === 'refresh' ? 'refresh' : 'fill';
        $result = ['checked' => 0, 'inserted' => 0, 'updated' => 0, 'skipped' => 0, 'errors' => 0, 'ids' => []];

        if ($this->watchlistMap === null) {
            $this->watchlistMap = $this->watchlistCpeMap();
        }
        $db = CveDatabase::getInstance();
        $stmts = $this->prepareStatements($db);

        foreach ($records as $record) {
            if (!is_array($record)) {
                continue;
            }
            $result['checked']++;
            try {
                $parsed = $this->parseCveOrgRecord($record);
                if ($parsed === null) {
                    $result['skipped']++;
                    continue;
                }
                $id = (string)$parsed['cve_id'];
                $existing = $this->existingParsedRow($id);
                if ($existing !== null) {
                    $parsed = $this->mergeCveSources($parsed, $existing, $policy) ?? $parsed;
                }
                $outcome = $this->storeParsed($db, $parsed, $stmts, true);
                if ($outcome === 'inserted') {
                    $result['inserted']++;
                } elseif ($outcome === 'updated') {
                    $result['updated']++;
                } else {
                    $result['skipped']++;
                }
                // La lista de ids es para depurar; se acota para no inflar
                // respuestas ni logs con el snapshot completo.
                if (count($result['ids']) < 200) {
                    $result['ids'][] = $id;
                }
                if ($onProgress !== null) {
                    $onProgress($result);
                }
            } catch (Throwable $e) {
                $result['errors']++;
                app_log('warning', 'cve', 'No se pudo aplicar un CVE de CVE List V5', [
                    'error' => $e->getMessage(),
                ]);
            }
        }

        return $result;
    }

    /**
     * Completa desde CVE.org los CVEs del catálogo que llegaron incompletos de
     * NVD (sin descripción o sin nota). Pensado para cron/tandas acotadas.
     *
     * @return array{checked:int,updated:int,missing:int,errors:int}
     */
    public function enrichIncomplete(int $limit = 200): array
    {
        $limit = max(1, min(2000, $limit));
        $rows = CveDatabase::fetchAll(
            "SELECT cve_id FROM cve_catalog
             WHERE description IS NULL OR TRIM(description) = ''
                OR (cvss_v3_score IS NULL AND cvss_v2_score IS NULL)
                OR cwe_ids IS NULL OR TRIM(cwe_ids) IN ('', '[]')
             ORDER BY COALESCE(last_modified_at, published_at, '') DESC
             LIMIT ?",
            [$limit]
        );

        $result = ['checked' => 0, 'updated' => 0, 'missing' => 0, 'errors' => 0];
        if ($rows === []) {
            return $result;
        }

        if ($this->watchlistMap === null) {
            $this->watchlistMap = $this->watchlistCpeMap();
        }
        $client = $this->client();
        $db = CveDatabase::getInstance();
        $stmts = $this->prepareStatements($db);

        foreach ($rows as $row) {
            $cveId = strtoupper((string)($row['cve_id'] ?? ''));
            if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
                continue;
            }
            $result['checked']++;
            $org = $client->fetchCveOrg($cveId);
            if ($org === null) {
                $result['missing']++;
                continue;
            }
            $parsed = $this->parseCveOrgRecord($org);
            if ($parsed === null) {
                $result['missing']++;
                continue;
            }
            $existing = $this->existingParsedRow($cveId);
            if ($existing !== null) {
                $parsed = $this->mergeCveSources($parsed, $existing, 'refresh') ?? $parsed;
            }
            try {
                $this->storeParsed($db, $parsed, $stmts, true);
                $result['updated']++;
            } catch (Throwable $e) {
                $result['errors']++;
            }
        }

        return $result;
    }

    /**
     * Revalida el catálogo contra CVE.org: vuelve a pedir cada CVE (API
     * cveawg) y aplica la política `refresh` (CVE.org manda).
     *
     * Reanudable: guarda el último cve_id procesado en `cve_refresh_cursor`.
     * Pensado para cron/CLI con tandas (`--refresh-all=200`).
     *
     * @return array{checked:int,updated:int,missing:int,errors:int,cursor:string,done:bool}
     */
    public function refreshAll(int $limit = 200, bool $reset = false, ?callable $onProgress = null): array
    {
        $limit = max(1, min(5000, $limit));
        $cursor = $reset ? '' : (string)setting_get('cve_refresh_cursor', '');
        if ($reset) {
            setting_set('cve_refresh_cursor', '');
        }

        $rows = CveDatabase::fetchAll(
            "SELECT cve_id FROM cve_catalog WHERE cve_id > ? ORDER BY cve_id LIMIT ?",
            [$cursor, $limit]
        );

        $result = ['checked' => 0, 'updated' => 0, 'missing' => 0, 'errors' => 0, 'cursor' => $cursor, 'done' => false];
        if ($rows === []) {
            $result['done'] = true;
            return $result;
        }

        if ($this->watchlistMap === null) {
            $this->watchlistMap = $this->watchlistCpeMap();
        }
        $client = $this->client();
        $db = CveDatabase::getInstance();
        $stmts = $this->prepareStatements($db);

        foreach ($rows as $row) {
            $cveId = strtoupper((string)($row['cve_id'] ?? ''));
            if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
                $cursor = $cveId !== '' ? $cveId : $cursor;
                continue;
            }
            $result['checked']++;

            $org = $client->fetchCveOrg($cveId);
            if ($org === null) {
                $result['missing']++;
                $cursor = $cveId;
                continue;
            }
            $parsed = $this->parseCveOrgRecord($org);
            if ($parsed === null) {
                $result['missing']++;
                $cursor = $cveId;
                continue;
            }
            $existing = $this->existingParsedRow($cveId);
            if ($existing !== null) {
                $parsed = $this->mergeCveSources($parsed, $existing, 'refresh') ?? $parsed;
            }
            try {
                $this->storeParsed($db, $parsed, $stmts, true);
                $result['updated']++;
            } catch (Throwable $e) {
                $result['errors']++;
            }
            $cursor = $cveId;
            if ($onProgress !== null) {
                $onProgress($result);
            }
        }

        setting_set('cve_refresh_cursor', $cursor);
        $result['cursor'] = $cursor;
        $result['done'] = count($rows) < $limit;
        return $result;
    }

    /**
     * Revalida un conjunto concreto de CVEs contra CVE.org (una petición por
     * CVE). Es la función que usan los informes al crearse o actualizarse y la
     * ficha del CVE: siempre parte de los datos oficiales actuales.
     *
     * @param string[] $cveIds
     * @return array{checked:int,updated:int,missing:int,errors:int}
     */
    public function refreshCves(array $cveIds, string $policy = 'refresh'): array
    {
        $policy = $policy === 'fill' ? 'fill' : 'refresh';
        $ids = [];
        foreach ($cveIds as $id) {
            $id = strtoupper(trim((string)$id));
            if (preg_match('/^CVE-\d{4}-\d{4,}$/', $id)) {
                $ids[$id] = true;
            }
        }

        $result = ['checked' => 0, 'updated' => 0, 'missing' => 0, 'errors' => 0];
        if ($ids === []) {
            return $result;
        }

        if ($this->watchlistMap === null) {
            $this->watchlistMap = $this->watchlistCpeMap();
        }
        $client = $this->client();
        $db = CveDatabase::getInstance();
        $stmts = $this->prepareStatements($db);

        foreach (array_keys($ids) as $cveId) {
            $result['checked']++;
            $org = $client->fetchCveOrg($cveId);
            if ($org === null) {
                $result['missing']++;
                continue;
            }
            $parsed = $this->parseCveOrgRecord($org);
            if ($parsed === null) {
                $result['missing']++;
                continue;
            }
            $existing = $this->existingParsedRow($cveId);
            if ($existing !== null) {
                $parsed = $this->mergeCveSources($parsed, $existing, $policy) ?? $parsed;
            }
            try {
                $this->storeParsed($db, $parsed, $stmts, true);
                $result['updated']++;
            } catch (Throwable $e) {
                $result['errors']++;
            }
        }

        return $result;
    }

    /**
     * Revalida los CVEs que importan ahora: los de informes IA y los que casan
     * con el inventario (y no se han tocado en el último día). Es la tanda
     * corta que ejecuta «Actualizar catálogo» para responder rápido.
     *
     * @return array{checked:int,updated:int,missing:int,errors:int}
     */
    public function refreshPriority(int $limit = 15): array
    {
        $limit = max(1, min(100, $limit));
        $rows = CveDatabase::fetchAll(
            "SELECT c.cve_id
             FROM cve_catalog c
             WHERE (c.updated_at IS NULL OR c.updated_at < datetime('now', '-1 day'))
               AND (c.cve_id IN (SELECT cve_id FROM cve_ai_report_items)
                    OR c.cve_id IN (SELECT cve_id FROM cve_watchlist_match))
             ORDER BY COALESCE(c.updated_at, '') ASC
             LIMIT ?",
            [$limit]
        );
        $ids = [];
        foreach ($rows as $row) {
            $ids[] = (string)$row['cve_id'];
        }
        return $this->refreshCves($ids);
    }

    /**
     * Fila actual del catálogo con la forma que espera mergeCveSources().
     *
     * @return array<string,mixed>|null
     */
    private function existingParsedRow(string $cveId): ?array
    {
        $row = CveDatabase::fetchOne(
            "SELECT description, description_lang, published_at, last_modified_at, vuln_status,
                    source_identifier, severity, cvss_v3_score, cvss_v3_vector, cvss_v2_score,
                    cwe_ids, references_json, products_json, nvd_url
             FROM cve_catalog WHERE cve_id = ?",
            [$cveId]
        );
        if ($row === null) {
            return null;
        }
        $products = json_decode((string)($row['products_json'] ?? '[]'), true);

        return [
            'cve_id'            => $cveId,
            'description'       => (string)($row['description'] ?? ''),
            'description_lang'  => (string)($row['description_lang'] ?? 'en'),
            'published_at'      => $row['published_at'] ?? null,
            'last_modified_at'  => $row['last_modified_at'] ?? null,
            'vuln_status'       => $row['vuln_status'] ?? null,
            'source_identifier' => $row['source_identifier'] ?? null,
            'severity'          => $row['severity'] ?? null,
            'cvss_v3_score'     => $row['cvss_v3_score'],
            'cvss_v3_vector'    => $row['cvss_v3_vector'] ?? null,
            'cvss_v2_score'     => $row['cvss_v2_score'],
            'cwe_ids'           => (string)($row['cwe_ids'] ?? '[]'),
            'references_json'   => (string)($row['references_json'] ?? '[]'),
            'products_json'     => (string)($row['products_json'] ?? '[]'),
            'products'          => is_array($products) ? $products : [],
            'nvd_url'           => (string)($row['nvd_url'] ?? ('https://nvd.nist.gov/vuln/detail/' . $cveId)),
            'kev_date'          => null,
            'kev_due_date'      => null,
            'kev_action'        => null,
            'kev_name'          => null,
            'cpe_matches'       => [],
        ];
    }

    private function pickMetric(array $metrics): ?array
    {
        if (empty($metrics)) {
            return null;
        }
        foreach ($metrics as $metric) {
            if (is_array($metric) && ($metric['type'] ?? '') === 'Primary') {
                return $metric;
            }
        }
        return is_array($metrics[0] ?? null) ? $metrics[0] : null;
    }

    private function collectCpeMatches(array $node, array &$out, int $depth = 0): void
    {
        if ($depth > 10 || count($out) >= 200) {
            return;
        }
        foreach (($node['cpeMatch'] ?? []) as $match) {
            if (is_array($match)) {
                $out[] = $match;
            }
        }
        foreach (($node['children'] ?? []) as $child) {
            if (is_array($child)) {
                $this->collectCpeMatches($child, $out, $depth + 1);
            }
        }
    }

    // ============================================================
    // Matching contra el inventario
    // ============================================================

    private function watchlistCpeMap(): array
    {
        $rows = CveDatabase::fetchAll(
            "SELECT w.id, w.name, w.version, c.cpe_name
             FROM software_watchlist w
             JOIN software_cpe c ON c.watchlist_id = w.id
             WHERE w.is_active = 1"
        );

        $map = [];
        foreach ($rows as $row) {
            $cpe = $this->parseCpe((string)($row['cpe_name'] ?? ''));
            if ($cpe === null) {
                continue;
            }
            $key = $cpe['vendor'] . ':' . $cpe['product'];
            $map[$key][] = [
                'watchlist_id' => (int)$row['id'],
                'name'         => (string)$row['name'],
                'version'      => (string)($row['version'] ?? ''),
                'cpe'          => (string)$row['cpe_name'],
            ];
        }
        return $map;
    }

    private function matchWatchlist(string $cveId, array $cpeMatches, array $stmts): int
    {
        if (empty($this->watchlistMap) || empty($cpeMatches)) {
            return 0;
        }

        $byWatchlist = [];
        $priority = ['unknown' => 0, 'all' => 1, 'range' => 2, 'exact' => 3];

        foreach ($cpeMatches as $match) {
            $parsed = $this->parseCpe((string)($match['criteria'] ?? ''));
            if ($parsed === null) {
                continue;
            }
            $key = $parsed['vendor'] . ':' . $parsed['product'];
            if (!isset($this->watchlistMap[$key])) {
                continue;
            }
            foreach ($this->watchlistMap[$key] as $watch) {
                $versionMatch = $this->versionMatch($watch['version'], $match, $parsed);
                if ($versionMatch === false) {
                    continue;
                }
                $wid = (int)$watch['watchlist_id'];
                if (!isset($byWatchlist[$wid])) {
                    $byWatchlist[$wid] = [
                        'version_match' => $versionMatch,
                        'matched_cpe'   => (string)($match['criteria'] ?? ''),
                        'affected'      => [],
                    ];
                } elseif (($priority[$versionMatch] ?? 0) > ($priority[$byWatchlist[$wid]['version_match']] ?? 0)) {
                    $byWatchlist[$wid]['version_match'] = $versionMatch;
                }
                $criteria = (string)($match['criteria'] ?? '');
                if ($criteria !== '') {
                    $byWatchlist[$wid]['affected'][$criteria] = true;
                }
            }
        }

        if (empty($byWatchlist)) {
            // No borramos matches antiguos aquí: la reconciliación principal
            // se hace al editar el producto (CPE/versión) y en el backfill.
            return 0;
        }

        $stmts['sel_matches']->execute([$cveId]);
        $existing = array_map('intval', $stmts['sel_matches']->fetchAll(PDO::FETCH_COLUMN));
        $stmts['sel_matches']->closeCursor();

        foreach ($existing as $watchedId) {
            if (!isset($byWatchlist[$watchedId])) {
                $stmts['del_match']->execute([$cveId, $watchedId]);
            }
        }

        foreach ($byWatchlist as $watchedId => $data) {
            $affected = array_slice(array_keys($data['affected']), 0, 20);
            $stmts['upsert_match']->execute([
                $watchedId,
                $cveId,
                $data['matched_cpe'],
                $data['version_match'],
                json_encode($affected, JSON_UNESCAPED_SLASHES),
            ]);
        }

        return count($byWatchlist);
    }

    private function versionMatch(string $watchVersion, array $match, array $parsed): string|false
    {
        if ($watchVersion === '') {
            return 'all';
        }

        $cpeVersion = (string)($parsed['version'] ?? '*');
        if ($cpeVersion !== '' && $cpeVersion !== '*' && $cpeVersion !== '-') {
            return version_compare($watchVersion, $cpeVersion, '==') ? 'exact' : false;
        }

        $startInc = $match['versionStartIncluding'] ?? null;
        $startExc = $match['versionStartExcluding'] ?? null;
        $endInc   = $match['versionEndIncluding'] ?? null;
        $endExc   = $match['versionEndExcluding'] ?? null;

        if ($startInc !== null || $startExc !== null || $endInc !== null || $endExc !== null) {
            if ($startInc !== null && version_compare($watchVersion, (string)$startInc, '<')) {
                return false;
            }
            if ($startExc !== null && version_compare($watchVersion, (string)$startExc, '<=')) {
                return false;
            }
            if ($endInc !== null && version_compare($watchVersion, (string)$endInc, '>')) {
                return false;
            }
            if ($endExc !== null && version_compare($watchVersion, (string)$endExc, '>=')) {
                return false;
            }
            return 'range';
        }

        return 'all';
    }

    private function parseCpe(string $cpe): ?array
    {
        $cpe = trim($cpe);
        if (!str_starts_with($cpe, 'cpe:2.3:')) {
            return null;
        }
        $parts = explode(':', $cpe);
        if (count($parts) < 5) {
            return null;
        }
        $part = strtolower($parts[2]);
        if (!in_array($part, ['a', 'o'], true)) {
            return null;
        }
        $vendor = strtolower($parts[3]);
        $product = strtolower($parts[4]);
        if ($vendor === '' || $product === '' || $vendor === '*' || $product === '*' || $vendor === '-' || $product === '-') {
            return null;
        }
        return [
            'part'    => $part,
            'vendor'  => $vendor,
            'product' => $product,
            'version' => $parts[5] ?? '*',
        ];
    }

    // ============================================================
    // Estado auxiliar
    // ============================================================

    private function nextWindow(?string $currentEnd): ?array
    {
        if ($currentEnd === null || $currentEnd === '') {
            return null;
        }
        $end = strtotime($currentEnd);
        if ($end === false) {
            return null;
        }
        $now = time();
        if ($end >= $now) {
            return null;
        }
        $nextStart = $end;
        $nextEnd = min($nextStart + (119 * 86400), $now);
        if ($nextEnd <= $nextStart) {
            return null;
        }
        return [
            'start' => gmdate('Y-m-d\TH:i:s\Z', $nextStart),
            'end'   => gmdate('Y-m-d\TH:i:s\Z', $nextEnd),
        ];
    }

    private function finish(int $processed, ?string $token = null, ?string $message = null): void
    {
        $state = $this->state();
        $mode = (string)($state['mode'] ?? '');

        // Registrar el cierre del job en el log visible (una sola vez).
        if ($state !== null && (string)($state['status'] ?? '') !== 'idle') {
            $source = $mode === 'backfill' ? 'backfill' : ($mode === 'kev' ? 'kev' : 'nvd');
            $this->logEvent($source, 'ok', $processed, null, $mode);
        }

        if (in_array($mode, ['full', 'recent', 'incremental'], true)) {
            try {
                setting_set('cve_catalog_initialized', '1');
            } catch (Throwable $e) {
                // No bloquear el cierre del job por un fallo de settings.
            }
        }

        $sql = "UPDATE cve_sync_state
             SET status = 'idle', phase = 'done', token = '', base_url = '',
                 message = ?, finished_at = datetime('now'), last_success_at = datetime('now'),
                 target_watchlist_id = NULL, target_cpes = NULL, target_index = 0,
                 updated_at = datetime('now')
             WHERE id = 1";
        $finalMessage = ($message !== null && $message !== '')
            ? $message
            : sprintf('Catálogo actualizado: %s CVEs procesados.', number_format($processed));
        $params = [$finalMessage];
        if ($token !== null) {
            $sql .= " AND token = ?";
            $params[] = $token;
        }
        CveDatabase::query($sql, $params);
    }

    private function updateState(array $fields, ?string $token = null): void
    {
        $allowed = [
            'status', 'phase', 'cursor', 'total', 'processed', 'inserted', 'updated',
            'window_start', 'window_end', 'message', 'started_at', 'finished_at', 'last_success_at',
            'target_index',
        ];
        $sets = [];
        $params = [];
        foreach ($fields as $key => $value) {
            if (!in_array($key, $allowed, true)) {
                continue;
            }
            $sets[] = $key . ' = ?';
            $params[] = $value;
        }
        if (empty($sets)) {
            return;
        }
        $sets[] = "updated_at = datetime('now')";
        $sql = "UPDATE cve_sync_state SET " . implode(', ', $sets) . " WHERE id = 1";
        if ($token !== null) {
            $sql .= " AND token = ?";
            $params[] = $token;
        }
        CveDatabase::query($sql, $params);
    }

    /**
     * Escribe una entrada en cve_sync_log y devuelve su id (nº de error).
     */
    private function logEvent(string $source, string $status, int $records, ?string $error = null, string $mode = ''): int
    {
        try {
            CveDatabase::query(
                "INSERT INTO cve_sync_log (source, mode, status, records, error, started_at, finished_at)
                 VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now'))",
                [$source, $mode !== '' ? $mode : null, $status, $records, $error]
            );
            return (int)CveDatabase::getInstance()->lastInsertId();
        } catch (Throwable $e) {
            return 0;
        }
    }

    private function emitProgress(?callable $onProgress, array $payload): void
    {
        if ($onProgress === null) {
            return;
        }
        try {
            $onProgress($payload);
        } catch (Throwable $e) {
            // La salida de progreso nunca debe tumbar la sincronización.
        }
    }

    /**
     * Tamaño de página efectivo: setting guardado, migración única a 2000 y
     * degradación a 1000 si memory_limit es menor de 256 MB.
     */
    private function resolvePageSize(array $cfg): int
    {
        $configured = (int)($cfg['nvd_page_size'] ?? CVE_NVD_PAGE_SIZE);

        try {
            if ((string)setting_get('cve_page_size_v278', '0') !== '1') {
                $configured = (int)CVE_NVD_PAGE_SIZE;
                setting_set('cve_nvd_page_size', (string)$configured);
                setting_set('cve_page_size_v278', '1');
            }
        } catch (Throwable $e) {
            // No bloquear el arranque por un fallo de settings.
        }

        return $this->clampPageSize($configured);
    }

    private function clampPageSize(int $size): int
    {
        return self::pageSizeForMemory($size, $this->memoryLimitBytes());
    }

    /**
     * Tamaño de página según el memory_limit del proceso (puro, testeable).
     *
     * El streaming de CveClient::streamNvdPage ya evita cargar la página
     * entera, pero en hosting compartido conviene además acotar el lote:
     * <128 MB → 100 · <256 MB → 250 · <512 MB → 500 · ≥512 MB → el máximo.
     */
    public static function pageSizeForMemory(int $configured, int $memoryBytes): int
    {
        $max = defined('CVE_NVD_MAX_PAGE_SIZE') ? (int)CVE_NVD_MAX_PAGE_SIZE : 2000;
        $size = max(1, min($max, $configured));
        if ($memoryBytes <= 0) {
            return $size;
        }
        if ($memoryBytes < 134217728) {       // < 128 MB
            return min($size, 100);
        }
        if ($memoryBytes < 268435456) {       // < 256 MB
            return min($size, 250);
        }
        if ($memoryBytes < 536870912) {       // < 512 MB
            return min($size, 500);
        }
        return $size;
    }

    private function memoryLimitBytes(): int
    {
        $raw = trim((string)ini_get('memory_limit'));
        if ($raw === '' || $raw === '-1') {
            return 0;
        }
        $unit = strtolower(substr($raw, -1));
        $value = (float)$raw;
        return (int)match ($unit) {
            'g'     => $value * 1073741824,
            'm'     => $value * 1048576,
            'k'     => $value * 1024,
            default => $value,
        };
    }

    /**
     * Información del tamaño de página y del rate limit para Admin → APIs.
     */
    public static function pageSizeStatus(): array
    {
        $cfg = CveClient::config();
        $configured = max(1, min((int)CVE_NVD_MAX_PAGE_SIZE, (int)($cfg['nvd_page_size'] ?? CVE_NVD_PAGE_SIZE)));

        $self = new self();
        $effective = $self->clampPageSize($configured);
        $memory = $self->memoryLimitBytes();
        $client = CveClient::fromSettings();

        return [
            'configured' => $configured,
            'effective'  => $effective,
            'memory'     => $memory,
            'degraded'   => $effective < $configured,
            'has_key'    => $client->hasApiKey(),
            'rate_max'   => $client->effectiveRateLimit(),
            'rate_window'=> $client->rateWindowSeconds(),
        ];
    }

    /**
     * Cuenta los CVEs modificados en [from, to] para decidir si arrancar la
     * sincronización incremental.
     *
     * @return int|null  Número de CVEs, o null si la sonda no es concluyente
     *                   (red, rate limit, JSON inesperado o sonda desactivada).
     *                   En ese caso el sync continúa como siempre.
     */
    protected function probeNewCves(int $fromTs, int $toTs): ?int
    {
        if (!defined('CVE_PROBE') || CVE_PROBE === false) {
            return null;
        }
        if ($fromTs <= 0 || $toTs <= $fromTs) {
            return null;
        }

        $client = CveClient::fromSettings();
        $res = $client->countModified(
            gmdate('Y-m-d\TH:i:s\Z', $fromTs),
            gmdate('Y-m-d\TH:i:s\Z', $toTs)
        );

        if (empty($res['ok'])) {
            app_log('info', 'cve_probe', 'Sonda de novedades sin concluir; se continúa con el sync', [
                'error' => (string)($res['error'] ?? ''),
            ]);
            return null;
        }

        return (int)($res['total'] ?? 0);
    }

    /**
     * Guarda el resultado de la sonda para diagnóstico (no toca el estado
     * de la sincronización).
     */
    private function rememberProbe(int $total): void
    {
        try {
            setting_set('cve_probe_last_at', date('c'));
            setting_set('cve_probe_last_total', (string)$total);
        } catch (Throwable $e) {
            // Diagnóstico best-effort: nunca debe romper el arranque.
        }
    }

    private function dbTime(?string $value): int
    {
        if ($value === null || $value === '') {
            return 0;
        }
        $ts = str_contains($value, 'T') || str_ends_with($value, 'Z')
            ? strtotime($value)
            : strtotime($value . ' UTC');
        return $ts === false ? 0 : $ts;
    }

    private function baseUrl(): string
    {
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https');

        $base = rtrim(base_url(''), '/');
        if (preg_match('#^https?://#i', $base)) {
            // Si la petición actual es HTTPS pero APP_URL está en HTTP, el
            // worker debe llamarse por HTTPS para no recibir un 301.
            if ($isHttps && str_starts_with(strtolower($base), 'http://')) {
                $base = 'https://' . substr($base, 7);
            }
            return $base;
        }

        $scheme = $isHttps ? 'https' : 'http';
        $host = (string)($_SERVER['HTTP_HOST'] ?? '');
        return $host !== '' ? $scheme . '://' . $host : '';
    }
}
