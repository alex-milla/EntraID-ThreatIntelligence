<?php
/**
 * CveClient — cliente HTTP para las fuentes públicas de CVEs.
 * Prueba NVD, CPE, CISA KEV (con mirror) y EPSS; también descarga páginas NVD.
 */

declare(strict_types=1);

class CveClient
{
    private string $nvdUrl;
    private string $cpeUrl;
    private string $nvdKey;
    private string $kevUrl;
    private string $kevFallbackUrl;
    private string $epssUrl;
    private int $timeout;
    private int $rateWindow;
    private int $rateMax;
    private int $maxRetries;
    private int $nvdTimeout;
    private int $lastNvdAttempts = 0;

    /** Marcas de tiempo (microtime) de las últimas peticiones a NVD. */
    private array $nvdRequestTimes = [];
    private bool $throttlePrimed = false;

    public function __construct(array $config = [])
    {
        $this->nvdUrl = (string)($config['nvd_url'] ?? CVE_NVD_URL);
        $this->cpeUrl = (string)($config['cpe_url'] ?? CVE_CPE_URL);
        $this->nvdKey = (string)($config['nvd_api_key'] ?? '');
        $this->kevUrl = (string)($config['kev_url'] ?? CVE_KEV_URL);
        $this->kevFallbackUrl = (string)($config['kev_fallback_url'] ?? CVE_KEV_FALLBACK_URL);
        $this->epssUrl = (string)($config['epss_url'] ?? CVE_EPSS_CSV_URL);
        $this->timeout = (int)($config['timeout'] ?? 45);
        $this->rateWindow = max(1, (int)($config['rate_window'] ?? CVE_NVD_RATE_WINDOW));
        $this->rateMax = max(0, (int)($config['rate_max'] ?? CVE_NVD_RATE_MAX));
        $this->maxRetries = max(1, (int)($config['max_retries'] ?? CVE_SYNC_MAX_RETRIES));
        $this->nvdTimeout = max(10, (int)($config['nvd_timeout'] ?? CVE_NVD_TIMEOUT));
    }

    /**
     * Configuración efectiva: settings de la BD con fallback a constantes.
     */
    public static function config(): array
    {
        return [
            'source'          => (string)setting_get('cve_source', 'cvelist'),
            'nvd_url'         => (string)setting_get('cve_nvd_url', CVE_NVD_URL),
            'cpe_url'         => (string)setting_get('cve_cpe_url', CVE_CPE_URL),
            'nvd_api_key'     => (string)setting_get('cve_nvd_api_key', CVE_NVD_API_KEY),
            'nvd_page_size'   => (int)setting_get('cve_nvd_page_size', CVE_NVD_PAGE_SIZE),
            'scope'           => (string)setting_get('cve_scope', 'full'),
            'recent_years'    => (int)setting_get('cve_recent_years', 3),
            'min_cvss'        => (float)setting_get('cve_min_cvss', 0),
            'kev_url'         => (string)setting_get('cve_kev_url', CVE_KEV_URL),
            'kev_fallback_url'=> (string)setting_get('cve_kev_fallback_url', CVE_KEV_FALLBACK_URL),
            'epss_url'        => (string)setting_get('cve_epss_url', CVE_EPSS_CSV_URL),
            'auto_sync'       => (int)setting_get('cve_auto_sync', 1),
            'interval_hours'  => (int)setting_get('cve_interval_hours', 24),
            'rate_window'     => (int)CVE_NVD_RATE_WINDOW,
            'rate_max'        => (int)CVE_NVD_RATE_MAX,
            'max_retries'     => (int)CVE_SYNC_MAX_RETRIES,
            'nvd_timeout'     => (int)CVE_NVD_TIMEOUT,
        ];
    }

    public static function fromSettings(): self
    {
        return new self(self::config());
    }

    public function hasApiKey(): bool
    {
        return $this->nvdKey !== '';
    }

    /**
     * Copia del cliente con otro timeout por petición a NVD.
     *
     * Lo usa CveSync::runChunk en tramos web acotados: limitar el timeout al
     * presupuesto restante (+15 s de holgura) hace que la petición falle
     * rápido y el tramo siguiente reanude desde el cursor, en vez de bloquear
     * la conexión web durante minutos si NVD está lento.
     */
    public function withNvdTimeout(int $seconds): self
    {
        $clone = clone $this;
        $clone->nvdTimeout = max(10, min(300, $seconds));
        return $clone;
    }

    /**
     * Copia del cliente con otro número de reintentos por petición a NVD.
     *
     * Los tramos web acotados usan 2 en lugar de 4: el reintento "inteligente"
     * en ese contexto es el bucle exterior de CveSync::runChunk (que degrada
     * el tamaño de página ante timeouts), no el backoff interno, que tardaría
     * minutos en agotarse y quemaría el tramo entero.
     */
    public function withMaxRetries(int $retries): self
    {
        $clone = clone $this;
        $clone->maxRetries = max(1, min(8, $retries));
        return $clone;
    }

    /**
     * Sondeo rápido a NVD: una sola petición, sin reintentos ni backoff.
     *
     * Sirve para comprobar que la API externa responde antes de crear un job
     * de sincronización que moriría en el primer tramo. No toca el estado.
     *
     * @return array{ok:bool,http:int,error:string}
     */
    public function probeNvd(int $timeout = 20): array
    {
        try {
            if (!self::isSafeUrl($this->nvdUrl)) {
                return ['ok' => false, 'http' => 0, 'error' => 'URL de NVD no válida (se requiere HTTPS público).'];
            }

            $sep = str_contains($this->nvdUrl, '?') ? '&' : '?';
            $url = $this->nvdUrl . $sep . 'resultsPerPage=1&noRejected';
            $headers = ['Accept: application/json'];
            if ($this->nvdKey !== '') {
                $headers[] = 'apiKey: ' . $this->nvdKey;
            }

            $res = $this->httpGet($url, $headers, max(5, $timeout), false);
            $http = (int)($res['http'] ?? 0);
            if ($http === 200) {
                return ['ok' => true, 'http' => 200, 'error' => ''];
            }

            $detail = trim((string)($res['error'] ?? ''));
            $message = $http === 0
                ? ('NVD no responde' . ($detail !== '' ? ': ' . $detail : ''))
                : ('NVD respondió HTTP ' . $http . ($http === 429 ? ' (rate limit)' : ''));
            return ['ok' => false, 'http' => $http, 'error' => $message];
        } catch (Throwable $e) {
            return ['ok' => false, 'http' => 0, 'error' => 'No se pudo conectar con NVD: ' . $e->getMessage()];
        }
    }

    /**
     * URL de la consulta de conteo de CVEs modificados en una ventana.
     * No descarga catálogo: `resultsPerPage=1` y el total viene en `totalResults`.
     */
    public static function modifiedCountUrl(string $baseUrl, string $fromIso, string $toIso): string
    {
        $sep = str_contains($baseUrl, '?') ? '&' : '?';

        return $baseUrl . $sep . http_build_query([
            'resultsPerPage'   => 1,
            'startIndex'       => 0,
            'lastModStartDate' => $fromIso,
            'lastModEndDate'   => $toIso,
        ]) . '&noRejected';
    }

    /**
     * Extrae `totalResults` de una respuesta de NVD API 2.0.
     * Devuelve null si el JSON no es válido o no trae el campo.
     */
    public static function totalFromJson(string $body): ?int
    {
        $data = json_decode($body, true);
        if (!is_array($data) || !array_key_exists('totalResults', $data)) {
            return null;
        }

        return max(0, (int)$data['totalResults']);
    }

    /**
     * Cuenta los CVEs modificados en [from, to] con una sola petición (~5 KB).
     *
     * Sirve para decidir si arrancar una sincronización incremental: si el
     * total es 0 no hay nada que descargar y se evita el crawl completo.
     * No lanza excepciones: cualquier fallo devuelve ok=false para que el
     * llamante decida (el sync debe poder continuar como siempre).
     *
     * @return array{ok:bool,total:int,http:int,error:string}
     */
    public function countModified(string $fromIso, string $toIso, int $timeout = 20): array
    {
        try {
            if (!self::isSafeUrl($this->nvdUrl)) {
                return ['ok' => false, 'total' => 0, 'http' => 0, 'error' => 'URL de NVD no válida (se requiere HTTPS público).'];
            }

            $url = self::modifiedCountUrl($this->nvdUrl, $fromIso, $toIso);
            $headers = ['Accept: application/json'];
            if ($this->nvdKey !== '') {
                $headers[] = 'apiKey: ' . $this->nvdKey;
            }

            $res = $this->httpGet($url, $headers, max(5, $timeout), false);
            $http = (int)($res['http'] ?? 0);

            if ($http !== 200) {
                $detail = trim((string)($res['error'] ?? ''));
                $message = $http === 0
                    ? ('NVD no responde' . ($detail !== '' ? ': ' . $detail : ''))
                    : ('NVD respondió HTTP ' . $http . ($http === 429 ? ' (rate limit)' : ''));
                return ['ok' => false, 'total' => 0, 'http' => $http, 'error' => $message];
            }

            $total = self::totalFromJson((string)($res['body'] ?? ''));
            if ($total === null) {
                return ['ok' => false, 'total' => 0, 'http' => 200, 'error' => 'NVD devolvió un JSON sin totalResults.'];
            }

            return ['ok' => true, 'total' => $total, 'http' => 200, 'error' => ''];
        } catch (Throwable $e) {
            return ['ok' => false, 'total' => 0, 'http' => 0, 'error' => 'No se pudo consultar NVD: ' . $e->getMessage()];
        }
    }

    /**
     * Peticiones permitidas por ventana según las normas de NVD API 2.0:
     * 5/30 s sin API key y 50/30 s con API key (o el override configurado).
     */
    public function effectiveRateLimit(): int
    {
        return $this->rateMax > 0 ? $this->rateMax : ($this->hasApiKey() ? 50 : 5);
    }

    public function rateWindowSeconds(): int
    {
        return $this->rateWindow;
    }

    /**
     * Espera lo necesario para no superar el límite de NVD en una ventana
     * deslizante (no un sleep fijo por petición). La primera petición de cada
     * proceso deja pasar el hueco mínimo entre peticiones para no encadenar
     * ventanas entre peticiones HTTP distintas (descarga continua web).
     */
    private function throttleNvd(bool $prime = false): void
    {
        $limit = max(1, $this->effectiveRateLimit());
        $window = $this->rateWindow;

        if (!$this->throttlePrimed) {
            $this->throttlePrimed = true;
            if ($prime) {
                $gap = $window / $limit;
                if ($gap > 0) {
                    usleep((int)($gap * 1000000));
                }
            }
        }

        $filter = static function (array $times, float $now) use ($window): array {
            return array_values(array_filter(
                $times,
                static fn(float $t): bool => ($now - $t) < $window
            ));
        };

        $now = microtime(true);
        $this->nvdRequestTimes = $filter($this->nvdRequestTimes, $now);

        while (count($this->nvdRequestTimes) >= $limit) {
            $oldest = min($this->nvdRequestTimes);
            $wait = $window - ($now - $oldest);
            if ($wait <= 0) {
                break;
            }
            usleep((int)(($wait + 0.05) * 1000000));
            $now = microtime(true);
            $this->nvdRequestTimes = $filter($this->nvdRequestTimes, $now);
        }

        $this->nvdRequestTimes[] = microtime(true);
    }

    /**
     * GET a NVD con reintentos y backoff. Respeta Retry-After en 429/503 y
     * limpia la ventana de rate limit cuando NVD pide esperar.
     */
    private function nvdGetWithRetries(string $url, array $headers, int $timeout = 120): array
    {
        $attempts = max(1, $this->maxRetries);
        $res = ['http' => 0, 'body' => '', 'headers' => [], 'error' => null];
        $slept = 0;

        for ($attempt = 1; $attempt <= $attempts; $attempt++) {
            $this->lastNvdAttempts = $attempt;
            $this->throttleNvd(true);
            try {
                $res = $this->httpGet($url, $headers, $timeout, false);
            } catch (Throwable $e) {
                $res = [
                    'http'    => 0,
                    'body'    => '',
                    'headers' => [],
                    'error'   => $e->getMessage(),
                ];
            }

            $message = (string)($res['error'] ?? '');
            $permanent = $res['http'] === 0
                && (str_contains($message, 'extensión cURL') || str_contains($message, 'URL de NVD no válida'));

            $retryable = !$permanent && ($res['http'] === 429 || $res['http'] === 0 || $res['http'] >= 500);
            if (!$retryable || $attempt === $attempts) {
                break;
            }

            $retryAfter = (int)($res['headers']['retry-after'] ?? 0);
            if ($res['http'] === 429) {
                // La IP del hosting puede compartir cuota: reiniciamos la ventana.
                $this->nvdRequestTimes = [];
            }

            // Tope global de espera para no agotar el tiempo de la petición web.
            $remainingBudget = 45 - $slept;
            if ($remainingBudget <= 0) {
                break;
            }
            $backoff = $retryAfter > 0 ? $retryAfter : (10 * $attempt);
            $backoff = max(5, min(45, $backoff, $remainingBudget));
            sleep($backoff);
            $slept += $backoff;
        }

        return $res;
    }

    /**
     * Comprueba las tres fuentes sin lanzar excepciones.
     */
    public function testAll(): array
    {
        $sources = [
            'nvd'  => $this->testNvd(),
            'kev'  => $this->testKev(),
            'epss' => $this->testEpss(),
        ];

        foreach ($sources as $key => $source) {
            if (empty($source['status'])) {
                $sources[$key]['status'] = !empty($source['ok']) ? 'ok' : 'error';
            }
        }

        // NVD y EPSS son el núcleo. KEV puede quedar en warning si el
        // mirror funciona o si CISA bloquea la IP del hosting.
        $coreOk = !empty($sources['nvd']['ok']) && !empty($sources['epss']['ok']);
        $allOk = $coreOk && !empty($sources['kev']['ok']);

        return [
            'success'   => $coreOk,
            'all_ok'    => $allOk,
            'sources'   => $sources,
            'tested_at' => date('c'),
        ];
    }

    /**
     * Descarga una página de NVD API 2.0.
     *
     * @param int $startIndex Inicio (0-based)
     * @param int $pageSize Tamaño (máx. 2000)
     * @param string|null $pubStart Fecha ISO de publicación desde
     * @param string|null $pubEnd Fecha ISO de publicación hasta
     * @return array{total:int,vulnerabilities:array,timestamp:?string}
     */
    public function nvdPage(
        int $startIndex,
        int $pageSize,
        ?string $pubStart = null,
        ?string $pubEnd = null,
        ?string $lastModStart = null,
        ?string $lastModEnd = null,
        ?string $virtualMatchString = null
    ): array
    {
        if (!self::isSafeUrl($this->nvdUrl)) {
            throw new RuntimeException('URL de NVD no válida (se requiere HTTPS público).');
        }

        $pageSize = max(1, min(2000, $pageSize));
        $params = [
            'resultsPerPage' => $pageSize,
            'startIndex'     => max(0, $startIndex),
        ];
        if ($pubStart !== null && $pubEnd !== null) {
            $params['pubStartDate'] = $pubStart;
            $params['pubEndDate'] = $pubEnd;
        }
        if ($lastModStart !== null && $lastModEnd !== null) {
            $params['lastModStartDate'] = $lastModStart;
            $params['lastModEndDate'] = $lastModEnd;
        }
        if ($virtualMatchString !== null && $virtualMatchString !== '') {
            $params['virtualMatchString'] = $virtualMatchString;
        }

        $sep = str_contains($this->nvdUrl, '?') ? '&' : '?';
        $url = $this->nvdUrl . $sep . http_build_query($params) . '&noRejected';
        $headers = ['Accept: application/json'];
        if ($this->nvdKey !== '') {
            $headers[] = 'apiKey: ' . $this->nvdKey;
        }

        $res = $this->nvdGetWithRetries($url, $headers, $this->nvdTimeout);
        if ($res['http'] !== 200) {
            $attemptsUsed = max(1, $this->lastNvdAttempts);
            if ($res['http'] === 0) {
                $detail = trim((string)($res['error'] ?? ''));
                throw new RuntimeException(
                    'No se pudo conectar con NVD tras ' . $attemptsUsed . ' intento(s): '
                    . ($detail !== '' ? $detail : 'error de red')
                );
            }
            $detail = trim(strip_tags(substr((string)$res['body'], 0, 500)));
            $message = 'NVD respondió HTTP ' . $res['http'] . ' tras ' . $attemptsUsed . ' intento(s)';
            if ($res['http'] === 403 || $res['http'] === 401) {
                $message .= ' (API key inválida o sin permisos)';
            } elseif ($res['http'] === 429) {
                $message .= ' (rate limit; configura una API key de NVD)';
            }
            if ($detail !== '') {
                $message .= ': ' . $detail;
            }
            throw new RuntimeException($message);
        }

        $data = json_decode((string)$res['body'], true);
        if (!is_array($data)) {
            throw new RuntimeException('NVD devolvió un JSON no válido.');
        }

        return [
            'total'           => (int)($data['totalResults'] ?? 0),
            'vulnerabilities' => is_array($data['vulnerabilities'] ?? null) ? $data['vulnerabilities'] : [],
            'timestamp'       => isset($data['timestamp']) ? (string)$data['timestamp'] : null,
        ];
    }

    /**
     * Descarga una página de NVD a un fichero temporal y entrega cada
     * vulnerabilidad a $onVulnerability (sin materializar la página entera).
     *
     * Misma URL, reintentos y backoff que nvdPage(), pero la memoria queda
     * acotada a un CVE cada vez: es la ruta que usa CveSync::runChunk() para
     * que una página de 2.000 CVEs no agote memory_limit en hosting compartido.
     *
     * @return array{total:int,count:int,timestamp:?string}
     */
    public function streamNvdPage(
        int $startIndex,
        int $pageSize,
        ?string $pubStart,
        ?string $pubEnd,
        ?string $lastModStart,
        ?string $lastModEnd,
        ?string $virtualMatchString,
        callable $onVulnerability
    ): array {
        if (!self::isSafeUrl($this->nvdUrl)) {
            throw new RuntimeException('URL de NVD no válida (se requiere HTTPS público).');
        }
        $pageSize = max(1, min(2000, $pageSize));
        $params = [
            'resultsPerPage' => $pageSize,
            'startIndex'     => max(0, $startIndex),
        ];
        if ($pubStart !== null && $pubEnd !== null) {
            $params['pubStartDate'] = $pubStart;
            $params['pubEndDate'] = $pubEnd;
        }
        if ($lastModStart !== null && $lastModEnd !== null) {
            $params['lastModStartDate'] = $lastModStart;
            $params['lastModEndDate'] = $lastModEnd;
        }
        if ($virtualMatchString !== null && $virtualMatchString !== '') {
            $params['virtualMatchString'] = $virtualMatchString;
        }
        $sep = str_contains($this->nvdUrl, '?') ? '&' : '?';
        $url = $this->nvdUrl . $sep . http_build_query($params) . '&noRejected';
        $headers = ['Accept: application/json'];
        if ($this->nvdKey !== '') {
            $headers[] = 'apiKey: ' . $this->nvdKey;
        }

        $tmp = tempnam(sys_get_temp_dir(), 'nvdpage');
        if ($tmp === false) {
            throw new RuntimeException('No se pudo crear el fichero temporal para la página de NVD.');
        }
        try {
            $attempts = max(1, $this->maxRetries);
            $slept = 0;
            $last = ['http' => 0, 'headers' => [], 'error' => null, 'bytes' => 0];
            for ($attempt = 1; $attempt <= $attempts; $attempt++) {
                $this->lastNvdAttempts = $attempt;
                $this->throttleNvd(true);
                try {
                    @file_put_contents($tmp, '');
                    $res = $this->downloadToFile($url, $tmp, $headers, $this->nvdTimeout, false, true);
                    $last = $res;
                } catch (Throwable $e) {
                    $last = ['http' => 0, 'headers' => [], 'error' => $e->getMessage(), 'bytes' => 0];
                }
                $http = (int)$last['http'];
                $message = (string)($last['error'] ?? '');
                $permanent = $http === 0 && str_contains($message, 'URL de NVD no válida');
                $retryable = !$permanent && ($http === 429 || $http === 0 || $http >= 500);
                if (!$retryable || $attempt === $attempts) {
                    break;
                }
                $retryAfter = (int)($last['headers']['retry-after'] ?? 0);
                if ($http === 429) {
                    $this->nvdRequestTimes = [];
                }
                $remainingBudget = 45 - $slept;
                if ($remainingBudget <= 0) {
                    break;
                }
                $backoff = $retryAfter > 0 ? $retryAfter : (10 * $attempt);
                $backoff = max(5, min(45, $backoff, $remainingBudget));
                sleep($backoff);
                $slept += $backoff;
            }

            if ((int)$last['http'] !== 200) {
                $attemptsUsed = max(1, $this->lastNvdAttempts);
                if ((int)$last['http'] === 0) {
                    $detail = trim((string)($last['error'] ?? ''));
                    throw new RuntimeException(
                        'No se pudo conectar con NVD tras ' . $attemptsUsed . ' intento(s): '
                        . ($detail !== '' ? $detail : 'error de red')
                    );
                }
                $detail = trim(strip_tags((string)@file_get_contents($tmp, false, null, 0, 500)));
                $message = 'NVD respondió HTTP ' . (int)$last['http'] . ' tras ' . $attemptsUsed . ' intento(s)';
                if ((int)$last['http'] === 403 || (int)$last['http'] === 401) {
                    $message .= ' (API key inválida o sin permisos)';
                } elseif ((int)$last['http'] === 429) {
                    $message .= ' (rate limit; configura una API key de NVD)';
                }
                if ($detail !== '') {
                    $message .= ': ' . $detail;
                }
                throw new RuntimeException($message);
            }

            $meta = CveJsonStream::items($tmp, 'vulnerabilities', static function (array $vuln) use ($onVulnerability): void {
                $onVulnerability($vuln);
            });
            return [
                'total'     => (int)($meta['scalars']['totalResults'] ?? 0),
                'count'     => (int)$meta['count'],
                'timestamp' => isset($meta['scalars']['timestamp']) ? (string)$meta['scalars']['timestamp'] : null,
            ];
        } finally {
            @unlink($tmp);
        }
    }

    /**
     * Descarga una URL a un fichero escribiendo por bloques (CURLOPT_FILE).
     * No devuelve el cuerpo en memoria. Devuelve status, bytes y cabeceras.
     *
     * @return array{http:int,bytes:int,headers:array<string,string>,error:?string}
     */
    public function downloadToFile(
        string $url,
        string $dest,
        array $headers = [],
        int $timeout = 120,
        bool $follow = true,
        bool $acceptEncoding = false
    ): array {
        if (!self::isSafeUrl($url)) {
            throw new RuntimeException('URL no válida (se requiere HTTPS público).');
        }
        if (!function_exists('curl_init')) {
            $ctx = stream_context_create([
                'http' => ['timeout' => max(5, $timeout), 'follow_location' => $follow ? 1 : 0],
                'ssl'  => ['verify_peer' => true, 'verify_peer_name' => true],
            ]);
            $in = @fopen($url, 'rb', false, $ctx);
            if ($in === false) {
                throw new RuntimeException('No se pudo descargar (sin cURL).');
            }
            $out = @fopen($dest, 'wb');
            if ($out === false) {
                fclose($in);
                throw new RuntimeException('No se pudo abrir el fichero de destino.');
            }
            $bytes = stream_copy_to_stream($in, $out);
            fclose($in);
            fclose($out);
            $http = 0;
            foreach ($http_response_header ?? [] as $line) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string)$line, $m)) {
                    $http = (int)$m[1];
                }
            }
            if ($bytes === false) {
                throw new RuntimeException('Error copiando la descarga al fichero.');
            }
            return ['http' => $http, 'bytes' => (int)$bytes, 'headers' => [], 'error' => null];
        }

        $fh = @fopen($dest, 'wb');
        if ($fh === false) {
            throw new RuntimeException('No se pudo abrir el fichero de destino.');
        }
        $responseHeaders = [];
        $ch = curl_init($url);
        $opts = [
            CURLOPT_FILE           => $fh,
            CURLOPT_FOLLOWLOCATION => $follow,
            CURLOPT_MAXREDIRS      => 3,
            CURLOPT_TIMEOUT        => max(5, $timeout),
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_LOW_SPEED_LIMIT => 256,
            CURLOPT_LOW_SPEED_TIME => 30,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT      => 'EntraID-TI-CVE/1.0',
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_HEADERFUNCTION => function ($ch, string $header) use (&$responseHeaders): int {
                $length = strlen($header);
                $parts = explode(':', $header, 2);
                if (count($parts) === 2) {
                    $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return $length;
            },
        ];
        if ($acceptEncoding) {
            $opts[CURLOPT_ENCODING] = '';
        }
        curl_setopt_array($ch, $opts);
        $ok = curl_exec($ch);
        $http = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);
        fclose($fh);

        if ($ok === false) {
            throw new RuntimeException(($error !== '' ? $error : 'Error de conexión cURL') . sprintf(' (cURL %d)', $errno));
        }
        return [
            'http'    => $http,
            'bytes'   => (int)@filesize($dest),
            'headers' => $responseHeaders,
            'error'   => $error !== '' ? $error : null,
        ];
    }

    /**
     * Descarga un único CVE desde NVD (API 2.0, parámetro cveId).
     * Pensado para CVEs que solo aparecen en Defender.
     */
    public function fetchCve(string $cveId): ?array
    {
        $cveId = strtoupper(trim($cveId));
        if (!preg_match('/^CVE-\d{4}-\d{4,7}$/', $cveId)) {
            throw new RuntimeException('Identificador CVE no válido.');
        }
        if (!self::isSafeUrl($this->nvdUrl)) {
            throw new RuntimeException('URL de NVD no válida (se requiere HTTPS público).');
        }

        $params = [
            'cveId'          => $cveId,
            'resultsPerPage' => 1,
        ];
        $sep = str_contains($this->nvdUrl, '?') ? '&' : '?';
        $url = $this->nvdUrl . $sep . http_build_query($params);

        $headers = ['Accept: application/json'];
        if ($this->nvdKey !== '') {
            $headers[] = 'apiKey: ' . $this->nvdKey;
        }

        $res = $this->nvdGetWithRetries($url, $headers, 60);
        if (($res['http'] ?? 0) === 0 && !empty($res['error'])) {
            throw new RuntimeException('No se pudo conectar con NVD: ' . (string)$res['error']);
        }
        if (($res['http'] ?? 0) !== 200) {
            $detail = trim(strip_tags(substr((string)($res['body'] ?? ''), 0, 300)));
            throw new RuntimeException(
                'NVD respondió HTTP ' . (int)($res['http'] ?? 0)
                . ($detail !== '' ? ': ' . $detail : '')
            );
        }

        $data = json_decode((string)($res['body'] ?? ''), true);
        $items = is_array($data['vulnerabilities'] ?? null) ? $data['vulnerabilities'] : [];
        return isset($items[0]) && is_array($items[0]) ? $items[0] : null;
    }

    /**
     * Descarga el registro oficial de CVE.org (CVE Services 2.1, CVE JSON 5.1).
     *
     * Es la fuente primaria por CVE: incluye el contenedor del CNA (fabricante)
     * y el ADP de CISA Vulnrichment, con descripción, CVSS, CWE, referencias y
     * productos/versiones afectadas aunque NVD aún no lo haya analizado.
     *
     * @return array<string,mixed>|null Registro completo o null si no existe.
     */
    public function fetchCveOrg(string $cveId): ?array
    {
        $cveId = strtoupper(trim($cveId));
        if (!preg_match('/^CVE-\d{4}-\d{4,7}$/', $cveId)) {
            return null;
        }
        $base = defined('CVE_ORG_API_URL') ? (string)CVE_ORG_API_URL : 'https://cveawg.mitre.org/api/cve';
        $url = rtrim($base, '/') . '/' . rawurlencode($cveId);
        if (!self::isSafeUrl($url)) {
            return null;
        }
        $timeout = defined('CVE_ORG_TIMEOUT') ? max(5, (int)CVE_ORG_TIMEOUT) : 20;

        // Sin cURL (algunos hostings/CLI): wrapper HTTP de PHP.
        if (!function_exists('curl_init')) {
            $ctx = stream_context_create([
                'http' => [
                    'method'        => 'GET',
                    'header'        => "Accept: application/json\r\n",
                    'timeout'       => $timeout,
                    'ignore_errors' => true,
                ],
                'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
            ]);
            $body = @file_get_contents($url, false, $ctx);
            if ($body === false) {
                return null;
            }
            $http = 0;
            foreach ($http_response_header ?? [] as $line) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string)$line, $m) === 1) {
                    $http = (int)$m[1];
                }
            }
            if ($http !== 0 && $http !== 200) {
                return null;
            }
            $data = json_decode($body, true);
            return is_array($data) ? $data : null;
        }

        try {
            $res = $this->httpGet($url, ['Accept: application/json'], $timeout);
        } catch (Throwable $e) {
            app_log('warning', 'cve', 'CVE.org no respondió', [
                'cve'   => $cveId,
                'error' => $e->getMessage(),
            ]);
            return null;
        }
        if (($res['http'] ?? 0) !== 200) {
            return null;
        }
        $data = json_decode((string)($res['body'] ?? ''), true);
        return is_array($data) ? $data : null;
    }

    /**
     * Consulta la puntuación EPSS de un único CVE (FIRST.org, sin key).
     */
    public function fetchEpss(string $cveId): ?array
    {
        $cveId = strtoupper(trim($cveId));
        if (!preg_match('/^CVE-\d{4}-\d{4,7}$/', $cveId)) {
            return null;
        }

        $url = 'https://api.first.org/data/v1/epss?cve=' . rawurlencode($cveId);
        try {
            $res = $this->httpGet($url, ['Accept: application/json'], 30);
        } catch (Throwable $e) {
            return null;
        }
        if (($res['http'] ?? 0) !== 200) {
            return null;
        }

        $data = json_decode((string)($res['body'] ?? ''), true);
        $row = is_array($data['data'] ?? null) ? ($data['data'][0] ?? null) : null;
        if (!is_array($row)) {
            return null;
        }

        return [
            'epss'       => (float)($row['epss'] ?? 0),
            'percentile' => (float)($row['percentile'] ?? 0),
            'date'       => (string)($row['date'] ?? ''),
        ];
    }

    /**
     * Busca CPE en NVD por palabra clave y deduplica a la CPE base
     * (cpe:2.3:part:vendor:product, sin versión).
     */
    public function searchCpes(string $query, int $limit = 20): array
    {
        $query = trim($query);
        if ($query === '') {
            return [];
        }
        if (!self::isSafeUrl($this->cpeUrl)) {
            throw new RuntimeException('URL del buscador CPE no válida.');
        }

        $params = [
            'keywordSearch'  => $query,
            'resultsPerPage' => max(10, min(100, $limit * 3)),
        ];
        $sep = str_contains($this->cpeUrl, '?') ? '&' : '?';
        $url = $this->cpeUrl . $sep . http_build_query($params);
        $headers = ['Accept: application/json'];
        if ($this->nvdKey !== '') {
            $headers[] = 'apiKey: ' . $this->nvdKey;
        }

        $this->throttleNvd();
        $res = $this->httpGet($url, $headers, 45, false);
        if ($res['http'] !== 200) {
            throw new RuntimeException('NVD CPE respondió HTTP ' . $res['http'] . '.');
        }
        $data = json_decode((string)$res['body'], true);
        if (!is_array($data) || !is_array($data['products'] ?? null)) {
            return [];
        }

        $out = [];
        foreach ($data['products'] as $product) {
            $cpe = $product['cpe'] ?? null;
            if (!is_array($cpe) || !empty($cpe['deprecated'])) {
                continue;
            }
            $name = (string)($cpe['cpeName'] ?? '');
            if (!str_starts_with($name, 'cpe:2.3:')) {
                continue;
            }
            $parts = explode(':', $name);
            if (count($parts) < 5) {
                continue;
            }
            $base = implode(':', array_slice($parts, 0, 5));
            if (isset($out[$base])) {
                continue;
            }
            $title = ucwords(str_replace(['_', '-'], ' ', $parts[3] . ' ' . $parts[4]));
            foreach (($cpe['titles'] ?? []) as $t) {
                if (is_array($t) && ($t['lang'] ?? '') === 'es' && !preg_match('/\d/', (string)($t['title'] ?? ''))) {
                    $title = (string)$t['title'];
                    break;
                }
            }
            $out[$base] = [
                'cpe'     => $base,
                'title'   => $title,
                'vendor'  => $parts[3],
                'product' => $parts[4],
            ];
            if (count($out) >= $limit) {
                break;
            }
        }

        return array_values($out);
    }

    private function testNvd(): array
    {
        try {
            if (!self::isSafeUrl($this->nvdUrl)) {
                return $this->result(false, 0, 'URL de NVD no válida (se requiere HTTPS público).');
            }

            $sep = str_contains($this->nvdUrl, '?') ? '&' : '?';
            $url = $this->nvdUrl . $sep . 'resultsPerPage=1&noRejected';
            $headers = ['Accept: application/json'];
            if ($this->nvdKey !== '') {
                $headers[] = 'apiKey: ' . $this->nvdKey;
            }

            $res = $this->httpGet($url, $headers, $this->timeout, false);
            if ($res['http'] === 200) {
                $data = json_decode($res['body'], true);
                if (!is_array($data)) {
                    return $this->result(false, 200, 'NVD respondió 200 pero el JSON no es válido.');
                }
                $total = (int)($data['totalResults'] ?? 0);
                return $this->result(true, 200, 'OK — ' . number_format($total) . ' CVEs en NVD.', [
                    'total' => $total,
                ]);
            }

            $message = 'HTTP ' . $res['http'];
            if ($res['http'] === 403 || $res['http'] === 401) {
                $message .= ' — API key inválida o sin permisos.';
            } elseif ($res['http'] === 429) {
                $message .= ' — rate limit alcanzado. Configura una API key de NVD.';
            } elseif ($res['http'] === 404) {
                $message .= ' — endpoint de NVD no encontrado.';
            }
            return $this->result(false, $res['http'], $message);
        } catch (Throwable $e) {
            return $this->result(false, 0, 'No se pudo conectar con NVD: ' . $e->getMessage());
        }
    }

    private function testKev(): array
    {
        $primary = $this->tryKevUrl($this->kevUrl);
        if (!empty($primary['ok'])) {
            return $this->result(true, 200, 'OK — ' . (string)$primary['message'], [
                'status'         => 'ok',
                'source'         => 'cisa',
                'fallback_used'  => false,
                'primary_http'   => 200,
                'count'          => $primary['count'],
                'version'        => $primary['version'],
                'released'       => $primary['released'],
            ]);
        }

        if (
            $this->kevFallbackUrl !== ''
            && $this->kevFallbackUrl !== $this->kevUrl
            && self::isSafeUrl($this->kevFallbackUrl)
        ) {
            $fallback = $this->tryKevUrl($this->kevFallbackUrl);
            if (!empty($fallback['ok'])) {
                $message = 'CISA directo HTTP ' . ($primary['http'] ?: '—')
                    . '; mirror GitHub OK — ' . $fallback['message'];
                return $this->result(true, 200, $message, [
                    'status'         => 'warning',
                    'source'         => 'github',
                    'fallback_used'  => true,
                    'primary_http'   => (int)$primary['http'],
                    'count'          => $fallback['count'],
                    'version'        => $fallback['version'],
                    'released'       => $fallback['released'],
                ]);
            }

            $message = 'CISA directo HTTP ' . ($primary['http'] ?: '—')
                . ' y mirror GitHub HTTP ' . ($fallback['http'] ?: '—') . '. '
                . $primary['message'] . ' / ' . $fallback['message'];
            return $this->result(false, 0, $message, [
                'status'         => 'error',
                'source'         => 'none',
                'fallback_used'  => true,
                'primary_http'   => (int)$primary['http'],
                'fallback_http'  => (int)$fallback['http'],
            ]);
        }

        return $this->result(false, (int)$primary['http'], (string)$primary['message'], [
            'status'        => 'error',
            'source'        => 'cisa',
            'fallback_used' => false,
            'primary_http'  => (int)$primary['http'],
        ]);
    }

    /**
     * Intenta descargar y validar un catálogo KEV desde una URL.
     */
    private function tryKevUrl(string $url): array
    {
        try {
            if (!self::isSafeUrl($url)) {
                return ['ok' => false, 'http' => 0, 'message' => 'URL de KEV no válida (se requiere HTTPS público).'];
            }

            $res = $this->httpGet($url, ['Accept: application/json'], $this->timeout, true);
            if ($res['http'] !== 200) {
                return ['ok' => false, 'http' => (int)$res['http'], 'message' => 'HTTP ' . $res['http']];
            }

            $data = json_decode($res['body'], true);
            if (!is_array($data) || !is_array($data['vulnerabilities'] ?? null)) {
                return ['ok' => false, 'http' => 200, 'message' => 'KEV no devolvió un JSON válido.'];
            }

            $count = (int)($data['count'] ?? count($data['vulnerabilities']));
            $version = (string)($data['catalogVersion'] ?? '');
            $released = (string)($data['dateReleased'] ?? '');
            $message = number_format($count) . ' CVEs';
            if ($version !== '') {
                $message .= ' (catálogo ' . $version . ')';
            }
            if ($released !== '') {
                $message .= ', publicado ' . $released;
            }

            return [
                'ok'       => true,
                'http'     => 200,
                'message'  => $message,
                'count'    => $count,
                'version'  => $version,
                'released' => $released,
                'data'     => $data,
            ];
        } catch (Throwable $e) {
            return ['ok' => false, 'http' => 0, 'message' => $e->getMessage()];
        }
    }

    /**
     * Devuelve el catálogo KEV desde CISA o el mirror oficial.
     * Lanza excepción si ninguna fuente responde.
     */
    public function fetchKevCatalog(): array
    {
        $primary = $this->tryKevUrl($this->kevUrl);
        if (!empty($primary['ok']) && is_array($primary['data'] ?? null)) {
            return [
                'source'   => 'cisa',
                'data'     => $primary['data'],
                'count'    => (int)$primary['count'],
                'version'  => (string)$primary['version'],
                'released' => (string)$primary['released'],
            ];
        }

        if (
            $this->kevFallbackUrl !== ''
            && $this->kevFallbackUrl !== $this->kevUrl
            && self::isSafeUrl($this->kevFallbackUrl)
        ) {
            $fallback = $this->tryKevUrl($this->kevFallbackUrl);
            if (!empty($fallback['ok']) && is_array($fallback['data'] ?? null)) {
                return [
                    'source'   => 'github',
                    'data'     => $fallback['data'],
                    'count'    => (int)$fallback['count'],
                    'version'  => (string)$fallback['version'],
                    'released' => (string)$fallback['released'],
                ];
            }
            throw new RuntimeException(
                'No se pudo obtener KEV. CISA: ' . $primary['message']
                . ' / GitHub: ' . $fallback['message']
            );
        }

        throw new RuntimeException('No se pudo obtener KEV: ' . $primary['message']);
    }

    /**
     * Descarga el CSV GZ diario de EPSS directamente a un fichero (streaming,
     * sin cargar el cuerpo en memoria). Usado por CveSync::syncEpss().
     *
     * @return array{http:int,bytes:int}
     */
    public function downloadEpssToFile(string $dest, int $timeout = 120): array
    {
        if (!self::isSafeUrl($this->epssUrl)) {
            throw new RuntimeException('URL de EPSS no válida.');
        }
        $res = $this->downloadToFile($this->epssUrl, $dest, ['Accept: */*'], $timeout, true, false);
        if ((int)$res['http'] !== 200) {
            throw new RuntimeException('EPSS respondió HTTP ' . (int)$res['http'] . '.');
        }
        if ((int)$res['bytes'] <= 0) {
            throw new RuntimeException('EPSS devolvió un cuerpo vacío.');
        }
        return ['http' => (int)$res['http'], 'bytes' => (int)$res['bytes']];
    }

    /**
     * Descarga el CSV GZ diario de EPSS (compatibilidad: devuelve el cuerpo).
     */
    public function downloadEpssCsv(): string
    {
        if (!self::isSafeUrl($this->epssUrl)) {
            throw new RuntimeException('URL de EPSS no válida.');
        }
        $res = $this->httpGet($this->epssUrl, ['Accept: */*'], 120, true);
        if ($res['http'] !== 200) {
            throw new RuntimeException('EPSS respondió HTTP ' . $res['http'] . '.');
        }
        if ($res['body'] === '') {
            throw new RuntimeException('EPSS devolvió un cuerpo vacío.');
        }
        return (string)$res['body'];
    }

    private function testEpss(): array
    {
        try {
            if (!self::isSafeUrl($this->epssUrl)) {
                return $this->result(false, 0, 'URL de EPSS no válida (se requiere HTTPS público).');
            }

            // HEAD con seguimiento de redirecciones; si el servidor no lo soporta,
            // se hace un GET parcial para confirmar que el CSV es accesible.
            $res = $this->httpGet($this->epssUrl, ['Accept: */*'], 20, true, true);
            if ($res['http'] >= 400 || $res['http'] === 0) {
                $res = $this->httpGet($this->epssUrl, ['Accept: */*'], 30, true, false);
            }
            if ($res['http'] !== 200) {
                return $this->result(false, $res['http'], 'HTTP ' . $res['http'] . ' al descargar EPSS.');
            }

            $length = (int)($res['headers']['content-length'] ?? 0);
            $lastModified = (string)($res['headers']['last-modified'] ?? '');
            $message = 'OK — CSV accesible';
            if ($length > 0) {
                $message .= ' (' . number_format($length / 1048576, 2) . ' MB)';
            }
            if ($lastModified !== '') {
                $message .= ', modificado ' . $lastModified;
            }
            return $this->result(true, 200, $message . '.', [
                'size'          => $length,
                'last_modified' => $lastModified,
            ]);
        } catch (Throwable $e) {
            return $this->result(false, 0, 'No se pudo conectar con EPSS: ' . $e->getMessage());
        }
    }

    private function result(bool $ok, int $http, string $message, array $extra = []): array
    {
        return array_merge([
            'ok'      => $ok,
            'http'    => $http,
            'message' => $message,
        ], $extra);
    }

    /**
     * GET/HEAD con cURL. Devuelve status, body y cabeceras normalizadas.
     */
    private function httpGet(string $url, array $headers = [], int $timeout = 45, bool $follow = true, bool $noBody = false): array
    {
        if (!function_exists('curl_init')) {
            throw new RuntimeException('La extensión cURL de PHP no está disponible.');
        }

        $ch = curl_init($url);
        $responseHeaders = [];
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST  => 'GET',
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_CONNECTTIMEOUT => 15,
            // Aborta en ~30 s si no llegan ni 256 B/s: una conexión muerta
            // no debe quemar el timeout total. Umbral bajo a propósito: un
            // trickle lento pero real (NVD saturado) debe seguir avanzando.
            CURLOPT_LOW_SPEED_LIMIT => 256,
            CURLOPT_LOW_SPEED_TIME  => 30,
            CURLOPT_FOLLOWLOCATION => $follow,
            CURLOPT_MAXREDIRS      => 3,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT      => 'EntraID-TI-CVE/1.0',
            CURLOPT_ENCODING       => '',
            CURLOPT_NOBODY         => $noBody,
            CURLOPT_HEADERFUNCTION => function ($ch, string $header) use (&$responseHeaders): int {
                $length = strlen($header);
                $parts = explode(':', $header, 2);
                if (count($parts) === 2) {
                    $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return $length;
            },
        ];
        curl_setopt_array($ch, $opts);

        $t0 = microtime(true);
        $body = curl_exec($ch);
        $elapsed = microtime(true) - $t0;
        $http = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);

        if ($body === false) {
            // Error auto diagnóstico: mensaje de cURL + errno + tiempo real
            // transcurrido + tope usado, para poder decidir sin adivinar.
            throw new RuntimeException(
                ($error !== '' ? $error : 'Error de conexión cURL')
                . sprintf(' (cURL %d, %.1f s, tope %d s)', $errno, $elapsed, $timeout)
            );
        }

        return [
            'http'    => $http,
            'body'    => (string)$body,
            'headers' => $responseHeaders,
            'error'   => $error !== '' ? $error : null,
            'errno'   => $errno,
            'elapsed' => $elapsed,
        ];
    }

    /**
     * Evita SSRF: solo HTTPS público (sin localhost ni rangos privados/reservados).
     */
    public static function isSafeUrl(string $url): bool
    {
        $parts = parse_url($url);
        if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https') {
            return false;
        }
        $host = strtolower(trim((string)($parts['host'] ?? '')));
        if ($host === '' || $host === 'localhost') {
            return false;
        }
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return filter_var(
                $host,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            ) !== false;
        }
        return true;
    }
}
