<?php
/**
 * eol_service.php — Consulta de fin de soporte (EOL) via endoflife.date.
 *
 * Fase 4 (v0.4.29.10): higiene de inventario. Cachea respuestas en fichero
 * para no depender de red en cada carga. Sin BD.
 */

declare(strict_types=1);

if (!class_exists('EolService')) {
    final class EolService
    {
        /** @var array<string,string> */
        private const ALIASES = [
            'windows server' => 'windows-server',
            'windows 10' => 'windows',
            'windows 11' => 'windows',
            'microsoft windows' => 'windows',
            'ubuntu linux' => 'ubuntu',
            'debian linux' => 'debian',
            'rhel' => 'rhel',
            'red hat enterprise linux' => 'rhel',
            'centos' => 'centos',
            'almalinux' => 'almalinux',
            'rocky linux' => 'rocky-linux',
            'proxmox ve' => 'proxmox-ve',
            'proxmox' => 'proxmox-ve',
            'vmware esxi' => 'esxi',
            'esxi' => 'esxi',
            'vcenter' => 'vcenter',
            'fortios' => 'fortios',
            'fortinet fortios' => 'fortios',
            'pan-os' => 'panos',
            'palo alto pan-os' => 'panos',
            'cisco ios' => 'ios',
            'cisco ios-xe' => 'iosxe',
            'nginx' => 'nginx',
            'apache http server' => 'apache-http-server',
            'apache' => 'apache-http-server',
            'postgresql' => 'postgresql',
            'mysql' => 'mysql',
            'mariadb' => 'mariadb',
            'php' => 'php',
            'openssl' => 'openssl',
            'openssh' => 'openssh',
            'docker' => 'docker-engine',
            'kubernetes' => 'kubernetes',
            'node.js' => 'nodejs',
            'nodejs' => 'nodejs',
            'python' => 'python',
            'dotnet' => 'dotnet',
            '.net' => 'dotnet',
            'powershell' => 'powershell',
            'tomcat' => 'tomcat',
            'java' => 'amazon-corretto',
            'oracle jdk' => 'oracle-jdk',
        ];

        public static function slugFor(string $vendor, string $product, string $name = ''): string
        {
            $candidates = [];
            foreach ([$name, trim($vendor . ' ' . $product), $product, $vendor] as $v) {
                $v = self::norm($v);
                if ($v !== '') $candidates[] = $v;
            }
            foreach ($candidates as $c) {
                if (isset(self::ALIASES[$c])) return self::ALIASES[$c];
            }
            foreach ($candidates as $c) {
                $slug = preg_replace('/[^a-z0-9]+/', '-', $c);
                $slug = trim((string)$slug, '-');
                if ($slug !== '') return $slug;
            }
            return '';
        }

        /**
         * @return array<string,mixed>
         */
        public static function lookup(string $slug, bool $allowNetwork = true): array
        {
            $slug = strtolower(trim($slug));
            if ($slug === '' || !preg_match('/^[a-z0-9][a-z0-9._-]{0,80}$/', $slug)) {
                return ['ok' => false, 'slug' => $slug, 'error' => 'slug inválido', 'cycles' => []];
            }
            $cache = self::cachePath($slug);
            $cached = self::readCache($cache, 7 * 86400);
            if (is_array($cached)) {
                $cached['cached'] = true;
                return $cached;
            }
            if (!$allowNetwork) {
                return ['ok' => false, 'slug' => $slug, 'error' => 'sin caché', 'cycles' => []];
            }
            $url = 'https://endoflife.date/api/' . rawurlencode($slug) . '.json';
            $res = self::httpGet($url);
            if ($res['status'] !== 200 || $res['body'] === '') {
                $out = ['ok' => false, 'slug' => $slug, 'error' => 'HTTP ' . $res['status'], 'cycles' => []];
                self::writeCache($cache, $out);
                return $out;
            }
            $json = json_decode($res['body'], true);
            if (!is_array($json)) {
                $out = ['ok' => false, 'slug' => $slug, 'error' => 'JSON inválido', 'cycles' => []];
                self::writeCache($cache, $out);
                return $out;
            }
            $cycles = [];
            foreach ($json as $row) {
                if (!is_array($row)) continue;
                $cycles[] = [
                    'cycle' => (string)($row['cycle'] ?? ''),
                    'latest' => (string)($row['latest'] ?? ''),
                    'eol' => $row['eol'] ?? null,
                    'support' => $row['support'] ?? null,
                    'lts' => !empty($row['lts']),
                    'link' => (string)($row['link'] ?? ''),
                ];
            }
            $out = ['ok' => true, 'slug' => $slug, 'cycles' => array_slice($cycles, 0, 40), 'fetched_at' => gmdate('c')];
            self::writeCache($cache, $out);
            return $out;
        }

        /**
         * Evalúa el estado EOL de una versión/ciclo concreto.
         *
         * @param array<string,mixed> $lookup
         * @return array<string,mixed>
         */
        public static function assess(array $lookup, string $version): array
        {
            $version = trim($version);
            $cycles = is_array($lookup['cycles'] ?? null) ? $lookup['cycles'] : [];
            if ($cycles === []) {
                return ['status' => 'unknown', 'label' => 'EOL sin datos', 'class' => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300', 'detail' => ''];
            }
            $match = self::matchCycle($cycles, $version);
            if ($match === null) {
                return ['status' => 'unknown', 'label' => 'Ciclo no identificado', 'class' => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300', 'detail' => 'No se encontró ciclo para la versión declarada.'];
            }
            $eol = $match['eol'] ?? null;
            $latest = trim((string)($match['latest'] ?? ''));
            $cycle = (string)($match['cycle'] ?? '');
            $detailParts = [];
            if ($cycle !== '') $detailParts[] = 'ciclo ' . $cycle;
            if ($latest !== '') $detailParts[] = 'última ' . $latest;
            if ($eol === false) {
                return ['status' => 'supported', 'label' => 'Con soporte', 'class' => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300', 'detail' => implode(' · ', $detailParts), 'cycle' => $cycle, 'latest' => $latest];
            }
            if (is_string($eol) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $eol)) {
                $today = date('Y-m-d');
                if ($eol < $today) {
                    return ['status' => 'eol', 'label' => 'EOL', 'class' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300', 'detail' => implode(' · ', array_merge($detailParts, ['fin soporte ' . $eol])), 'cycle' => $cycle, 'latest' => $latest, 'eol_date' => $eol];
                }
                $days = (int)floor((strtotime($eol) - strtotime($today)) / 86400);
                if ($days <= 90) {
                    return ['status' => 'eol_soon', 'label' => 'EOL en ' . $days . ' d', 'class' => 'bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300', 'detail' => implode(' · ', array_merge($detailParts, ['fin soporte ' . $eol])), 'cycle' => $cycle, 'latest' => $latest, 'eol_date' => $eol];
                }
                return ['status' => 'supported', 'label' => 'Con soporte', 'class' => 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300', 'detail' => implode(' · ', array_merge($detailParts, ['fin soporte ' . $eol])), 'cycle' => $cycle, 'latest' => $latest, 'eol_date' => $eol];
            }
            if ($eol === true) {
                return ['status' => 'eol', 'label' => 'EOL', 'class' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300', 'detail' => implode(' · ', $detailParts), 'cycle' => $cycle, 'latest' => $latest];
            }
            return ['status' => 'unknown', 'label' => 'EOL sin datos', 'class' => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300', 'detail' => implode(' · ', $detailParts), 'cycle' => $cycle, 'latest' => $latest];
        }

        /** @param array<int,array<string,mixed>> $cycles */
        private static function matchCycle(array $cycles, string $version): ?array
        {
            $version = trim($version);
            if ($version === '') return null;
            $normVer = strtolower($version);
            // exact cycle match
            foreach ($cycles as $c) {
                $cycle = strtolower(trim((string)($c['cycle'] ?? '')));
                if ($cycle !== '' && ($normVer === $cycle || str_starts_with($normVer, $cycle . '.') || str_starts_with($normVer, $cycle . '-'))) {
                    return $c;
                }
            }
            // prefix by major.minor
            $parts = preg_split('/[._-]/', $version) ?: [];
            if (count($parts) >= 2) {
                $mm = strtolower($parts[0] . '.' . $parts[1]);
                foreach ($cycles as $c) {
                    $cycle = strtolower(trim((string)($c['cycle'] ?? '')));
                    if ($cycle === $mm) return $c;
                }
            }
            if (count($parts) >= 1) {
                $m = strtolower($parts[0]);
                foreach ($cycles as $c) {
                    $cycle = strtolower(trim((string)($c['cycle'] ?? '')));
                    if ($cycle === $m) return $c;
                }
            }
            return null;
        }

        private static function norm(string $s): string
        {
            $s = strtolower(trim($s));
            $s = preg_replace('/\s+/', ' ', $s);
            return (string)$s;
        }

        private static function cachePath(string $slug): string
        {
            $base = defined('CACHE_PATH') ? CACHE_PATH : (__DIR__ . '/../storage/cache');
            $dir = $base . '/eol';
            if (!is_dir($dir)) @mkdir($dir, 0750, true);
            return $dir . '/' . preg_replace('/[^a-z0-9._-]/', '_', $slug) . '.json';
        }

        /** @return array<string,mixed>|null */
        private static function readCache(string $path, int $ttl): ?array
        {
            if (!is_file($path)) return null;
            $mtime = @filemtime($path);
            if ($mtime === false || (time() - $mtime) > $ttl) return null;
            $raw = @file_get_contents($path);
            if (!is_string($raw) || $raw === '') return null;
            $json = json_decode($raw, true);
            return is_array($json) ? $json : null;
        }

        /** @param array<string,mixed> $data */
        private static function writeCache(string $path, array $data): void
        {
            @file_put_contents($path, json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        }

        /** @return array{status:int,body:string} */
        private static function httpGet(string $url): array
        {
            if (function_exists('curl_init')) {
                $ch = curl_init($url);
                if ($ch !== false) {
                    curl_setopt_array($ch, [
                        CURLOPT_RETURNTRANSFER => true,
                        CURLOPT_FOLLOWLOCATION => true,
                        CURLOPT_MAXREDIRS => 3,
                        CURLOPT_CONNECTTIMEOUT => 5,
                        CURLOPT_TIMEOUT => 10,
                        CURLOPT_USERAGENT => 'EntraID-ThreatIntelligence/0.4.29.10',
                        CURLOPT_SSL_VERIFYPEER => true,
                        CURLOPT_SSL_VERIFYHOST => 2,
                        CURLOPT_HTTPHEADER => ['Accept: application/json'],
                    ]);
                    $body = curl_exec($ch);
                    $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
                    curl_close($ch);
                    return ['status' => $status, 'body' => is_string($body) ? $body : ''];
                }
            }
            $ctx = stream_context_create(['http' => ['method' => 'GET', 'timeout' => 10, 'header' => "Accept: application/json\r\nUser-Agent: EntraID-ThreatIntelligence/0.4.29.10\r\n"]]);
            $body = @file_get_contents($url, false, $ctx);
            $status = 0;
            if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\s/', (string)$http_response_header[0], $m)) $status = (int)$m[1];
            return ['status' => $status, 'body' => is_string($body) ? $body : ''];
        }
    }
}
