<?php
/**
 * cve_attack_map.php — Mapeo CVE → MITRE ATT&CK (Fase 3, v0.4.29.9).
 *
 * Estrategia:
 *  - Si existe un dataset local CTID (storage/ctid_cve_attack.json, formato
 *    {"CVE-YYYY-NNNN":[{"technique":"T1190","tactic":"initial-access"}, ...]})
 *    se usa como fuente verificada.
 *  - Si no, se deriva de forma determinista desde CVSS (vector) y CWE. Estas
 *    técnicas se marcan como "derivado" (hipótesis útil, no confirmación).
 *
 * Sin red. Sin dependencias. El exportador genera una capa ATT&CK Navigator v4.5.
 */

declare(strict_types=1);

if (!class_exists('CveAttackMap')) {
    final class CveAttackMap
    {
        /** @var array<string,array<int,array<string,string>>>|null */
        private static ?array $ctid = null;
        private static bool $ctidLoaded = false;

        /**
         * @param array<string,mixed> $cve  fila de cve_catalog (o similar)
         * @param array<string,mixed> $ctx  extras: cwes[], description, kev(bool)
         * @return array<int,array<string,string>>
         */
        public static function techniques(array $cve, array $ctx = []): array
        {
            $cveId = strtoupper(trim((string)($cve['cve_id'] ?? $ctx['cve_id'] ?? '')));
            $out = [];
            $seen = [];

            foreach (self::ctidFor($cveId) as $t) {
                $k = strtoupper($t['technique']);
                if ($k === '' || isset($seen[$k])) continue;
                $seen[$k] = true;
                $out[] = $t;
            }

            foreach (self::derived($cve, $ctx) as $t) {
                $k = strtoupper($t['technique']);
                if ($k === '' || isset($seen[$k])) continue;
                $seen[$k] = true;
                $out[] = $t;
            }

            return $out;
        }

        /** @return array<int,array<string,string>> */
        private static function ctidFor(string $cveId): array
        {
            $map = self::loadCtid();
            $rows = $map[$cveId] ?? null;
            if (!is_array($rows)) return [];
            $out = [];
            foreach ($rows as $row) {
                if (!is_array($row)) continue;
                $tid = strtoupper(trim((string)($row['technique'] ?? $row['techniqueID'] ?? '')));
                if (!preg_match('/^T\d{4}(\.\d{3})?$/', $tid)) continue;
                $out[] = [
                    'technique' => $tid,
                    'name'      => trim((string)($row['name'] ?? self::nameFor($tid))),
                    'tactic'    => trim((string)($row['tactic'] ?? '')),
                    'source'    => 'ctid',
                    'reason'    => 'Mapeo CTID (verificado)',
                ];
            }
            return $out;
        }

        /**
         * @return array<string,array<int,array<string,mixed>>>
         */
        private static function loadCtid(): array
        {
            if (self::$ctidLoaded) return self::$ctid ?? [];
            self::$ctidLoaded = true;
            $candidates = [];
            if (defined('STORAGE_PATH')) $candidates[] = STORAGE_PATH . '/ctid_cve_attack.json';
            $candidates[] = __DIR__ . '/../storage/ctid_cve_attack.json';
            foreach ($candidates as $path) {
                if (!is_file($path)) continue;
                $raw = @file_get_contents($path);
                if (!is_string($raw) || $raw === '') continue;
                $json = json_decode($raw, true);
                if (is_array($json)) {
                    self::$ctid = $json;
                    return self::$ctid;
                }
            }
            self::$ctid = [];
            return self::$ctid;
        }

        /**
         * @param array<string,mixed> $cve
         * @param array<string,mixed> $ctx
         * @return array<int,array<string,string>>
         */
        private static function derived(array $cve, array $ctx): array
        {
            $out = [];
            $vector = strtoupper(trim((string)($cve['cvss_v3_vector'] ?? $cve['cvss_vector'] ?? $ctx['cvss_vector'] ?? '')));
            $cwes = $ctx['cwes'] ?? [];
            if (is_string($cwes)) {
                $decoded = json_decode($cwes, true);
                $cwes = is_array($decoded) ? $decoded : [];
            }
            if (!is_array($cwes)) $cwes = [];
            $cwesNorm = [];
            foreach ($cwes as $cw) {
                $cw = strtoupper(trim((string)$cw));
                if (preg_match('/CWE-\d+/', $cw, $m)) $cwesNorm[] = $m[0];
            }
            $desc = strtolower((string)($cve['description'] ?? $ctx['description'] ?? ''));
            $isKev = !empty($ctx['kev']) || !empty($cve['kev']);

            // CVSS vector signals
            if ($vector !== '') {
                if (str_contains($vector, 'AV:N')) {
                    $out[] = self::mk('T1190', 'initial-access', 'CVSS AV:N (superficie de red)', 'Exposición de aplicación/servicio en red');
                }
                if (str_contains($vector, 'UI:R')) {
                    $out[] = self::mk('T1204.002', 'execution', 'CVSS UI:R (requiere interacción)', 'Ejecución por usuario (archivo/enlace)');
                }
                if (str_contains($vector, 'PR:N') && str_contains($vector, 'AV:N')) {
                    $out[] = self::mk('T1133', 'initial-access', 'CVSS PR:N + AV:N', 'Servicio remoto accesible sin credenciales');
                }
                if (preg_match('/I:[H]/', $vector) || preg_match('/A:[H]/', $vector)) {
                    $out[] = self::mk('T1499', 'impact', 'CVSS impacto alto (I/A High)', 'Impacto potencial en integridad/disponibilidad');
                }
                if (preg_match('/C:[H]/', $vector) && preg_match('/I:[H]/', $vector) && preg_match('/A:[H]/', $vector)) {
                    $out[] = self::mk('T1486', 'impact', 'CVSS C/I/A High', 'Impacto completo (posible ransomware/destrucción)');
                }
            }

            // CWE signals
            $cweMap = [
                'CWE-77'  => ['T1059', 'execution', 'Ejecución de comandos'],
                'CWE-78'  => ['T1059', 'execution', 'OS command injection'],
                'CWE-94'  => ['T1059', 'execution', 'Inyección de código'],
                'CWE-89'  => ['T1190', 'initial-access', 'SQL injection sobre superficie expuesta'],
                'CWE-79'  => ['T1189', 'initial-access', 'XSS / drive-by'],
                'CWE-22'  => ['T1005', 'collection', 'Path traversal / lectura de ficheros'],
                'CWE-434' => ['T1505.003', 'persistence', 'Subida de fichero malicioso / web shell'],
                'CWE-502' => ['T1059', 'execution', 'Deserialización insegura'],
                'CWE-918' => ['T1090', 'command-and-control', 'SSRF / pivoteo'],
                'CWE-306' => ['T1190', 'initial-access', 'Ausencia de autenticación'],
                'CWE-287' => ['T1078', 'defense-evasion', 'Bypass/ fallo de autenticación'],
                'CWE-269' => ['T1068', 'privilege-escalation', 'Escalada de privilegios'],
                'CWE-269' => ['T1068', 'privilege-escalation', 'Escalada de privilegios'],
                'CWE-266' => ['T1068', 'privilege-escalation', 'Gestión incorrecta de privilegios'],
                'CWE-59'  => ['T1068', 'privilege-escalation', 'Link following / LPE'],
                'CWE-120' => ['T1203', 'execution', 'Desbordamiento de memoria'],
                'CWE-787' => ['T1203', 'execution', 'Escritura fuera de límites'],
                'CWE-125' => ['T1005', 'collection', 'Lectura fuera de límites'],
                'CWE-416' => ['T1203', 'execution', 'Use-after-free'],
                'CWE-352' => ['T1185', 'collection', 'CSRF / secuestro de sesión'],
                'CWE-200' => ['T1005', 'collection', 'Exposición de información'],
                'CWE-863' => ['T1548', 'privilege-escalation', 'Autorización incorrecta'],
                'CWE-862' => ['T1548', 'privilege-escalation', 'Falta de autorización'],
            ];
            foreach ($cwesNorm as $cw) {
                if (isset($cweMap[$cw])) {
                    [$tid, $tactic, $reason] = $cweMap[$cw];
                    $out[] = self::mk($tid, $tactic, 'CWE ' . $cw, $reason);
                }
            }

            // Description keyword hints (low-confidence but labeled)
            $kw = [
                'remote code execution' => ['T1210', 'lateral-movement', 'Palabra clave: RCE'],
                'ejecución remota de código' => ['T1210', 'lateral-movement', 'Palabra clave: RCE'],
                'command injection' => ['T1059', 'execution', 'Palabra clave: command injection'],
                'sql injection' => ['T1190', 'initial-access', 'Palabra clave: SQL injection'],
                'privilege escalation' => ['T1068', 'privilege-escalation', 'Palabra clave: privilege escalation'],
                'elevación de privilegios' => ['T1068', 'privilege-escalation', 'Palabra clave: escalada de privilegios'],
                'authentication bypass' => ['T1078', 'defense-evasion', 'Palabra clave: auth bypass'],
                'denial of service' => ['T1499', 'impact', 'Palabra clave: DoS'],
                'denegación de servicio' => ['T1499', 'impact', 'Palabra clave: DoS'],
            ];
            foreach ($kw as $needle => $def) {
                if (str_contains($desc, $needle)) {
                    [$tid, $tactic, $reason] = $def;
                    $out[] = self::mk($tid, $tactic, $reason, $reason);
                }
            }

            if ($isKev && $out === []) {
                $out[] = self::mk('T1190', 'initial-access', 'CISA KEV sin mapeo específico', 'Explotación confirmada (KEV); técnica genérica');
            }

            return $out;
        }

        /** @return array<string,string> */
        private static function mk(string $id, string $tactic, string $reason, string $name = ''): array
        {
            return [
                'technique' => $id,
                'name'      => $name !== '' ? $name : self::nameFor($id),
                'tactic'    => $tactic,
                'source'    => 'derived',
                'reason'    => 'Derivado: ' . $reason,
            ];
        }

        public static function nameFor(string $id): string
        {
            $names = [
                'T1190' => 'Exploit Public-Facing Application',
                'T1133' => 'External Remote Services',
                'T1204.002' => 'Malicious File',
                'T1059' => 'Command and Scripting Interpreter',
                'T1068' => 'Exploitation for Privilege Escalation',
                'T1078' => 'Valid Accounts',
                'T1486' => 'Data Encrypted for Impact',
                'T1499' => 'Endpoint Denial of Service',
                'T1210' => 'Exploitation of Remote Services',
                'T1203' => 'Exploitation for Client Execution',
                'T1005' => 'Data from Local System',
                'T1189' => 'Drive-by Compromise',
                'T1505.003' => 'Web Shell',
                'T1090' => 'Proxy',
                'T1185' => 'Browser Session Hijacking',
                'T1548' => 'Abuse Elevation Control Mechanism',
            ];
            return $names[strtoupper($id)] ?? $id;
        }

        /**
         * Construye una capa ATT&CK Navigator v4.5.
         *
         * @param array<int,array<string,mixed>> $items cada item: cve_id, score, techniques[], comment
         * @param array<string,mixed> $meta
         * @return array<string,mixed>
         */
        public static function toNavigatorLayer(array $items, array $meta = []): array
        {
            $techScores = [];
            $techComments = [];
            $techMeta = [];
            foreach ($items as $item) {
                $cveId = strtoupper(trim((string)($item['cve_id'] ?? '')));
                $score = (int)($item['score'] ?? 0);
                $comment = trim((string)($item['comment'] ?? $cveId));
                foreach ((array)($item['techniques'] ?? []) as $t) {
                    $tid = strtoupper(trim((string)($t['technique'] ?? '')));
                    if ($tid === '') continue;
                    if (!isset($techScores[$tid])) $techScores[$tid] = 0;
                    $techScores[$tid] = max($techScores[$tid], $score);
                    $techComments[$tid] = trim((string)($techComments[$tid] ?? '') . ($techComments[$tid] ?? '' ? "\n" : '') . $comment);
                    $techMeta[$tid] = $t;
                }
            }

            $techniques = [];
            foreach ($techScores as $tid => $score) {
                $color = self::colorForScore($score);
                $t = $techMeta[$tid] ?? [];
                $techniques[] = [
                    'techniqueID' => $tid,
                    'tactic' => (string)($t['tactic'] ?? ''),
                    'color' => $color,
                    'comment' => $techComments[$tid] ?? '',
                    'enabled' => true,
                    'score' => $score,
                    'metadata' => [
                        ['name' => 'source', 'value' => (string)($t['source'] ?? 'derived')],
                    ],
                    'showSubtechniques' => false,
                ];
            }

            return [
                'name' => (string)($meta['name'] ?? 'EntraID TI - CVEs'),
                'versions' => [
                    'attack' => '14',
                    'navigator' => '4.9.1',
                    'layer' => '4.5',
                ],
                'domain' => 'enterprise-attack',
                'description' => (string)($meta['description'] ?? 'Capa generada por EntraID Threat Intelligence. Colores por score contextual 0-100.'),
                'filters' => ['platforms' => ['Windows', 'Linux', 'macOS', 'Network', 'PRE', 'Office 365', 'Azure AD', 'Google Workspace', 'IaaS', 'SaaS']],
                'sorting' => 3,
                'layout' => ['layout' => 'side', 'aggregateFunction' => 'max', 'showID' => true, 'showName' => true],
                'hideDisabled' => false,
                'techniques' => $techniques,
                'gradient' => [
                    'colors' => ['#60a5fa', '#f59e0b', '#ef4444'],
                    'minValue' => 0,
                    'maxValue' => 100,
                ],
                'legendItems' => [
                    ['label' => 'Bajo (<40)', 'color' => '#60a5fa'],
                    ['label' => 'Medio (40-69)', 'color' => '#f59e0b'],
                    ['label' => 'Alto (70-89)', 'color' => '#f97316'],
                    ['label' => 'Crítico (>=90)', 'color' => '#ef4444'],
                ],
                'metadata' => [
                    ['name' => 'generated_at', 'value' => gmdate('c')],
                    ['name' => 'generator', 'value' => 'EntraID Threat Intelligence'],
                ],
            ];
        }

        private static function colorForScore(int $score): string
        {
            if ($score >= 90) return '#ef4444';
            if ($score >= 70) return '#f97316';
            if ($score >= 40) return '#f59e0b';
            return '#60a5fa';
        }
    }
}
