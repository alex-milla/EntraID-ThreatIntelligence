<?php
/**
 * cve_score.php — Score contextual 0–100 de un CVE (Fase 1, v0.4.29.7).
 *
 * Motor puro (sin BD, sin red). Combina:
 *   - Severidad base: CVSS × 8 (provisional 5.0 × 8 cuando falta CVSS)
 *   - Exposición/alcance: multiplicador por contexto (internet/internal/airgap
 *     o, en el tenant, por nº de equipos y alerta activa)
 *   - Explotación real: CISA KEV / Vulnrichment 'active' (+12), Metasploit o
 *     exploit kit (+8), PoC/Exploit-DB/exploit público (+4), alerta activa (+6)
 *   - Probabilidad EPSS: EPSS × 10
 *
 * Devuelve el desglose completo ("waterfall") para auditar la cifra. Los pesos
 * se pueden sobreescribir por opciones (settings) y se guardan en snapshot.
 *
 * Fuentes inspiradoras: Dawnsentry (guía de scoring) adaptado a nuestro modelo
 * (tenant-first, cierre verificado humano, sin auto-cierre silencioso).
 */

declare(strict_types=1);

if (!class_exists('CveScore')) {
    final class CveScore
    {
        public const BANDS = [
            'critical' => ['label' => 'Crítico', 'min' => 90, 'class' => 'bg-red-600 text-white', 'soft' => 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300'],
            'high'     => ['label' => 'Alto',    'min' => 70, 'class' => 'bg-orange-500 text-white', 'soft' => 'bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-300'],
            'medium'   => ['label' => 'Medio',   'min' => 40, 'class' => 'bg-amber-400 text-gray-900', 'soft' => 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-300'],
            'low'      => ['label' => 'Bajo',    'min' => 0,  'class' => 'bg-blue-500 text-white', 'soft' => 'bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-300'],
        ];

        /** @return array<string,mixed> */
        public static function defaults(): array
        {
            return [
                'cvss_mult'        => 8.0,
                'cvss_fallback'    => 5.0,
                'expo_internet'    => 1.0,
                'expo_internal'    => 0.7,
                'expo_airgap'      => 0.4,
                'expo_unknown'     => 1.0,
                'bonus_kev'        => 12.0,
                'bonus_metasploit' => 8.0,
                'bonus_poc'        => 4.0,
                'bonus_alert'      => 6.0,
                'epss_mult'        => 10.0,
                'cap'              => 100.0,
                'tenant_high_machines' => 50,
                'tenant_mid_machines'  => 10,
            ];
        }

        /**
         * Calcula el score.
         *
         * @param array<string,mixed> $input
         * @param array<string,mixed> $options
         * @return array<string,mixed>
         */
        public static function calculate(array $input, array $options = []): array
        {
            $w = array_merge(self::defaults(), $options);

            $cvss = self::toFloat($input['cvss'] ?? null);
            $cvssMissing = $cvss === null;
            $cvssBase = $cvssMissing ? (float)$w['cvss_fallback'] : $cvss;
            $severityBase = $cvssBase * (float)$w['cvss_mult'];

            $expo = self::resolveExposure($input, $w);
            $exposureMult = (float)$expo['mult'];
            $exposureLabel = (string)$expo['label'];
            $exposureCode = (string)$expo['code'];

            $kev = self::toBool($input['kev'] ?? $input['is_kev'] ?? false);
            $vulnrichmentActive = strtolower(trim((string)($input['vulnrichment_exploitation'] ?? ''))) === 'active';
            $kevActive = $kev || $vulnrichmentActive;

            $metasploit = self::toBool($input['metasploit'] ?? false);
            $exploitKit = self::toBool($input['exploit_kit'] ?? false);
            $msfActive = $metasploit || $exploitKit;

            $poc = self::toBool($input['poc'] ?? false)
                || self::toBool($input['exploitdb'] ?? false)
                || self::toBool($input['has_exploit'] ?? false)
                || self::toBool($input['exploit_public'] ?? false);

            $alert = self::toBool($input['has_alerts'] ?? $input['alerts'] ?? false);

            $exploitParts = [];
            $exploitBonus = 0.0;
            if ($kevActive) {
                $exploitBonus += (float)$w['bonus_kev'];
                $exploitParts[] = ['key' => 'kev', 'label' => $vulnrichmentActive && !$kev ? 'Explotación activa (CISA Vulnrichment)' : 'CISA KEV (explotación confirmada)', 'value' => (float)$w['bonus_kev']];
            }
            if ($msfActive) {
                $exploitBonus += (float)$w['bonus_metasploit'];
                $exploitParts[] = ['key' => 'metasploit', 'label' => $metasploit ? 'Módulo Metasploit disponible' : 'Exploit kit conocido', 'value' => (float)$w['bonus_metasploit']];
            }
            if ($poc) {
                $exploitBonus += (float)$w['bonus_poc'];
                $exploitParts[] = ['key' => 'poc', 'label' => self::pocLabel($input), 'value' => (float)$w['bonus_poc']];
            }
            if ($alert) {
                $exploitBonus += (float)$w['bonus_alert'];
                $exploitParts[] = ['key' => 'alert', 'label' => 'Alerta activa en el tenant (Defender)', 'value' => (float)$w['bonus_alert']];
            }

            $epss = self::toFloat($input['epss'] ?? null);
            $epssValue = $epss ?? 0.0;
            $epssBonus = $epssValue * (float)$w['epss_mult'];

            $raw = ($severityBase * $exposureMult) + $exploitBonus + $epssBonus;
            $cap = (float)$w['cap'];
            $final = (int)round(min($cap, max(0.0, $raw)));
            $band = self::bandFor($final);

            $slaDays = self::slaDaysForBand($band);

            $steps = [];
            $steps[] = [
                'kind'  => 'base',
                'label' => 'Severidad',
                'value' => round($severityBase, 1),
                'detail'=> $cvssMissing
                    ? 'CVSS no disponible → provisional 5.0 × ' . self::fmtNum($w['cvss_mult'])
                    : 'CVSS ' . self::fmtNum($cvssBase) . ' × ' . self::fmtNum($w['cvss_mult']),
            ];
            $steps[] = [
                'kind'  => 'expo',
                'label' => 'Exposición',
                'value' => $exposureMult,
                'detail'=> $exposureLabel . ' (×' . self::fmtNum($exposureMult) . ')',
                'prefix'=> '×',
            ];
            foreach ($exploitParts as $part) {
                $steps[] = [
                    'kind'  => 'exploit',
                    'label' => 'Explotación',
                    'value' => (float)$part['value'],
                    'detail'=> (string)$part['label'],
                    'prefix'=> '+',
                ];
            }
            $steps[] = [
                'kind'  => 'epss',
                'label' => 'EPSS',
                'value' => round($epssBonus, 1),
                'detail'=> $epss !== null
                    ? self::fmtPct($epssValue) . ' × ' . self::fmtNum($w['epss_mult'])
                    : 'Sin dato EPSS (0.0 × ' . self::fmtNum($w['epss_mult']) . ')',
                'prefix'=> '+',
            ];

            return [
                'version'        => 1,
                'cvss'           => $cvss,
                'cvss_missing'   => $cvssMissing,
                'severity_base'  => round($severityBase, 2),
                'exposure'       => $exposureCode,
                'exposure_label' => $exposureLabel,
                'exposure_mult'  => $exposureMult,
                'exploit_bonus'  => round($exploitBonus, 2),
                'exploit_parts'  => $exploitParts,
                'epss'           => $epss,
                'epss_bonus'     => round($epssBonus, 2),
                'raw'            => round($raw, 2),
                'final'          => $final,
                'capped'         => $raw > $cap,
                'band'           => $band,
                'band_label'     => self::BANDS[$band]['label'] ?? strtoupper($band),
                'sla_days'       => $slaDays,
                'steps'          => $steps,
                'weights'        => $w,
            ];
        }

        /** @param array<string,mixed> $input @param array<string,mixed> $w */
        private static function resolveExposure(array $input, array $w): array
        {
            $explicit = strtolower(trim((string)($input['exposure'] ?? '')));
            if (in_array($explicit, ['internet', 'internet-facing', 'public', 'external'], true)) {
                return ['code' => 'internet', 'mult' => (float)$w['expo_internet'], 'label' => 'Expuesto a internet'];
            }
            if (in_array($explicit, ['internal', 'intranet', 'lan'], true)) {
                return ['code' => 'internal', 'mult' => (float)$w['expo_internal'], 'label' => 'Red interna'];
            }
            if (in_array($explicit, ['airgap', 'air-gapped', 'air_gapped', 'isolated'], true)) {
                return ['code' => 'airgap', 'mult' => (float)$w['expo_airgap'], 'label' => 'Aislado (air-gapped)'];
            }

            $machines = (int)($input['exposed_machines'] ?? 0);
            $alerts = self::toBool($input['has_alerts'] ?? $input['alerts'] ?? false);
            $high = max(1, (int)$w['tenant_high_machines']);
            $mid = max(1, (int)$w['tenant_mid_machines']);

            if ($alerts || $machines >= $high) {
                $why = $alerts ? 'alerta activa en el tenant' : $machines . ' equipos expuestos';
                return ['code' => 'tenant_high', 'mult' => (float)$w['expo_internet'], 'label' => 'Alta exposición (' . $why . ')'];
            }
            if ($machines >= $mid) {
                return ['code' => 'tenant_mid', 'mult' => 0.85, 'label' => 'Exposición media (' . $machines . ' equipos)'];
            }
            if ($machines > 0) {
                return ['code' => 'tenant_low', 'mult' => (float)$w['expo_internal'], 'label' => 'Exposición acotada (' . $machines . ' equipos)'];
            }

            // Sin dato: no penalizamos ni inflamos; se marca como asumido.
            return ['code' => 'unknown', 'mult' => (float)$w['expo_unknown'], 'label' => 'Sin dato de exposición (asumido)'];
        }

        /** @param array<string,mixed> $input */
        private static function pocLabel(array $input): string
        {
            if (self::toBool($input['metasploit'] ?? false)) {
                return 'PoC/exploit público';
            }
            if (self::toBool($input['exploitdb'] ?? false)) {
                return 'Exploit público (Exploit-DB)';
            }
            if (self::toBool($input['poc_github'] ?? false)) {
                return 'PoC público (GitHub)';
            }
            if (self::toBool($input['exploit_public'] ?? false)) {
                return 'Exploit público disponible';
            }
            return 'PoC / exploit público disponible';
        }

        public static function bandFor(int $score): string
        {
            if ($score >= 90) return 'critical';
            if ($score >= 70) return 'high';
            if ($score >= 40) return 'medium';
            return 'low';
        }

        public static function slaDaysForBand(string $band): int
        {
            // Alineado con RemediationSla/CVE Desk por defecto (7/15/30/60).
            return match ($band) {
                'critical' => 7,
                'high'     => 15,
                'medium'   => 30,
                default    => 60,
            };
        }

        /** @return array<string,mixed> */
        public static function badge(string $band): array
        {
            return self::BANDS[$band] ?? self::BANDS['low'];
        }

        /**
         * Extrae la versión de corrección desde texto (descripción Defender/NVD).
         * Reutiliza la heurística de ExposedPriority y añade variantes.
         */
        public static function extractFixedFromText(string $text): string
        {
            $text = trim($text);
            if ($text === '') {
                return '';
            }
            if (class_exists('ExposedPriority') && method_exists('ExposedPriority', 'describe')) {
                $d = ExposedPriority::describe($text);
                $fix = trim((string)($d['fix'] ?? ''));
                if ($fix !== '') {
                    return $fix;
                }
            }
            if (preg_match('/(?:fixed in|upgrade to|update to|updated to|versions? prior to|prior to version|before|actualizar a|actualiza a|actualizaci[oó]n a)\s+v?([0-9][0-9A-Za-z._\-]{1,40})/iu', $text, $m) === 1) {
                return trim($m[1], '.-');
            }
            return '';
        }

        /**
         * Extrae fixed_in desde un bloque CVE JSON 5 (CVE.org) ya decodificado.
         * Busca affected[].versions[] con status affected y lessThan/lessThanOrEqual.
         *
         * @param array<string,mixed> $record
         * @return array{version:string,source:string,detail:string}
         */
        public static function extractFixedFromCveOrg(array $record): array
        {
            $empty = ['version' => '', 'source' => '', 'detail' => ''];
            $containers = [];
            $cna = $record['containers']['cna'] ?? null;
            if (is_array($cna)) {
                $containers[] = $cna;
            }
            foreach ((array)($record['containers']['adp'] ?? []) as $adp) {
                if (is_array($adp)) $containers[] = $adp;
            }
            foreach ($containers as $container) {
                foreach ((array)($container['affected'] ?? []) as $affected) {
                    if (!is_array($affected)) continue;
                    $vendor = trim((string)($affected['vendor'] ?? ''));
                    $product = trim((string)($affected['product'] ?? ''));
                    foreach ((array)($affected['versions'] ?? []) as $ver) {
                        if (!is_array($ver)) continue;
                        $status = strtolower(trim((string)($ver['status'] ?? '')));
                        if ($status !== 'affected') continue;
                        $lessThan = trim((string)($ver['lessThan'] ?? ''));
                        $lessOrEq = trim((string)($ver['lessThanOrEqual'] ?? ''));
                        $candidate = $lessThan !== '' ? $lessThan : $lessOrEq;
                        if ($candidate === '' || $candidate === '*') continue;
                        $label = trim($vendor . ' ' . $product);
                        $detail = $label !== '' ? ($label . ' < ' . $candidate) : ('< ' . $candidate);
                        return ['version' => $candidate, 'source' => 'cna-cveorg', 'detail' => $detail];
                    }
                }
            }
            return $empty;
        }

        /**
         * Extrae fixed_in desde configuraciones NVD (cpeMatch).
         *
         * @param array<int,array<string,mixed>> $cpeMatches
         * @return array{version:string,source:string,detail:string}
         */
        public static function extractFixedFromNvdMatches(array $cpeMatches): array
        {
            foreach ($cpeMatches as $match) {
                if (!is_array($match) || empty($match['vulnerable'])) continue;
                $endExcl = trim((string)($match['versionEndExcluding'] ?? ''));
                $endIncl = trim((string)($match['versionEndIncluding'] ?? ''));
                $candidate = $endExcl !== '' ? $endExcl : ($endIncl !== '' ? $endIncl : '');
                if ($candidate === '') continue;
                $criteria = trim((string)($match['criteria'] ?? ''));
                $detail = $criteria !== '' ? $criteria : $candidate;
                $op = $endExcl !== '' ? ' < ' : ' <= ';
                return ['version' => $candidate, 'source' => 'nvd-cpe', 'detail' => $op . $candidate];
            }
            return ['version' => '', 'source' => '', 'detail' => ''];
        }

        /**
         * Mejor fixed_in disponible (runtime).
         *
         * @param array<string,mixed> $ctx
         * @return array{version:string,source:string,detail:string}
         */
        public static function resolveFixedVersion(array $ctx): array
        {
            $desc = (string)($ctx['description'] ?? '');
            $fromDesc = self::extractFixedFromText($desc);
            if ($fromDesc !== '') {
                return ['version' => $fromDesc, 'source' => 'description', 'detail' => $fromDesc];
            }
            $stored = trim((string)($ctx['fixed_version'] ?? $ctx['fixed_in'] ?? ''));
            if ($stored !== '') {
                return ['version' => $stored, 'source' => (string)($ctx['fixed_source'] ?? 'catalog'), 'detail' => $stored];
            }
            $record = $ctx['cveorg_record'] ?? null;
            if (is_array($record)) {
                $r = self::extractFixedFromCveOrg($record);
                if ($r['version'] !== '') return $r;
            }
            $matches = $ctx['cpe_matches'] ?? null;
            if (is_array($matches)) {
                $r = self::extractFixedFromNvdMatches($matches);
                if ($r['version'] !== '') return $r;
            }
            return ['version' => '', 'source' => '', 'detail' => ''];
        }

        public static function fmtNum(mixed $n): string
        {
            if (!is_numeric($n)) return '0';
            $f = (float)$n;
            if (abs($f - round($f)) < 0.0001) return (string)(int)round($f);
            return rtrim(rtrim(number_format($f, 2, '.', ''), '0'), '.');
        }

        public static function fmtPct(float $ratio): string
        {
            $pct = $ratio * 100;
            if ($pct >= 10) return number_format($pct, 1, '.', '') . '%';
            return number_format($pct, 2, '.', '') . '%';
        }

        /** @return float|null */
        private static function toFloat(mixed $v): ?float
        {
            if ($v === null || $v === '') return null;
            if (is_numeric($v)) return (float)$v;
            return null;
        }

        private static function toBool(mixed $v): bool
        {
            if (is_bool($v)) return $v;
            if (is_int($v)) return $v !== 0;
            if (is_string($v)) {
                $s = strtolower(trim($v));
                return in_array($s, ['1', 'true', 'yes', 'si', 'y', 'on'], true);
            }
            return !empty($v);
        }
    }
}
