<?php
/**
 * Mfa — segundo factor TOTP (RFC 6238), códigos de recuperación y estado del
 * usuario. Sin dependencias externas: hash_hmac, openssl y PDO.
 *
 * El secreto TOTP se guarda SIEMPRE cifrado (AES-256-GCM). Los códigos de
 * recuperación se guardan como SHA-256 y se consumen una sola vez.
 */

declare(strict_types=1);

final class Mfa
{
    public const TOTP_PERIOD = 30;
    public const TOTP_DIGITS = 6;
    public const TOTP_WINDOW = 1; // acepta ±1 paso (reloj del móvil desfasado)
    public const RECOVERY_COUNT = 10;

    private const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    private const KEY_FILE = STORAGE_PATH . '/.mfa_key';

    // --- base32 (RFC 4648) -------------------------------------------------

    public static function base32Encode(string $data): string
    {
        $bits = '';
        for ($i = 0, $n = strlen($data); $i < $n; $i++) {
            $bits .= str_pad(decbin(ord($data[$i])), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::BASE32[bindec(str_pad($chunk, 5, '0'))];
        }
        return $out;
    }

    public static function base32Decode(string $encoded): ?string
    {
        $encoded = strtoupper((string)preg_replace('/[\s=\-]/', '', $encoded));
        if ($encoded === '' || preg_match('/[^A-Z2-7]/', $encoded)) {
            return null;
        }
        $bits = '';
        for ($i = 0, $n = strlen($encoded); $i < $n; $i++) {
            $bits .= str_pad(decbin((int)strpos(self::BASE32, $encoded[$i])), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr(bindec($byte));
            }
        }
        return $out;
    }

    /** Secreto nuevo de 160 bits en base32 (lo que muestra el QR). */
    public static function generateSecret(): string
    {
        return self::base32Encode(random_bytes(20));
    }

    // --- HOTP / TOTP -------------------------------------------------------

    public static function hotp(string $secretBin, int $counter): string
    {
        $hash   = hash_hmac('sha1', pack('N2', 0, $counter), $secretBin, true);
        $offset = ord($hash[19]) & 0x0f;
        $value  = ((ord($hash[$offset])     & 0x7f) << 24)
                | ((ord($hash[$offset + 1]) & 0xff) << 16)
                | ((ord($hash[$offset + 2]) & 0xff) << 8)
                |  (ord($hash[$offset + 3]) & 0xff);
        return str_pad((string)($value % (10 ** self::TOTP_DIGITS)), self::TOTP_DIGITS, '0', STR_PAD_LEFT);
    }

    /**
     * Devuelve el paso aceptado o null.
     * $lastStep rechaza códigos de un paso anterior (anti-replay).
     */
    public static function verifyTotp(string $secret, string $code, ?int $lastStep = null, ?int $now = null): ?int
    {
        $code = (string)preg_replace('/\D/', '', $code);
        if (strlen($code) !== self::TOTP_DIGITS) {
            return null;
        }

        $secretBin = self::base32Decode($secret);
        if ($secretBin === null || $secretBin === '') {
            return null;
        }

        $step = intdiv($now ?? time(), self::TOTP_PERIOD);
        for ($i = -self::TOTP_WINDOW; $i <= self::TOTP_WINDOW; $i++) {
            $candidate = $step + $i;
            if ($candidate < 0 || ($lastStep !== null && $candidate < $lastStep)) {
                continue;
            }
            if (hash_equals(self::hotp($secretBin, $candidate), $code)) {
                return $candidate;
            }
        }
        return null;
    }

    /** URI otpauth:// para el QR y la entrada manual. */
    public static function otpauthUri(string $secret, string $account, ?string $issuer = null): string
    {
        $issuer = $issuer ?? APP_NAME;
        $label = rawurlencode($issuer) . ':' . rawurlencode($account);
        return 'otpauth://totp/' . $label . '?secret=' . rawurlencode($secret)
            . '&issuer=' . rawurlencode($issuer)
            . '&digits=' . self::TOTP_DIGITS . '&period=' . self::TOTP_PERIOD;
    }

    // --- Cifrado del secreto (AES-256-GCM) ---------------------------------

    /**
     * Clave de 32 bytes: MFA_ENCRYPTION_KEY del entorno o fichero local
     * storage/.mfa_key (0600, fuera de git). $create=false no escribe nada en
     * disco (rutas de solo lectura). Sin clave dedicada se usa la general de la
     * app para cifrar (ver encryptSecret()).
     */
    public static function secretKey(bool $create = true): ?string
    {
        static $key = null, $loaded = false;
        if ($loaded && ($key !== null || !$create)) {
            return $key;
        }
        $loaded = true;

        if (!function_exists('openssl_encrypt')) {
            return null;
        }

        $env = trim((string)getenv('MFA_ENCRYPTION_KEY'));
        if ($env !== '') {
            $decoded = self::decodeKey($env);
            if ($decoded !== null) {
                return $key = $decoded;
            }
        }

        if (is_file(self::KEY_FILE)) {
            return $key = self::decodeKey((string)@file_get_contents(self::KEY_FILE));
        }

        if (!$create) {
            return null;
        }

        // Primera vez: crear la clave. No se sobrescribe una existente.
        $fresh = random_bytes(32);
        if (@file_put_contents(self::KEY_FILE, base64_encode($fresh), LOCK_EX) === false) {
            return null;
        }
        @chmod(self::KEY_FILE, 0600);
        return $key = $fresh;
    }

    /** Acepta 32 bytes, base64 o hex de 64; cualquier otra cosa se rechaza. */
    private static function decodeKey(string $raw): ?string
    {
        $raw = trim($raw);
        if ($raw === '') {
            return null;
        }
        $decoded = base64_decode($raw, true);
        if ($decoded !== false && strlen($decoded) === 32) {
            return $decoded;
        }
        if (preg_match('/^[0-9a-fA-F]{64}$/', $raw)) {
            return hex2bin($raw);
        }
        return strlen($raw) === 32 ? $raw : null;
    }

    /** AES-256-GCM como `v1:<iv>:<tag>:<ciphertext>` (base64), o null. */
    private static function aesEncrypt(string $plain, string $key): ?string
    {
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
        if ($ciphertext === false) {
            return null;
        }
        return 'v1:' . base64_encode($iv) . ':' . base64_encode($tag) . ':' . base64_encode($ciphertext);
    }

    private static function aesDecrypt(string $blob, string $key): ?string
    {
        $parts = explode(':', $blob);
        if (count($parts) !== 4 || $parts[0] !== 'v1') {
            return null;
        }
        $iv         = base64_decode($parts[1], true);
        $tag        = base64_decode($parts[2], true);
        $ciphertext = base64_decode($parts[3], true);
        if ($iv === false || $tag === false || $ciphertext === false
            || strlen($iv) !== 12 || strlen($tag) !== 16) {
            return null;
        }
        $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        return $plain === false ? null : $plain;
    }

    /**
     * Clave general de la app (ENCRYPTION_KEY) con el mismo criterio que
     * Encryption: base64 de 32 bytes, 32 bytes en claro o sha256 del texto.
     */
    private static function appKey(): ?string
    {
        if (!defined('ENCRYPTION_KEY') || ENCRYPTION_KEY === '') {
            return null;
        }
        $raw = (string)ENCRYPTION_KEY;
        $decoded = base64_decode($raw, true);
        if ($decoded !== false && strlen($decoded) === 32) {
            return $decoded;
        }
        if (strlen($raw) === 32) {
            return $raw;
        }
        return hash('sha256', $raw, true);
    }

    /**
     * Cifra el secreto con la clave dedicada y, si no existe (storage de solo
     * lectura, primer arranque sin permiso), con la clave general de la app.
     * Sin clave ni openssl devuelve null: nunca en claro.
     */
    public static function encryptSecret(string $plain): ?string
    {
        $key = self::secretKey(true);
        if ($key !== null) {
            return self::aesEncrypt($plain, $key);
        }
        $appKey = self::appKey();
        return $appKey !== null ? self::aesEncrypt($plain, $appKey) : null;
    }

    /** Descifra: clave dedicada → clave general (v1) → Encryption legacy. */
    public static function decryptSecret(?string $blob): ?string
    {
        if (!is_string($blob) || $blob === '') {
            return null;
        }
        $key = self::secretKey(false);
        if ($key !== null) {
            $plain = self::aesDecrypt($blob, $key);
            if ($plain !== null) {
                return $plain;
            }
        }
        $appKey = self::appKey();
        if ($appKey !== null) {
            $plain = self::aesDecrypt($blob, $appKey);
            if ($plain !== null) {
                return $plain;
            }
        }
        // Compatibilidad con secretos que cifró Encryption::encryptCombined.
        try {
            return Encryption::decryptCombined($blob);
        } catch (Throwable $e) {
            return null;
        }
    }

    // --- Códigos de recuperación ------------------------------------------

    public static function normalizeRecovery(string $code): string
    {
        return strtoupper((string)preg_replace('/[^A-Za-z0-9]/', '', $code));
    }

    /** Diez códigos legibles, p. ej. K7QM-3XPD. */
    public static function generateRecoveryCodes(int $count = self::RECOVERY_COUNT): array
    {
        $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // sin 0/O/1/I ambiguos
        $codes = [];
        for ($i = 0; $i < $count; $i++) {
            $raw = '';
            for ($j = 0; $j < 8; $j++) {
                $raw .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            }
            $codes[] = substr($raw, 0, 4) . '-' . substr($raw, 4);
        }
        return $codes;
    }

    /** Sustituye los códigos guardados (el texto plano solo se muestra una vez). */
    public static function storeRecoveryCodes(int $userId, array $codes, ?PDO $db = null): void
    {
        $db = $db ?? Database::getInstance();
        $db->prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?")->execute([$userId]);
        $stmt = $db->prepare("INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)");
        foreach ($codes as $code) {
            $stmt->execute([$userId, hash('sha256', self::normalizeRecovery((string)$code))]);
        }
    }

    /** Consume un código; true solo la primera vez. */
    public static function consumeRecoveryCode(int $userId, string $code, ?PDO $db = null): bool
    {
        $normalized = self::normalizeRecovery($code);
        if ($normalized === '') {
            return false;
        }
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare(
            "SELECT id FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL LIMIT 1"
        );
        $stmt->execute([$userId, hash('sha256', $normalized)]);
        $id = $stmt->fetchColumn();
        if ($id === false) {
            return false;
        }
        $upd = $db->prepare("UPDATE mfa_recovery_codes SET used_at = datetime('now') WHERE id = ? AND used_at IS NULL");
        $upd->execute([(int)$id]);
        return $upd->rowCount() === 1; // carrera entre dos usos: solo uno gana
    }

    public static function recoveryCodesRemaining(int $userId, ?PDO $db = null): int
    {
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare("SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL");
        $stmt->execute([$userId]);
        return (int)$stmt->fetchColumn();
    }

    // --- Estado del usuario ------------------------------------------------

    public static function isEnabled(int $userId, ?PDO $db = null): bool
    {
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare("SELECT mfa_enabled FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([$userId]);
        return (int)$stmt->fetchColumn() === 1;
    }

    public static function secretFor(int $userId, ?PDO $db = null): string
    {
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare("SELECT mfa_secret_enc FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([$userId]);
        $blob = $stmt->fetchColumn();
        return $blob === false ? '' : (self::decryptSecret((string)$blob) ?? '');
    }

    public static function lastStepFor(int $userId, ?PDO $db = null): int
    {
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare("SELECT mfa_last_step FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([$userId]);
        return (int)$stmt->fetchColumn();
    }

    /** Guarda el secreto confirmado (cifrado) y habilita MFA. */
    public static function enable(int $userId, string $secret, int $step = 0, ?PDO $db = null): bool
    {
        $encrypted = self::encryptSecret($secret);
        if ($encrypted === null) {
            return false; // host sin clave/openssl: no se habilita
        }
        $db = $db ?? Database::getInstance();
        $db->prepare(
            "UPDATE users SET mfa_secret_enc = ?, mfa_enabled = 1, mfa_last_step = ?,
                mfa_confirmed_at = datetime('now') WHERE id = ?"
        )->execute([$encrypted, $step, $userId]);
        return true;
    }

    /** Registra el paso aceptado (solo avanza, nunca retrocede). */
    public static function recordStep(int $userId, int $step, ?PDO $db = null): void
    {
        $db = $db ?? Database::getInstance();
        $db->prepare("UPDATE users SET mfa_last_step = ? WHERE id = ? AND mfa_last_step < ?")
           ->execute([$step, $userId, $step]);
    }

    /** Quita el segundo factor y todos los códigos de recuperación. */
    public static function disable(int $userId, ?PDO $db = null): void
    {
        $db = $db ?? Database::getInstance();
        $db->prepare(
            "UPDATE users SET mfa_secret_enc = NULL, mfa_enabled = 0,
                mfa_last_step = 0, mfa_confirmed_at = NULL,
                mfa_grace_started_at = NULL WHERE id = ?"
        )->execute([$userId]);
        $db->prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?")->execute([$userId]);
    }

    // --- Política de MFA obligatorio para administradores -------------------

    /** Política guardada en `settings` (obligatorio con 14 días por defecto). */
    public static function adminPolicy(): array
    {
        $required = (string)(setting_get('mfa_admin_required', '1'));
        $grace = (int)(setting_get('mfa_admin_grace_days', '14'));
        return ['required' => $required !== '0', 'grace_days' => max(0, min(365, $grace))];
    }

    /**
     * Estado de la gracia de un usuario (puro, sin BD): solo aplica a admins
     * sin MFA y con la política activa.
     *
     * @return array{required:bool,must_enroll:bool,grace_left:?int}
     */
    public static function graceStatus(array $user, bool $required, int $graceDays, ?int $now = null): array
    {
        $out = ['required' => false, 'must_enroll' => false, 'grace_left' => null];
        $isAdmin = (($user['role'] ?? '') === 'admin') || !empty($user['is_admin']);
        if (!$required || !$isAdmin || !empty($user['mfa_enabled'])) {
            return $out;
        }
        $out['required'] = true;
        $started = !empty($user['mfa_grace_started_at'])
            ? strtotime((string)$user['mfa_grace_started_at'] . ' UTC')
            : false;
        if ($started === false) {
            $out['grace_left'] = max(0, $graceDays);
            $out['must_enroll'] = $graceDays <= 0;
            return $out;
        }
        $elapsedDays = (int)floor((($now ?? time()) - $started) / 86400);
        $out['grace_left'] = max(0, $graceDays - $elapsedDays);
        $out['must_enroll'] = $out['grace_left'] <= 0;
        return $out;
    }

    /**
     * Estado de inscripción real: guarda el inicio de la gracia la primera vez
     * (no se reinicia en cada petición) y devuelve el estado calculado.
     */
    public static function enrollmentFor(array $user, ?PDO $db = null): array
    {
        $policy = self::adminPolicy();
        $status = self::graceStatus($user, $policy['required'], $policy['grace_days']);
        if ($status['required'] && empty($user['mfa_grace_started_at'])) {
            try {
                $db = $db ?? Database::getInstance();
                $db->prepare("UPDATE users SET mfa_grace_started_at = datetime('now') WHERE id = ?")
                   ->execute([(int)($user['id'] ?? 0)]);
            } catch (Throwable $e) {
                // Sin BD no se persiste la gracia; el aviso sigue saliendo.
            }
        }
        return $status;
    }

    public static function setAdminPolicy(bool $required, int $graceDays): void
    {
        setting_set('mfa_admin_required', $required ? '1' : '0');
        setting_set('mfa_admin_grace_days', (string)max(0, min(365, $graceDays)));
    }
}
