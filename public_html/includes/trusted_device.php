<?php
/**
 * TrustedDevice — cookie «recordar este equipo» que salta el segundo factor
 * en el login durante 30 días. En la base de datos solo se guarda el SHA-256
 * del token; la cookie lleva el valor en claro.
 *
 * El token rota como máximo una vez cada 24 h y el anterior sigue valiendo
 * durante esa gracia: dos pestañas o peticiones simultáneas ya no se pisan.
 * La caducidad del equipo es fija (30 días desde su creación): rotar no la
 * alarga, y la cookie se escribe con la caducidad exacta de su fila.
 */

declare(strict_types=1);

final class TrustedDevice
{
    public const COOKIE = 'eiti_device';
    public const DAYS = 30;
    public const ROTATE_HOURS = 24;

    public static function hash(string $token): string
    {
        return hash('sha256', $token);
    }

    /** Directorio de la app para la cookie (subcarpeta incluida). */
    private static function cookiePath(): string
    {
        $path = (string)(parse_url(APP_URL, PHP_URL_PATH) ?? '');
        return $path === '' ? '/' : rtrim($path, '/') . '/';
    }

    public static function isHttps(): bool
    {
        return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
    }

    /**
     * Escribe la cookie. Sin caducidad explícita usa 30 días; con ella,
     * la del equipo (nunca sobrevive a su fila).
     */
    public static function setCookie(string $token, ?int $expiresAt = null): void
    {
        if (headers_sent()) {
            return;
        }
        setcookie(self::COOKIE, $token, [
            'expires'  => $expiresAt ?? (time() + self::DAYS * 86400),
            'path'     => self::cookiePath(),
            'secure'   => self::isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    /** Escribe la cookie con la caducidad de la fila del equipo. */
    public static function setCookieFor(string $token, array $device): void
    {
        $expires = strtotime((string)($device['expires_at'] ?? '') . ' UTC');
        self::setCookie($token, $expires !== false ? $expires : null);
    }

    public static function clearCookie(): void
    {
        if (headers_sent()) {
            return;
        }
        setcookie(self::COOKIE, '', [
            'expires'  => time() - 42000,
            'path'     => self::cookiePath(),
            'secure'   => self::isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public static function create(int $userId, string $ip = '', string $ua = '', int $days = self::DAYS, ?PDO $db = null): string
    {
        $token = bin2hex(random_bytes(32));
        $db = $db ?? Database::getInstance();
        $db->prepare(
            "INSERT INTO trusted_devices (user_id, token_hash, expires_at, last_used_at, last_ip, user_agent)
             VALUES (?, ?, datetime('now', ?), datetime('now'), ?, ?)"
        )->execute([
            $userId,
            self::hash($token),
            '+' . max(1, $days) . ' days',
            substr($ip, 0, 45),
            substr($ua, 0, 255),
        ]);
        return $token;
    }

    /**
     * Fila del dispositivo activo, o null (desconocido/revocado/caducado/usuario
     * borrado). Acepta el token actual y, durante 24 h tras una rotación, el
     * anterior: la gracia cubre peticiones en vuelo, pero nunca un revocado ni
     * un caducado.
     */
    public static function verify(string $token, ?PDO $db = null): ?array
    {
        if ($token === '' || !preg_match('/^[a-f0-9]{64}$/', $token)) {
            return null;
        }
        $db = $db ?? Database::getInstance();
        $hash = self::hash($token);
        $stmt = $db->prepare(
            "SELECT d.id, d.id AS device_id, d.user_id, d.expires_at, d.last_used_at,
                    d.last_ip, d.user_agent, d.token_hash,
                    u.username, u.role, u.mfa_enabled, u.mfa_grace_started_at
             FROM trusted_devices d
             INNER JOIN users u ON u.id = d.user_id
             WHERE (d.token_hash = ?
                    OR (d.previous_token_hash = ? AND d.token_rotated_at IS NOT NULL
                        AND datetime(d.token_rotated_at) > datetime('now', ?)))
               AND d.revoked_at IS NULL
               AND datetime(d.expires_at) > datetime('now')
             ORDER BY CASE WHEN d.token_hash = ? THEN 0 ELSE 1 END
             LIMIT 1"
        );
        $stmt->execute([$hash, $hash, '-' . self::ROTATE_HOURS . ' hours', $hash]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $row['token_current'] = hash_equals((string)$row['token_hash'], $hash);
        unset($row['token_hash']);
        return $row;
    }

    /** Dispositivo de la cookie actual, o null si no hay/no vale. */
    public static function current(?PDO $db = null): ?array
    {
        $token = (string)($_COOKIE[self::COOKIE] ?? '');
        return $token === '' ? null : self::verify($token, $db);
    }

    /**
     * Rota el token como máximo una vez cada 24 h. Devuelve el token nuevo o
     * null si no toca rotar (los llamadores solo escriben la cookie con string).
     * No alarga la caducidad del equipo.
     */
    public static function rotate(int $deviceId, string $ip = '', string $ua = '', ?PDO $db = null): ?string
    {
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare(
            "SELECT token_hash FROM trusted_devices
             WHERE id = ? AND revoked_at IS NULL
               AND (token_rotated_at IS NULL OR datetime(token_rotated_at) <= datetime('now', ?))"
        );
        $stmt->execute([$deviceId, '-' . self::ROTATE_HOURS . ' hours']);
        if ($stmt->fetchColumn() === false) {
            return null;
        }

        $token = bin2hex(random_bytes(32));
        $db->prepare(
            "UPDATE trusted_devices
             SET previous_token_hash = token_hash, token_hash = ?,
                 token_rotated_at = datetime('now'), last_used_at = datetime('now'),
                 last_ip = ?, user_agent = COALESCE(NULLIF(?, ''), user_agent)
             WHERE id = ? AND revoked_at IS NULL"
        )->execute([self::hash($token), substr($ip, 0, 45), substr($ua, 0, 255), $deviceId]);
        return $token;
    }

    public static function revoke(int $deviceId, int $userId, ?PDO $db = null): void
    {
        $db = $db ?? Database::getInstance();
        $db->prepare("UPDATE trusted_devices SET revoked_at = datetime('now')
                      WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
           ->execute([$deviceId, $userId]);
    }

    /** Cambio/reset de contraseña, desactivar MFA o cuenta. */
    public static function revokeAll(int $userId, ?PDO $db = null): void
    {
        $db = $db ?? Database::getInstance();
        $db->prepare("UPDATE trusted_devices SET revoked_at = datetime('now')
                      WHERE user_id = ? AND revoked_at IS NULL")->execute([$userId]);
    }

    /** Dispositivos activos del usuario (para la UI). */
    public static function listForUser(int $userId, ?PDO $db = null): array
    {
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare(
            "SELECT id, created_at, expires_at, last_used_at, last_ip, user_agent
             FROM trusted_devices
             WHERE user_id = ? AND revoked_at IS NULL AND datetime(expires_at) > datetime('now')
             ORDER BY last_used_at DESC, id DESC"
        );
        $stmt->execute([$userId]);
        return $stmt->fetchAll();
    }

    /** Revoca el dispositivo de la cookie actual (si lo hay). */
    public static function revokeCurrent(?PDO $db = null): void
    {
        $token = (string)($_COOKIE[self::COOKIE] ?? '');
        if ($token === '') {
            return;
        }
        $device = self::verify($token, $db);
        if ($device !== null) {
            self::revoke((int)$device['id'], (int)$device['user_id'], $db);
        }
        self::clearCookie();
    }
}
