<?php
/**
 * TrustedDevice — cookie «recordar este equipo» que salta el segundo factor
 * en el login durante 30 días. En la base de datos solo se guarda el SHA-256
 * del token; la cookie lleva el valor en claro. El token rota en cada uso.
 */

declare(strict_types=1);

final class TrustedDevice
{
    public const COOKIE = 'eiti_device';
    public const DAYS = 30;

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

    public static function setCookie(string $token, int $days = self::DAYS): void
    {
        if (headers_sent()) {
            return;
        }
        setcookie(self::COOKIE, $token, [
            'expires'  => time() + max(1, $days) * 86400,
            'path'     => self::cookiePath(),
            'secure'   => self::isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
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

    /** Fila del dispositivo activo, o null (desconocido/revocado/caducado). */
    public static function verify(string $token, ?PDO $db = null): ?array
    {
        if ($token === '' || !preg_match('/^[a-f0-9]{64}$/', $token)) {
            return null;
        }
        $db = $db ?? Database::getInstance();
        $stmt = $db->prepare(
            "SELECT id, user_id, expires_at, last_used_at, last_ip, user_agent
             FROM trusted_devices
             WHERE token_hash = ? AND revoked_at IS NULL AND datetime(expires_at) > datetime('now')
             LIMIT 1"
        );
        $stmt->execute([self::hash($token)]);
        $row = $stmt->fetch();
        return $row ?: null;
    }

    /** Dispositivo de la cookie actual, o null si no hay/no vale. */
    public static function current(?PDO $db = null): ?array
    {
        $token = (string)($_COOKIE[self::COOKIE] ?? '');
        return $token === '' ? null : self::verify($token, $db);
    }

    /** Reemplaza el token por uno nuevo (el viejo deja de valer). */
    public static function rotate(int $deviceId, string $ip = '', string $ua = '', ?PDO $db = null): string
    {
        $token = bin2hex(random_bytes(32));
        $db = $db ?? Database::getInstance();
        $db->prepare(
            "UPDATE trusted_devices SET token_hash = ?, last_used_at = datetime('now'),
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
