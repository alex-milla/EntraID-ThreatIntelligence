<?php
/**
 * mfa-reset.php — Rescate por CLI: desactiva el segundo factor de un usuario y
 * revoca sus equipos de confianza.
 *
 *   php tools/mfa-reset.php <usuario>
 *
 * Vive fuera de public_html: no es accesible por web y solo funciona por consola.
 * Úsalo solo si se han perdido a la vez la app de autenticación y los códigos de
 * recuperación.
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__DIR__) . '/public_html/config/bootstrap.php';

$username = trim((string)($argv[1] ?? ''));
if ($username === '') {
    fwrite(STDERR, "Uso: php tools/mfa-reset.php <usuario>\n");
    exit(1);
}

$user = Database::fetchOne("SELECT id, username FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1", [$username]);
if (!$user) {
    fwrite(STDERR, "Usuario no encontrado: {$username}\n");
    exit(1);
}

$userId = (int)$user['id'];
Mfa::disable($userId);
TrustedDevice::revokeAll($userId);
try {
    log_activity('auth.mfa_reset_cli', ['username' => $user['username']], $userId);
} catch (Throwable $e) {
    // El rescate no debe fallar por la auditoría.
}

echo "MFA desactivado para {$user['username']} (id {$userId}) y equipos de confianza revocados.\n";
echo "Vuelve a activarlo desde Admin → Seguridad después de entrar.\n";
