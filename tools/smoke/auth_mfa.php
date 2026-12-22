<?php
/**
 * auth_mfa.php — Pruebas del segundo factor TOTP, códigos de recuperación,
 * cifrado del secreto y equipos de confianza (v0.4.29.14).
 *
 *   php tools/smoke/auth_mfa.php
 *
 * No necesita navegador ni servidor: usa vectores RFC 4226 y una BD SQLite
 * en memoria para el estado del usuario.
 */

declare(strict_types=1);

require dirname(__DIR__, 2) . '/public_html/config/bootstrap.php';

$fail = 0;
$total = 0;

function check(string $label, bool $ok, string $detail = ''): void
{
    global $fail, $total;
    $total++;
    if ($ok) {
        echo "OK   {$label}\n";
        return;
    }
    $fail++;
    echo "FALLO {$label}" . ($detail !== '' ? ' — ' . $detail : '') . "\n";
}

// --- HOTP / TOTP (RFC 4226) ------------------------------------------------
$secretBin = '12345678901234567890';
check('HOTP contador 0 = 755224', Mfa::hotp($secretBin, 0) === '755224', Mfa::hotp($secretBin, 0));
check('HOTP contador 1 = 287082', Mfa::hotp($secretBin, 1) === '287082', Mfa::hotp($secretBin, 1));

$secret32 = Mfa::base32Encode($secretBin);
check('base32 round-trip', Mfa::base32Decode($secret32) === $secretBin);
check('base32 rechaza caracteres inválidos', Mfa::base32Decode('1!2') === null);
check('base32 tolera espacios y guiones', Mfa::base32Decode(strtolower(chunk_split($secret32, 4, '-'))) === $secretBin);

$codeStep2 = Mfa::hotp($secretBin, 2);
check('TOTP acepta el paso actual', Mfa::verifyTotp($secret32, $codeStep2, null, 60) === 2);
check('TOTP acepta el mismo paso (varios logins)', Mfa::verifyTotp($secret32, $codeStep2, 2, 60) === 2);
check('TOTP rechaza un paso anterior', Mfa::verifyTotp($secret32, $codeStep2, 3, 60) === null);
check('TOTP acepta la ventana -1', Mfa::verifyTotp($secret32, Mfa::hotp($secretBin, 1), null, 60) === 1);
check('TOTP acepta la ventana +1', Mfa::verifyTotp($secret32, Mfa::hotp($secretBin, 3), null, 60) === 3);
check('TOTP rechaza código corto', Mfa::verifyTotp($secret32, '123', null, 60) === null);
check('TOTP rechaza secreto inválido', Mfa::verifyTotp('1', $codeStep2, null, 60) === null);

$uri = Mfa::otpauthUri($secret32, 'admin');
check('otpauth: esquema y secreto',
    str_starts_with($uri, 'otpauth://totp/') && str_contains($uri, 'secret=' . $secret32),
    $uri);
check('otpauth: emisor', str_contains($uri, 'issuer=' . rawurlencode(APP_NAME)));

// --- Cifrado del secreto --------------------------------------------------
$blob = Mfa::encryptSecret('SECRETO-TOTP');
check('cifrado devuelve blob v1', is_string($blob) && str_starts_with((string)$blob, 'v1:'));
check('descifrado round-trip', Mfa::decryptSecret($blob) === 'SECRETO-TOTP');
check('el blob no contiene el texto plano', !str_contains((string)$blob, 'SECRETO-TOTP'));
$parts = explode(':', (string)$blob);
$parts[3] = ($parts[3][0] === 'A' ? 'B' : 'A') . substr($parts[3], 1);
check('blob manipulado rechazado', Mfa::decryptSecret(implode(':', $parts)) === null);
check('blob desconocido rechazado', Mfa::decryptSecret('v2:aaaa') === null);

// --- Códigos de recuperación ---------------------------------------------
$codes = Mfa::generateRecoveryCodes();
check('10 códigos de recuperación', count($codes) === 10);
check('formato XXXX-XXXX', (bool)preg_match('/^[A-Z2-9]{4}-[A-Z2-9]{4}$/', $codes[0]), $codes[0]);
check('códigos únicos', count(array_unique($codes)) === 10);

$db = new PDO('sqlite::memory:');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$db->exec("CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc TEXT,
    mfa_last_step INTEGER NOT NULL DEFAULT 0,
    mfa_confirmed_at TEXT,
    mfa_grace_started_at TEXT
)");
$db->exec("INSERT INTO users (id, username, role) VALUES (1, 'admin', 'admin')");
$db->exec("CREATE TABLE mfa_recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
)");
$db->exec("CREATE TABLE trusted_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    previous_token_hash TEXT,
    token_rotated_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    last_ip TEXT,
    user_agent TEXT,
    revoked_at TEXT
)");
$db->exec("CREATE TABLE login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    user_id INTEGER,
    ip TEXT,
    user_agent TEXT,
    success INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
)");

Mfa::storeRecoveryCodes(1, $codes, $db);
check('10 códigos guardados', Mfa::recoveryCodesRemaining(1, $db) === 10);
check('se consumen una sola vez', Mfa::consumeRecoveryCode(1, $codes[0], $db) === true);
check('el segundo uso se rechaza', Mfa::consumeRecoveryCode(1, $codes[0], $db) === false);
check('quedan 9 códigos', Mfa::recoveryCodesRemaining(1, $db) === 9);
check('normaliza minúsculas y guiones',
    Mfa::consumeRecoveryCode(1, strtolower(str_replace('-', '', $codes[1])), $db) === true);

// --- Estado del usuario --------------------------------------------------
check('enable() guarda y activa', Mfa::enable(1, $secret32, 2, $db) === true);
check('isEnabled()', Mfa::isEnabled(1, $db) === true);
check('el secreto se descifra igual', Mfa::secretFor(1, $db) === $secret32);
check('el último paso es 2', Mfa::lastStepFor(1, $db) === 2);
$stored = (string)$db->query("SELECT mfa_secret_enc FROM users WHERE id = 1")->fetchColumn();
check('en BD no hay secreto en claro', $stored !== $secret32 && !str_contains($stored, $secret32));

Mfa::recordStep(1, 1, $db);
check('recordStep no retrocede', Mfa::lastStepFor(1, $db) === 2);
Mfa::recordStep(1, 3, $db);
check('recordStep avanza', Mfa::lastStepFor(1, $db) === 3);

Mfa::disable(1, $db);
check('disable() desactiva', Mfa::isEnabled(1, $db) === false);
check('disable() borra los códigos', Mfa::recoveryCodesRemaining(1, $db) === 0);
check('disable() limpia el secreto', Mfa::secretFor(1, $db) === '');

// --- Equipos de confianza ------------------------------------------------
check('cookie de dispositivo', TrustedDevice::COOKIE === 'eiti_device');
check('token hasheado a 64 hex', (bool)preg_match('/^[a-f0-9]{64}$/', TrustedDevice::hash('token')));
check('hashes distintos', TrustedDevice::hash('a') !== TrustedDevice::hash('b'));

$token = TrustedDevice::create(1, '127.0.0.1', 'test-agent', 30, $db);
check('token de equipo: 64 hex', (bool)preg_match('/^[a-f0-9]{64}$/', $token), $token);
$storedToken = (string)$db->query("SELECT token_hash FROM trusted_devices ORDER BY id DESC LIMIT 1")->fetchColumn();
check('en BD solo el hash', $storedToken === TrustedDevice::hash($token) && $storedToken !== $token);

$_COOKIE[TrustedDevice::COOKIE] = $token;
$current = TrustedDevice::current($db);
check('current() reconoce la cookie', $current !== null && (int)$current['user_id'] === 1);

$rotated = TrustedDevice::rotate((int)$current['id'], '127.0.0.1', 'test-agent', $db);
$afterRotate = TrustedDevice::verify($rotated, $db);
check('el token rotado vale', $afterRotate !== null);
check('el token viejo sigue en gracia', TrustedDevice::verify($token, $db) !== null);
check('la rotación no alarga la caducidad', $afterRotate !== null && $afterRotate['expires_at'] === $current['expires_at'],
    ($afterRotate['expires_at'] ?? '?') . ' vs ' . $current['expires_at']);
check('una segunda rotación en <24 h no rota', TrustedDevice::rotate((int)$current['id'], '127.0.0.1', 'test-agent', $db) === null);
$_COOKIE[TrustedDevice::COOKIE] = $rotated;
check('current() lee el token rotado', TrustedDevice::current($db) !== null);

TrustedDevice::revoke((int)$current['id'], 1, $db);
check('revocado no vale aunque esté en gracia', TrustedDevice::verify($rotated, $db) === null && TrustedDevice::verify($token, $db) === null);

$token2 = TrustedDevice::create(1, '127.0.0.1', 'test-agent', 30, $db);
TrustedDevice::revokeAll(1, $db);
check('revokeAll invalida todo', TrustedDevice::verify($token2, $db) === null);
check('listForUser vacío tras revocar', TrustedDevice::listForUser(1, $db) === []);

unset($_COOKIE[TrustedDevice::COOKIE]);
check('sin cookie current() = null', TrustedDevice::current($db) === null);

// --- Política de MFA obligatorio (pura, sin BD) ---------------------------
$threeDaysAgo = gmdate('Y-m-d H:i:s', time() - 3 * 86400);
$twentyDaysAgo = gmdate('Y-m-d H:i:s', time() - 20 * 86400);
check('política: admin sin MFA en gracia', Mfa::graceStatus(['role' => 'admin', 'mfa_enabled' => 0], true, 14)['must_enroll'] === false);
check('política: admin sin MFA con gracia agotada', Mfa::graceStatus(['role' => 'admin', 'mfa_enabled' => 0, 'mfa_grace_started_at' => $twentyDaysAgo], true, 14)['must_enroll'] === true);
check('política: usuario normal no aplica', Mfa::graceStatus(['role' => 'user'], true, 14)['required'] === false);
check('política: con MFA no aplica', Mfa::graceStatus(['role' => 'admin', 'mfa_enabled' => 1], true, 14)['required'] === false);
check('política: desactivada', Mfa::graceStatus(['role' => 'admin'], false, 14)['required'] === false);
check('política: gracia restante', Mfa::graceStatus(['role' => 'admin', 'mfa_grace_started_at' => $threeDaysAgo], true, 14)['grace_left'] === 11);

// --- Rate limit por IP sin borrar la auditoría -----------------------------
for ($i = 0; $i < 5; $i++) {
    $db->exec("INSERT INTO login_attempts (ip, success) VALUES ('1.2.3.4', 0)");
}
check('rate limit: 5 fallos bloquean', Auth::isRateLimited('1.2.3.4', 5, 15, $db));
check('rate limit: otra IP sigue libre', !Auth::isRateLimited('5.6.7.8', 5, 15, $db));
$db->exec("INSERT INTO login_attempts (ip, success, created_at) VALUES ('1.2.3.4', 1, datetime('now', '+1 second'))");
check('rate limit: un acceso correcto posterior libera', !Auth::isRateLimited('1.2.3.4', 5, 15, $db));
$before = (int)$db->query("SELECT COUNT(*) FROM login_attempts")->fetchColumn();
Auth::clearLoginAttempts('1.2.3.4', $db);
check('rate limit: no se borra la auditoría', (int)$db->query("SELECT COUNT(*) FROM login_attempts")->fetchColumn() === $before);

// --- Resultado -----------------------------------------------------------
echo "\n{$total} comprobaciones, " . ($fail === 0 ? 'todo OK' : "{$fail} fallos") . "\n";
exit($fail === 0 ? 0 : 1);
