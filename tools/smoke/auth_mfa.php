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
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc TEXT,
    mfa_last_step INTEGER NOT NULL DEFAULT 0,
    mfa_confirmed_at TEXT
)");
$db->exec("INSERT INTO users (id) VALUES (1)");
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
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    last_ip TEXT,
    user_agent TEXT,
    revoked_at TEXT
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
check('el token viejo deja de valer', TrustedDevice::verify($token, $db) === null);
check('el token rotado vale', TrustedDevice::verify($rotated, $db) !== null);
$_COOKIE[TrustedDevice::COOKIE] = $rotated;
check('current() lee el token rotado', TrustedDevice::current($db) !== null);

TrustedDevice::revoke((int)$current['id'], 1, $db);
check('revocado no vale', TrustedDevice::verify($rotated, $db) === null);

$token2 = TrustedDevice::create(1, '127.0.0.1', 'test-agent', 30, $db);
TrustedDevice::revokeAll(1, $db);
check('revokeAll invalida todo', TrustedDevice::verify($token2, $db) === null);
check('listForUser vacío tras revocar', TrustedDevice::listForUser(1, $db) === []);

unset($_COOKIE[TrustedDevice::COOKIE]);
check('sin cookie current() = null', TrustedDevice::current($db) === null);

// --- Resultado -----------------------------------------------------------
echo "\n{$total} comprobaciones, " . ($fail === 0 ? 'todo OK' : "{$fail} fallos") . "\n";
exit($fail === 0 ? 0 : 1);
