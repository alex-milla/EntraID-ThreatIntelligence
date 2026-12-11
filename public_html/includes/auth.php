<?php
/**
 * Auth — Autenticación de usuarios del panel de administración.
 */

declare(strict_types=1);

class Auth
{
    private const SESSION_USER_KEY = 'auth_user_id';
    private const SESSION_LOGIN_TIME = 'auth_login_time';
    private const MAX_LOGIN_TIME = 7200; // 2 horas

    /**
     * Valida usuario/contraseña SIN crear sesión: el segundo factor, si está
     * activo, se pide después. Devuelve la fila del usuario o null.
     */
    public static function authenticate(string $username, string $password): ?array
    {
        $username = trim($username);
        $user = Database::fetchOne(
            "SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1",
            [$username, $username]
        );

        if (!$user) {
            // Delay para prevenir timing attacks
            usleep(random_int(100000, 300000));
            self::recordLogin($username, null, false, 'no_user');
            return null;
        }

        if (!Encryption::verifyPassword($password, $user['password_hash'])) {
            // Retardo también en contraseña incorrecta (no filtrar por tiempos)
            usleep(random_int(100000, 300000));
            self::recordLogin($username, (int)$user['id'], false, 'bad_credentials');
            return null;
        }

        return $user;
    }

    /**
     * Crea la sesión autenticada. Solo se llama cuando todos los factores
     * (contraseña + MFA, passkey o código de recuperación) han sido validados.
     */
    public static function completeLogin(array $user, string $reason = 'password'): void
    {
        $userId = (int)$user['id'];

        Database::update(
            "UPDATE users SET last_login_at = datetime('now'), updated_at = datetime('now') WHERE id = ?",
            [$userId]
        );

        Session::regenerate();
        Session::set(self::SESSION_USER_KEY, $userId);
        Session::set(self::SESSION_LOGIN_TIME, time());
        Session::set('auth_user', [
            'id'                   => $userId,
            'username'             => $user['username'],
            'email'                => $user['email'],
            'display_name'         => $user['display_name'],
            'role'                 => $user['role'],
            'must_change_password' => (int)($user['must_change_password'] ?? 0),
        ]);

        self::clearLoginAttempts();
        self::recordLogin((string)$user['username'], $userId, true, $reason);
        log_activity('auth.login', ['username' => $user['username'], 'method' => $reason], $userId);
    }

    /** Redirección común tras un login completo. */
    public static function afterLogin(array $user): never
    {
        clear_old_input();
        if (!empty($user['must_change_password'])) {
            flash('warning', 'Debes cambiar tu contraseña antes de continuar.');
            redirect(base_url('admin/change-password'));
        }
        redirect(base_url('admin'));
    }

    /**
     * Inicia sesión por un ID de usuario ya verificado (p. ej. passkey).
     * No sustituye a authenticate(): el verificador criptográfico ya ha
     * validado la identidad antes de llegar aquí.
     */
    public static function loginById(int $userId, string $reason = 'webauthn'): bool
    {
        $user = Database::fetchOne("SELECT * FROM users WHERE id = ?", [$userId]);
        if (!$user) {
            self::recordLogin('', $userId, false, 'no_user');
            return false;
        }
        self::completeLogin($user, $reason);
        return true;
    }

    /**
     * Registra un intento de acceso (éxito o fallo) para la auditoría de
     * seguridad. No es crítico: si falla, no debe romper el login.
     */
    public static function recordLogin(string $username, ?int $userId, bool $success, string $reason): void
    {
        try {
            $username = trim($username);
            Database::query(
                "INSERT INTO login_attempts (username, user_id, ip, user_agent, success, reason)
                 VALUES (?, ?, ?, ?, ?, ?)",
                [
                    $username !== '' ? substr($username, 0, 190) : null,
                    $userId,
                    self::clientIp(),
                    substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255),
                    $success ? 1 : 0,
                    substr($reason, 0, 40),
                ]
            );
        } catch (Throwable $e) {
            // La auditoría no debe impedir el acceso
        }
    }

    /**
     * IP real para el rate limit. Solo confía en cabeceras de proxy si el
     * peer directo es Cloudflare o si AUTH_TRUST_PROXY está activado.
     */
    public static function clientIp(): string
    {
        $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        $trusted = (defined('AUTH_TRUST_PROXY') && AUTH_TRUST_PROXY) || self::isCloudflare($remote);
        if (!$trusted) {
            return $remote;
        }
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP'] as $header) {
            if (!empty($_SERVER[$header])) {
                $candidate = trim(explode(',', (string)$_SERVER[$header])[0]);
                if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                    return $candidate;
                }
            }
        }
        return $remote;
    }

    /** Rangos IPv4 de Cloudflare (los IPv6 se tratan como peer directo). */
    private static function isCloudflare(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return false;
        }
        static $ranges = [
            '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
            '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
            '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
            '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        ];
        $ipLong = ip2long($ip);
        if ($ipLong === false) {
            return false;
        }
        foreach ($ranges as $cidr) {
            [$net, $bits] = explode('/', $cidr);
            $mask = -1 << (32 - (int)$bits);
            if (($ipLong & $mask) === (ip2long($net) & $mask)) {
                return true;
            }
        }
        return false;
    }

    /** ¿Hay demasiados fallos recientes desde esta IP? */
    public static function isRateLimited(?string $ip = null, int $max = 5, int $windowMinutes = 15): bool
    {
        $ip = $ip ?? self::clientIp();
        try {
            $stmt = Database::getInstance()->prepare(
                "SELECT COUNT(*) FROM login_attempts
                 WHERE ip = ? AND success = 0 AND created_at > datetime('now', ?)"
            );
            $stmt->execute([$ip, '-' . max(1, $windowMinutes) . ' minutes']);
            return (int)$stmt->fetchColumn() >= $max;
        } catch (Throwable $e) {
            return false;
        }
    }

    /** Limpia los intentos de una IP; solo tras autenticación completa. */
    public static function clearLoginAttempts(?string $ip = null): void
    {
        try {
            Database::query("DELETE FROM login_attempts WHERE ip = ?", [$ip ?? self::clientIp()]);
        } catch (Throwable $e) {
            // El login nunca falla por la contabilidad del throttle.
        }
    }

    /**
     * Cierra la sesión y revoca el equipo de confianza actual.
     */
    public static function logout(): void
    {
        $userId = self::id();
        log_activity('auth.logout', [], $userId);
        TrustedDevice::revokeCurrent();
        Session::destroy();
    }

    /**
     * Comprueba si hay un usuario autenticado.
     */
    public static function check(): bool
    {
        if (!Session::has(self::SESSION_USER_KEY)) {
            return false;
        }

        // Verificar expiración de sesión. Se destruye SOLO la sesión: el equipo
        // de confianza (cookie aparte) debe sobrevivir para saltar el MFA.
        $loginTime = Session::get(self::SESSION_LOGIN_TIME, 0);
        if (time() - $loginTime > self::MAX_LOGIN_TIME) {
            Session::destroy();
            return false;
        }

        return true;
    }

    /**
     * Obtiene el ID del usuario actual.
     */
    public static function id(): ?int
    {
        return Session::get(self::SESSION_USER_KEY);
    }

    /**
     * Obtiene los datos del usuario actual.
     */
    public static function user(): ?array
    {
        if (!self::check()) {
            return null;
        }
        return Session::get('auth_user');
    }

    /**
     * Comprueba si el usuario actual es admin.
     */
    public static function isAdmin(): bool
    {
        $user = self::user();
        return $user !== null && $user['role'] === 'admin';
    }

    /**
     * Requiere autenticación (redirige a login si no hay sesión).
     * Si hay un equipo de confianza válido, reabre la sesión automáticamente.
     */
    public static function require(): void
    {
        if (!self::check()) {
            self::restoreTrustedDevice();
        }
        if (!self::check()) {
            // Peticiones AJAX: responder JSON (una redirección HTML rompe fetch()).
            if (is_ajax() || str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json')) {
                json_response(['success' => false, 'error' => 'Sesión caducada. Recarga la página.'], 401);
            }
            flash('error', 'Debes iniciar sesión para acceder a esta página.');
            set_old_input(['username' => $_POST['username'] ?? '']);
            redirect(base_url('admin/login'));
        }
    }

    /**
     * Reabre la sesión desde la cookie de equipo de confianza (30 días).
     * Solo en peticiones de navegación GET/HEAD: un POST caducado conserva el
     * flujo actual (redirige al login) para no perder la validación CSRF.
     */
    private static function restoreTrustedDevice(): void
    {
        if (PHP_SAPI === 'cli'
            || !in_array((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'), ['GET', 'HEAD'], true)) {
            return;
        }
        $device = TrustedDevice::current();
        if ($device === null) {
            if (!empty($_COOKIE[TrustedDevice::COOKIE])) {
                TrustedDevice::clearCookie();
            }
            return;
        }

        $user = Database::fetchOne(
            "SELECT id, username, email, display_name, role, must_change_password
             FROM users WHERE id = ? LIMIT 1",
            [(int)$device['user_id']]
        );
        if (!$user) {
            TrustedDevice::revoke((int)$device['id'], (int)$device['user_id']);
            TrustedDevice::clearCookie();
            return;
        }

        // Rotación: el token anterior deja de valer en cuanto se usa.
        $rotated = TrustedDevice::rotate(
            (int)$device['id'],
            self::clientIp(),
            (string)($_SERVER['HTTP_USER_AGENT'] ?? '')
        );
        TrustedDevice::setCookie($rotated);

        // No arrastrar estado de un login a medias a la sesión reabierta.
        unset(
            $_SESSION['mfa_pending_user_id'],
            $_SESSION['mfa_attempts'],
            $_SESSION['mfa_remember_device'],
            $_SESSION['mfa_setup_secret'],
            $_SESSION['mfa_setup_user_id'],
            $_SESSION['mfa_recovery_codes_once'],
            $_SESSION['old_input']
        );

        self::completeLogin($user, 'trusted_device');
    }

    /**
     * Requiere rol de administrador.
     */
    public static function requireAdmin(): void
    {
        self::require();
        if (!self::isAdmin()) {
            if (is_ajax() || str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json')) {
                json_response(['success' => false, 'error' => 'No tienes permisos de administrador.'], 403);
            }
            flash('error', 'No tienes permisos para acceder a esta página.');
            redirect(base_url('admin'));
        }
    }

    /**
     * Cambia la contraseña del usuario actual.
     */
    public static function changePassword(int $userId, string $currentPassword, string $newPassword): array
    {
        $user = Database::fetchOne("SELECT * FROM users WHERE id = ?", [$userId]);
        if (!$user) {
            return ['success' => false, 'error' => 'Usuario no encontrado'];
        }

        if (!Encryption::verifyPassword($currentPassword, $user['password_hash'])) {
            return ['success' => false, 'error' => 'La contraseña actual es incorrecta'];
        }

        if (strlen($newPassword) < 8) {
            return ['success' => false, 'error' => 'La nueva contraseña debe tener al menos 8 caracteres'];
        }

        $hash = Encryption::hashPassword($newPassword);
        Database::update(
            "UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = datetime('now') WHERE id = ?",
            [$hash, $userId]
        );

        // Un cambio de contraseña invalida los equipos de confianza.
        TrustedDevice::revokeAll($userId);
        TrustedDevice::clearCookie();

        log_activity('auth.password_changed', [], $userId);
        return ['success' => true];
    }

    /**
     * Crea un nuevo usuario (solo admin).
     */
    public static function createUser(array $data): array
    {
        $errors = [];

        if (empty($data['username'])) $errors[] = 'El usuario es obligatorio';
        if (empty($data['email']) || !filter_var($data['email'], FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'El email no es válido';
        }
        if (empty($data['password']) || strlen($data['password']) < 8) {
            $errors[] = 'La contraseña debe tener al menos 8 caracteres';
        }
        if (!in_array($data['role'] ?? 'user', ['admin', 'user'], true)) {
            $errors[] = 'Rol no válido';
        }

        if (!empty($errors)) {
            return ['success' => false, 'errors' => $errors];
        }

        // Verificar unicidad
        $exists = Database::fetchOne(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            [$data['username'], $data['email']]
        );
        if ($exists) {
            return ['success' => false, 'errors' => ['El usuario o email ya existe']];
        }

        $hash = Encryption::hashPassword($data['password']);
        $id = Database::insert(
            "INSERT INTO users (username, email, password_hash, display_name, role, must_change_password)
             VALUES (?, ?, ?, ?, ?, ?)",
            [
                trim($data['username']),
                trim($data['email']),
                $hash,
                $data['display_name'] ?? null,
                $data['role'] ?? 'user',
                !empty($data['must_change_password']) ? 1 : 0,
            ]
        );

        log_activity('user.created', ['user_id' => $id, 'username' => $data['username']]);
        return ['success' => true, 'user_id' => $id];
    }

    /**
     * Edita un usuario existente (solo admin).
     * Username, email, nombre, rol y contraseña opcional; si se establece
     * una contraseña, el usuario deberá cambiarla en su próximo login.
     */
    public static function updateUser(int $userId, array $data, ?int $actorId = null): array
    {
        $user = Database::fetchOne("SELECT * FROM users WHERE id = ?", [$userId]);
        if (!$user) {
            return ['success' => false, 'errors' => ['Usuario no encontrado']];
        }

        $errors = [];

        // Username (opcional: solo se cambia si difiere del actual)
        $username = trim((string)($data['username'] ?? $user['username']));
        if ($username === '' || !preg_match('/^[a-zA-Z0-9._-]{3,40}$/', $username)) {
            $errors[] = 'El usuario debe tener 3-40 caracteres (letras, números, . _ -)';
        } elseif ($username !== $user['username']) {
            $dup = Database::fetchOne(
                "SELECT id FROM users WHERE username = ? AND id != ?",
                [$username, $userId]
            );
            if ($dup) {
                $errors[] = 'Ese nombre de usuario ya existe';
            }
        }

        // Email
        // NOTA: el usuario admin por defecto se crea con "admin@localhost".
        // FILTER_VALIDATE_EMAIL rechaza dominios sin TLD, así que aceptamos
        // expresamente los emails "@localhost" para no bloquear la edición
        // (contraseña/usuario/rol) de esa cuenta.
        $email = trim((string)($data['email'] ?? ''));
        $isLocalEmail = (bool)preg_match('/^[^\s@]+@localhost$/i', $email);
        if (empty($email) || (!$isLocalEmail && !filter_var($email, FILTER_VALIDATE_EMAIL))) {
            $errors[] = 'El email no es válido';
        } else {
            $dup = Database::fetchOne(
                "SELECT id FROM users WHERE email = ? AND id != ?",
                [$email, $userId]
            );
            if ($dup) {
                $errors[] = 'El email ya está en uso por otro usuario';
            }
        }

        // Rol
        $role = (string)($data['role'] ?? $user['role']);
        if (!in_array($role, ['admin', 'user'], true)) {
            $errors[] = 'Rol no válido';
        }

        // Nadie cambia su propio rol (evita auto-bloqueo por descuido)
        if ($actorId !== null && $actorId === $userId && $role !== $user['role']) {
            $errors[] = 'No puedes cambiar tu propio rol';
        }

        // El sistema siempre debe tener al menos un admin
        if ($user['role'] === 'admin' && $role !== 'admin') {
            $adminCount = (int)(Database::fetchOne(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND id != ?",
                [$userId]
            )['c'] ?? 0);
            if ($adminCount < 1) {
                $errors[] = 'No puedes quitar el último administrador del sistema';
            }
        }

        // Contraseña nueva (opcional)
        $newPassword = (string)($data['password'] ?? '');
        if ($newPassword !== '' && strlen($newPassword) < 8) {
            $errors[] = 'La nueva contraseña debe tener al menos 8 caracteres';
        }

        if (!empty($errors)) {
            return ['success' => false, 'errors' => $errors];
        }

        // Si se establece contraseña nueva, forzar cambio en el próximo login
        $mustChange = !empty($data['must_change_password']) || $newPassword !== '';

        $sets = "username = ?, email = ?, display_name = ?, role = ?, must_change_password = ?, updated_at = datetime('now')";
        $params = [
            $username,
            $email,
            trim((string)($data['display_name'] ?? '')) ?: null,
            $role,
            $mustChange ? 1 : 0,
        ];
        if ($newPassword !== '') {
            $sets .= ', password_hash = ?';
            $params[] = Encryption::hashPassword($newPassword);
        }
        $params[] = $userId;

        Database::update("UPDATE users SET $sets WHERE id = ?", $params);

        if ($newPassword !== '') {
            // Reset/cambio de contraseña: los equipos de confianza dejan de valer.
            TrustedDevice::revokeAll($userId);
            if ($userId === self::id()) {
                TrustedDevice::clearCookie();
            }
        }

        log_activity('user.updated', [
            'user_id'       => $userId,
            'password_set'  => $newPassword !== '',
            'role'          => $role,
        ], $actorId);

        return ['success' => true];
    }
}
