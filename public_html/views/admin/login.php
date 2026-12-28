<?php
/**
 * Vista: Login.
 * Sistema visual: md/ESPECIFICACION-UI.md (shell mínimo, sin navegación)
 */
$__theme = (($_COOKIE['eiti_theme'] ?? '') === 'dark') ? 'dark' : 'light';
$__assetVersion = defined('APP_VERSION') ? APP_VERSION : '1';
?>
<!DOCTYPE html>
<html lang="es" data-theme="<?= $__theme ?>" class="<?= $__theme === 'dark' ? 'dark ' : '' ?>h-full">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="color-scheme" content="light dark">
    <meta name="theme-color" content="#f97316">
    <meta name="csrf-token" content="<?= e(Csrf::token()) ?>">
    <title>Iniciar sesión — <?= e(APP_NAME) ?></title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><circle cx='50' cy='50' r='45' fill='%23f97316'/><polygon points='50,25 75,70 25,70' fill='white'/><circle cx='50' cy='62' r='5' fill='%23f97316'/></svg>">
    <link rel="preload" href="<?= asset_url('fonts/inter-var-wght-latin.woff2') ?>" as="font" type="font/woff2" crossorigin>
    <link rel="stylesheet" href="<?= asset_url('css/fonts.css') ?>?v=<?= $__assetVersion ?>">
    <link rel="stylesheet" href="<?= asset_url('css/app.css') ?>?v=<?= $__assetVersion ?>">
    <link rel="stylesheet" href="<?= asset_url('css/ui.css') ?>?v=<?= $__assetVersion ?>">
    <link rel="stylesheet" href="<?= asset_url('css/tw.css') ?>?v=<?= $__assetVersion ?>">
    <script nonce="<?= defined('CSP_NONCE') ? e(CSP_NONCE) : '' ?>">
        (function () {
            try {
                var stored = localStorage.getItem('theme') || 'auto';
                var dark = stored === 'dark'
                    || (stored === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches);
                var root = document.documentElement;
                root.classList.toggle('dark', dark);
                root.setAttribute('data-theme', dark ? 'dark' : 'light');
                var meta = document.querySelector('meta[name="color-scheme"]');
                if (meta) { meta.content = dark ? 'dark' : 'light'; }
            } catch (e) { /* preferencia no disponible */ }
        })();
    </script>
</head>
<body class="ui-v2 min-h-screen antialiased">
<div class="login-page min-h-screen flex items-center justify-center px-4 py-10">
    <div class="theme-switch login-theme-switch" role="group" aria-label="Tema de la interfaz">
        <button type="button" data-login-theme="light" aria-pressed="false" aria-label="Tema claro" title="Tema claro">
            <i class="material-icons" aria-hidden="true">light_mode</i>
        </button>
        <button type="button" data-login-theme="dark" aria-pressed="false" aria-label="Tema oscuro" title="Tema oscuro">
            <i class="material-icons" aria-hidden="true">dark_mode</i>
        </button>
    </div>
    <div class="w-full max-w-sm">
        <!-- Marca -->
        <div class="text-center mb-8">
            <div class="login-logo inline-flex items-center justify-center w-16 h-16 rounded-card bg-brand-500 mb-4 text-white">
                <i class="material-icons icon-32" aria-hidden="true">security</i>
            </div>
            <h1 class="text-2xl font-bold text-ink m-0"><?= e(APP_NAME) ?></h1>
            <p class="text-sm text-ink-muted mt-1 mb-0">Threat Intelligence Platform</p>
        </div>

        <!-- Formulario -->
        <?php if (!empty($mfaPending)): ?>
        <form method="POST" action="<?= base_url('admin/login') ?>" class="card login-card p-6">
            <?= Csrf::field() ?>
            <input type="hidden" name="action" value="verify_mfa">

            <?php if (!empty($error)): ?>
                <div class="alert alert-error"><?= e($error) ?></div>
            <?php endif; ?>

            <?php
            $flashData = flash();
            foreach ($flashData as $type => $msg):
                $alertClass = match ($type) {
                    'success' => 'alert-success',
                    'warning' => 'alert-warning',
                    'error'   => 'alert-error',
                    default   => 'alert-info',
                };
            ?>
                <div class="alert <?= $alertClass ?>"><?= e($msg) ?></div>
            <?php endforeach; ?>

            <p class="text-sm text-ink-muted mt-0 mb-4">
                Introduce el código de 6 dígitos de tu aplicación de autenticación
                o uno de tus códigos de recuperación.
            </p>

            <div class="input-field">
                <label for="code">Código de verificación</label>
                <input type="text" id="code" name="code" required autofocus
                       autocomplete="one-time-code" inputmode="numeric"
                       placeholder="123456" maxlength="20">
            </div>

            <?php if (!empty($pendingDeviceTrusted)): ?>
            <p class="text-xs text-ink-soft mb-4">
                Este equipo ya es de confianza: no se te pedirá el código en los próximos 30 días.
            </p>
            <?php else: ?>
            <label class="flex items-center gap-2 text-sm text-ink-muted mb-4">
                <input type="checkbox" name="remember_device" value="1" <?= !empty($_SESSION['mfa_remember_device']) ? 'checked' : '' ?>>
                Mantener la sesión iniciada en este equipo 30 días
            </label>
            <?php endif; ?>

            <button type="submit" class="btn w-full">
                <i class="material-icons icon-16" aria-hidden="true">verified_user</i>
                Verificar
            </button>
            <a href="<?= base_url('admin/login') ?>?cancel=1"
               class="block text-center text-xs text-ink-muted hover:underline mt-4">
                Cancelar y volver
            </a>
        </form>
        <?php else: ?>
        <form method="POST" action="<?= base_url('admin/login') ?>" class="card login-card p-6">
            <?= Csrf::field() ?>

            <?php if (!empty($error)): ?>
                <div class="alert alert-error"><?= e($error) ?></div>
            <?php endif; ?>

            <?php
            $flashData = flash();
            foreach ($flashData as $type => $msg):
                $alertClass = match ($type) {
                    'success' => 'alert-success',
                    'warning' => 'alert-warning',
                    'error'   => 'alert-error',
                    default   => 'alert-info',
                };
            ?>
                <div class="alert <?= $alertClass ?>"><?= e($msg) ?></div>
            <?php endforeach; ?>

            <div class="input-field">
                <label for="username">Usuario o email</label>
                <input type="text" id="username" name="username" value="<?= e($old['username'] ?? '') ?>"
                       required autofocus autocomplete="username" placeholder="usuario@dominio.com">
            </div>

            <div class="input-field">
                <label for="password">Contraseña</label>
                <input type="password" id="password" name="password" required autocomplete="current-password" placeholder="••••••••">
            </div>

            <?php if (empty($deviceTrusted)): ?>
            <label class="flex items-center gap-2 text-sm text-ink-muted mb-4">
                <input type="checkbox" name="remember_device" value="1">
                Mantener la sesión iniciada en este equipo 30 días
            </label>
            <?php else: ?>
            <p class="text-xs text-ink-soft mb-4">
                Este equipo ya es de confianza: no se pedirá el código MFA en los próximos accesos.
            </p>
            <?php endif; ?>

            <button type="submit" class="btn w-full">
                <i class="material-icons icon-16" aria-hidden="true">login</i>
                Entrar
            </button>
        </form>
        <?php endif; ?>

        <?php if (!empty($webauthn)): ?>
        <div class="mt-3">
            <button type="button" id="webauthn-login" class="btn btn-outline w-full">
                <i class="material-icons icon-16" aria-hidden="true">passkey</i>
                Entrar con passkey
            </button>
            <p id="webauthn-msg" class="text-xs text-ink-muted mt-2 mb-0" aria-live="polite"></p>
        </div>
        <?php endif; ?>

        <p class="text-center text-xs text-ink-soft mt-6 mb-0">
            Usuario por defecto: <code class="font-mono">admin</code> / <code class="font-mono">admin</code>
            <br><span class="text-warning">Cámbiala tras el primer acceso</span>
        </p>
        <p class="text-center text-[10px] text-ink-soft mt-2 mb-0">v<?= e(APP_VERSION) ?></p>
    </div>
</div>
<?php if (!empty($webauthn)): ?>
<script src="<?= asset_url('js/webauthn.js') ?>?v=<?= e(APP_VERSION) ?>"></script>
<script nonce="<?= defined('CSP_NONCE') ? e(CSP_NONCE) : '' ?>">
(function () {
    var btn = document.getElementById('webauthn-login');
    var msg = document.getElementById('webauthn-msg');
    if (!btn || !window.EitiWebAuthn) { return; }
    if (!EitiWebAuthn.available()) {
        btn.disabled = true;
        if (msg) { msg.textContent = 'Este navegador no admite passkeys.'; }
        return;
    }
    btn.addEventListener('click', function () {
        var user = (document.getElementById('username') || {}).value || '';
        if (msg) { msg.textContent = 'Usando la passkey…'; }
        EitiWebAuthn.authenticate(
            <?= json_encode(base_url('admin/webauthn/auth-options'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>,
            <?= json_encode(base_url('admin/webauthn/auth-verify'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>,
            user
        ).then(function (res) {
            if (res && res.success) {
                window.location.href = <?= json_encode(base_url('admin'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
            } else if (msg) {
                msg.textContent = (res && res.error) ? res.error : 'No se pudo entrar con passkey.';
            }
        }).catch(function (e) {
            if (msg) { msg.textContent = e && e.message ? e.message : 'Error al usar la passkey.'; }
        });
    });
})();
</script>
<?php endif; ?>
<script nonce="<?= defined('CSP_NONCE') ? e(CSP_NONCE) : '' ?>">
(function () {
    var btns = document.querySelectorAll('[data-login-theme]');
    if (!btns.length) { return; }
    function current() {
        return document.documentElement.classList.contains('dark') ? 'dark' : 'light';
    }
    function paint() {
        var c = current();
        btns.forEach(function (b) {
            b.setAttribute('aria-pressed', b.getAttribute('data-login-theme') === c ? 'true' : 'false');
        });
    }
    btns.forEach(function (b) {
        b.addEventListener('click', function () {
            var theme = b.getAttribute('data-login-theme') === 'dark' ? 'dark' : 'light';
            var root = document.documentElement;
            root.classList.toggle('dark', theme === 'dark');
            root.setAttribute('data-theme', theme);
            try { localStorage.setItem('theme', theme); } catch (e) { /* sin persistencia */ }
            document.cookie = 'eiti_theme=' + theme + '; path=/; max-age=31536000; SameSite=Lax'
                + (window.location.protocol === 'https:' ? '; Secure' : '');
            paint();
        });
    });
    paint();
})();
</script>
</body>
</html>
