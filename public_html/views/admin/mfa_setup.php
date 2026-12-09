<?php
/**
 * Vista: alta de verificación en dos pasos (TOTP).
 * Variables: $enabled, $secret, $secretGroups, $otpauth, $recoveryCodes,
 *            $error, $success
 */
$pageTitle = 'Verificación en dos pasos';
?>

<div class="mb-6">
    <h2 class="text-xl font-bold">Verificación en dos pasos (MFA)</h2>
    <p class="text-xs text-ink-soft mt-1">
        Un segundo factor con una aplicación de autenticación (Google/Microsoft
        Authenticator, 1Password, Bitwarden…). Opcional, pero muy recomendable.
    </p>
</div>

<?php if (!empty($error)): ?>
    <div class="alert alert-error mb-4"><?= e($error) ?></div>
<?php endif; ?>
<?php if (!empty($success)): ?>
    <div class="alert alert-success mb-4"><?= e($success) ?></div>
<?php endif; ?>

<?php if (!empty($recoveryCodes)): ?>
<div class="card p-6 max-w-2xl">
    <div class="flex items-center gap-3 mb-4">
        <div class="w-10 h-10 rounded-lg bg-warning-bg flex items-center justify-center">
            <i class="material-icons icon-20 text-warning" aria-hidden="true">key</i>
        </div>
        <div>
            <h3 class="text-lg font-semibold">Códigos de recuperación</h3>
            <p class="text-sm text-ink-muted">Guárdalos ahora: no se volverán a mostrar.</p>
        </div>
    </div>
    <p class="text-sm text-ink-muted">
        Cada código sirve <strong>una sola vez</strong> si pierdes el acceso a la app
        del autenticador. Guárdalos en un lugar seguro y separado del móvil.
    </p>
    <ul class="grid grid-cols-2 gap-2 my-4 font-mono text-sm">
        <?php foreach ($recoveryCodes as $code): ?>
            <li class="px-3 py-2 rounded-lg bg-muted text-center tracking-wider"><?= e((string)$code) ?></li>
        <?php endforeach; ?>
    </ul>
    <a href="<?= base_url('admin/security') ?>" class="btn">He guardado los códigos</a>
</div>

<?php elseif ($enabled): ?>
<div class="card p-6 max-w-2xl">
    <h3 class="text-lg font-semibold mb-1">MFA activado</h3>
    <p class="text-sm text-ink-muted">
        Tu cuenta ya tiene verificación en dos pasos. Para regenerar los códigos de
        recuperación o desactivarla, entra en Seguridad.
    </p>
    <a href="<?= base_url('admin/security') ?>" class="btn mt-4">Ir a Seguridad</a>
</div>

<?php else: ?>
<div class="card p-6 max-w-2xl">
    <h3 class="text-lg font-semibold mb-1">Configurar el autenticador</h3>
    <ol class="text-sm text-ink-muted list-decimal ml-5 mb-4">
        <li>Abre tu app de autenticación y escanea el código QR.</li>
        <li>Si no puedes escanear, introduce el secreto manualmente.</li>
        <li>Escribe abajo el código de 6 dígitos que muestra la app.</li>
    </ol>

    <div id="mfa-qr" class="flex justify-center my-4"></div>

    <div class="mb-5">
        <p class="text-xs text-ink-soft uppercase mb-1">Secreto manual</p>
        <code class="block px-3 py-2 rounded-lg bg-muted font-mono text-sm break-all"><?= e($secretGroups) ?></code>
    </div>

    <form method="POST" action="<?= base_url('admin/mfa-setup') ?>" class="space-y-4">
        <?= Csrf::field() ?>
        <div class="input-field">
            <label for="code">Código de 6 dígitos</label>
            <input type="text" id="code" name="code" required autofocus
                   autocomplete="one-time-code" inputmode="numeric" maxlength="6"
                   placeholder="123456">
        </div>
        <div class="flex items-center gap-3">
            <button type="submit" class="btn">Confirmar y activar</button>
            <a href="<?= base_url('admin/security') ?>" class="text-sm text-ink-muted hover:underline">Cancelar</a>
        </div>
    </form>

    <form method="POST" action="<?= base_url('admin/mfa-setup') ?>" class="mt-3">
        <?= Csrf::field() ?>
        <button type="submit" name="new_secret" value="1"
                class="text-xs text-ink-muted hover:underline">
            Generar un secreto nuevo
        </button>
    </form>
</div>

<script src="<?= asset_url('js/qrcode.js') ?>?v=<?= e(APP_VERSION) ?>"></script>
<script nonce="<?= defined('CSP_NONCE') ? e(CSP_NONCE) : '' ?>">
(function () {
    var el = document.getElementById('mfa-qr');
    if (!el || typeof qrcode !== 'function') { return; }
    var qr = qrcode(0, 'M');
    qr.addData(<?= json_encode($otpauth, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>);
    qr.make();
    el.innerHTML = qr.createSvgTag({ cellSize: 6, margin: 4, scalable: true });
})();
</script>
<?php endif; ?>
