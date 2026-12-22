<?php
/**
 * Vista: Seguridad — intentos de acceso y detección de fuerza bruta.
 * Variables: $summary, $suspects, $topUsers, $attempts, $filters, $total, $page, $totalPages
 */
$pageTitle = 'Seguridad';

$reasonLabel = function (?string $reason): string {
    return match ((string)$reason) {
        'ok'              => 'correcto',
        'no_user'         => 'usuario inexistente',
        'bad_credentials' => 'contraseña incorrecta',
        'empty'           => 'campos vacíos',
        default           => ($reason ?? '') !== '' ? (string)$reason : '—',
    };
};

$filters = $filters ?? [];
$qsBase = array_filter([
    'result' => $filters['result'] ?? '',
    'user'   => $filters['user'] ?? '',
    'ip'     => $filters['ip'] ?? '',
    'from'   => $filters['from'] ?? '',
    'to'     => $filters['to'] ?? '',
], fn($v) => $v !== '' && $v !== null);
$pageUrl = function (array $extra = []) use ($qsBase): string {
    return '?' . http_build_query(array_merge($qsBase, $extra));
};
$hasFilters = !empty($qsBase);

$failed = (int)($summary['failed'] ?? 0);
$ok24   = (int)($summary['ok'] ?? 0);
$total24 = (int)($summary['total'] ?? 0);
$nSuspects = count($suspects ?? []);
?>

<div class="mb-6">
    <h2 class="text-xl font-bold">Seguridad</h2>
    <p class="text-xs text-ink-soft mt-1">
        Intentos de acceso al portal y detección de fuerza bruta. Se conservan <?= (int)LOGIN_RETENTION_DAYS ?> días.
        Una IP se marca como sospechosa con <?= (int)LOGIN_BRUTE_THRESHOLD ?>+ fallos en <?= (int)LOGIN_BRUTE_WINDOW_MIN ?> min.
    </p>
</div>

<?php if (!empty($mfaRecoveryCodes)): ?>
<div class="card p-4 mb-6 border border-warning">
    <h3 class="text-sm font-semibold">Nuevos códigos de recuperación (se muestran una sola vez)</h3>
    <p class="text-xs text-ink-muted mt-1">Guárdalos en un lugar seguro. Cada código sirve una vez.</p>
    <ul class="grid grid-cols-2 gap-2 my-3 font-mono text-sm">
        <?php foreach ($mfaRecoveryCodes as $code): ?>
            <li class="px-3 py-2 rounded-lg bg-muted text-center tracking-wider"><?= e((string)$code) ?></li>
        <?php endforeach; ?>
    </ul>
</div>
<?php endif; ?>

<?php
$currentTrustedDeviceId = (int)($currentTrustedDeviceId ?? 0);
$mfaPolicy = $mfaPolicy ?? ['required' => true, 'grace_days' => 14];
?>
<div class="card p-4 mb-6" id="mfa-card">
    <div class="flex items-start justify-between gap-3 flex-wrap">
        <div>
            <h3 class="text-sm font-semibold">Verificación en dos pasos (MFA)</h3>
            <p class="text-xs text-ink-muted mt-1">
                <?php if (!empty($mfaEnabled)): ?>
                    Activada con aplicación de autenticación ·
                    <?= (int)($mfaRecoveryRemaining ?? 0) ?> código<?= (int)($mfaRecoveryRemaining ?? 0) === 1 ? '' : 's' ?> de recuperación sin usar.
                <?php else: ?>
                    Desactivada. Añade un segundo factor con tu app de autenticación.
                <?php endif; ?>
            </p>
        </div>
        <?php if (empty($mfaEnabled)): ?>
            <a href="<?= base_url('admin/mfa-setup') ?>" class="btn btn-small">
                <i class="material-icons icon-16" aria-hidden="true">verified_user</i>
                Activar MFA
            </a>
        <?php else: ?>
            <span class="inline-flex px-2 py-0.5 text-xs rounded-full bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300">Activada</span>
        <?php endif; ?>
    </div>

    <?php if (!empty($mfaEnabled)): ?>
    <form method="POST" action="<?= base_url('admin/mfa/recovery-regenerate') ?>" class="mt-4 flex items-end gap-3 flex-wrap">
        <?= Csrf::field() ?>
        <div>
            <label class="block text-xs text-ink-muted mb-1">Contraseña actual</label>
            <input type="password" name="password" required autocomplete="current-password"
                   class="px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
        <div>
            <label class="block text-xs text-ink-muted mb-1">Código o recuperación</label>
            <input type="text" name="code" required autocomplete="one-time-code" inputmode="numeric"
                   class="px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm font-mono focus:ring-2 focus:ring-brand-500 outline-none w-44">
        </div>
        <button type="submit" class="px-3 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">
            Regenerar códigos
        </button>
        <button type="submit" formaction="<?= base_url('admin/mfa/disable') ?>"
                onclick="return confirm('¿Desactivar la verificación en dos pasos? Se revocarán también los equipos de confianza.');"
                class="px-3 py-2 text-sm font-medium rounded-lg text-danger hover:underline">
            Desactivar MFA
        </button>
    </form>
    <?php endif; ?>

    <div class="mt-6 pt-4 border-t border-line">
        <div class="flex items-center justify-between gap-3 flex-wrap">
            <h4 class="text-sm font-semibold">Equipos de confianza</h4>
            <div class="flex items-center gap-3">
                <?php if ($currentTrustedDeviceId === 0): ?>
                <form method="POST" action="<?= base_url('admin/trusted-device/trust') ?>">
                    <?= Csrf::field() ?>
                    <button type="submit" class="text-xs text-brand-500 hover:underline">Confiar en este navegador</button>
                </form>
                <?php endif; ?>
                <?php if (!empty($trustedDevices)): ?>
                <form method="POST" action="<?= base_url('admin/trusted-device/revoke') ?>">
                    <?= Csrf::field() ?>
                    <input type="hidden" name="all" value="1">
                    <button type="submit" class="text-xs text-danger hover:underline">Revocar todos</button>
                </form>
                <?php endif; ?>
            </div>
        </div>
        <p class="text-xs text-ink-muted mt-1">
            Equipos que omiten el código MFA durante 30 días. Caducan solos y se revocan al cambiar la contraseña.
        </p>
        <?php if (empty($trustedDevices)): ?>
            <p class="text-xs text-ink-soft mt-3 mb-0">No hay equipos de confianza activos.</p>
        <?php else: ?>
            <div class="overflow-x-auto mt-3">
            <table class="data-table w-full text-sm">
                <thead><tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                    <th class="text-left px-3 py-2">IP</th>
                    <th class="text-left px-3 py-2">Último uso</th>
                    <th class="text-left px-3 py-2">Caduca</th>
                    <th class="text-right px-3 py-2"></th>
                </tr></thead>
                <tbody class="divide-y divide-line-subtle">
                    <?php foreach ($trustedDevices as $dev): ?>
                        <tr class="hover:bg-muted">
                            <td class="px-3 py-2 font-mono text-xs">
                                <?= e((string)($dev['last_ip'] ?? '—')) ?>
                                <?php if ((int)$dev['id'] === $currentTrustedDeviceId): ?>
                                    <span class="ml-1 inline-flex px-1.5 py-0.5 text-[10px] rounded-full bg-brand-100 dark:bg-brand-900 text-brand-700 dark:text-brand-300">Este equipo</span>
                                <?php endif; ?>
                            </td>
                            <td class="px-3 py-2 text-xs text-ink-muted"><?= e(format_date((string)($dev['last_used_at'] ?? $dev['created_at']))) ?></td>
                            <td class="px-3 py-2 text-xs text-ink-muted"><?= e(format_date((string)$dev['expires_at'])) ?></td>
                            <td class="px-3 py-2 text-right">
                                <form method="POST" action="<?= base_url('admin/trusted-device/revoke') ?>" class="inline">
                                    <?= Csrf::field() ?>
                                    <input type="hidden" name="id" value="<?= (int)$dev['id'] ?>">
                                    <button type="submit" class="text-xs text-danger hover:underline">Revocar</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            </div>
        <?php endif; ?>
    </div>
</div>

<div class="card p-4 mb-6" id="mfa-policy">
    <h3 class="text-sm font-semibold">Política de MFA para administradores</h3>
    <p class="text-xs text-ink-muted mt-1">
        Si está activa, los administradores sin MFA tienen días de gracia y después se les pide activarla.
    </p>
    <form method="POST" action="<?= base_url('admin/mfa/policy') ?>" class="mt-4 flex items-end gap-3 flex-wrap">
        <?= Csrf::field() ?>
        <label class="inline-flex items-center gap-2 text-sm">
            <input type="checkbox" name="mfa_admin_required" value="1" <?= !empty($mfaPolicy['required']) ? 'checked' : '' ?> class="rounded border-line-strong text-brand-500 focus:ring-brand-500">
            Exigir MFA a los administradores
        </label>
        <div>
            <label class="block text-xs text-ink-muted mb-1">Días de gracia</label>
            <input type="number" name="mfa_admin_grace_days" min="0" max="365" value="<?= (int)$mfaPolicy['grace_days'] ?>"
                   class="w-24 px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
        </div>
        <button type="submit" class="px-3 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Guardar política</button>
    </form>
</div>

<?php if (!empty($webauthnEnabled)): ?>
<div class="card p-4 mb-6" id="webauthn-card">
    <div class="flex items-start justify-between gap-3 flex-wrap">
        <div>
            <h3 class="text-sm font-semibold">Passkeys (WebAuthn)</h3>
            <p class="text-xs text-ink-muted mt-1">
                Segundo factor opcional. Solo los navegadores con HTTPS y
                <code>isSecureContext</code> pueden registrar una passkey.
            </p>
        </div>
        <button type="button" id="webauthn-register" class="btn btn-small">
            <i class="material-icons icon-16" aria-hidden="true">passkey</i>
            Registrar passkey
        </button>
    </div>
    <p id="webauthn-register-msg" class="text-xs text-ink-muted mt-2 mb-0" aria-live="polite"></p>
    <?php if (!empty($webauthnCredentials)): ?>
    <ul class="mt-3 text-xs text-ink-soft">
        <?php foreach ($webauthnCredentials as $cred): ?>
        <li>Passkey <?= e($cred['label']) ?> · creada <?= e($cred['created_at']) ?>
            <?php if ($cred['last_used']): ?>· último uso <?= e($cred['last_used']) ?><?php endif; ?></li>
        <?php endforeach; ?>
    </ul>
    <?php else: ?>
    <p class="text-xs text-ink-soft mt-3 mb-0">No tienes passkeys registradas.</p>
    <?php endif; ?>
</div>
<?php endif; ?>

<?php if ($nSuspects > 0): ?>
<div class="mb-6 rounded-lg border border-danger-border bg-danger-bg px-4 py-3">
    <p class="text-sm text-danger">
        ⚠️ <strong><?= $nSuspects ?></strong> IP<?= $nSuspects === 1 ? '' : 's' ?> con posible fuerza bruta en los últimos <?= (int)LOGIN_BRUTE_WINDOW_MIN ?> minutos.
    </p>
</div>
<?php endif; ?>

<!-- Resumen -->
<div class="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
    <div class="card p-4">
        <p class="text-xs text-ink-muted">Intentos (24 h)</p>
        <p class="text-2xl font-bold mt-1"><?= number_format($total24) ?></p>
    </div>
    <div class="card p-4">
        <p class="text-xs text-ink-muted">Fallidos (24 h)</p>
        <p class="text-2xl font-bold mt-1 <?= $failed > 0 ? 'text-red-500' : '' ?>"><?= number_format($failed) ?></p>
    </div>
    <div class="card p-4">
        <p class="text-xs text-ink-muted">Correctos (24 h)</p>
        <p class="text-2xl font-bold mt-1 text-success"><?= number_format($ok24) ?></p>
    </div>
    <div class="card p-4">
        <p class="text-xs text-ink-muted">IPs sospechosas</p>
        <p class="text-2xl font-bold mt-1 <?= $nSuspects > 0 ? 'text-red-500' : '' ?>"><?= $nSuspects ?></p>
    </div>
</div>

<div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
    <!-- IPs sospechosas -->
    <div class="card overflow-hidden">
        <div class="px-5 py-3 border-b border-line">
            <h3 class="text-sm font-semibold">IPs sospechosas (<?= (int)LOGIN_BRUTE_WINDOW_MIN ?> min)</h3>
        </div>
        <?php if (empty($suspects)): ?>
            <p class="px-5 py-6 text-sm text-ink-muted text-center">Sin actividad sospechosa.</p>
        <?php else: ?>
            <table class="data-table w-full text-sm">
                <thead><tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                    <th class="text-left px-4 py-2">IP</th><th class="text-right px-4 py-2">Fallos</th><th class="text-right px-4 py-2">Usuarios</th><th class="text-left px-4 py-2">Último</th>
                </tr></thead>
                <tbody class="divide-y divide-line-subtle">
                    <?php foreach ($suspects as $s): ?>
                        <tr class="hover:bg-muted">
                            <td class="px-4 py-2 font-mono text-xs"><a href="<?= e($pageUrl(['ip' => $s['ip'], 'result' => 'fail'])) ?>" class="text-brand-500 hover:underline"><?= e((string)$s['ip']) ?></a></td>
                            <td class="px-4 py-2 text-right text-red-500 font-semibold"><?= (int)$s['fails'] ?></td>
                            <td class="px-4 py-2 text-right text-ink-muted"><?= (int)$s['users'] ?></td>
                            <td class="px-4 py-2 text-xs text-ink-muted"><?= e(time_ago((string)$s['last_seen'])) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>

    <!-- Usuarios más atacados -->
    <div class="card overflow-hidden">
        <div class="px-5 py-3 border-b border-line">
            <h3 class="text-sm font-semibold">Usuarios más atacados (24 h)</h3>
        </div>
        <?php if (empty($topUsers)): ?>
            <p class="px-5 py-6 text-sm text-ink-muted text-center">Sin fallos recientes.</p>
        <?php else: ?>
            <table class="data-table w-full text-sm">
                <thead><tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                    <th class="text-left px-4 py-2">Usuario</th><th class="text-right px-4 py-2">Fallos</th>
                </tr></thead>
                <tbody class="divide-y divide-line-subtle">
                    <?php foreach ($topUsers as $u): ?>
                        <tr class="hover:bg-muted">
                            <td class="px-4 py-2"><a href="<?= e($pageUrl(['user' => (string)$u['username'], 'result' => 'fail'])) ?>" class="text-brand-500 hover:underline"><?= e((string)$u['username']) ?></a></td>
                            <td class="px-4 py-2 text-right text-red-500 font-semibold"><?= (int)$u['fails'] ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>
</div>

<!-- Filtros -->
<form method="GET" class="mb-4 flex items-end gap-3 flex-wrap">
    <div>
        <label class="block text-xs text-ink-muted mb-1">Resultado</label>
        <select name="result" class="px-3 py-2 rounded-lg border border-line-strong bg-input text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
            <option value="">Todos</option>
            <option value="ok" <?= ($filters['result'] ?? '') === 'ok' ? 'selected' : '' ?>>Correctos</option>
            <option value="fail" <?= ($filters['result'] ?? '') === 'fail' ? 'selected' : '' ?>>Fallidos</option>
        </select>
    </div>
    <div>
        <label class="block text-xs text-ink-muted mb-1">Usuario</label>
        <input type="text" name="user" value="<?= e($filters['user'] ?? '') ?>" class="px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none w-40">
    </div>
    <div>
        <label class="block text-xs text-ink-muted mb-1">IP</label>
        <input type="text" name="ip" value="<?= e($filters['ip'] ?? '') ?>" class="px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none w-40">
    </div>
    <div>
        <label class="block text-xs text-ink-muted mb-1">Desde</label>
        <input type="date" name="from" value="<?= e($filters['from'] ?? '') ?>" class="px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
    </div>
    <div>
        <label class="block text-xs text-ink-muted mb-1">Hasta</label>
        <input type="date" name="to" value="<?= e($filters['to'] ?? '') ?>" class="px-3 py-2 rounded-lg border border-line-strong bg-surface text-ink text-sm focus:ring-2 focus:ring-brand-500 outline-none">
    </div>
    <button type="submit" class="px-3 py-2 bg-muted hover:bg-surface-3 text-ink text-sm font-medium rounded-lg transition-colors">Filtrar</button>
    <?php if ($hasFilters): ?><a href="?" class="text-xs text-ink-muted hover:underline">Limpiar</a><?php endif; ?>
</form>

<!-- Intentos -->
<div class="card overflow-hidden">
    <div class="px-5 py-3 border-b border-line flex items-center justify-between">
        <h3 class="text-sm font-semibold">Intentos de acceso</h3>
        <span class="text-xs text-ink-soft"><?= number_format($total) ?></span>
    </div>
    <?php if (empty($attempts)): ?>
        <p class="px-5 py-8 text-sm text-ink-muted text-center">Sin registros para estos filtros.</p>
    <?php else: ?>
        <div class="overflow-x-auto">
        <table class="data-table w-full text-sm">
            <thead><tr class="border-b border-line bg-muted text-xs text-ink-muted uppercase">
                <th class="text-left px-4 py-2">Fecha</th>
                <th class="text-left px-4 py-2">Usuario</th>
                <th class="text-left px-4 py-2">Resultado</th>
                <th class="text-left px-4 py-2">Motivo</th>
                <th class="text-left px-4 py-2">IP</th>
                <th class="text-left px-4 py-2">User-agent</th>
            </tr></thead>
            <tbody class="divide-y divide-line-subtle">
                <?php foreach ($attempts as $a): $isOk = !empty($a['success']); ?>
                    <tr class="hover:bg-muted">
                        <td class="px-4 py-2 text-xs text-ink-muted whitespace-nowrap"><?= e(format_date((string)$a['created_at'])) ?></td>
                        <td class="px-4 py-2 font-mono text-xs"><?= e((string)($a['username'] ?? '—')) ?></td>
                        <td class="px-4 py-2"><span class="inline-flex px-2 py-0.5 text-xs rounded-full <?= $isOk ? 'bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-300' : 'bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-300' ?>"><?= $isOk ? 'OK' : 'Fallo' ?></span></td>
                        <td class="px-4 py-2 text-xs text-ink-muted"><?= e($reasonLabel((string)($a['reason'] ?? ''))) ?></td>
                        <td class="px-4 py-2 font-mono text-xs"><?= e((string)($a['ip'] ?? '')) ?></td>
                        <td class="px-4 py-2 text-xs text-ink-soft max-w-xs truncate" title="<?= e((string)($a['user_agent'] ?? '')) ?>"><?= e(truncate((string)($a['user_agent'] ?? ''), 60)) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        </div>
    <?php endif; ?>
</div>

<?php if (($totalPages ?? 1) > 1): ?>
<div class="mt-4 flex items-center justify-center gap-2 text-sm">
    <?php if (($page ?? 1) > 1): ?><a href="<?= e($pageUrl(['page' => (int)$page - 1])) ?>" class="px-3 py-1.5 border border-line rounded-lg hover:bg-muted">« Anterior</a><?php endif; ?>
    <span class="text-xs text-ink-muted">Página <?= (int)$page ?> de <?= (int)$totalPages ?></span>
    <?php if (($page ?? 1) < ($totalPages ?? 1)): ?><a href="<?= e($pageUrl(['page' => (int)$page + 1])) ?>" class="px-3 py-1.5 border border-line rounded-lg hover:bg-muted">Siguiente »</a><?php endif; ?>
</div>
<?php endif; ?>
