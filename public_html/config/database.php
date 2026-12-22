<?php
/**
 * Gestión de la conexión SQLite y esquema de base de datos.
 * Usa PDO con prepared statements en todo momento.
 */

declare(strict_types=1);

class Database
{
    private static ?PDO $instance = null;

    public static function getInstance(): PDO
    {
        if (self::$instance === null) {
            $dbDir = dirname(DB_PATH);
            if (!is_dir($dbDir)) {
                mkdir($dbDir, 0750, true);
            }

            $dsn = 'sqlite:' . DB_PATH;
            self::$instance = new PDO($dsn, null, null, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]);

            // Optimizaciones SQLite
            self::$instance->exec('PRAGMA journal_mode = WAL');
            self::$instance->exec('PRAGMA synchronous = NORMAL');
            self::$instance->exec('PRAGMA foreign_keys = ON');
            self::$instance->exec('PRAGMA busy_timeout = 5000');

            self::createSchema(self::$instance);
            self::migrateSchema(self::$instance);
        }
        return self::$instance;
    }

    /**
     * Migraciones idempotentes: añade columnas nuevas a tablas existentes
     * sin perder datos (las BD ya creadas con CREATE TABLE IF NOT EXISTS no
     * reciben columnas nuevas solas).
     */
    private static function migrateSchema(PDO $db): void
    {
        // v0.4.29.14: segundo factor TOTP y equipos de confianza.
        $userCols = [];
        foreach ($db->query("PRAGMA table_info(users)") as $c) {
            $userCols[$c['name']] = true;
        }
        foreach ([
            'mfa_secret_enc'   => 'TEXT',
            'mfa_enabled'      => 'INTEGER NOT NULL DEFAULT 0',
            'mfa_last_step'    => 'INTEGER NOT NULL DEFAULT 0',
            'mfa_confirmed_at' => 'TEXT',
            'mfa_grace_started_at' => 'TEXT',
        ] as $column => $type) {
            if (!isset($userCols[$column])) {
                $db->exec("ALTER TABLE users ADD COLUMN {$column} {$type}");
            }
        }

        // v0.4.29.23: rotación de equipos de confianza con ventana de gracia.
        $deviceCols = [];
        try {
            foreach ($db->query("PRAGMA table_info(trusted_devices)") as $c) {
                $deviceCols[$c['name']] = true;
            }
        } catch (Throwable $e) {
            $deviceCols = [];
        }
        foreach (['previous_token_hash' => 'TEXT', 'token_rotated_at' => 'TEXT'] as $column => $type) {
            if ($deviceCols !== [] && !isset($deviceCols[$column])) {
                $db->exec("ALTER TABLE trusted_devices ADD COLUMN {$column} {$type}");
            }
        }

        $cols = [];
        foreach ($db->query("PRAGMA table_info(tenants)") as $c) {
            $cols[$c['name']] = true;
        }
        if (!isset($cols['industry'])) {
            $db->exec("ALTER TABLE tenants ADD COLUMN industry TEXT");
        }
        if (!isset($cols['country'])) {
            $db->exec("ALTER TABLE tenants ADD COLUMN country TEXT");
        }

        // ti_iocs.profile_id (indicadores asociados a un intel profile)
        $iocCols = [];
        foreach ($db->query("PRAGMA table_info(ti_iocs)") as $c) {
            $iocCols[$c['name']] = true;
        }
        if (!isset($iocCols['profile_id'])) {
            $db->exec("ALTER TABLE ti_iocs ADD COLUMN profile_id INTEGER");
        }

        // sync_jobs.queue_state: estado de la cola de artículos del job
        // ('pending' sin rellenar, 'ready' lista, 'degraded' sin cola).
        $jobCols = [];
        foreach ($db->query("PRAGMA table_info(sync_jobs)") as $c) {
            $jobCols[$c['name']] = true;
        }
        if (!isset($jobCols['queue_state'])) {
            $db->exec("ALTER TABLE sync_jobs ADD COLUMN queue_state TEXT");
        }

        // v0.3.6: vínculo opcional organización de Remediation ↔ empresa del
        // módulo CVE (software_groups.kind='company' en cve.sqlite). Permite
        // mostrar los planes guardados dentro del seguimiento.
        $orgCols = [];
        foreach ($db->query("PRAGMA table_info(remediation_orgs)") as $c) {
            $orgCols[$c['name']] = true;
        }
        if (!isset($orgCols['software_group_id'])) {
            $db->exec("ALTER TABLE remediation_orgs ADD COLUMN software_group_id INTEGER");
        }

        // v0.3.16: nombre del módulo de seguimiento (ahora «Seguimiento TI TF»,
        // subapartado de ThreatFox). Idempotente y no toca su estado.
        $db->prepare("UPDATE modules SET name = ? WHERE module_key = 'ti_tracker' AND name = ?")
           ->execute(['Seguimiento TI TF', 'Seguimiento TI']);
        $db->prepare("UPDATE modules SET description = ? WHERE module_key = 'ti_tracker'")
           ->execute(['Seguimiento de Threat Intelligence de ThreatFox: búsquedas guardadas, novedades y export STIX/MISP/TXT']);

        // v0.3.22: checklist interactiva de los planes de remediación. El plan
        // sigue viviendo en remediation_tasks.plan; aquí solo se guarda el
        // estado de cada elemento marcable, identificado por su texto.
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_task_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id INTEGER NOT NULL,
            item_key TEXT NOT NULL,
            checked INTEGER NOT NULL DEFAULT 0,
            user_id INTEGER,
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE (task_id, item_key)
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_task_checks_task ON remediation_task_checks(task_id)");

        // v0.4.27 (CVE Desk, F0): máquina de estados y workflow del ticket.
        // Columnas aditivas y nullable para que la migración no invente datos:
        // el backfill traduce el `status` existente a `estado`.
        $taskCols = [];
        foreach ($db->query("PRAGMA table_info(remediation_tasks)") as $c) {
            $taskCols[$c['name']] = true;
        }
        foreach ([
            'estado'               => 'TEXT',
            'eta_original'         => 'TEXT',
            'eta_actual'           => 'TEXT',
            'ventana_parcheo'      => 'TEXT',
            'responsable_user_id'  => 'INTEGER',
            'importado'            => 'TEXT',
            'bloqueado_desde'      => 'TEXT',
            'cierre_actor_id'      => 'INTEGER',
        ] as $column => $type) {
            if (!isset($taskCols[$column])) {
                $db->exec("ALTER TABLE remediation_tasks ADD COLUMN {$column} {$type}");
            }
        }

        // Backfill idempotente: solo filas sin estado. El orden importa: no
        // reescribe un estado ya gestionado por el workflow.
        $db->exec("UPDATE remediation_tasks
                   SET estado = CASE status
                       WHEN 'open' THEN 'ticket_creado'
                       WHEN 'in_progress' THEN 'en_curso'
                       WHEN 'accepted' THEN 'riesgo_aceptado'
                       ELSE 'cerrado'
                   END
                   WHERE estado IS NULL OR estado = ''");
        $db->exec("UPDATE remediation_tasks SET importado = created_at WHERE importado IS NULL OR importado = ''");
        $db->exec("UPDATE remediation_tasks SET eta_original = due_at WHERE eta_original IS NULL OR eta_original = ''");
        $db->exec("UPDATE remediation_tasks SET eta_actual = COALESCE(eta_original, due_at) WHERE eta_actual IS NULL OR eta_actual = ''");

        // v0.4.27.1: alinear los SLA por defecto con la especificación CVE Desk
        // (7/15/30/60) solo si siguen con los valores antiguos de fábrica. Un
        // plazo personalizado por el cliente no se toca.
        try {
            $flag = $db->query("SELECT setting_value FROM settings WHERE setting_key = 'remediation_sla_migrated_v04271'")->fetchColumn();
            if ($flag !== '1') {
                $oldDefaults = ['critical' => '7', 'high' => '30', 'medium' => '90', 'low' => '180'];
                $newDefaults = ['critical' => '7', 'high' => '15', 'medium' => '30', 'low' => '60'];
                foreach ($oldDefaults as $key => $oldValue) {
                    $stmt = $db->prepare("SELECT setting_value FROM settings WHERE setting_key = ?");
                    $stmt->execute(['remediation_sla_' . $key]);
                    $current = $stmt->fetchColumn();
                    if ($current !== false && (string)$current === $oldValue && $newDefaults[$key] !== $oldValue) {
                        $db->prepare("UPDATE settings SET setting_value = ?, updated_at = datetime('now') WHERE setting_key = ?")
                           ->execute([$newDefaults[$key], 'remediation_sla_' . $key]);
                    }
                }
                $db->prepare("INSERT OR REPLACE INTO settings (setting_key, setting_value, updated_at)
                              VALUES ('remediation_sla_migrated_v04271', '1', datetime('now'))")->execute();
            }
        } catch (Throwable $e) {
            // Instalaciones sin tabla settings: no hacer nada.
        }

        // v0.4.23: cancelar un trabajo de IA en curso (el motor lo consulta
        // entre parte y parte).
        try {
            $jobCols2 = [];
            foreach ($db->query("PRAGMA table_info(llm_jobs)") as $c) {
                $jobCols2[$c['name']] = true;
            }
            if (!isset($jobCols2['cancelado'])) {
                $db->exec("ALTER TABLE llm_jobs ADD COLUMN cancelado INTEGER NOT NULL DEFAULT 0");
            }
        } catch (Throwable $e) {
            // Tabla ausente en instalaciones muy antiguas: se creará arriba.
        }

        // v0.2.5.23: retirada del proveedor OpenCode (sus modelos gratis no se
        // pueden usar desde la web). Limpieza idempotente, una sola vez.
        self::cleanupRemovedProviders($db);
    }

    /**
     * Elimina la configuración del proveedor OpenCode retirado en v0.2.5.23.
     * Se ejecuta una única vez (bandera en settings) y sin depender de helpers.
     */
    private static function cleanupRemovedProviders(PDO $db): void
    {
        try {
            $stmt = $db->prepare("SELECT setting_value FROM settings WHERE setting_key = 'llm_cleanup_opencode'");
            $stmt->execute();
            if ($stmt->fetchColumn() === '1') {
                return;
            }

            // Perfiles cuyo proveedor ya no existe
            $db->exec("DELETE FROM llm_profiles WHERE lower(provider) = 'opencode'");
            // Configuración única heredada apuntando a OpenCode
            $db->exec("UPDATE settings SET setting_value = '' WHERE setting_key = 'llm_provider' AND lower(setting_value) = 'opencode'");
            // Caché de modelos de OpenCode
            $db->exec("DELETE FROM settings WHERE setting_key = 'llm_models_cache_opencode'");
            // Tareas que apuntaban a perfiles borrados → predeterminado
            $db->exec("UPDATE settings SET setting_value = '0' WHERE setting_key LIKE 'llm_task_%'");
            // Bandera de limpieza realizada
            $db->exec("INSERT OR REPLACE INTO settings (setting_key, setting_value, updated_at) VALUES ('llm_cleanup_opencode', '1', datetime('now'))");
        } catch (Throwable $e) {
            // Instalaciones sin estas tablas: no hacer nada.
        }
    }

    /**
     * Crea el esquema completo de la base de datos.
     */
    private static function createSchema(PDO $db): void
    {
        $db->exec("CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            display_name TEXT,
            role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin', 'user')),
            must_change_password INTEGER NOT NULL DEFAULT 0,
            last_login_at TEXT,
            mfa_secret_enc TEXT,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            mfa_last_step INTEGER NOT NULL DEFAULT 0,
            mfa_confirmed_at TEXT,
            mfa_grace_started_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS tenants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            slug TEXT NOT NULL UNIQUE,
            tenant_id TEXT NOT NULL,
            client_id TEXT NOT NULL,
            client_secret_encrypted TEXT NOT NULL,
            client_secret_iv TEXT NOT NULL,
            permissions TEXT NOT NULL DEFAULT '[]',
            is_active INTEGER NOT NULL DEFAULT 1,
            last_sync_at TEXT,
            last_sync_status TEXT,
            last_error TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS tenant_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            slug TEXT NOT NULL UNIQUE,
            description TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS tenant_group_members (
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            group_id INTEGER NOT NULL REFERENCES tenant_groups(id) ON DELETE CASCADE,
            PRIMARY KEY (tenant_id, group_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS ti_articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            article_id TEXT NOT NULL,
            title TEXT NOT NULL,
            created_date TEXT,
            last_updated TEXT,
            summary TEXT,
            body TEXT,
            tags TEXT,
            is_featured INTEGER DEFAULT 0,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, article_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS ti_iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            article_id INTEGER REFERENCES ti_articles(id) ON DELETE CASCADE,
            ioc_id TEXT NOT NULL,
            ioc_type TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            source TEXT,
            description TEXT,
            severity TEXT,
            first_seen TEXT,
            last_seen TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, ioc_id)
        )");

        // Intel profiles de Threat Intelligence (threat actors y tools)
        $db->exec("CREATE TABLE IF NOT EXISTS ti_intel_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            profile_id TEXT NOT NULL,
            kind TEXT,
            title TEXT NOT NULL,
            summary TEXT,
            description TEXT,
            tradecraft TEXT,
            aliases TEXT,
            targets TEXT,
            industries TEXT,
            regions TEXT,
            countries TEXT,
            first_active TEXT,
            raw_data TEXT,
            indicators_synced_at TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, profile_id)
        )");

        // Migración: columnas añadidas en instalaciones antiguas
        $profCols = [];
        foreach ($db->query("PRAGMA table_info(ti_intel_profiles)") as $c) {
            $profCols[$c['name']] = true;
        }
        if (!isset($profCols['indicators_synced_at'])) {
            $db->exec("ALTER TABLE ti_intel_profiles ADD COLUMN indicators_synced_at TEXT");
        }
        if (!isset($profCols['industries'])) {
            $db->exec("ALTER TABLE ti_intel_profiles ADD COLUMN industries TEXT");
        }
        if (!isset($profCols['regions'])) {
            $db->exec("ALTER TABLE ti_intel_profiles ADD COLUMN regions TEXT");
        }

        // Estado por usuario de cada artículo de TI (leído / favorito).
        // Se apoya en ti_articles.id, que desde v0.2.5.49 es estable (upsert,
        // no REPLACE, para no borrar en cascada los IOCs ni perder el estado).
        $db->exec("CREATE TABLE IF NOT EXISTS ti_article_state (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            article_id INTEGER NOT NULL REFERENCES ti_articles(id) ON DELETE CASCADE,
            is_read INTEGER NOT NULL DEFAULT 0,
            read_at TEXT,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            favorite_at TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (user_id, article_id)
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_ti_article_state_article ON ti_article_state(article_id)");

        // Caché de traducciones IA de artículos (con caducidad lógica de 90 días).
        $db->exec("CREATE TABLE IF NOT EXISTS ti_article_translations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            article_id INTEGER NOT NULL REFERENCES ti_articles(id) ON DELETE CASCADE,
            lang TEXT NOT NULL DEFAULT 'es',
            content TEXT,
            source_updated TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(article_id, lang)
        )");

        // v0.4.28: artículos públicos de Unit 42 (repo timely-threat-intel).
        // El contenido original se guarda tal cual; título, secciones e IOCs
        // son derivados. No dependen de ningún tenant.
        $db->exec("CREATE TABLE IF NOT EXISTS u42_articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE,
            sha TEXT NOT NULL DEFAULT '',
            size INTEGER NOT NULL DEFAULT 0,
            title TEXT,
            published_at TEXT,
            kind TEXT NOT NULL DEFAULT 'txt',
            content TEXT NOT NULL,
            sections_json TEXT,
            first_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_u42_articles_date ON u42_articles(published_at DESC, id DESC)");

        $db->exec("CREATE TABLE IF NOT EXISTS u42_iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            article_id INTEGER NOT NULL REFERENCES u42_articles(id) ON DELETE CASCADE,
            ioc_type TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            description TEXT,
            section TEXT,
            first_seen TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(article_id, ioc_type, ioc_value)
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_u42_iocs_type ON u42_iocs(ioc_type, ioc_value)");

        // v0.4.28.4: informes con IA sobre publicaciones seleccionadas.
        $db->exec("CREATE TABLE IF NOT EXISTS u42_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            tenant_id INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT 'resumen',
            title TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            article_ids_json TEXT,
            content_md TEXT,
            model TEXT,
            error TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            finished_at TEXT
        )");
        $db->exec("CREATE TABLE IF NOT EXISTS u42_report_items (
            report_id INTEGER NOT NULL REFERENCES u42_reports(id) ON DELETE CASCADE,
            article_id INTEGER NOT NULL REFERENCES u42_articles(id) ON DELETE CASCADE,
            position INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (report_id, article_id)
        )");
        $syncCols = [];
        foreach ($db->query("PRAGMA table_info(u42_iocs)") as $c) {
            $syncCols[(string)$c['name']] = true;
        }
        if (!isset($syncCols['source'])) {
            $db->exec("ALTER TABLE u42_iocs ADD COLUMN source TEXT NOT NULL DEFAULT 'auto'");
        }
        if (!isset($syncCols['edited'])) {
            $db->exec("ALTER TABLE u42_iocs ADD COLUMN edited INTEGER NOT NULL DEFAULT 0");
        }
        $reportCols = [];
        foreach ($db->query("PRAGMA table_info(u42_reports)") as $c) {
            $reportCols[(string)$c['name']] = true;
        }
        if (!isset($reportCols['tenant_id'])) {
            $db->exec("ALTER TABLE u42_reports ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0");
        }
        if (!isset($reportCols['profile_id'])) {
            $db->exec("ALTER TABLE u42_reports ADD COLUMN profile_id INTEGER NOT NULL DEFAULT 0");
        }

        // v0.4.28.3: estado de lectura/favorito por usuario (como ti_article_state).
        $db->exec("CREATE TABLE IF NOT EXISTS u42_article_state (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            article_id INTEGER NOT NULL REFERENCES u42_articles(id) ON DELETE CASCADE,
            is_read INTEGER NOT NULL DEFAULT 0,
            read_at TEXT,
            is_favorite INTEGER NOT NULL DEFAULT 0,
            favorite_at TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (user_id, article_id)
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_u42_state_article ON u42_article_state(article_id)");

        $db->exec("CREATE TABLE IF NOT EXISTS u42_sync (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_run_at TEXT,
            files_total INTEGER NOT NULL DEFAULT 0,
            added INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL DEFAULT 0,
            unchanged INTEGER NOT NULL DEFAULT 0,
            state TEXT NOT NULL DEFAULT 'idle',
            pending INTEGER NOT NULL DEFAULT 0,
            processed INTEGER NOT NULL DEFAULT 0,
            started_at TEXT,
            finished_at TEXT,
            error TEXT
        )");
        $db->exec("INSERT OR IGNORE INTO u42_sync (id) VALUES (1)");

        // Migración idempotente de instalaciones que ya tenían u42_sync (v0.4.28).
        $syncCols = [];
        foreach ($db->query("PRAGMA table_info(u42_sync)") as $c) {
            $syncCols[(string)$c['name']] = true;
        }
        foreach ([
            'unchanged'  => 'INTEGER NOT NULL DEFAULT 0',
            'state'      => "TEXT NOT NULL DEFAULT 'idle'",
            'pending'    => 'INTEGER NOT NULL DEFAULT 0',
            'processed'  => 'INTEGER NOT NULL DEFAULT 0',
            'started_at' => 'TEXT',
            'finished_at'=> 'TEXT',
        ] as $col => $definition) {
            if (!isset($syncCols[$col])) {
                $db->exec("ALTER TABLE u42_sync ADD COLUMN " . $col . " " . $definition);
            }
        }

        // v0.4.15: cerrojo único para trabajos de IA de larga duración (cola de
        // informes CVE, equipos expuestos, traducción, asistente). Una sola
        // fila: el trabajo que lo tiene puede seguir; el resto espera. Si el
        // proceso muere, expires_at caduca solo y la cola continúa.
        $db->exec("CREATE TABLE IF NOT EXISTS llm_job_lock (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            owner TEXT NOT NULL DEFAULT '',
            task TEXT NOT NULL DEFAULT '',
            started_at TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at INTEGER NOT NULL DEFAULT 0
        )");
        $db->exec("INSERT OR IGNORE INTO llm_job_lock (id, owner, task, expires_at) VALUES (1, '', '', 0)");

        // v0.4.22: trabajos de IA por partes en segundo plano (triaje de
        // Incidentes Story). Guarda estado y progreso para que la pantalla
        // responda al instante y sondee el avance; el resultado final se copia
        // al módulo que lo pidió (p. ej. casos.triage_json).
        $db->exec("CREATE TABLE IF NOT EXISTS llm_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            ref_id INTEGER,
            estado TEXT NOT NULL DEFAULT 'queued',
            fase TEXT,
            hechos INTEGER NOT NULL DEFAULT 0,
            total INTEGER NOT NULL DEFAULT 0,
            resultado_md TEXT,
            resultado_json TEXT,
            error TEXT,
            perfil INTEGER,
            usuario INTEGER,
            cancelado INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_llm_jobs_kind ON llm_jobs(kind, estado)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_llm_jobs_ref ON llm_jobs(kind, ref_id)");

        // Sincronizaciones en segundo plano (job encadenado vía PHP-FPM).
        $db->exec("CREATE TABLE IF NOT EXISTS sync_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            job_type TEXT NOT NULL DEFAULT 'ti_full',
            status TEXT NOT NULL DEFAULT 'queued',
            phase TEXT,
            cursor INTEGER NOT NULL DEFAULT 0,
            total INTEGER NOT NULL DEFAULT 0,
            processed INTEGER NOT NULL DEFAULT 0,
            added INTEGER NOT NULL DEFAULT 0,
            skipped INTEGER NOT NULL DEFAULT 0,
            message TEXT,
            token TEXT NOT NULL,
            base_url TEXT,
            started_at TEXT,
            finished_at TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_sync_jobs_tenant ON sync_jobs(tenant_id, status)");

        // Cola de artículos por job: evita volver a listar la colección en cada
        // paso del sync (un listado por job en vez de uno por paso).
        $db->exec("CREATE TABLE IF NOT EXISTS ti_sync_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            job_id INTEGER NOT NULL,
            article_id TEXT NOT NULL,
            last_updated TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            error TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(job_id, article_id)
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_ti_sync_queue_job ON ti_sync_queue(job_id, status, id)");

        // Registro de intentos de acceso (seguridad / detección de fuerza bruta).
        $db->exec("CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            user_id INTEGER,
            ip TEXT,
            user_agent TEXT,
            success INTEGER NOT NULL DEFAULT 0,
            reason TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_login_attempts_created ON login_attempts(created_at)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip, created_at)");

        // v0.4.29.14: códigos de recuperación del segundo factor (solo hash).
        $db->exec("CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            code_hash TEXT NOT NULL,
            used_at TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user ON mfa_recovery_codes(user_id, used_at)");

        // v0.4.29.14: equipos de confianza (cookie de 30 días, token hasheado).
        $db->exec("CREATE TABLE IF NOT EXISTS trusted_devices (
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
        $db->exec("CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON trusted_devices(user_id)");

        $db->exec("CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            incident_id TEXT NOT NULL,
            display_name TEXT NOT NULL,
            severity TEXT,
            status TEXT,
            classification TEXT,
            determination TEXT,
            assigned_to TEXT,
            created_date TEXT,
            last_update_date TEXT,
            recommended_actions TEXT,
            custom_tags TEXT,
            raw_data TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, incident_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            alert_id TEXT NOT NULL,
            incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
            title TEXT NOT NULL,
            threat_display_name TEXT,
            threat_family_name TEXT,
            category TEXT,
            severity TEXT,
            status TEXT,
            service_source TEXT,
            detection_source TEXT,
            mitre_techniques TEXT,
            first_activity TEXT,
            last_activity TEXT,
            raw_data TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, alert_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS machines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            machine_id TEXT NOT NULL,
            computer_dns_name TEXT,
            os_platform TEXT,
            os_version TEXT,
            health_status TEXT,
            risk_score TEXT,
            exposure_level TEXT,
            last_seen TEXT,
            last_ip_address TEXT,
            machine_tags TEXT,
            rbac_group_id INTEGER,
            aad_device_id TEXT,
            raw_data TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, machine_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            machine_id INTEGER REFERENCES machines(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL,
            product_name TEXT,
            product_vendor TEXT,
            product_version TEXT,
            severity TEXT,
            cvss_v3 REAL,
            fixing_kb_id TEXT,
            published_on TEXT,
            updated_on TEXT,
            public_exploit INTEGER DEFAULT 0,
            exploit_verified INTEGER DEFAULT 0,
            epss REAL,
            exposed_machines INTEGER,
            raw_data TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, machine_id, cve_id, product_name)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS secure_scores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            score_date TEXT NOT NULL,
            current_score REAL,
            max_score REAL,
            active_user_count INTEGER,
            licensed_user_count INTEGER,
            enabled_services TEXT,
            average_comparative TEXT,
            raw_data TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, score_date)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS hunting_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            query_hash TEXT NOT NULL,
            query_text TEXT NOT NULL,
            query_name TEXT,
            results TEXT NOT NULL,
            row_count INTEGER DEFAULT 0,
            executed_at TEXT NOT NULL DEFAULT (datetime('now')),
            period_start TEXT,
            period_end TEXT
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER REFERENCES tenants(id) ON DELETE SET NULL,
            group_id INTEGER REFERENCES tenant_groups(id) ON DELETE SET NULL,
            report_type TEXT NOT NULL,
            period_type TEXT NOT NULL,
            period_start TEXT NOT NULL,
            period_end TEXT NOT NULL,
            title TEXT NOT NULL,
            summary TEXT,
            data TEXT NOT NULL,
            generated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            generated_at TEXT NOT NULL DEFAULT (datetime('now')),
            file_path TEXT
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS modules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            module_key TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT,
            version TEXT NOT NULL DEFAULT '1.0.0',
            is_active INTEGER NOT NULL DEFAULT 1,
            config TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            setting_key TEXT NOT NULL UNIQUE,
            setting_value TEXT,
            is_encrypted INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // Passkeys / WebAuthn (v0.4.28.17). Solo se usa si WEBAUTHN_ENABLED=1.
        $db->exec("CREATE TABLE IF NOT EXISTS webauthn_credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            credential_id TEXT NOT NULL UNIQUE,
            public_key TEXT NOT NULL,
            sign_count INTEGER NOT NULL DEFAULT 0,
            transports TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            last_used_at TEXT
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_webauthn_user
                   ON webauthn_credentials(user_id)");

        // Perfiles de IA (varios proveedores guardados a la vez)
        $db->exec("CREATE TABLE IF NOT EXISTS llm_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT '',
            api_url TEXT,
            api_key_encrypted TEXT,
            model TEXT,
            max_tokens INTEGER NOT NULL DEFAULT 2048,
            is_default INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // Acciones rápidas de Análisis IA (editables)
        $db->exec("CREATE TABLE IF NOT EXISTS llm_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT NOT NULL,
            prompt TEXT NOT NULL,
            position INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            scope TEXT NOT NULL DEFAULT 'tenant',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // Personalizaciones de los prompts de sistema. Sin fila, se usa el
        // texto por defecto del catálogo (includes/llm_prompts.php).
        $db->exec("CREATE TABLE IF NOT EXISTS llm_prompts (
            key TEXT PRIMARY KEY,
            template TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_by INTEGER
        )");

        // Migración: columna scope en instalaciones antiguas
        $actionCols = [];
        foreach ($db->query("PRAGMA table_info(llm_actions)") as $c) {
            $actionCols[$c['name']] = true;
        }
        if (!isset($actionCols['scope'])) {
            $db->exec("ALTER TABLE llm_actions ADD COLUMN scope TEXT NOT NULL DEFAULT 'tenant'");
        }

        // Migración v0.4.5: presupuesto de contexto y timeout por perfil de IA.
        $profileCols = [];
        foreach ($db->query("PRAGMA table_info(llm_profiles)") as $c) {
            $profileCols[$c['name']] = true;
        }
        if (!isset($profileCols['context_tokens'])) {
            $db->exec("ALTER TABLE llm_profiles ADD COLUMN context_tokens INTEGER NOT NULL DEFAULT 0");
        }
        if (!isset($profileCols['timeout'])) {
            $db->exec("ALTER TABLE llm_profiles ADD COLUMN timeout INTEGER NOT NULL DEFAULT 120");
        }

        // Migración v0.4.5: metadatos de la traducción por partes.
        $translationCols = [];
        foreach ($db->query("PRAGMA table_info(ti_article_translations)") as $c) {
            $translationCols[$c['name']] = true;
        }
        if (!isset($translationCols['chunks'])) {
            $db->exec("ALTER TABLE ti_article_translations ADD COLUMN chunks INTEGER NOT NULL DEFAULT 0");
        }
        if (!isset($translationCols['failed_chunks'])) {
            $db->exec("ALTER TABLE ti_article_translations ADD COLUMN failed_chunks INTEGER NOT NULL DEFAULT 0");
        }
        if (!isset($translationCols['mode'])) {
            $db->exec("ALTER TABLE ti_article_translations ADD COLUMN mode TEXT NOT NULL DEFAULT 'whole'");
        }

        // Traducción por bloques: permite reanudar y consultar el progreso.
        $db->exec("CREATE TABLE IF NOT EXISTS ti_article_translation_chunks (
            article_id INTEGER NOT NULL REFERENCES ti_articles(id) ON DELETE CASCADE,
            chunk_index INTEGER NOT NULL,
            content TEXT,
            status TEXT NOT NULL DEFAULT 'done',
            kind TEXT NOT NULL DEFAULT 'prosa',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (article_id, chunk_index)
        )");

        // Migración v0.4.6: tipo de segmento (prosa|codigo) para los bloques
        // guardados por la versión anterior.
        $chunkCols = [];
        foreach ($db->query("PRAGMA table_info(ti_article_translation_chunks)") as $c) {
            $chunkCols[$c['name']] = true;
        }
        if (!isset($chunkCols['kind'])) {
            $db->exec("ALTER TABLE ti_article_translation_chunks ADD COLUMN kind TEXT NOT NULL DEFAULT 'prosa'");
        }

        $db->exec("CREATE TABLE IF NOT EXISTS sync_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            module_key TEXT NOT NULL,
            sync_type TEXT NOT NULL,
            status TEXT NOT NULL,
            records_processed INTEGER DEFAULT 0,
            error_message TEXT,
            started_at TEXT NOT NULL DEFAULT (datetime('now')),
            completed_at TEXT
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            permissions TEXT NOT NULL DEFAULT '[]',
            expires_at TEXT,
            last_used_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // Módulo Remediación: organizaciones, tareas y asistente IA.
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_orgs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL DEFAULT 'manual',
            tenant_id INTEGER REFERENCES tenants(id) ON DELETE SET NULL,
            notes TEXT,
            created_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS remediation_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL REFERENCES remediation_orgs(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL,
            title TEXT,
            severity TEXT,
            cvss REAL,
            epss REAL,
            kev INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'open',
            owner TEXT,
            due_at TEXT,
            resolved_at TEXT,
            patch_kb TEXT,
            fixed_version TEXT,
            evidence TEXT,
            notes TEXT,
            plan TEXT,
            exception_until TEXT,
            machine_count INTEGER NOT NULL DEFAULT 0,
            machines_json TEXT,
            source TEXT NOT NULL DEFAULT 'manual',
            software_group_id INTEGER,
            created_by INTEGER,
            estado TEXT NOT NULL DEFAULT 'ticket_creado',
            eta_original TEXT,
            eta_actual TEXT,
            ventana_parcheo TEXT,
            responsable_user_id INTEGER,
            importado TEXT,
            bloqueado_desde TEXT,
            cierre_actor_id INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(org_id, cve_id)
        )");

        // v0.4.27 — CVE Desk: registro cronológico inmutable del ticket.
        // Sin FK a propósito: el histórico no se borra al borrar la tarea.
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_task_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id INTEGER NOT NULL,
            tipo TEXT NOT NULL DEFAULT 'nota',
            texto TEXT,
            impacto_dias INTEGER NOT NULL DEFAULT 0,
            estado_origen TEXT,
            estado_destino TEXT,
            autor_id INTEGER,
            autor TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // v0.4.27 — activos afectados por el ticket (equipos del tenant y
        // metadatos de gestión que Defender no aporta: entorno, criticidad,
        // dueño). El ticket sigue siendo uno por CVE.
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_task_assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id INTEGER NOT NULL,
            machine_id INTEGER,
            asset_name TEXT NOT NULL,
            asset_type TEXT,
            environment TEXT,
            criticality TEXT,
            owner TEXT,
            state TEXT NOT NULL DEFAULT 'afectado',
            verified_at TEXT,
            verified_by INTEGER,
            notes TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(task_id, asset_name)
        )");

        // v0.4.27 — aceptaciones de riesgo con caducidad y aprobadores.
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_risk_acceptances (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id INTEGER NOT NULL,
            justificacion TEXT NOT NULL,
            caducidad TEXT NOT NULL,
            aprobado_por INTEGER,
            segundo_aprobador INTEGER,
            estado TEXT NOT NULL DEFAULT 'vigente',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            cancelled_at TEXT
        )");

        // v0.4.27 — informes por periodo del servicio.
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER,
            periodo TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'borrador',
            created_by INTEGER,
            published_at TEXT,
            snapshot_md TEXT,
            snapshot_html TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS remediation_report_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER NOT NULL,
            task_id INTEGER,
            cve_id TEXT NOT NULL,
            snapshot_json TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(report_id, cve_id)
        )");

        // v0.4.27 — roles del flujo (sin tocar users.role).
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_roles (
            user_id INTEGER PRIMARY KEY,
            rol TEXT NOT NULL DEFAULT 'analista',
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // v0.4.27.1 — cola de CVEs del tenant y primera vez visto (SLA).
        $db->exec("CREATE TABLE IF NOT EXISTS remediation_queue_marks (
            org_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'en_informe',
            marked_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (org_id, cve_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS remediation_queue_seen (
            org_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            first_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (org_id, cve_id)
        )");


        $db->exec("CREATE TABLE IF NOT EXISTS remediation_chats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER REFERENCES remediation_orgs(id) ON DELETE SET NULL,
            user_id INTEGER,
            context_type TEXT,
            context_ref TEXT,
            title TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // Migración v0.4.9: ejecución en segundo plano del asistente (se hace
        // después del CREATE TABLE para que una instalación nueva no falle).
        $chatCols = [];
        foreach ($db->query("PRAGMA table_info(remediation_chats)") as $c) {
            $chatCols[$c['name']] = true;
        }
        if (!isset($chatCols['token'])) {
            $db->exec("ALTER TABLE remediation_chats ADD COLUMN token TEXT");
        }
        if (!isset($chatCols['status'])) {
            $db->exec("ALTER TABLE remediation_chats ADD COLUMN status TEXT NOT NULL DEFAULT 'idle'");
        }
        if (!isset($chatCols['last_error'])) {
            $db->exec("ALTER TABLE remediation_chats ADD COLUMN last_error TEXT");
        }
        if (!isset($chatCols['ai_profile_id'])) {
            $db->exec("ALTER TABLE remediation_chats ADD COLUMN ai_profile_id INTEGER");
        }

        $db->exec("CREATE TABLE IF NOT EXISTS remediation_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL REFERENCES remediation_chats(id) ON DELETE CASCADE,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            model TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_org_kind ON remediation_orgs(kind)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_task_org ON remediation_tasks(org_id, status)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_task_due ON remediation_tasks(due_at)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_task_cve ON remediation_tasks(cve_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_chat_user ON remediation_chats(user_id, org_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_msg_chat ON remediation_messages(chat_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_log_task ON remediation_task_logs(task_id, id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_asset_task ON remediation_task_assets(task_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_risk_task ON remediation_risk_acceptances(task_id, estado)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_report_org ON remediation_reports(org_id, periodo)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_report_item ON remediation_report_items(report_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_remediation_queue_state ON remediation_queue_marks(org_id, state)");

        // Crear usuario admin por defecto si no existe ninguno
        $stmt = $db->query("SELECT COUNT(*) as cnt FROM users");
        $row = $stmt->fetch();
        if ((int)$row['cnt'] === 0) {
            $defaultHash = password_hash('admin', PASSWORD_DEFAULT);
            $db->prepare("INSERT INTO users (username, email, password_hash, display_name, role, must_change_password)
                          VALUES (?, ?, ?, ?, ?, 1)")
               ->execute(['admin', 'admin@localhost', $defaultHash, 'Administrador', 'admin']);
        }

        // Registrar módulos por defecto
        self::registerDefaultModules($db);

        // Sembrar las acciones rápidas de Análisis IA (solo si no hay)
        self::registerDefaultActions($db);
    }

    private static function registerDefaultModules(PDO $db): void
    {
        $modules = [
            ['graph_connector',    'Microsoft Graph Connector',     'Conexión y gestión de tenants de Microsoft Graph', '1.0.0'],
            ['threat_intelligence','Threat Intelligence',           'Informes TI, IOCs, CVEs e intel profiles',         '1.0.0'],
            ['incidents',          'Incidentes y Alertas',          'Incidentes y alertas de Defender XDR',             '1.0.0'],
            ['vulnerabilities',    'Vulnerabilidades (TVM)',        'Vulnerabilidades de equipos y software',           '1.0.0'],
            ['cve',                'CVE (catálogo público)',        'Catálogo público de CVEs e inventario de software', '0.1.0'],
            ['remediation',        'Remediación',                   'Tareas de remediación, SLA y asistente IA',         '0.1.0'],
            ['exposed_report',     'Equipos expuestos',             'Consola de vulnerabilidades del tenant (Defender TVM) y plan de actuación', '2.0.0'],
            ['secure_score',       'Secure Score',                  'Evolución de la postura de seguridad',             '1.0.0'],
            ['hunting',            'Advanced Hunting (KQL)',        'Consultas programáticas KQL',                      '1.0.0'],
            ['threatfox',          'IOCs ThreatFox',                'Indicadores de compromiso de abuse.ch (ThreatFox)', '1.0.0'],
            ['ti_tracker',         'Seguimiento TI TF',           'Seguimiento de Threat Intelligence de ThreatFox: búsquedas guardadas, novedades y export STIX/MISP/TXT', '1.0.0'],
            ['incident_story',     'Incidentes Story',            'Triaje asistido de incidencias Defender XDR a partir del story pegado o JSON', '0.1.0'],
            ['entra_users',        'Usuarios Entra ID',             'Investigación de usuarios: MFA, logins y riesgo',  '1.0.0'],
            ['reports',            'Reportes',                      'Generación de reportes periódicos',                '1.0.0'],
            ['llm',                'Integración LLM',               'Análisis de datos con modelos de lenguaje',        '1.0.0'],
            ['export',             'Exportación',                   'Exportación a STIX, MISP, CSV y TXT',             '1.0.0'],
            ['unit42',             'Unit 42',                       'Publicaciones de Unit 42 e informes con IA',     '1.0.0'],
        ];

        $stmt = $db->prepare("INSERT OR IGNORE INTO modules (module_key, name, description, version, is_active)
                              VALUES (?, ?, ?, ?, 1)");
        foreach ($modules as $m) {
            $stmt->execute($m);
        }
    }

    /**
     * Siembra las acciones rápidas por defecto de cada ámbito (solo si ese
     * ámbito no tiene acciones). Son editables desde la propia UI (⋮).
     */
    private static function registerDefaultActions(PDO $db): void
    {
        foreach (['tenant', 'actor', 'tool', 'indicator', 'article'] as $scope) {
            self::ensureScopeActions($db, $scope, self::defaultActionsForScope($scope));
        }
    }

    /** Acciones rápidas por defecto para un ámbito. */
    private static function defaultActionsForScope(string $scope): array
    {
        $sets = [
            'tenant' => [
                ['Resumen ejecutivo', 'Elabora un RESUMEN EJECUTIVO de la postura de seguridad del tenant: lo más relevante, los riesgos principales y 3-5 recomendaciones priorizadas.'],
                ['Incidentes y alertas', 'Analiza los INCIDENTES y ALERTAS: tendencias, severidad, amenazas y técnicas más relevantes, y acciones recomendadas.'],
                ['Vulnerabilidades', 'Analiza las VULNERABILIDADES: prioriza por explotabilidad (exploit público, EPSS, CVSS) y propón un plan de remediación.'],
                ['Secure Score', 'Analiza el SECURE SCORE: interpreta el valor y su evolución y propón mejoras concretas y priorizadas.'],
                ['IOCs', 'Analiza los IOCs recientes: agrúpalos por tipo y relevancia, indica de qué artículo provienen y qué acciones tomar.'],
                ['Artículos TI', 'Lista los ARTÍCULOS de Threat Intelligence recientes con su título, fecha, enlace y los IOCs asociados a cada uno, y resume brevemente su relevancia para el tenant.'],
                ['Riesgos', 'Identifica los PRINCIPALES RIESGOS del tenant (incidentes, alertas, vulnerabilidades, IOCs y postura) y priorízalos.'],
            ],
            'actor' => [
                ['Perfil del actor', 'Elabora un perfil del actor: quién es, motivación, atribución, país/región de origen y a quién suele atacar, basándote SOLO en los datos proporcionados.'],
                ['TTPs y MITRE', 'Resume las TTPs y técnicas MITRE de este actor a partir de la información y de sus indicadores; agrúpalas por táctica.'],
                ['Detección', 'Propón recomendaciones de detección para este actor: señales a monitorizar, reglas/búsquedas (KQL conceptual) y prioridades.'],
                ['Indicadores clave', 'Resume los indicadores asociados más relevantes (tipos y valores clave) y qué acciones tomar con ellos.'],
            ],
            'tool' => [
                ['Qué es y cómo se usa', 'Explica qué es esta herramienta, para qué la usan los atacantes y en qué fase del ataque (MITRE) encaja, basándote SOLO en los datos.'],
                ['TTPs / uso en campañas', 'Resume cómo se emplea esta herramienta (técnicas MITRE) y ejemplos de uso en campañas.'],
                ['Detección', 'Propón recomendaciones de detección para esta herramienta (señales, reglas/búsquedas y prioridades).'],
                ['Indicadores clave', 'Resume los indicadores asociados más relevantes y qué acciones tomar con ellos.'],
            ],
            'indicator' => [
                ['Análisis de indicadores', 'Analiza los indicadores mostrados: clasifícalos por tipo, indica su relevancia/riesgo y posibles falsos positivos.'],
                ['Prioriza accionables', 'Prioriza los indicadores más accionables y explica por qué, con el contexto disponible.'],
                ['Bloqueo/detección', 'Propón cómo usar estos indicadores (bloqueo, reglas, búsquedas) y qué precauciones tomar para evitar falsos positivos.'],
            ],
            'article' => [
                ['Resumen ejecutivo (cliente)', 'Redacta un RESUMEN EJECUTIVO para un cliente no técnico (150-250 palabras): qué ha ocurrido, a quién afecta y por qué es relevante, en lenguaje claro y sin jerga. Empieza con un titular de una línea. Basado SOLO en el artículo.'],
                ['Indicadores accionables', 'Genera una TABLA Markdown de los indicadores del artículo con columnas: Tipo, Valor, Contexto y Acción recomendada (bloquear/detectar/monitorizar). Muestra las direcciones IP y los dominios con el ÚLTIMO punto como "[.]" (p. ej. 203.0.113[.]45, evil[.]com). Prioriza por riesgo y avisa de posibles falsos positivos. No inventes indicadores.'],
                ['Nota divulgativa (publicación interna)', 'Redacta una NOTA DIVULGATIVA lista para publicación interna o blog, con esta estructura: Titular, Contexto, Qué ha pasado, Análisis, Implicaciones y Recomendaciones. Tono profesional y claro, 300-450 palabras, basado solo en el artículo.'],
                ['Impacto para el cliente/sector', 'Analiza el IMPACTO para nuestra organización teniendo en cuenta nuestro sector (se indica en los datos): relevancia de la amenaza, activos o servicios potencialmente afectados, exposición y qué priorizar. Si faltan datos, indícalo explícitamente.'],
                ['Mitigación y hardening', 'Propón un plan de MITIGACIÓN con medidas concretas y priorizadas (controles, configuraciones, segmentación, MFA, concienciación), ordenadas por impacto/esfuerzo, y señala las 3 más urgentes.'],
            ],
        ];
        return $sets[$scope] ?? [];
    }

    /** Inserta las acciones de un ámbito solo si ese ámbito no tiene ninguna. */
    private static function ensureScopeActions(PDO $db, string $scope, array $actions): void
    {
        if (empty($actions)) {
            return;
        }
        try {
            $stmt = $db->prepare("SELECT COUNT(*) FROM llm_actions WHERE scope = ?");
            $stmt->execute([$scope]);
            if ((int)$stmt->fetchColumn() > 0) {
                return;
            }
        } catch (Throwable $e) {
            return;
        }

        $stmt = $db->prepare("INSERT INTO llm_actions (label, prompt, position, is_active, scope) VALUES (?, ?, ?, 1, ?)");
        $pos = 10;
        foreach ($actions as $a) {
            $stmt->execute([$a[0], $a[1], $pos, $scope]);
            $pos += 10;
        }
    }

    /** Borra las acciones de un ámbito y reinserta las de por defecto. */
    public static function resetDefaultActions(string $scope = 'tenant'): void
    {
        $db = self::getInstance();
        $stmt = $db->prepare("DELETE FROM llm_actions WHERE scope = ?");
        $stmt->execute([$scope]);
        self::ensureScopeActions($db, $scope, self::defaultActionsForScope($scope));
    }

    /**
     * Ejecuta una consulta preparada.
     */
    public static function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = self::getInstance()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    /**
     * Obtiene una fila.
     */
    public static function fetchOne(string $sql, array $params = []): ?array
    {
        $stmt = self::query($sql, $params);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * Obtiene todas las filas.
     */
    public static function fetchAll(string $sql, array $params = []): array
    {
        $stmt = self::query($sql, $params);
        return $stmt->fetchAll();
    }

    /**
     * Inserta y devuelve el último ID.
     */
    public static function insert(string $sql, array $params = []): int
    {
        self::query($sql, $params);
        return (int)self::getInstance()->lastInsertId();
    }

    /**
     * Actualiza y devuelve el número de filas afectadas.
     */
    public static function update(string $sql, array $params = []): int
    {
        $stmt = self::query($sql, $params);
        return $stmt->rowCount();
    }

    /**
     * Ejecuta dentro de una transacción.
     */
    public static function transaction(callable $callback): mixed
    {
        $db = self::getInstance();
        $db->beginTransaction();
        try {
            $result = $callback($db);
            $db->commit();
            return $result;
        } catch (Throwable $e) {
            $db->rollBack();
            throw $e;
        }
    }
}
