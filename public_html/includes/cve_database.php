<?php
/**
 * CveDatabase — conexión SQLite independiente para el catálogo público de CVEs
 * y el inventario de software. Se mantiene separada de database.sqlite para
 * que el catálogo (potencialmente grande) no penalice al resto de la app.
 */

declare(strict_types=1);

class CveDatabase
{
    private static ?PDO $instance = null;

    public static function getInstance(): PDO
    {
        if (self::$instance === null) {
            $path = defined('CVE_DB_PATH') ? CVE_DB_PATH : (STORAGE_PATH . '/cve.sqlite');
            $dir = dirname($path);
            if (!is_dir($dir)) {
                mkdir($dir, 0750, true);
            }

            self::$instance = new PDO('sqlite:' . $path, null, null, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]);

            self::$instance->exec('PRAGMA journal_mode = WAL');
            self::$instance->exec('PRAGMA synchronous = NORMAL');
            self::$instance->exec('PRAGMA foreign_keys = ON');
            self::$instance->exec('PRAGMA busy_timeout = 5000');

            self::createSchema(self::$instance);
            self::migrateSchema(self::$instance);
        }
        return self::$instance;
    }

    private static function createSchema(PDO $db): void
    {
        // Catálogo NVD. WITHOUT ROWID ahorra espacio con PK de texto.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_catalog (
            cve_id TEXT PRIMARY KEY,
            description TEXT,
            description_es TEXT,
            description_es_hash TEXT,
            description_lang TEXT,
            published_at TEXT,
            last_modified_at TEXT,
            vuln_status TEXT,
            source_identifier TEXT,
            severity TEXT,
            cvss_v3_score REAL,
            cvss_v3_vector TEXT,
            cvss_v2_score REAL,
            cwe_ids TEXT,
            references_json TEXT,
            products_json TEXT,
            nvd_url TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        ) WITHOUT ROWID");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_product (
            cve_id TEXT NOT NULL,
            vendor TEXT NOT NULL DEFAULT '',
            product TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (cve_id, vendor, product)
        ) WITHOUT ROWID");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_kev (
            cve_id TEXT PRIMARY KEY,
            vendor_project TEXT,
            product TEXT,
            vulnerability_name TEXT,
            date_added TEXT,
            short_description TEXT,
            required_action TEXT,
            required_action_es TEXT,
            required_action_es_hash TEXT,
            due_date TEXT,
            known_ransomware TEXT,
            notes TEXT,
            cwes TEXT,
            forensic_triage TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        ) WITHOUT ROWID");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_epss (
            cve_id TEXT PRIMARY KEY,
            epss REAL,
            percentile REAL,
            score_date TEXT
        ) WITHOUT ROWID");

        $db->exec("CREATE TABLE IF NOT EXISTS software_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            parent_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
            position INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT 'application',
            company_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS software_watchlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
            name TEXT NOT NULL,
            vendor TEXT,
            product TEXT,
            version TEXT NOT NULL DEFAULT '',
            environment TEXT NOT NULL DEFAULT '',
            criticality TEXT,
            asset_count INTEGER,
            notes TEXT,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(name, version, environment, group_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS software_cpe (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            watchlist_id INTEGER NOT NULL REFERENCES software_watchlist(id) ON DELETE CASCADE,
            cpe_name TEXT NOT NULL,
            is_primary INTEGER NOT NULL DEFAULT 1,
            notes TEXT,
            UNIQUE(watchlist_id, cpe_name)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS software_alias (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            watchlist_id INTEGER NOT NULL REFERENCES software_watchlist(id) ON DELETE CASCADE,
            alias TEXT NOT NULL,
            UNIQUE(watchlist_id, alias)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_watchlist_match (
            watchlist_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            matched_cpe TEXT,
            matched_by TEXT,
            version_match TEXT,
            affected_versions TEXT,
            first_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (watchlist_id, cve_id),
            FOREIGN KEY (watchlist_id) REFERENCES software_watchlist(id) ON DELETE CASCADE
        ) WITHOUT ROWID");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_sync_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            status TEXT NOT NULL DEFAULT 'idle',
            mode TEXT,
            phase TEXT,
            cursor INTEGER NOT NULL DEFAULT 0,
            window_start TEXT,
            window_end TEXT,
            total INTEGER NOT NULL DEFAULT 0,
            processed INTEGER NOT NULL DEFAULT 0,
            inserted INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL DEFAULT 0,
            token TEXT,
            base_url TEXT,
            message TEXT,
            target_watchlist_id INTEGER,
            target_cpes TEXT,
            target_index INTEGER NOT NULL DEFAULT 0,
            started_at TEXT,
            finished_at TEXT,
            last_success_at TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_sync_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            mode TEXT,
            status TEXT NOT NULL DEFAULT 'running',
            records INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            started_at TEXT NOT NULL DEFAULT (datetime('now')),
            finished_at TEXT
        )");

        // v0.2.8.31: registro de ficheros de feed NVD descargados/importados.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_import_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL UNIQUE,
            source TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            bytes_total INTEGER NOT NULL DEFAULT 0,
            bytes_done INTEGER NOT NULL DEFAULT 0,
            items_total INTEGER NOT NULL DEFAULT 0,
            items_done INTEGER NOT NULL DEFAULT 0,
            inserted INTEGER NOT NULL DEFAULT 0,
            updated INTEGER NOT NULL DEFAULT 0,
            skipped INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            started_at TEXT,
            finished_at TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // v0.2.8.41: importaciones del CSV de vulnerabilidades de Defender TVM.
        // Se clasifican en una empresa (software_groups.kind = 'company') y se
        // cruzan con el catálogo CVE y con el inventario de software del cliente.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_tvm_imports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
            filename TEXT NOT NULL,
            export_date TEXT,
            bytes INTEGER NOT NULL DEFAULT 0,
            rows_total INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            rows_existing INTEGER NOT NULL DEFAULT 0,
            rows_created INTEGER NOT NULL DEFAULT 0,
            rows_matched INTEGER NOT NULL DEFAULT 0,
            rows_skipped INTEGER NOT NULL DEFAULT 0,
            reports_created INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'done',
            error TEXT,
            generated_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_tvm_import_rows (
            import_id INTEGER NOT NULL REFERENCES cve_tvm_imports(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL,
            severity TEXT,
            cvss REAL,
            epss REAL,
            age_days INTEGER,
            published_at TEXT,
            first_detected_at TEXT,
            updated_at TEXT,
            has_exploit INTEGER NOT NULL DEFAULT 0,
            has_known_threats INTEGER NOT NULL DEFAULT 0,
            has_alerts INTEGER NOT NULL DEFAULT 0,
            related_software TEXT,
            software_labels TEXT,
            exposed_machines INTEGER NOT NULL DEFAULT 0,
            tvm_status TEXT,
            description TEXT,
            catalog_source TEXT NOT NULL DEFAULT 'missing',
            matched_watchlist TEXT,
            report_id INTEGER,
            PRIMARY KEY (import_id, cve_id)
        ) WITHOUT ROWID");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_tvm_imports_company ON cve_tvm_imports(company_id, created_at DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_tvm_rows_source ON cve_tvm_import_rows(import_id, catalog_source)");

        // v0.4.25: consola de Equipos expuestos. Snapshots del export completo
        // de Defender TVM («Vulnerabilities Export» filtrado por Affects my
        // organization), filtros tipo portal, grupos de análisis y planes de
        // actuación. Tablas propias: no tocan el import por empresa del módulo
        // CVE ni el seguimiento (vm_*).
        $db->exec("CREATE TABLE IF NOT EXISTS exposed_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            export_date TEXT,
            bytes INTEGER NOT NULL DEFAULT 0,
            rows_total INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            rows_skipped INTEGER NOT NULL DEFAULT 0,
            rows_inserted INTEGER NOT NULL DEFAULT 0,
            rows_updated INTEGER NOT NULL DEFAULT 0,
            rows_unchanged INTEGER NOT NULL DEFAULT 0,
            imports INTEGER NOT NULL DEFAULT 1,
            generated_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT
        )");
        // v0.4.25.3: lista MAESTRA única del tenant (PK cve_id). Cada CSV se
        // compara contra esta tabla; el historial vive en exposed_snapshots.
        $db->exec("CREATE TABLE IF NOT EXISTS exposed_cves (
            cve_id TEXT PRIMARY KEY,
            severity TEXT,
            cvss REAL,
            epss REAL,
            age_days INTEGER NOT NULL DEFAULT 0,
            published_at TEXT,
            first_detected_at TEXT,
            updated_at TEXT,
            has_exploit INTEGER NOT NULL DEFAULT 0,
            has_known_threats INTEGER NOT NULL DEFAULT 0,
            has_alerts INTEGER NOT NULL DEFAULT 0,
            exposed_machines INTEGER NOT NULL DEFAULT 0,
            tvm_status TEXT,
            related_software TEXT,
            software_labels TEXT,
            software_tokens TEXT,
            software_total INTEGER NOT NULL DEFAULT 0,
            zero_day INTEGER NOT NULL DEFAULT 0,
            no_security_update INTEGER NOT NULL DEFAULT 0,
            security_update INTEGER NOT NULL DEFAULT 0,
            exploit_kit INTEGER NOT NULL DEFAULT 0,
            exploit_verified INTEGER NOT NULL DEFAULT 0,
            description TEXT,
            fingerprint TEXT,
            first_seen_at TEXT,
            last_seen_at TEXT
        ) WITHOUT ROWID");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_cves_sev ON exposed_cves(severity)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_cves_age ON exposed_cves(age_days DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_cves_machines ON exposed_cves(exposed_machines DESC)");

        $db->exec("CREATE TABLE IF NOT EXISTS exposed_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            snapshot_id INTEGER,
            filters_json TEXT,
            report_ids TEXT,
            created_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");
        $db->exec("CREATE TABLE IF NOT EXISTS exposed_group_cves (
            group_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            added_at TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (group_id, cve_id)
        ) WITHOUT ROWID");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_group_cves_cve ON exposed_group_cves(cve_id)");
        $db->exec("CREATE TABLE IF NOT EXISTS exposed_group_plans (
            group_id INTEGER PRIMARY KEY,
            content_text TEXT,
            content_html TEXT,
            cve_count INTEGER NOT NULL DEFAULT 0,
            model TEXT,
            profile_id INTEGER,
            generated_at TEXT
        )");

        // v0.3.0: seguimiento operativo de las vulnerabilidades importadas.
        // Un caso por (empresa, CVE) — el CSV de TVM es agregado por CVE y no
        // incluye identificadores de equipo. Se guarda la observación de origen
        // y jamás se cierra un caso por desaparecer de una importación.
        $db->exec("CREATE TABLE IF NOT EXISTS vm_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'detected',
            priority TEXT,
            priority_factors TEXT,
            related_software TEXT,
            matched_watchlist TEXT,
            assignee_user_id INTEGER,
            assignee_name TEXT,
            due_date TEXT,
            external_ticket TEXT,
            accepted_reason TEXT,
            accepted_until TEXT,
            verification_kind TEXT,
            source TEXT NOT NULL DEFAULT 'defender-tvm',
            first_seen_import_id INTEGER,
            first_seen_at TEXT,
            last_seen_import_id INTEGER,
            last_seen_at TEXT,
            resolved_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE (group_id, cve_id)
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS vm_case_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES vm_cases(id) ON DELETE CASCADE,
            user_id INTEGER,
            username TEXT,
            event_type TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT,
            comment TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS vm_case_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES vm_cases(id) ON DELETE CASCADE,
            kind TEXT NOT NULL DEFAULT 'note',
            source TEXT NOT NULL DEFAULT 'manual',
            user_id INTEGER,
            username TEXT,
            comment TEXT,
            reference TEXT,
            occurred_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_cases_company_status ON vm_cases(group_id, status)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_cases_company_priority ON vm_cases(group_id, priority)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_cases_due ON vm_cases(due_date)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_case_events_case ON vm_case_events(case_id, created_at DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_case_evidence_case ON vm_case_evidence(case_id, created_at DESC)");

        // v0.3.9: hallazgos locales por caso (activo/servicio, entorno,
        // producto y versión). Un CVE puede tener varios hallazgos y cada uno
        // su propio estado. La fuente manual no inventa valores: campos vacíos
        // se muestran como «sin datos».
        $db->exec("CREATE TABLE IF NOT EXISTS vm_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES vm_cases(id) ON DELETE CASCADE,
            asset_or_service TEXT,
            environment TEXT,
            product TEXT,
            product_version TEXT,
            owner_name TEXT,
            source TEXT NOT NULL DEFAULT 'manual',
            status TEXT NOT NULL DEFAULT 'detected',
            first_detected_at TEXT,
            last_detected_at TEXT,
            last_seen_import_id INTEGER,
            notes TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_findings_case ON vm_findings(case_id, id)");

        // Marcador de migraciones de datos del seguimiento (idempotencia).
        $db->exec("CREATE TABLE IF NOT EXISTS vm_migrations (
            key TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        $db->exec("CREATE TABLE IF NOT EXISTS cve_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            report_type TEXT NOT NULL DEFAULT 'cve_software',
            period_start TEXT,
            period_end TEXT,
            filters TEXT,
            summary_json TEXT,
            data TEXT NOT NULL,
            generated_by INTEGER,
            generated_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");

        // v0.2.7.10: informes de CVE generados con IA (formato SploitScan).
        $db->exec("CREATE TABLE IF NOT EXISTS cve_ai_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_ids TEXT NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            data_json TEXT,
            content_text TEXT,
            ai_text TEXT,
            ai_profile_id INTEGER,
            ai_model TEXT,
            ai_error TEXT,
            ai_duration_ms INTEGER,
            defender_json TEXT,
            token TEXT,
            generated_by INTEGER,
            no_ai INTEGER NOT NULL DEFAULT 0,
            revision INTEGER NOT NULL DEFAULT 1,
            archived INTEGER NOT NULL DEFAULT 0,
            group_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
            mode TEXT NOT NULL DEFAULT 'extended',
            tags TEXT,
            processed_items INTEGER NOT NULL DEFAULT 0,
            total_items INTEGER NOT NULL DEFAULT 0,
            started_at TEXT,
            updated_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            finished_at TEXT
        )");

        // v0.2.8.1: análisis independiente, tags y grupo por CVE.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_ai_report_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER NOT NULL REFERENCES cve_ai_reports(id) ON DELETE CASCADE,
            cve_id TEXT NOT NULL,
            position INTEGER NOT NULL DEFAULT 0,
            tags TEXT,
            group_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            ai_text TEXT,
            sections_json TEXT,
            ai_model TEXT,
            ai_error TEXT,
            started_at TEXT,
            finished_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(report_id, cve_id)
        )");

        // v0.2.8.9: exploits públicos por CVE (solo CVEs usados en informes).
        $db->exec("CREATE TABLE IF NOT EXISTS cve_exploit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL,
            source TEXT NOT NULL,
            title TEXT,
            url TEXT NOT NULL,
            published_at TEXT,
            meta_json TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(cve_id, source, url)
        )");
        $db->exec("CREATE TABLE IF NOT EXISTS cve_exploit_fetch (
            cve_id TEXT NOT NULL,
            source TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            error TEXT,
            fetched_at TEXT,
            next_retry_at TEXT,
            PRIMARY KEY (cve_id, source)
        ) WITHOUT ROWID");
        // v0.2.8.20: último análisis de prioridad de parcheo por empresa/grupo.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_ai_group_analyses (
            group_id INTEGER PRIMARY KEY REFERENCES software_groups(id) ON DELETE CASCADE,
            generated_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            profile_id INTEGER,
            model TEXT,
            cve_count INTEGER NOT NULL DEFAULT 0,
            cve_ids TEXT,
            content_text TEXT,
            content_html TEXT,
            generated_by INTEGER
        ) WITHOUT ROWID");

        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_exploit_cve ON cve_exploit(cve_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_exploit_fetch_retry ON cve_exploit_fetch(next_retry_at)");

        // v0.2.8.10: índices periódicos de Exploit-DB y Metasploit.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_exploit_index (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            entry_id TEXT NOT NULL,
            title TEXT,
            url TEXT NOT NULL,
            published_at TEXT,
            meta_json TEXT,
            indexed_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(source, cve_id, entry_id)
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_exploit_index_cve ON cve_exploit_index(cve_id, source)");
        $db->exec("CREATE TABLE IF NOT EXISTS cve_exploit_index_meta (
            source TEXT PRIMARY KEY,
            status TEXT NOT NULL DEFAULT 'never',
            entries INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            source_updated_at TEXT,
            updated_at TEXT
        ) WITHOUT ROWID");

        // v0.2.8.36: puntos SSVC publicados por CISA Vulnrichment. Solo se
        // guardan los hechos de CISA (o la marca de "no enriquecido"); la
        // decisión Act/Attend/Track se calcula con el contexto del inventario.
        $db->exec("CREATE TABLE IF NOT EXISTS cve_vulnrichment (
            cve_id TEXT PRIMARY KEY,
            exploitation TEXT,
            automatable TEXT,
            technical_impact TEXT,
            ssvc_version TEXT,
            provider_updated_at TEXT,
            source TEXT NOT NULL DEFAULT 'cisa',
            fetched_at TEXT NOT NULL DEFAULT (datetime('now'))
        ) WITHOUT ROWID");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_vulnrichment_fetch ON cve_vulnrichment(source, fetched_at)");

        // v0.4.29.8: feed de novedades/breaking (diferencial de KEV, exploits, EPSS, etc.).
        $db->exec("CREATE TABLE IF NOT EXISTS cve_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            title TEXT,
            detail TEXT,
            severity TEXT,
            score REAL,
            payload_json TEXT,
            source TEXT,
            seen_at TEXT NOT NULL DEFAULT (datetime('now'))
        )");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_events_seen ON cve_events(seen_at DESC, id DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_events_kind ON cve_events(kind, seen_at DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_events_cve ON cve_events(cve_id, seen_at DESC)");

        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_catalog_severity ON cve_catalog(severity)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_ai_items_report ON cve_ai_report_items(report_id, position)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_reports_generated ON cve_reports(generated_at DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_ai_reports_created ON cve_ai_reports(created_at DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_ai_reports_token ON cve_ai_reports(token)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_catalog_published ON cve_catalog(published_at DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_catalog_cvss ON cve_catalog(cvss_v3_score DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_product_vendor ON cve_product(vendor, product)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_kev_date ON cve_kev(date_added DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_epss_score ON cve_epss(epss DESC)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_cve_match_cve ON cve_watchlist_match(cve_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_software_group ON software_watchlist(group_id)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_software_cpe_watch ON software_cpe(watchlist_id)");

        $db->exec("INSERT OR IGNORE INTO cve_sync_state (id, status) VALUES (1, 'idle')");
    }

    private static function migrateSchema(PDO $db): void
    {
        // v0.4.25.2: la consola de Equipos expuestos compara los CVE que ya
        // están en el snapshot por huella (fingerprint) para actualizar solo lo
        // que cambia y omitir lo idéntico. Aditivo e idempotente.
        $exposedCols = [];
        foreach ($db->query("PRAGMA table_info(exposed_cves)") as $col) {
            $exposedCols[$col['name']] = true;
        }
        if ($exposedCols !== [] && !isset($exposedCols['fingerprint'])) {
            $db->exec("ALTER TABLE exposed_cves ADD COLUMN fingerprint TEXT");
        }
        $snapshotCols = [];
        foreach ($db->query("PRAGMA table_info(exposed_snapshots)") as $col) {
            $snapshotCols[$col['name']] = true;
        }
        if ($snapshotCols !== [] && !isset($snapshotCols['updated_at'])) {
            $db->exec("ALTER TABLE exposed_snapshots ADD COLUMN updated_at TEXT");
        }
        if ($snapshotCols !== [] && !isset($snapshotCols['imports'])) {
            $db->exec("ALTER TABLE exposed_snapshots ADD COLUMN imports INTEGER NOT NULL DEFAULT 1");
        }
        // v0.4.26.5: informes por CVE lanzados desde el grupo (ids de cve_ai_reports).
        $exposedGroupCols = [];
        foreach ($db->query("PRAGMA table_info(exposed_groups)") as $col) {
            $exposedGroupCols[$col['name']] = true;
        }
        if ($exposedGroupCols !== [] && !isset($exposedGroupCols['report_ids'])) {
            $db->exec("ALTER TABLE exposed_groups ADD COLUMN report_ids TEXT");
        }
        foreach (['rows_inserted', 'rows_updated', 'rows_unchanged'] as $counter) {
            if ($snapshotCols !== [] && !isset($snapshotCols[$counter])) {
                $db->exec("ALTER TABLE exposed_snapshots ADD COLUMN {$counter} INTEGER NOT NULL DEFAULT 0");
            }
        }

        // v0.4.25.3: de snapshots separados a UNA lista maestra del tenant.
        // `exposed_cves` pasa de PK (snapshot_id, cve_id) a PK (cve_id). SQLite
        // no altera la PK: se reconstruye la tabla consolidando los CVE que
        // hubiera en varios snapshots (se queda la fila del más reciente).
        $cveCols = [];
        foreach ($db->query("PRAGMA table_info(exposed_cves)") as $col) {
            $cveCols[$col['name']] = $col;
        }
        if ($cveCols !== [] && isset($cveCols['snapshot_id'])) {
            self::rebuildExposedCvesMaster($db);
        } else {
            foreach (['fingerprint', 'first_seen_at', 'last_seen_at'] as $extra) {
                if ($cveCols !== [] && !isset($cveCols[$extra])) {
                    $db->exec("ALTER TABLE exposed_cves ADD COLUMN {$extra} TEXT");
                }
            }
        }

        // v0.2.6.1 creó software_watchlist con environment NULL y
        // UNIQUE(name, version). v0.2.7.0 añade entorno a la clave única.
        // SQLite no permite alterar una UNIQUE: reconstruimos la tabla.
        $cols = [];
        foreach ($db->query("PRAGMA table_info(software_watchlist)") as $col) {
            $cols[$col['name']] = $col;
        }
        if (!empty($cols) && (!isset($cols['environment']) || (int)($cols['environment']['notnull'] ?? 0) === 0)) {
            self::rebuildSoftwareWatchlist($db);
        }

        // v0.2.8.5: tipo y empresa de los grupos.
        // v0.2.8.6: Empresas y grupos de aplicaciones pasan a ser listas
        // independientes. company_id queda como vínculo opcional del grupo.
        $groupCols = [];
        foreach ($db->query("PRAGMA table_info(software_groups)") as $col) {
            $groupCols[$col['name']] = true;
        }
        if (!isset($groupCols['kind'])) {
            $db->exec("ALTER TABLE software_groups ADD COLUMN kind TEXT NOT NULL DEFAULT 'application'");
        }
        if (!isset($groupCols['company_id'])) {
            $db->exec("ALTER TABLE software_groups ADD COLUMN company_id INTEGER");
        }
        $db->exec("CREATE INDEX IF NOT EXISTS idx_software_group_kind ON software_groups(kind)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_software_group_company ON software_groups(company_id)");

        // Elimina la antigua categoría raíz «Empresas»: ya no hay jerarquía
        // obligatoria. Sus hijos pasan a ser elementos de primer nivel.
        $rootRows = $db->query("SELECT id FROM software_groups WHERE kind = 'root'")->fetchAll();
        foreach ($rootRows as $rootRow) {
            $rootId = (int)$rootRow['id'];
            $db->prepare("UPDATE software_watchlist SET group_id = NULL WHERE group_id = ?")->execute([$rootId]);
            $db->prepare("UPDATE cve_ai_reports SET group_id = NULL WHERE group_id = ?")->execute([$rootId]);
            $db->prepare("UPDATE cve_ai_report_items SET group_id = NULL WHERE group_id = ?")->execute([$rootId]);
            $db->prepare("UPDATE software_groups SET parent_id = NULL WHERE parent_id = ?")->execute([$rootId]);
            $db->prepare("DELETE FROM software_groups WHERE id = ?")->execute([$rootId]);
        }

        // Las empresas son una lista plana y sin vínculo a otra empresa.
        $db->exec(
            "UPDATE software_groups
             SET parent_id = NULL, company_id = NULL, updated_at = datetime('now')
             WHERE kind = 'company'
               AND (parent_id IS NOT NULL OR company_id IS NOT NULL)"
        );

        // Los grupos de aplicaciones que colgaban de una empresa se convierten
        // en grupos independientes y conservan la empresa como vínculo opcional.
        $appRows = $db->query(
            "SELECT g.id, g.parent_id, g.company_id, p.kind AS parent_kind, p.company_id AS parent_company_id
             FROM software_groups g
             LEFT JOIN software_groups p ON p.id = g.parent_id
             WHERE g.kind = 'application' AND g.parent_id IS NOT NULL"
        )->fetchAll();
        foreach ($appRows as $appRow) {
            if ((string)($appRow['parent_kind'] ?? '') === 'company') {
                $companyId = (int)($appRow['company_id'] ?? 0);
                if ($companyId <= 0) {
                    $companyId = (int)$appRow['parent_id'];
                }
                $db->prepare(
                    "UPDATE software_groups
                     SET parent_id = NULL, company_id = ?, updated_at = datetime('now')
                     WHERE id = ?"
                )->execute([$companyId > 0 ? $companyId : null, (int)$appRow['id']]);
            } elseif ((string)($appRow['parent_kind'] ?? '') === 'application'
                && (int)($appRow['company_id'] ?? 0) <= 0
                && (int)($appRow['parent_company_id'] ?? 0) > 0) {
                // Hereda el vínculo opcional del grupo padre.
                $db->prepare(
                    "UPDATE software_groups
                     SET company_id = ?, updated_at = datetime('now')
                     WHERE id = ?"
                )->execute([(int)$appRow['parent_company_id'], (int)$appRow['id']]);
            }
        }

        // Los subgrupos heredan el vínculo opcional de su grupo padre
        // (varias pasadas para cadenas de varios niveles).
        for ($pass = 0; $pass < 20; $pass++) {
            $inherit = $db->query(
                "SELECT g.id, p.company_id AS parent_company_id
                 FROM software_groups g
                 JOIN software_groups p ON p.id = g.parent_id
                 WHERE g.kind = 'application'
                   AND g.company_id IS NULL
                   AND p.company_id IS NOT NULL"
            )->fetchAll();
            if ($inherit === []) {
                break;
            }
            $stmt = $db->prepare(
                "UPDATE software_groups SET company_id = ?, updated_at = datetime('now') WHERE id = ?"
            );
            foreach ($inherit as $row) {
                $stmt->execute([(int)$row['parent_company_id'], (int)$row['id']]);
            }
        }

        // Cualquier tipo desconocido (datos antiguos) queda como grupo.
        $db->exec(
            "UPDATE software_groups SET kind = 'application'
             WHERE kind NOT IN ('company', 'application')"
        );

        // Permitir la misma aplicación/versión en grupos/empresas distintas.
        $hasGroupUnique = false;
        foreach ($db->query("PRAGMA index_list(software_watchlist)") as $idx) {
            if ((int)($idx['unique'] ?? 0) !== 1) {
                continue;
            }
            $indexCols = [];
            $indexName = (string)($idx['name'] ?? '');
            if ($indexName === '') {
                continue;
            }
            foreach ($db->query("PRAGMA index_info(" . $db->quote($indexName) . ")") as $ci) {
                $indexCols[] = (string)($ci['name'] ?? '');
            }
            if ($indexCols === ['name', 'version', 'environment', 'group_id']) {
                $hasGroupUnique = true;
                break;
            }
        }
        if (!$hasGroupUnique) {
            self::rebuildSoftwareWatchlist($db);
        }

        // v0.2.7.3: destino del backfill de un producto.
        $syncCols = [];
        foreach ($db->query("PRAGMA table_info(cve_sync_state)") as $col) {
            $syncCols[$col['name']] = true;
        }
        if (!isset($syncCols['target_watchlist_id'])) {
            $db->exec("ALTER TABLE cve_sync_state ADD COLUMN target_watchlist_id INTEGER");
        }
        if (!isset($syncCols['target_cpes'])) {
            $db->exec("ALTER TABLE cve_sync_state ADD COLUMN target_cpes TEXT");
        }
        if (!isset($syncCols['target_index'])) {
            $db->exec("ALTER TABLE cve_sync_state ADD COLUMN target_index INTEGER NOT NULL DEFAULT 0");
        }

        // v0.2.7.11: modo sin IA y marca de inicio del informe.
        $aiCols = [];
        foreach ($db->query("PRAGMA table_info(cve_ai_reports)") as $col) {
            $aiCols[$col['name']] = true;
        }
        if (!isset($aiCols['no_ai'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN no_ai INTEGER NOT NULL DEFAULT 0");
        }
        if (!isset($aiCols['started_at'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN started_at TEXT");
        }
        // v0.2.7.13: respuesta de la IA sin formatear (la vista es HTML).
        if (!isset($aiCols['ai_text'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN ai_text TEXT");
        }
        if (!isset($aiCols['revision'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN revision INTEGER NOT NULL DEFAULT 1");
        }
        if (!isset($aiCols['group_id'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN group_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL");
        }
        if (!isset($aiCols['updated_at'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN updated_at TEXT");
        }
        if (!isset($aiCols['defender_json'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN defender_json TEXT");
        }
        // v0.2.8.1: análisis extendido por CVE, tags y progreso.
        if (!isset($aiCols['mode'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN mode TEXT NOT NULL DEFAULT 'extended'");
        }
        if (!isset($aiCols['tags'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN tags TEXT");
        }
        if (!isset($aiCols['processed_items'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN processed_items INTEGER NOT NULL DEFAULT 0");
        }
        if (!isset($aiCols['total_items'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN total_items INTEGER NOT NULL DEFAULT 0");
        }
        // v0.2.8.12: informes agrupados antiguos que se separan por CVE.
        if (!isset($aiCols['archived'])) {
            $db->exec("ALTER TABLE cve_ai_reports ADD COLUMN archived INTEGER NOT NULL DEFAULT 0");
        }

        // Separación automática de informes agrupados sin Defender.
        // Es idempotente: los originales quedan archivados.
        if (is_file(__DIR__ . '/cve_report_split.php')) {
            require_once __DIR__ . '/cve_report_split.php';
            try {
                CveReportSplit::splitLegacyReports();
            } catch (Throwable $e) {
                if (function_exists('app_log')) {
                    app_log('error', 'cve_ai', 'Error separando informes agrupados', [
                        'error' => $e->getMessage(),
                    ]);
                }
            }
        }

        // v0.2.8.8: informes antiguos o incompletos sin filas por CVE.
        // Se reconstruyen desde cve_ids para que las asignaciones a empresa/grupo
        // se guarden y se muestren también en esos informes.
        $legacyReports = $db->query(
            "SELECT r.id, r.cve_ids, r.tags, r.group_id, r.status
             FROM cve_ai_reports r
             WHERE NOT EXISTS (
                 SELECT 1 FROM cve_ai_report_items i WHERE i.report_id = r.id
             )
               AND r.cve_ids IS NOT NULL
               AND trim(r.cve_ids) <> ''"
        )->fetchAll();
        foreach ($legacyReports as $legacy) {
            $ids = json_decode((string)$legacy['cve_ids'], true);
            if (!is_array($ids)) {
                $ids = preg_split('/[\s,;]+/', (string)$legacy['cve_ids']) ?: [];
            }
            $cleanIds = [];
            foreach ($ids as $id) {
                if (!is_scalar($id)) {
                    continue;
                }
                $cveId = strtoupper(trim((string)$id));
                if ($cveId !== '' && !isset($cleanIds[$cveId])) {
                    $cleanIds[$cveId] = true;
                }
            }
            if ($cleanIds === []) {
                continue;
            }

            $reportId = (int)$legacy['id'];
            $status = (string)($legacy['status'] ?? '') === 'done' ? 'done' : 'pending';
            $insert = $db->prepare(
                "INSERT OR IGNORE INTO cve_ai_report_items
                 (report_id, cve_id, position, tags, group_id, status)
                 VALUES (?, ?, ?, ?, ?, ?)"
            );
            $position = 0;
            foreach (array_keys($cleanIds) as $cveId) {
                $insert->execute([
                    $reportId,
                    $cveId,
                    $position,
                    $legacy['tags'] ?? null,
                    $legacy['group_id'] ?? null,
                    $status,
                ]);
                $position++;
            }
            $db->prepare("UPDATE cve_ai_reports SET total_items = ? WHERE id = ?")
                ->execute([$position, $reportId]);
        }

        // v0.2.7.15: descripción traducida y hash del texto original.
        $catCols = [];
        foreach ($db->query("PRAGMA table_info(cve_catalog)") as $col) {
            $catCols[$col['name']] = true;
        }
        if (!isset($catCols['description_es'])) {
            $db->exec("ALTER TABLE cve_catalog ADD COLUMN description_es TEXT");
        }
        if (!isset($catCols['description_es_hash'])) {
            $db->exec("ALTER TABLE cve_catalog ADD COLUMN description_es_hash TEXT");
        }

        // v0.2.7.19: traducción cacheada de la acción requerida por CISA.
        $kevCols = [];
        foreach ($db->query("PRAGMA table_info(cve_kev)") as $col) {
            $kevCols[$col['name']] = true;
        }
        if (!isset($kevCols['required_action_es'])) {
            $db->exec("ALTER TABLE cve_kev ADD COLUMN required_action_es TEXT");
        }
        if (!isset($kevCols['required_action_es_hash'])) {
            $db->exec("ALTER TABLE cve_kev ADD COLUMN required_action_es_hash TEXT");
        }

        // v0.3.9: aprobación y controles del riesgo aceptado + hallazgos.
        $vmCols = [];
        foreach ($db->query("PRAGMA table_info(vm_cases)") as $col) {
            $vmCols[$col['name']] = true;
        }
        if (!isset($vmCols['accepted_by'])) {
            $db->exec("ALTER TABLE vm_cases ADD COLUMN accepted_by TEXT");
        }
        if (!isset($vmCols['accepted_approved_at'])) {
            $db->exec("ALTER TABLE vm_cases ADD COLUMN accepted_approved_at TEXT");
        }
        if (!isset($vmCols['accepted_controls'])) {
            $db->exec("ALTER TABLE vm_cases ADD COLUMN accepted_controls TEXT");
        }

        // v0.3.22: notas fijadas como puntos clave del caso. Se guardan en la
        // propia evidencia (sin tabla nueva) y no alteran el historial.
        $evCols = [];
        foreach ($db->query("PRAGMA table_info(vm_case_evidence)") as $col) {
            $evCols[$col['name']] = true;
        }
        if (!isset($evCols['pinned'])) {
            $db->exec("ALTER TABLE vm_case_evidence ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0");
        }
        $db->exec("CREATE INDEX IF NOT EXISTS idx_vm_case_evidence_pinned ON vm_case_evidence(case_id, pinned)");

        self::seedVmFindings($db);
    }

    /**
     * Crea un hallazgo inicial por cada caso existente (una sola vez).
     * Toma el contexto ya importado del caso; no inventa activo ni versión.
     */
    private static function seedVmFindings(PDO $db): void
    {
        try {
            $done = $db->prepare("SELECT 1 FROM vm_migrations WHERE key = 'findings_seed_v1'");
            $done->execute();
            if ($done->fetchColumn() !== false) {
                return;
            }

            $cases = $db->query("SELECT * FROM vm_cases")->fetchAll();
            $findStmt = $db->prepare("SELECT COUNT(*) FROM vm_findings WHERE case_id = ?");
            $insert = $db->prepare(
                "INSERT INTO vm_findings
                 (case_id, product, owner_name, source, status,
                  first_detected_at, last_detected_at, last_seen_import_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            );
            foreach ($cases as $case) {
                $caseId = (int)($case['id'] ?? 0);
                if ($caseId <= 0) {
                    continue;
                }
                $findStmt->execute([$caseId]);
                if ((int)$findStmt->fetchColumn() > 0) {
                    continue;
                }
                $raw = trim((string)($case['related_software'] ?? ''));
                $product = '';
                if ($raw !== '') {
                    $parts = preg_split('/[;,]+/', $raw) ?: [];
                    $product = trim((string)($parts[0] ?? ''));
                }
                $insert->execute([
                    $caseId,
                    $product !== '' ? $product : null,
                    trim((string)($case['assignee_name'] ?? '')) !== '' ? (string)$case['assignee_name'] : null,
                    (string)($case['source'] ?? 'defender-tvm'),
                    (string)($case['status'] ?? 'detected'),
                    $case['first_seen_at'] ?? null,
                    $case['last_seen_at'] ?? null,
                    $case['last_seen_import_id'] ?? null,
                ]);
            }

            $db->exec("INSERT OR REPLACE INTO vm_migrations (key) VALUES ('findings_seed_v1')");
        } catch (Throwable $e) {
            // No bloquear el arranque si la BD viene de una versión rara.
        }
    }

    /**
     * v0.4.25.3 — Reconstruye `exposed_cves` como lista maestra con PK `cve_id`.
     *
     * Consolida las filas de los snapshots antiguos: por cada CVE se conserva la
     * de la importación más reciente (mayor snapshot_id). El historial de
     * importaciones (`exposed_snapshots`) no se toca.
     */
    private static function rebuildExposedCvesMaster(PDO $db): void
    {
        $db->exec("PRAGMA foreign_keys = OFF");
        try {
            $db->beginTransaction();
            $db->exec("DROP TABLE IF EXISTS exposed_cves_new");
            $db->exec("CREATE TABLE exposed_cves_new (
                cve_id TEXT PRIMARY KEY,
                severity TEXT,
                cvss REAL,
                epss REAL,
                age_days INTEGER NOT NULL DEFAULT 0,
                published_at TEXT,
                first_detected_at TEXT,
                updated_at TEXT,
                has_exploit INTEGER NOT NULL DEFAULT 0,
                has_known_threats INTEGER NOT NULL DEFAULT 0,
                has_alerts INTEGER NOT NULL DEFAULT 0,
                exposed_machines INTEGER NOT NULL DEFAULT 0,
                tvm_status TEXT,
                related_software TEXT,
                software_labels TEXT,
                software_tokens TEXT,
                software_total INTEGER NOT NULL DEFAULT 0,
                zero_day INTEGER NOT NULL DEFAULT 0,
                no_security_update INTEGER NOT NULL DEFAULT 0,
                security_update INTEGER NOT NULL DEFAULT 0,
                exploit_kit INTEGER NOT NULL DEFAULT 0,
                exploit_verified INTEGER NOT NULL DEFAULT 0,
                description TEXT,
                fingerprint TEXT,
                first_seen_at TEXT,
                last_seen_at TEXT
            ) WITHOUT ROWID");

            $db->exec(
                "INSERT INTO exposed_cves_new
                 (cve_id, severity, cvss, epss, age_days, published_at,
                  first_detected_at, updated_at, has_exploit, has_known_threats, has_alerts,
                  exposed_machines, tvm_status, related_software, software_labels,
                  software_tokens, software_total, zero_day, no_security_update,
                  security_update, exploit_kit, exploit_verified, description,
                  fingerprint, first_seen_at, last_seen_at)
                 SELECT e.cve_id, e.severity, e.cvss, e.epss, e.age_days, e.published_at,
                        e.first_detected_at, e.updated_at, e.has_exploit, e.has_known_threats, e.has_alerts,
                        e.exposed_machines, e.tvm_status, e.related_software, e.software_labels,
                        e.software_tokens, e.software_total, e.zero_day, e.no_security_update,
                        e.security_update, e.exploit_kit, e.exploit_verified, e.description,
                        e.fingerprint, NULL, NULL
                 FROM exposed_cves e
                 WHERE e.snapshot_id = (
                     SELECT MAX(e2.snapshot_id) FROM exposed_cves e2 WHERE e2.cve_id = e.cve_id
                 )"
            );

            $db->exec("DROP TABLE exposed_cves");
            $db->exec("ALTER TABLE exposed_cves_new RENAME TO exposed_cves");
            $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_cves_sev ON exposed_cves(severity)");
            $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_cves_age ON exposed_cves(age_days DESC)");
            $db->exec("CREATE INDEX IF NOT EXISTS idx_exposed_cves_machines ON exposed_cves(exposed_machines DESC)");

            $db->commit();
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $e;
        } finally {
            $db->exec("PRAGMA foreign_keys = ON");
        }
    }

    private static function rebuildSoftwareWatchlist(PDO $db): void
    {
        $db->exec("PRAGMA foreign_keys = OFF");
        try {
            $db->beginTransaction();
            $db->exec("DROP TABLE IF EXISTS software_watchlist_new");
            $db->exec("CREATE TABLE software_watchlist_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER REFERENCES software_groups(id) ON DELETE SET NULL,
                name TEXT NOT NULL,
                vendor TEXT,
                product TEXT,
                version TEXT NOT NULL DEFAULT '',
                environment TEXT NOT NULL DEFAULT '',
                criticality TEXT,
                asset_count INTEGER,
                notes TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(name, version, environment, group_id)
            )");
            $db->exec(
                "INSERT INTO software_watchlist_new
                 (id, group_id, name, vendor, product, version, environment, criticality, asset_count, notes, is_active, created_at, updated_at)
                 SELECT id, group_id, name, vendor, product,
                        COALESCE(version, ''), COALESCE(environment, ''),
                        criticality, asset_count, notes, COALESCE(is_active, 1),
                        COALESCE(created_at, datetime('now')), COALESCE(updated_at, datetime('now'))
                 FROM software_watchlist"
            );
            $db->exec("DROP TABLE software_watchlist");
            $db->exec("ALTER TABLE software_watchlist_new RENAME TO software_watchlist");
            $db->commit();
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $e;
        } finally {
            $db->exec("PRAGMA foreign_keys = ON");
        }

        $db->exec("CREATE INDEX IF NOT EXISTS idx_software_group ON software_watchlist(group_id)");
    }

    /**
     * Cierra la conexión estática. Útil en pruebas que necesitan restaurar el
     * fichero SQLite y en tareas de mantenimiento.
     */
    public static function disconnect(): void
    {
        self::$instance = null;
    }

    public static function query(string $sql, array $params = []): PDOStatement
    {
        $stmt = self::getInstance()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    public static function fetchOne(string $sql, array $params = []): ?array
    {
        $stmt = self::query($sql, $params);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    public static function fetchAll(string $sql, array $params = []): array
    {
        $stmt = self::query($sql, $params);
        return $stmt->fetchAll();
    }

    public static function insert(string $sql, array $params = []): int
    {
        self::query($sql, $params);
        return (int)self::getInstance()->lastInsertId();
    }

    public static function update(string $sql, array $params = []): int
    {
        $stmt = self::query($sql, $params);
        return $stmt->rowCount();
    }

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
