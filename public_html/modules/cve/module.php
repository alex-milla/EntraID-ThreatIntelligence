<?php
/**
 * Módulo: CVE — catálogo público e inventario de software.
 *
 * Catálogo NVD (full/recent/incremental), matching por CPE y backfill por producto.
 * Es un módulo GLOBAL: no depende de tenants ni de permisos de Microsoft Graph.
 */

declare(strict_types=1);

class Module_Cve extends BaseModule
{
    public function key(): string { return 'cve'; }
    public function name(): string { return 'CVE'; }
    public function description(): string { return 'Catálogo público de CVEs e inventario de software'; }
    public function version(): string { return '0.1.0'; }

    public function requiredPermissions(): array { return []; }
    public function isSyncable(): bool { return false; }
    public function sync(int $tenantId): array { return ['success' => true, 'records' => 0, 'skipped' => true]; }

    public function getNavItem(): ?array
    {
        return [
            'label' => 'CVE',
            'url'   => base_url('modules/cve'),
            'icon'  => 'bug',
            'group' => 'Seguridad',
            'after' => 'vulnerabilities',
        ];
    }

    public function routes(): array
    {
        return [
            ['method' => 'GET',  'pattern' => '',                'handler' => [$this, 'index']],
            ['method' => 'GET',  'pattern' => 'detail/{cveId}/panel', 'handler' => [$this, 'detailPanel']],
            ['method' => 'GET',  'pattern' => 'detail/{cveId}/catalog-panel', 'handler' => [$this, 'catalogPanel']],
            ['method' => 'GET',  'pattern' => 'detail/{cveId}',  'handler' => [$this, 'detail']],
            ['method' => 'POST', 'pattern' => 'exploits/refresh', 'handler' => [$this, 'refreshExploits']],
            ['method' => 'GET',  'pattern' => 'status',          'handler' => [$this, 'syncStatus']],
            ['method' => 'GET',  'pattern' => 'active',          'handler' => [$this, 'syncActive']],
            ['method' => 'GET',  'pattern' => 'cpe-search',      'handler' => [$this, 'cpeSearch']],
            ['method' => 'POST', 'pattern' => 'reports/generate', 'handler' => [$this, 'generateReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-start', 'handler' => [$this, 'startAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-run/{id}', 'handler' => [$this, 'runAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-run-queue', 'handler' => [$this, 'runAiQueue']],
            ['method' => 'POST', 'pattern' => 'reports/ai-recreate-bulk', 'handler' => [$this, 'recreateAiReportsBulk']],
            ['method' => 'POST', 'pattern' => 'reports/ai-cancel/{id}', 'handler' => [$this, 'cancelAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-delete/{id}', 'handler' => [$this, 'deleteAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-delete-bulk', 'handler' => [$this, 'deleteAiReportsBulk']],
            ['method' => 'POST', 'pattern' => 'reports/ai-assign-bulk', 'handler' => [$this, 'assignAiReportsBulk']],
            ['method' => 'POST', 'pattern' => 'reports/ai-split/{id}', 'handler' => [$this, 'splitAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-unassign-cve', 'handler' => [$this, 'unassignAiCve']],
            ['method' => 'POST', 'pattern' => 'reports/ai-generate', 'handler' => [$this, 'startAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-retry/{id}', 'handler' => [$this, 'retryAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-refresh/{id}', 'handler' => [$this, 'refreshAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-assign/{id}', 'handler' => [$this, 'assignAiReport']],
            ['method' => 'POST', 'pattern' => 'reports/ai-item-tags', 'handler' => [$this, 'updateAiItemTags']],
            ['method' => 'POST', 'pattern' => 'reports/ai-assign-items', 'handler' => [$this, 'assignAiReportItems']],
            ['method' => 'POST', 'pattern' => 'reports/ai-remediation/{id}', 'handler' => [$this, 'sendAiReportToRemediation']],
            ['method' => 'POST', 'pattern' => 'reports/ai-retry-item/{id}/{itemId}', 'handler' => [$this, 'retryAiReportItem']],
            ['method' => 'GET',  'pattern' => 'reports/ai-tag-suggestions', 'handler' => [$this, 'aiTagSuggestions']],
            ['method' => 'GET',  'pattern' => 'reports/defender-list', 'handler' => [$this, 'defenderList']],
            ['method' => 'POST', 'pattern' => 'reports/ai-start-defender', 'handler' => [$this, 'startAiReportDefender']],
            ['method' => 'POST', 'pattern' => 'reports/ai-scheduled-defender', 'handler' => [$this, 'runScheduledDefenderReport']],
            ['method' => 'GET',  'pattern' => 'reports/ai-status/{id}', 'handler' => [$this, 'aiReportStatus']],
            ['method' => 'GET',  'pattern' => 'report/{id}/csv',  'handler' => [$this, 'reportCsv']],
            ['method' => 'GET',  'pattern' => 'reports/ai-list', 'handler' => [$this, 'aiReportList']],
            ['method' => 'POST', 'pattern' => 'reports/ai-duplicates', 'handler' => [$this, 'aiReportDuplicates']],
            ['method' => 'POST', 'pattern' => 'reports/ai-priority', 'handler' => [$this, 'generateGroupPriorityAnalysis']],
            ['method' => 'GET',  'pattern' => 'report-ai/{id}/panel', 'handler' => [$this, 'aiReportPanel']],
            ['method' => 'GET',  'pattern' => 'report-ai/{id}',   'handler' => [$this, 'aiReportView']],
            ['method' => 'GET',  'pattern' => 'report/{id}',      'handler' => [$this, 'reportView']],
            ['method' => 'POST', 'pattern' => 'sync',            'handler' => [$this, 'triggerSync']],
            ['method' => 'POST', 'pattern' => 'stream',          'handler' => [$this, 'streamSync']],
            ['method' => 'POST', 'pattern' => 'step',            'handler' => [$this, 'stepSync']],
            ['method' => 'POST', 'pattern' => 'cancel',          'handler' => [$this, 'cancelSync']],
            ['method' => 'POST', 'pattern' => 'groups/save',     'handler' => [$this, 'saveGroup']],
            ['method' => 'POST', 'pattern' => 'groups/delete',   'handler' => [$this, 'deleteGroup']],
            ['method' => 'POST', 'pattern' => 'software/save',   'handler' => [$this, 'saveSoftware']],
            ['method' => 'POST', 'pattern' => 'software/import', 'handler' => [$this, 'importSoftwareList']],
            ['method' => 'POST', 'pattern' => 'software/backfill','handler' => [$this, 'backfillSoftware']],
            ['method' => 'POST', 'pattern' => 'software/delete', 'handler' => [$this, 'deleteSoftware']],
            ['method' => 'GET',  'pattern' => 'software/{id}/diagnostic', 'handler' => [$this, 'softwareDiagnostic']],
            ['method' => 'POST', 'pattern' => 'import/tvm',     'handler' => [$this, 'importTvmCsv']],
            ['method' => 'POST', 'pattern' => 'import/report',  'handler' => [$this, 'importGenerateReports']],
            ['method' => 'POST', 'pattern' => 'import/nvd',     'handler' => [$this, 'importFetchNvd']],
            ['method' => 'POST', 'pattern' => 'import/delete',  'handler' => [$this, 'importDelete']],
            ['method' => 'POST', 'pattern' => 'vm/create',      'handler' => [$this, 'vmCreateCases']],
            ['method' => 'POST', 'pattern' => 'vm/create-from-group', 'handler' => [$this, 'vmCreateCasesFromGroup']],
            ['method' => 'POST', 'pattern' => 'vm/update',      'handler' => [$this, 'vmUpdateCase']],
            ['method' => 'POST', 'pattern' => 'vm/evidence',    'handler' => [$this, 'vmAddEvidence']],
            ['method' => 'POST', 'pattern' => 'vm/bulk',        'handler' => [$this, 'vmBulkUpdate']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/evidence/pin', 'handler' => [$this, 'vmPinEvidence']],
            ['method' => 'POST', 'pattern' => 'vm/reopen',      'handler' => [$this, 'vmReopenCase']],
            ['method' => 'GET',  'pattern' => 'vm/report',      'handler' => [$this, 'vmReport']],
            ['method' => 'GET',  'pattern' => 'vm/attack-layer', 'handler' => [$this, 'vmAttackLayer']],
            ['method' => 'GET',  'pattern' => 'vm/{caseId}/panel', 'handler' => [$this, 'vmCasePanel']],
            ['method' => 'GET',  'pattern' => 'vm/{caseId}/cve-info', 'handler' => [$this, 'vmCveInfo']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/ai-report', 'handler' => [$this, 'vmGenerateCveReport']],
            ['method' => 'GET',  'pattern' => 'vm/{caseId}/remediation-plan', 'handler' => [$this, 'vmRemediationPlan']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/remediation-save', 'handler' => [$this, 'vmRemediationSavePlan']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/remediation-link', 'handler' => [$this, 'vmRemediationLinkOrg']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/playbook', 'handler' => [$this, 'vmRunPlaybook']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/plan-check', 'handler' => [$this, 'vmTogglePlanCheck']],
            ['method' => 'GET',  'pattern' => 'vm/{caseId}/findings', 'handler' => [$this, 'vmFindingsPanel']],
            ['method' => 'POST', 'pattern' => 'vm/{caseId}/findings/save', 'handler' => [$this, 'vmSaveFinding']],
        ];
    }

    // ============================================================
    // Página principal
    // ============================================================

    public function index(array $params = []): void
    {
        Auth::require();

        $isAdmin = Auth::isAdmin();
        // v0.3.21 — si hay empresas con seguimiento, la mesa de trabajo es la
        // entrada por defecto. Sin empresas se mantiene el catálogo para no
        // dejar una pantalla vacía. Los enlaces con ?tab= no cambian.
        $tabParam = (string)($_GET['tab'] ?? '');
        $tab = in_array($tabParam, ['software', 'reports', 'import', 'vm'], true) ? $tabParam : 'catalog';
        if ($tabParam === '') {
            try {
                if (CveDatabase::fetchOne("SELECT id FROM software_groups WHERE kind = 'company' LIMIT 1") !== null) {
                    $tab = 'vm';
                }
            } catch (Throwable $e) {
                $tab = 'catalog';
            }
        }
        $showImportForm = $isAdmin && $tab === 'software' && isset($_GET['import']);
        $selectedGroup = (int)($_GET['group'] ?? 0);
        $q = trim((string)($_GET['q'] ?? ''));

        $groups = [];
        $software = [];
        $assignedCves = [];
        $autoMatchedCves = [];
        $groupAnalysis = null;
        $reports = [];
        $aiReports = [];
        $selectedAiId = 0;
        $selectedAiData = null;
        $llmProfiles = [];
        $llmConfigured = false;
        $stats = $this->emptyStats();
        $editSoftware = null;
        $editGroup = null;
        $dbError = null;

        $catalog = [];
        $catalogTotal = 0;
        $catalogPage = 1;
        $catalogPages = 0;
        $catalogFilters = ['q' => '', 'severity' => '', 'product' => '', 'kev' => false, 'epss_min' => '', 'software_id' => 0, 'mine' => false, 'sort' => 'published', 'cves' => ''];
        $cvesMissing = [];
        $softwareOptions = [];
        $syncState = null;
        $newCves = '';
        $assignmentFilter = 'unassigned';
        $tvmImports = [];
        $tvmImport = null;
        $tvmRows = [];
        $vmCases = [];
        $vmKpis = [];
        $vmCase = null;
        $vmEvents = [];
        $vmEvidence = [];
        $vmFilters = [
            'company'  => 0,
            'status'   => '',
            'priority' => '',
            'due'      => '',
            'q'        => '',
            'sort'     => 'due',
        ];
        $vmLastImport = null;
        $vmPending = null;
        $vmPlanKeys = [];
        $vmLatestImportCves = [];
        $vmAbsentInImport = false;
        $vmAbsentImportAt = '';

        try {
            $groups = $this->groupTree();
            if ($tab === 'software') {
                $software = $this->listSoftware($selectedGroup, $q);
                $assignedCves = $this->listAssignedCves($selectedGroup);
                $autoMatchedCves = $this->listAutoMatchedCves($selectedGroup);
                $llmProfiles = llm_profile_list();
                if ($selectedGroup > 0) {
                    $groupAnalysis = $this->getGroupPriorityAnalysis($selectedGroup);
                }
            } elseif ($tab === 'reports') {
                $softwareOptions = $this->listSoftware(0, '');
                $reports = $this->listReports(30);
                $requestedAssignment = (string)($_GET['assignment'] ?? 'unassigned');
                $assignmentFilter = in_array($requestedAssignment, ['unassigned', 'assigned', 'all'], true)
                    ? $requestedAssignment
                    : 'unassigned';
                $aiReports = $this->listAiReports(100, $assignmentFilter);
                if (!$isAdmin) {
                    // Los informes con exposición de Defender solo los ve un admin.
                    $aiReports = array_values(array_filter(
                        $aiReports,
                        static fn(array $row): bool => empty($row['has_defender'])
                    ));
                }
                $llmProfiles = llm_profile_list();
                $llmConfigured = class_exists('Module_Llm') && (new Module_Llm())->isConfigured();
                // CVEs enviados desde Catálogo para abrir el formulario ya relleno.
                $newCves = $isAdmin
                    ? implode(',', CveReportAi::normalizeCveIds((string)($_GET['new_cves'] ?? '')))
                    : '';
                $selectedAiId = max(0, (int)($_GET['report'] ?? 0));
                if ($selectedAiId > 0) {
                    $selectedAiData = $this->aiReportPayload($selectedAiId);
                    if ($selectedAiData === null) {
                        $selectedAiId = 0;
                    }
                }
            } elseif ($tab === 'import') {
                if ($isAdmin) {
                    $tvmImports = $this->listTvmImports(50);
                    $requestedImport = max(0, (int)($_GET['import'] ?? 0));
                    $tvmImport = $requestedImport > 0
                        ? $this->getTvmImport($requestedImport)
                        : ($tvmImports[0] ?? null);
                    if ($tvmImport !== null) {
                        $tvmRows = $this->listTvmImportRows((int)$tvmImport['id']);
                    }
                }
            } elseif ($tab === 'feed') {
                $feedFilters = [
                    'kind'  => trim((string)($_GET['feed_kind'] ?? '')),
                    'scope' => trim((string)($_GET['feed_scope'] ?? 'all')),
                    'q'     => trim((string)($_GET['feed_q'] ?? '')),
                    'days'  => max(1, min(90, (int)($_GET['feed_days'] ?? 14))),
                ];
                $feedRows = $this->listCveEvents($feedFilters);
                $feedStats = $this->cveEventsStats((int)$feedFilters['days']);
            } elseif ($tab === 'vm') {
                // Seguimiento de vulnerabilidades: los casos se crean a mano
                // desde una importación concreta; aquí solo se consultan.
                $vmFilters = [
                    'company'  => max(0, (int)($_GET['company'] ?? 0)),
                    'status'   => trim((string)($_GET['vm_status'] ?? '')),
                    'priority' => trim((string)($_GET['vm_priority'] ?? '')),
                    'due'      => trim((string)($_GET['vm_due'] ?? '')),
                    'q'        => trim((string)($_GET['vm_q'] ?? '')),
                    'sort'     => trim((string)($_GET['vm_sort'] ?? 'due')),
                    'group'    => trim((string)($_GET['vm_group'] ?? 'cve')) === 'software' ? 'software' : 'cve',
                ];
                // Los KPI se calculan sobre TODOS los casos de la empresa
                // seleccionada; la cola aplica además los filtros de la UI.
                $vmKpis = VmCases::kpis($this->listVmCases(['company' => $vmFilters['company']]));
                $vmCases = $this->listVmCases($vmFilters);
                $vmLastImport = $this->latestTvmImport($vmFilters['company']);
                $vmImportIndex = $this->vmLatestImportIndex($vmFilters['company']);
                $vmLatestImportCves = $vmImportIndex['cves'];
                if ($vmFilters['company'] > 0) {
                    $vmPending = $this->countVmPendingCases($vmFilters['company']);
                }
                $vmPlanKeys = $this->vmPlanKeyMap($vmFilters['company']);
                $vmCaseId = max(0, (int)($_GET['case'] ?? 0));
                if ($vmCaseId > 0) {
                    $vmCase = $this->getVmCase($vmCaseId);
                    if ($vmCase !== null) {
                        $vmEvents = $this->listVmCaseEvents($vmCaseId);
                        $vmEvidence = $this->listVmCaseEvidence($vmCaseId);
                        $vmCaseImportIndex = $this->vmLatestImportIndex((int)($vmCase['group_id'] ?? 0));
                        $vmAbsentInImport = $this->vmCaseIsAbsent($vmCase, $vmCaseImportIndex);
                        $vmAbsentImportAt = (string)($vmCaseImportIndex['import']['created_at'] ?? '');
                    }
                }
            } else {
                $catalogFilters = [
                    'q'           => trim((string)($_GET['q'] ?? '')),
                    'severity'    => trim((string)($_GET['severity'] ?? '')),
                    'product'     => trim((string)($_GET['product'] ?? '')),
                    'kev'         => !empty($_GET['kev']),
                    'epss_min'    => trim((string)($_GET['epss_min'] ?? '')),
                    'software_id' => (int)($_GET['software_id'] ?? 0),
                    'mine'        => !empty($_GET['mine']),
                    'sort'        => trim((string)($_GET['sort'] ?? 'published')),
                    'cves'        => trim((string)($_GET['cves'] ?? '')),
                ];
                $softwareOptions = $this->listSoftware(0, '');
                $catalogPage = max(1, (int)($_GET['page'] ?? 1));
                // Con una lista pegada mostramos hasta 100 por página.
                $catalogResult = $this->listCatalog(
                    $catalogFilters,
                    $catalogPage,
                    $catalogFilters['cves'] !== '' ? 100 : 50
                );
                $catalog = $catalogResult['data'];
                $catalogTotal = $catalogResult['total'];
                $catalogPages = $catalogResult['totalPages'];
                $cvesMissing = $catalogResult['missing'] ?? [];
                $cveSync = new CveSync();
                $syncState = $cveSync->publicState($cveSync->state());
            }
            $stats = $this->stats();

            if ($isAdmin) {
                if (array_key_exists('new_software', $_GET)) {
                    $editSoftware = [];
                } elseif (!empty($_GET['edit_software'])) {
                    $editSoftware = $this->getSoftware((int)$_GET['edit_software']);
                }
                if (array_key_exists('new_group', $_GET)) {
                    $editGroup = [];
                    $kindParam = (string)($_GET['kind'] ?? 'application');
                    $editGroup['kind'] = $kindParam === 'company' ? 'company' : 'application';
                    $parentParam = (int)($_GET['parent'] ?? 0);
                    if ($parentParam > 0) {
                        $editGroup['parent_id'] = $parentParam;
                    }
                } elseif (!empty($_GET['edit_group'])) {
                    $editGroup = $this->getGroup((int)$_GET['edit_group']);
                }
            }
        } catch (Throwable $e) {
            $dbError = $e->getMessage();
        }

        // CVEs del catálogo a los que les falta algo (descripción, métricas o
        // CWE): candidatos a «Enriquecer desde CVE.org».
        $incompleteCves = 0;
        try {
            $incompleteCves = (int)(CveDatabase::fetchOne(
                "SELECT COUNT(*) AS c FROM cve_catalog
                 WHERE description IS NULL OR TRIM(description) = ''
                    OR (cvss_v3_score IS NULL AND cvss_v2_score IS NULL)
                    OR cwe_ids IS NULL OR TRIM(cwe_ids) IN ('', '[]')"
            )['c'] ?? 0);
        } catch (Throwable $e) {
            $incompleteCves = 0;
        }

        $aiRemediationOrgs = [];
        try {
            $aiRemediationOrgs = Database::fetchAll(
                "SELECT id, name, software_group_id FROM remediation_orgs ORDER BY name"
            );
        } catch (Throwable $e) {
            $aiRemediationOrgs = [];
        }

        echo $this->page('index', [
            'isAdmin'       => $isAdmin,
            'incompleteCves'=> $incompleteCves,
            'tab'           => $tab,
            'groups'        => $groups,
            'software'      => $software,
            'assignedCves'  => $assignedCves,
            'autoMatchedCves' => $autoMatchedCves,
            'showImportForm' => $showImportForm,
            'groupAnalysis' => $groupAnalysis,
            'reports'       => $reports,
            'aiReports'     => $aiReports,
            'assignmentFilter' => $assignmentFilter,
            'selectedAiId'  => $selectedAiId,
            'selectedAiData'=> $selectedAiData,
            'llmProfiles'   => $llmProfiles,
            'aiRemediationOrgs' => $aiRemediationOrgs,
            'llmConfigured' => $llmConfigured,
            'stats'         => $stats,
            'selectedGroup' => $selectedGroup,
            'q'             => $q,
            'editSoftware'  => $editSoftware,
            'editGroup'     => $editGroup,
            'dbError'       => $dbError,
            'catalog'       => $catalog,
            'catalogTotal'  => $catalogTotal,
            'catalogPage'   => $catalogPage,
            'catalogPages'  => $catalogPages,
            'catalogFilters'=> $catalogFilters,
            'cvesMissing'   => $cvesMissing,
            'newCves'       => $newCves,
            'softwareOptions'=> $softwareOptions,
            'syncState'     => $syncState,
            'tvmImports'    => $tvmImports,
            'tvmImport'     => $tvmImport,
            'tvmRows'       => $tvmRows,
            'vmCases'       => $vmCases,
            'vmKpis'        => $vmKpis,
            'vmCase'        => $vmCase,
            'vmEvents'      => $vmEvents,
            'vmEvidence'    => $vmEvidence,
            'vmFilters'     => $vmFilters,
            'vmLastImport'  => $vmLastImport,
            'vmPending'     => $vmPending,
            'vmPlanKeys'    => $vmPlanKeys,
            'vmLatestImportCves' => $vmLatestImportCves,
            'vmAbsentInImport'   => $vmAbsentInImport,
            'vmAbsentImportAt'   => $vmAbsentImportAt,
            'feedRows'      => $feedRows ?? [],
            'feedFilters'   => $feedFilters ?? ['kind'=>'','scope'=>'all','q'=>'','days'=>14],
            'feedStats'     => $feedStats ?? ['total'=>0,'kev'=>0,'exploit'=>0,'critical'=>0],
        ]);
    }

    // ============================================================
    // Novedades / Breaking Feed (v0.4.29.8)
    // ============================================================

    /**
     * @param array<string,mixed> $filters
     * @return array<int,array<string,mixed>>
     */
    private function listCveEvents(array $filters = []): array
    {
        $days = max(1, min(90, (int)($filters['days'] ?? 14)));
        $kind = trim((string)($filters['kind'] ?? ''));
        $scope = trim((string)($filters['scope'] ?? 'all'));
        $q = trim((string)($filters['q'] ?? ''));

        $where = ["e.seen_at >= datetime('now', ?)"];
        $params = ['-' . $days . ' days'];

        $allowedKinds = ['kev_added', 'exploit_metasploit', 'exploit_public', 'new_critical', 'epss_spike', 'score_band_up'];
        if ($kind !== '' && in_array($kind, $allowedKinds, true)) {
            $where[] = 'e.kind = ?';
            $params[] = $kind;
        }

        if ($scope === 'mine') {
            $where[] = "(EXISTS (SELECT 1 FROM vm_cases vc WHERE vc.cve_id = e.cve_id)
                         OR EXISTS (SELECT 1 FROM exposed_cves ec WHERE ec.cve_id = e.cve_id)
                         OR EXISTS (SELECT 1 FROM cve_watchlist_match wm WHERE wm.cve_id = e.cve_id))";
        } elseif ($scope === 'kev') {
            $where[] = "e.kind = 'kev_added'";
        }

        if ($q !== '') {
            $where[] = '(e.cve_id LIKE ? OR e.title LIKE ? OR e.detail LIKE ?)';
            $like = '%' . strtoupper($q) . '%';
            $params[] = $like;
            $params[] = '%' . $q . '%';
            $params[] = '%' . $q . '%';
        }

        $sql = "SELECT e.*, c.severity AS catalog_severity, c.cvss_v3_score AS catalog_cvss,
                       k.cve_id AS in_kev,
                       (SELECT 1 FROM vm_cases vc WHERE vc.cve_id = e.cve_id LIMIT 1) AS in_cases,
                       (SELECT 1 FROM exposed_cves ec WHERE ec.cve_id = e.cve_id LIMIT 1) AS in_exposed
                FROM cve_events e
                LEFT JOIN cve_catalog c ON c.cve_id = e.cve_id
                LEFT JOIN cve_kev k ON k.cve_id = e.cve_id
                WHERE " . implode(' AND ', $where) . "
                ORDER BY e.seen_at DESC, e.id DESC
                LIMIT 200";
        try {
            $rows = CveDatabase::fetchAll($sql, $params);
            return is_array($rows) ? $rows : [];
        } catch (Throwable $e) {
            return [];
        }
    }

    /**
     * @return array<string,int>
     */
    private function cveEventsStats(int $days = 14): array
    {
        $days = max(1, min(90, $days));
        $stats = ['total' => 0, 'kev' => 0, 'exploit' => 0, 'critical' => 0, 'mine' => 0];
        try {
            $row = CveDatabase::fetchOne(
                "SELECT COUNT(*) AS total,
                        SUM(CASE WHEN kind = 'kev_added' THEN 1 ELSE 0 END) AS kev,
                        SUM(CASE WHEN kind IN ('exploit_metasploit','exploit_public') THEN 1 ELSE 0 END) AS exploit,
                        SUM(CASE WHEN kind IN ('new_critical','score_band_up') THEN 1 ELSE 0 END) AS critical,
                        SUM(CASE WHEN (EXISTS (SELECT 1 FROM vm_cases vc WHERE vc.cve_id = cve_events.cve_id)
                                     OR EXISTS (SELECT 1 FROM exposed_cves ec WHERE ec.cve_id = cve_events.cve_id)
                                     OR EXISTS (SELECT 1 FROM cve_watchlist_match wm WHERE wm.cve_id = cve_events.cve_id))
                                 THEN 1 ELSE 0 END) AS mine
                 FROM cve_events
                 WHERE seen_at >= datetime('now', ?)",
                ['-' . $days . ' days']
            );
            if (is_array($row)) {
                foreach ($stats as $k => $_) {
                    $stats[$k] = (int)($row[$k] ?? 0);
                }
            }
        } catch (Throwable $e) {
            // tabla puede no existir en instalaciones viejas antes de migrar
        }
        return $stats;
    }

    // ============================================================
    // CRUD grupos
    // ============================================================

    public function saveGroup(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $id = (int)($_POST['id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $parentId = (int)($_POST['parent_id'] ?? 0);
        $position = (int)($_POST['position'] ?? 0);
        $kind = strtolower(trim((string)($_POST['kind'] ?? 'application')));
        $companyId = (int)($_POST['company_id'] ?? 0);

        $existingGroup = $id > 0 ? $this->getGroup($id) : null;
        if ($existingGroup !== null) {
            // El tipo se fija al crear: una empresa no se convierte en grupo
            // de aplicaciones (ni al contrario) para no romper asignaciones.
            $kind = (string)($existingGroup['kind'] ?? 'application');
        }
        if (!in_array($kind, ['company', 'application'], true)) {
            $kind = 'application';
        }

        if ($name === '') {
            flash('error', 'El nombre del grupo es obligatorio.');
            redirect(base_url('modules/cve?tab=software'));
        }
        if ($this->textLength($name) > 120) {
            flash('error', 'El nombre del grupo es demasiado largo (máximo 120 caracteres).');
            redirect(base_url('modules/cve?tab=software'));
        }

        if ($kind === 'company') {
            // Las empresas son una lista plana y no se vinculan a otra empresa.
            $parentId = 0;
            $companyId = 0;
        } else {
            if ($parentId > 0) {
                if ($parentId === $id) {
                    flash('error', 'Un grupo no puede ser su propio padre.');
                    redirect(base_url('modules/cve?tab=software'));
                }
                $parent = $this->getGroup($parentId);
                if ($parent === null || (string)($parent['kind'] ?? '') !== 'application') {
                    flash('error', 'El grupo padre debe ser un grupo de aplicaciones.');
                    redirect(base_url('modules/cve?tab=software'));
                }
                if ($id > 0 && in_array($parentId, $this->descendantGroupIds($id), true)) {
                    flash('error', 'No se puede mover un grupo dentro de uno de sus descendientes.');
                    redirect(base_url('modules/cve?tab=software'));
                }
            }
            if ($companyId > 0) {
                $company = $this->getGroup($companyId);
                if ($company === null || (string)($company['kind'] ?? '') !== 'company') {
                    flash('error', 'La empresa vinculada no existe.');
                    redirect(base_url('modules/cve?tab=software'));
                }
            } elseif ($parentId > 0) {
                $parent = $this->getGroup($parentId);
                $companyId = (int)($parent['company_id'] ?? 0);
            }
        }

        try {
            if ($id > 0) {
                CveDatabase::update(
                    "UPDATE software_groups
                     SET name = ?, parent_id = ?, position = ?, kind = ?, company_id = ?, updated_at = datetime('now')
                     WHERE id = ?",
                    [$name, $parentId > 0 ? $parentId : null, $position, $kind, $companyId > 0 ? $companyId : null, $id]
                );
                flash('success', $kind === 'company' ? 'Empresa actualizada.' : 'Grupo actualizado.');
            } else {
                $id = CveDatabase::insert(
                    "INSERT INTO software_groups (name, parent_id, position, kind, company_id) VALUES (?, ?, ?, ?, ?)",
                    [$name, $parentId > 0 ? $parentId : null, $position, $kind, $companyId > 0 ? $companyId : null]
                );
                flash('success', $kind === 'company' ? 'Empresa creada.' : 'Grupo creado.');
            }
            log_activity('cve.group_saved', [
                'id'         => $id,
                'name'       => $name,
                'parent_id'  => $parentId,
                'kind'       => $kind,
                'company_id' => $companyId,
            ]);
        } catch (Throwable $e) {
            flash('error', 'No se pudo guardar el grupo: ' . $e->getMessage());
        }

        redirect(base_url('modules/cve?tab=software'));
    }

    public function deleteGroup(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $id = (int)($_POST['id'] ?? 0);
        if ($id > 0) {
            $group = $this->getGroup($id);
            $isCompany = $group !== null && (string)($group['kind'] ?? '') === 'company';
            try {
                CveDatabase::query("DELETE FROM software_groups WHERE id = ?", [$id]);
                log_activity('cve.group_deleted', ['id' => $id]);
                flash('success', $isCompany
                    ? 'Empresa eliminada. Sus grupos vinculados se conservan sin empresa.'
                    : 'Grupo eliminado. Sus subgrupos y software quedan sin grupo.');
            } catch (Throwable $e) {
                flash('error', 'No se pudo eliminar el grupo: ' . $e->getMessage());
            }
        }
        redirect(base_url('modules/cve?tab=software'));
    }

    // ============================================================
    // CRUD software
    // ============================================================

    public function saveSoftware(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $id = (int)($_POST['id'] ?? 0);
        $name = trim((string)($_POST['name'] ?? ''));
        $groupId = (int)($_POST['group_id'] ?? 0);
        $vendor = trim((string)($_POST['vendor'] ?? ''));
        $product = trim((string)($_POST['product'] ?? ''));
        $version = trim((string)($_POST['version'] ?? ''));
        $environment = trim((string)($_POST['environment'] ?? ''));
        $criticality = strtolower(trim((string)($_POST['criticality'] ?? 'medium')));
        $assetCountRaw = trim((string)($_POST['asset_count'] ?? ''));
        $assetCount = $assetCountRaw === '' ? null : max(0, (int)$assetCountRaw);
        $notes = trim((string)($_POST['notes'] ?? ''));
        $cpeList = trim((string)($_POST['cpe_list'] ?? $_POST['cpe_name'] ?? ''));
        $cpes = [];
        foreach (preg_split('/\r\n|\r|\n/', $cpeList) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if (!str_starts_with($line, 'cpe:2.3:')) {
                flash('error', 'Cada CPE debe empezar por cpe:2.3: (por ejemplo, cpe:2.3:a:google:chrome).');
                redirect(base_url('modules/cve?tab=software'));
            }
            $cpes[$line] = true;
        }
        $cpes = array_keys($cpes);

        $allowedCriticality = ['critical', 'high', 'medium', 'low', 'info'];
        if (!in_array($criticality, $allowedCriticality, true)) {
            $criticality = 'medium';
        }

        if ($name === '') {
            flash('error', 'El nombre del software es obligatorio.');
            redirect(base_url('modules/cve?tab=software'));
        }
        if ($this->textLength($name) > 160 || $this->textLength($vendor) > 120 || $this->textLength($product) > 120) {
            flash('error', 'Nombre, vendor o producto demasiado largos.');
            redirect(base_url('modules/cve?tab=software'));
        }
        if ($version === '') {
            $version = '';
        }
        if ($groupId > 0) {
            $selectedGroup = $this->getGroup($groupId);
            if ($selectedGroup === null) {
                flash('error', 'El grupo seleccionado no existe.');
                redirect(base_url('modules/cve?tab=software'));
            }
            if (!in_array((string)($selectedGroup['kind'] ?? 'application'), ['company', 'application'], true)) {
                flash('error', 'El grupo seleccionado no es válido.');
                redirect(base_url('modules/cve?tab=software'));
            }
        }

        $oldSoftware = $id > 0 ? $this->getSoftware($id) : null;
        $cpeChanged = $id === 0
            || (string)($oldSoftware['cpe_list'] ?? '') !== implode("\n", $cpes)
            || (string)($oldSoftware['version'] ?? '') !== $version;

        $syncActive = false;
        try {
            $syncActive = !empty((new CveSync())->activeStatus()['active']);
        } catch (Throwable $e) {
            // Si no se puede consultar, asumimos que no hay sync activa.
        }
        $deleteMatches = $cpeChanged && !$syncActive;

        try {
            $savedId = CveDatabase::transaction(function (PDO $db) use (
                $id, $name, $groupId, $vendor, $product, $version, $environment,
                $criticality, $assetCount, $notes, $cpes, $deleteMatches
            ): int {
                if ($id > 0) {
                    $stmt = $db->prepare(
                        "UPDATE software_watchlist
                         SET group_id = ?, name = ?, vendor = ?, product = ?, version = ?,
                             environment = ?, criticality = ?, asset_count = ?, notes = ?,
                             updated_at = datetime('now')
                         WHERE id = ?"
                    );
                    $stmt->execute([
                        $groupId > 0 ? $groupId : null,
                        $name,
                        $vendor !== '' ? $vendor : null,
                        $product !== '' ? $product : null,
                        $version,
                        $environment,
                        $criticality,
                        $assetCount,
                        $notes !== '' ? $notes : null,
                        $id,
                    ]);
                    $savedId = $id;
                } else {
                    $stmt = $db->prepare(
                        "INSERT INTO software_watchlist
                         (group_id, name, vendor, product, version, environment, criticality, asset_count, notes)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    );
                    $stmt->execute([
                        $groupId > 0 ? $groupId : null,
                        $name,
                        $vendor !== '' ? $vendor : null,
                        $product !== '' ? $product : null,
                        $version,
                        $environment,
                        $criticality,
                        $assetCount,
                        $notes !== '' ? $notes : null,
                    ]);
                    $savedId = (int)$db->lastInsertId();
                }

                if ($deleteMatches) {
                    $db->prepare("DELETE FROM cve_watchlist_match WHERE watchlist_id = ?")->execute([$savedId]);
                }

                // Varios CPE por software: el primero es el principal.
                $del = $db->prepare("DELETE FROM software_cpe WHERE watchlist_id = ?");
                $del->execute([$savedId]);
                $ins = $db->prepare("INSERT OR IGNORE INTO software_cpe (watchlist_id, cpe_name, is_primary) VALUES (?, ?, ?)");
                foreach (array_values($cpes) as $i => $cpeName) {
                    $ins->execute([$savedId, $cpeName, $i === 0 ? 1 : 0]);
                }

                return $savedId;
            });

            log_activity('cve.software_saved', ['id' => $savedId, 'name' => $name, 'group_id' => $groupId]);
            $message = $id > 0 ? 'Software actualizado.' : 'Software añadido al inventario.';
            if ($cpeChanged && !empty($cpes)) {
                try {
                    $backfill = (new CveSync())->startBackfill($savedId);
                    if (!empty($backfill['success'])) {
                        if (!empty($backfill['worker_started'])) {
                            $message .= ' Backfill iniciado en segundo plano.';
                        } else {
                            flash('warning', $backfill['message'] ?? 'Backfill preparado; usa «Continuar».');
                        }
                    } else {
                        flash('warning', 'Software guardado, pero no se pudo iniciar el backfill: '
                            . ($backfill['error'] ?? 'error desconocido')
                            . ' Puedes usar «Sincronizar» en la fila del software.');
                    }
                } catch (Throwable $e) {
                    flash('warning', 'Software guardado, pero no se pudo iniciar el backfill: ' . $e->getMessage());
                }
            }
            flash('success', $message);
        } catch (Throwable $e) {
            $msg = $e->getMessage();
            if (str_contains($msg, 'UNIQUE constraint failed')) {
                $msg = 'Ya existe un software con ese nombre, versión y entorno.';
            }
            flash('error', 'No se pudo guardar el software: ' . $msg);
        }

        redirect(base_url('modules/cve?tab=software'));
    }

    public function softwareDiagnostic(array $params = []): void
    {
        Auth::require();
        $id = (int)($params['id'] ?? 0);
        $row = CveDatabase::fetchOne(
            "SELECT sw.*, g.name AS group_name
             FROM software_watchlist sw
             LEFT JOIN software_groups g ON g.id = sw.group_id
             WHERE sw.id = ?",
            [$id]
        );
        if (!is_array($row)) {
            flash('error', 'Elemento de inventario no encontrado.');
            redirect(base_url('modules/cve?tab=software'));
        }

        $vendor = trim((string)($row['vendor'] ?? ''));
        $product = trim((string)($row['product'] ?? ''));
        $name = trim((string)($row['name'] ?? ''));
        $version = trim((string)($row['version'] ?? ''));

        // EOL (endoflife.date) — cacheado en fichero; red solo si no hay caché.
        $eol = ['ok' => false, 'slug' => '', 'cycles' => [], 'error' => 'no consultado'];
        $eolAssess = ['status' => 'unknown', 'label' => 'EOL sin datos', 'class' => 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-300', 'detail' => ''];
        if (!class_exists('EolService')) {
            $eolSvc = __DIR__ . '/../../includes/eol_service.php';
            if (is_file($eolSvc)) require_once $eolSvc;
        }
        if (class_exists('EolService')) {
            $slug = EolService::slugFor($vendor, $product, $name);
            $eol = EolService::lookup($slug, true);
            $eolAssess = EolService::assess($eol, $version);
            $eol['slug_resolved'] = $slug;
        }

        // "Why not": CVEs del mismo vendor/producto no cruzados con este watchlist.
        $whyNot = [];
        $matchedCount = 0;
        $candidatesCount = 0;
        if ($vendor !== '' && $product !== '') {
            $matchedCount = (int)(CveDatabase::fetchOne(
                "SELECT COUNT(*) AS c FROM cve_watchlist_match WHERE watchlist_id = ?",
                [$id]
            )['c'] ?? 0);

            $candidates = CveDatabase::fetchAll(
                "SELECT c.cve_id, c.severity, c.cvss_v3_score, c.published_at, c.description, c.vuln_status
                 FROM cve_product p
                 JOIN cve_catalog c ON c.cve_id = p.cve_id
                 WHERE p.vendor = ? AND p.product = ?
                 ORDER BY c.published_at DESC
                 LIMIT 120",
                [$vendor, $product]
            );
            $candidates = is_array($candidates) ? $candidates : [];
            $candidatesCount = count($candidates);

            $matchedIds = [];
            $mrows = CveDatabase::fetchAll("SELECT cve_id, matched_by, version_match, affected_versions FROM cve_watchlist_match WHERE watchlist_id = ?", [$id]);
            foreach (is_array($mrows) ? $mrows : [] as $mr) {
                $matchedIds[strtoupper((string)$mr['cve_id'])] = $mr;
            }

            foreach ($candidates as $cand) {
                $cid = strtoupper((string)($cand['cve_id'] ?? ''));
                if ($cid === '' || isset($matchedIds[$cid])) continue;
                $reason = 'Sin coincidencia de versión/CPE en el matching actual (NVD CPE).';
                $detail = '';
                if ($version === '') {
                    $reason = 'Versión no declarada en el inventario; el matching por versión no puede confirmar afectación.';
                } else {
                    // Heurística local: si la descripción menciona "before <ver>" podemos orientar.
                    $desc = (string)($cand['description'] ?? '');
                    $fixed = class_exists('CveScore') ? CveScore::extractFixedFromText($desc) : '';
                    if ($fixed !== '') {
                        $detail = 'La descripción menciona corrección en ' . $fixed . '.';
                        $reason = 'Fuera de rango según descripción/NVD (heurística) o sin CPE versionado que coincida.';
                    }
                }
                $whyNot[] = [
                    'cve_id' => $cid,
                    'severity' => (string)($cand['severity'] ?? ''),
                    'cvss' => $cand['cvss_v3_score'] ?? null,
                    'published_at' => (string)($cand['published_at'] ?? ''),
                    'reason' => $reason,
                    'detail' => $detail,
                ];
                if (count($whyNot) >= 40) break;
            }
        }

        echo $this->page('software_diagnostic', [
            'sw' => $row,
            'eol' => $eol,
            'eolAssess' => $eolAssess,
            'whyNot' => $whyNot,
            'matchedCount' => $matchedCount,
            'candidatesCount' => $candidatesCount,
            'vendor' => $vendor,
            'product' => $product,
            'version' => $version,
        ]);
    }

    public function deleteSoftware(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $id = (int)($_POST['id'] ?? 0);
        if ($id > 0) {
            try {
                CveDatabase::query("DELETE FROM software_watchlist WHERE id = ?", [$id]);
                log_activity('cve.software_deleted', ['id' => $id]);
                flash('success', 'Software eliminado del inventario.');
            } catch (Throwable $e) {
                flash('error', 'No se pudo eliminar el software: ' . $e->getMessage());
            }
        }
        redirect(base_url('modules/cve?tab=software'));
    }

    /**
     * Backfill manual de un producto (también se lanza al guardar CPE/versión).
     */
    public function backfillSoftware(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $id = (int)($_POST['id'] ?? 0);
        if ($id > 0) {
            try {
                $result = (new CveSync())->startBackfill($id);
                if (!empty($result['success'])) {
                    if (!empty($result['worker_started'])) {
                        flash('success', $result['message'] ?? 'Backfill iniciado.');
                    } else {
                        flash('warning', $result['message'] ?? 'Backfill preparado; usa «Continuar».');
                    }
                } else {
                    flash('error', $result['error'] ?? 'No se pudo iniciar el backfill.');
                }
            } catch (Throwable $e) {
                flash('error', 'No se pudo iniciar el backfill: ' . $e->getMessage());
            }
        }
        redirect(base_url('modules/cve?tab=software'));
    }

    /**
     * Importa un CSV exportado por Defender TVM (Vulnerabilidades → Exportar)
     * dentro de un cliente/empresa ya creado.
     *
     * - Normaliza y valida cada CVE.
     * - Enlaza los datos de exposición (máquinas, exploit, estado).
     * - Completa el catálogo local con los CVEs que falten.
     * - Cruza «Related Software» con el inventario del cliente.
     */
    public function importTvmCsv(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $companyId = (int)($_POST['company_id'] ?? 0);
        $company = $companyId > 0 ? $this->getGroup($companyId) : null;
        if ($company === null || (string)($company['kind'] ?? '') !== 'company') {
            flash('error', 'Selecciona una empresa (cliente) válida.');
            redirect(base_url('modules/cve?tab=import'));
        }

        $file = $_FILES['csv'] ?? null;
        $uploadError = is_array($file) ? (int)($file['error'] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
        if (!is_array($file) || $uploadError !== UPLOAD_ERR_OK) {
            flash('error', $this->tvmUploadError($uploadError));
            redirect(base_url('modules/cve?tab=import'));
        }

        $size = (int)($file['size'] ?? 0);
        if ($size <= 0) {
            flash('error', 'El fichero está vacío.');
            redirect(base_url('modules/cve?tab=import'));
        }
        if ($size > CveTvmImport::MAX_BYTES) {
            flash('error', 'El CSV supera el límite de 5 MB.');
            redirect(base_url('modules/cve?tab=import'));
        }

        $tmpName = (string)($file['tmp_name'] ?? '');
        if ($tmpName === '' || !is_uploaded_file($tmpName)) {
            flash('error', 'No se pudo leer el fichero subido.');
            redirect(base_url('modules/cve?tab=import'));
        }

        $filename = trim((string)($file['name'] ?? 'export-tvm.csv'));
        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        if ($ext !== '' && !in_array($ext, ['csv', 'txt'], true)) {
            flash('error', 'El fichero debe ser un CSV de Defender TVM.');
            redirect(base_url('modules/cve?tab=import&company=' . $companyId));
        }

        $content = file_get_contents($tmpName);
        if ($content === false || trim($content) === '') {
            flash('error', 'No se pudo leer el contenido del CSV.');
            redirect(base_url('modules/cve?tab=import&company=' . $companyId));
        }

        $parsed = CveTvmImport::parseCsv($content);
        if ($parsed['rows'] === []) {
            flash('error', 'No se ha encontrado ningún CVE válido. Comprueba que es el export de Defender TVM.');
            redirect(base_url('modules/cve?tab=import&company=' . $companyId));
        }

        $watchlist = $this->tvmCompanyWatchlist($companyId);
        $aliases = $this->tvmCompanyAliases($companyId);
        $existingCount = 0;
        $createdCount = 0;
        $matchedCount = 0;
        $importId = 0;

        try {
            $db = CveDatabase::getInstance();
            $db->beginTransaction();

            $importId = CveDatabase::insert(
                "INSERT INTO cve_tvm_imports
                 (company_id, filename, export_date, bytes, rows_total, rows_skipped, status, generated_by)
                 VALUES (?, ?, ?, ?, ?, ?, 'processing', ?)",
                [
                    $companyId,
                    $filename !== '' ? $filename : 'export-tvm.csv',
                    $parsed['export_date'] !== '' ? $parsed['export_date'] : null,
                    $size,
                    count($parsed['rows']),
                    (int)$parsed['skipped'],
                    Auth::id(),
                ]
            );

            $insertRow = $db->prepare(
                "INSERT INTO cve_tvm_import_rows
                 (import_id, cve_id, severity, cvss, epss, age_days, published_at, first_detected_at,
                  updated_at, has_exploit, has_known_threats, has_alerts, related_software, software_labels,
                  exposed_machines, tvm_status, description, catalog_source, matched_watchlist, report_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)"
            );

            foreach ($parsed['rows'] as $row) {
                $cveId = (string)$row['cve_id'];
                $catalog = CveDatabase::fetchOne(
                    "SELECT cve_id FROM cve_catalog WHERE cve_id = ?",
                    [$cveId]
                );
                $source = 'catalog';
                if ($catalog === null) {
                    $source = 'csv';
                    $createdCount++;
                    $products = CveTvmImport::softwareLabels($row['software_pairs'], 50);
                    CveDatabase::query(
                        "INSERT OR IGNORE INTO cve_catalog
                         (cve_id, description, published_at, last_modified_at, vuln_status, source_identifier,
                          severity, cvss_v3_score, products_json, nvd_url)
                         VALUES (?, ?, ?, ?, 'Analyzed', 'defender-tvm', ?, ?, ?, ?)",
                        [
                            $cveId,
                            (string)$row['description'],
                            $row['published_at'] !== '' ? $row['published_at'] : null,
                            $row['updated_at'] !== '' ? $row['updated_at'] : null,
                            $row['severity'] !== '' ? $row['severity'] : null,
                            $row['cvss'],
                            $products === [] ? null : json_encode($products, JSON_UNESCAPED_SLASHES),
                            'https://nvd.nist.gov/vuln/detail/' . $cveId,
                        ]
                    );
                } else {
                    $existingCount++;
                }

                // Productos: alimentan el matching del catálogo.
                foreach ($row['software_pairs'] as $pair) {
                    CveDatabase::query(
                        "INSERT OR IGNORE INTO cve_product (cve_id, vendor, product) VALUES (?, ?, ?)",
                        [$cveId, (string)$pair['vendor'], (string)$pair['product']]
                    );
                }

                // EPSS del CSV si el feed todavía no lo tiene.
                if ($row['epss'] !== null) {
                    CveDatabase::query(
                        "INSERT OR IGNORE INTO cve_epss (cve_id, epss, percentile, score_date)
                         VALUES (?, ?, NULL, date('now'))",
                        [$cveId, (float)$row['epss']]
                    );
                }

                $matched = CveTvmImport::matchWatchlist($row['software_pairs'], $watchlist, $aliases);
                foreach ($matched as $watchlistId) {
                    CveDatabase::query(
                        "INSERT OR IGNORE INTO cve_watchlist_match
                         (watchlist_id, cve_id, matched_cpe, matched_by, version_match)
                         VALUES (?, ?, ?, 'tvm_csv', '')",
                        [(int)$watchlistId, $cveId, 'defender-tvm']
                    );
                }
                if ($matched !== []) {
                    $matchedCount++;
                }

                $insertRow->execute([
                    $importId,
                    $cveId,
                    $row['severity'] !== '' ? $row['severity'] : null,
                    $row['cvss'],
                    $row['epss'],
                    (int)$row['age_days'],
                    $row['published_at'] !== '' ? $row['published_at'] : null,
                    $row['first_detected_at'] !== '' ? $row['first_detected_at'] : null,
                    $row['updated_at'] !== '' ? $row['updated_at'] : null,
                    (int)$row['has_exploit'],
                    (int)$row['has_known_threats'],
                    (int)$row['has_alerts'],
                    (string)$row['related_software'],
                    $row['software_pairs'] === []
                        ? null
                        : json_encode(CveTvmImport::softwareLabels($row['software_pairs'], 50), JSON_UNESCAPED_UNICODE),
                    (int)$row['exposed_machines'],
                    (string)$row['tvm_status'],
                    (string)$row['description'],
                    $source,
                    $matched === [] ? null : json_encode(array_values($matched)),
                ]);
            }

            CveDatabase::update(
                "UPDATE cve_tvm_imports
                 SET rows_imported = ?, rows_existing = ?, rows_created = ?, rows_matched = ?,
                     status = 'done', updated_at = datetime('now')
                 WHERE id = ?",
                [count($parsed['rows']), $existingCount, $createdCount, $matchedCount, $importId]
            );

            $db->commit();

            app_log('info', 'cve_tvm', 'CSV de Defender TVM importado', [
                'import_id'  => $importId,
                'company_id' => $companyId,
                'rows'       => count($parsed['rows']),
                'created'    => $createdCount,
                'matched'    => $matchedCount,
            ]);
            log_activity('cve.tvm_imported', [
                'import_id'  => $importId,
                'company_id' => $companyId,
                'rows'       => count($parsed['rows']),
            ]);

            $message = 'Importación completada: ' . count($parsed['rows']) . ' CVEs';
            if ($createdCount > 0) {
                $message .= ', ' . $createdCount . ' añadidos al catálogo';
            }
            if ($matchedCount > 0) {
                $message .= ', ' . $matchedCount . ' cruzados con el inventario';
            }
            $message .= '.';
            flash('success', $message);
        } catch (Throwable $e) {
            if (isset($db) && $db->inTransaction()) {
                $db->rollBack();
            }
            if ($importId > 0) {
                try {
                    CveDatabase::query("DELETE FROM cve_tvm_imports WHERE id = ?", [$importId]);
                } catch (Throwable $ignored) {
                }
            }
            app_log('error', 'cve_tvm', 'Error importando CSV TVM', ['error' => $e->getMessage()]);
            flash('error', 'No se pudo importar el CSV: ' . $e->getMessage());
            redirect(base_url('modules/cve?tab=import&company=' . $companyId));
        }

        redirect(base_url('modules/cve?tab=import&import=' . $importId));
    }

    /**
     * Crea un informe IA por cada CVE seleccionado de una importación.
     * Los informes quedan pendientes: se generan desde «Informes» con el
     * botón «Generar pendientes» para no bloquear la petición.
     */
    public function importGenerateReports(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $importId = (int)($_POST['import_id'] ?? 0);
        $import = $importId > 0 ? $this->getTvmImport($importId) : null;
        if ($import === null) {
            flash('error', 'La importación no existe.');
            redirect(base_url('modules/cve?tab=import'));
        }

        $companyId = (int)($import['company_id'] ?? 0);
        $company = $companyId > 0 ? $this->getGroup($companyId) : null;
        if ($company === null || (string)($company['kind'] ?? '') !== 'company') {
            flash('error', 'La importación no tiene un cliente válido asociado.');
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }
        $companyName = (string)($company['name'] ?? 'Cliente');

        $rows = $this->listTvmImportRows($importId);
        $byId = [];
        foreach ($rows as $row) {
            $byId[(string)$row['cve_id']] = $row;
        }

        $requested = CveReportAi::normalizeCveIds($_POST['cve_ids'] ?? []);
        if ($requested === []) {
            $requested = array_keys($byId);
        }
        $selected = array_values(array_filter($requested, static fn(string $id): bool => isset($byId[$id])));
        if ($selected === []) {
            flash('error', 'Selecciona al menos un CVE de la importación.');
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }

        $noAi = !empty($_POST['no_ai']);
        $mode = ((string)($_POST['mode'] ?? 'extended')) === 'summary' ? 'summary' : 'extended';
        $profileId = (int)(llm_task_profile('cve_report') ?? 0);
        if (!$noAi) {
            $llm = class_exists('Module_Llm') ? new Module_Llm() : null;
            if ($llm === null || !$llm->isConfigured($profileId > 0 ? $profileId : null)) {
                flash('error', 'La IA no está configurada. Añade un perfil en Admin → APIs o marca «Solo datos locales».');
                redirect(base_url('modules/cve?tab=import&import=' . $importId));
            }
        }

        $created = 0;
        $skipped = 0;
        $firstReportId = 0;

        try {
            foreach ($selected as $cveId) {
                $row = $byId[$cveId];
                if ((int)($row['report_id'] ?? 0) > 0) {
                    $exists = CveDatabase::fetchOne(
                        "SELECT id FROM cve_ai_reports WHERE id = ?",
                        [(int)$row['report_id']]
                    );
                    if ($exists !== null) {
                        $skipped++;
                        if ($firstReportId === 0) {
                            $firstReportId = (int)$exists['id'];
                        }
                        continue;
                    }
                }

                $defender = $this->tvmDefenderContext($import, $companyName, $row);
                $token = bin2hex(random_bytes(24));
                $title = 'Informe CVE · ' . $companyName . ' · ' . $cveId
                    . ($mode === 'summary' ? ' · Resumen' : '') . ' · Import TVM ' . date('d/m/Y');

                $reportId = CveDatabase::insert(
                    "INSERT INTO cve_ai_reports
                     (cve_ids, title, status, token, ai_profile_id, generated_by, no_ai, defender_json,
                      mode, total_items, group_id)
                     VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, 1, ?)",
                    [
                        $this->encodeJson([$cveId]),
                        $title,
                        $token,
                        $profileId > 0 ? $profileId : null,
                        Auth::id(),
                        $noAi ? 1 : 0,
                        $this->encodeJson($defender),
                        $mode,
                        $companyId,
                    ]
                );
                CveReportAi::ensureReportItems($reportId);
                CveDatabase::query(
                    "UPDATE cve_tvm_import_rows SET report_id = ? WHERE import_id = ? AND cve_id = ?",
                    [$reportId, $importId, $cveId]
                );
                $created++;
                if ($firstReportId === 0) {
                    $firstReportId = $reportId;
                }
            }

            CveDatabase::update(
                "UPDATE cve_tvm_imports
                 SET reports_created = reports_created + ?, updated_at = datetime('now')
                 WHERE id = ?",
                [$created, $importId]
            );

            app_log('info', 'cve_tvm', 'Informes creados desde importación TVM', [
                'import_id'  => $importId,
                'company_id' => $companyId,
                'created'    => $created,
                'skipped'    => $skipped,
            ]);
            log_activity('cve.tvm_reports_created', [
                'import_id'  => $importId,
                'company_id' => $companyId,
                'created'    => $created,
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_tvm', 'Error creando informes desde TVM', ['error' => $e->getMessage()]);
            flash('error', 'No se pudieron crear los informes: ' . $e->getMessage());
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }

        $message = $created > 0
            ? 'Se han creado ' . $created . ' informes en cola.'
            : 'No se han creado informes nuevos.';
        if ($skipped > 0) {
            $message .= ' ' . $skipped . ' CVEs ya tenían informe.';
        }
        $message .= ' Pulsa «Generar pendientes» en Informes para ejecutar la IA.';
        flash($created > 0 ? 'success' : 'warning', $message);

        $target = 'modules/cve?tab=reports&assignment=assigned';
        if ($firstReportId > 0) {
            $target .= '&report=' . $firstReportId;
        }
        redirect(base_url($target));
    }

    /**
     * Descarga de NVD los CVEs que se dieron de alta desde el CSV.
     * Se limita a 10 por petición para respetar el límite de la API pública.
     */
    public function importFetchNvd(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $importId = (int)($_POST['import_id'] ?? 0);
        $import = $importId > 0 ? $this->getTvmImport($importId) : null;
        if ($import === null) {
            flash('error', 'La importación no existe.');
            redirect(base_url('modules/cve?tab=import'));
        }

        $pending = CveDatabase::fetchAll(
            "SELECT cve_id FROM cve_tvm_import_rows
             WHERE import_id = ? AND catalog_source = 'csv'
             ORDER BY cve_id ASC
             LIMIT 10",
            [$importId]
        );
        if ($pending === []) {
            flash('info', 'No hay CVEs pendientes de completar desde NVD.');
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }

        @set_time_limit(0);
        if (function_exists('release_session_lock')) {
            release_session_lock();
        }

        $sync = new CveSync();
        $done = 0;
        $failed = [];
        foreach ($pending as $row) {
            $cveId = (string)$row['cve_id'];
            try {
                $sync->fetchAndStoreCve($cveId);
                CveDatabase::query(
                    "UPDATE cve_tvm_import_rows SET catalog_source = 'nvd'
                     WHERE import_id = ? AND cve_id = ?",
                    [$importId, $cveId]
                );
                $done++;
            } catch (Throwable $e) {
                $failed[] = $cveId;
                app_log('warning', 'cve_tvm', 'NVD no devolvió el CVE', [
                    'cve'   => $cveId,
                    'error' => $e->getMessage(),
                ]);
            }
        }

        CveDatabase::update(
            "UPDATE cve_tvm_imports SET updated_at = datetime('now') WHERE id = ?",
            [$importId]
        );
        log_activity('cve.tvm_nvd_fetch', [
            'import_id' => $importId,
            'done'      => $done,
            'failed'    => count($failed),
        ]);

        if ($done > 0) {
            flash('success', $done . ' CVEs completados desde NVD.');
        }
        if ($failed !== []) {
            flash('warning', 'NVD no devolvió: ' . implode(', ', array_slice($failed, 0, 8))
                . (count($failed) > 8 ? '…' : '') . '. Se conservan los datos del CSV.');
        }
        redirect(base_url('modules/cve?tab=import&import=' . $importId));
    }

    /**
     * Elimina una importación. Los informes se conservan salvo que se pida
     * expresamente borrarlos.
     */
    public function importDelete(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $importId = (int)($_POST['import_id'] ?? 0);
        $import = $importId > 0 ? $this->getTvmImport($importId) : null;
        if ($import === null) {
            flash('error', 'La importación no existe.');
            redirect(base_url('modules/cve?tab=import'));
        }

        $deleteReports = !empty($_POST['delete_reports']);
        try {
            if ($deleteReports) {
                $reportIds = CveDatabase::fetchAll(
                    "SELECT DISTINCT report_id FROM cve_tvm_import_rows
                     WHERE import_id = ? AND report_id IS NOT NULL",
                    [$importId]
                );
                foreach ($reportIds as $reportRow) {
                    CveDatabase::query(
                        "DELETE FROM cve_ai_reports WHERE id = ?",
                        [(int)$reportRow['report_id']]
                    );
                }
            }
            CveDatabase::query("DELETE FROM cve_tvm_imports WHERE id = ?", [$importId]);
            log_activity('cve.tvm_import_deleted', [
                'import_id'      => $importId,
                'delete_reports' => $deleteReports,
            ]);
            flash('success', 'Importación eliminada.');
        } catch (Throwable $e) {
            flash('error', 'No se pudo eliminar la importación: ' . $e->getMessage());
        }

        redirect(base_url('modules/cve?tab=import'));
    }

    // ============================================================
    // Seguimiento de vulnerabilidades (v0.3.0)
    // ============================================================

    /**
     * Crea casos de seguimiento a partir de las filas seleccionadas de una
     * importación. Es una acción MANUAL: no se dispara al importar.
     *
     * Reglas: un caso por (empresa, CVE); reimportar no duplica; una
     * importación no cierra casos aunque el CVE desaparezca.
     */
    public function vmCreateCases(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $importId = (int)($_POST['import_id'] ?? 0);
        $import = $importId > 0 ? $this->getTvmImport($importId) : null;
        if ($import === null) {
            flash('error', 'La importación no existe.');
            redirect(base_url('modules/cve?tab=import'));
        }
        $companyId = (int)($import['company_id'] ?? 0);
        if ($companyId <= 0 || (string)($import['company_kind'] ?? '') !== 'company') {
            flash('error', 'La importación no tiene un cliente válido asociado.');
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }
        if ((string)($import['status'] ?? '') !== 'done') {
            flash('error', 'Solo se pueden crear casos desde una importación completada.');
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }

        $selected = [];
        foreach ((array)($_POST['cve_ids'] ?? []) as $cveId) {
            $cveId = strtoupper(trim((string)$cveId));
            if (preg_match('/^CVE-\d{4}-\d{4,7}$/', $cveId)) {
                $selected[$cveId] = true;
            }
        }

        $rows = $this->listTvmImportRows($importId);
        if ($selected !== []) {
            $rows = array_values(array_filter(
                $rows,
                static fn(array $row): bool => isset($selected[(string)$row['cve_id']])
            ));
        }
        if ($rows === []) {
            flash('error', 'Selecciona al menos un CVE de la importación.');
            redirect(base_url('modules/cve?tab=import&import=' . $importId));
        }

        $created = 0;
        $observed = 0;
        $reobserved = 0;
        $skipped = 0;

        try {
            $db = CveDatabase::getInstance();
            $db->beginTransaction();

            foreach ($rows as $row) {
                $cveId = (string)$row['cve_id'];
                $existing = CveDatabase::fetchOne(
                    "SELECT * FROM vm_cases WHERE group_id = ? AND cve_id = ?",
                    [$companyId, $cveId]
                );
                $plan = VmCases::reconcile(
                    'done',
                    $existing,
                    $row,
                    (string)($import['created_at'] ?? '')
                );

                if ($plan['action'] === 'create') {
                    $factors = VmCases::priorityFactors($this->vmFactorSource($row));
                    $priority = (string)$factors['priority'];
                    $observedAt = $plan['observed_at'];
                    CveDatabase::query(
                        "INSERT INTO vm_cases
                         (group_id, cve_id, status, priority, priority_factors,
                          related_software, matched_watchlist, source,
                          first_seen_import_id, first_seen_at,
                          last_seen_import_id, last_seen_at, due_date)
                         VALUES (?, ?, 'detected', ?, ?, ?, ?, 'defender-tvm', ?, ?, ?, ?, ?)",
                        [
                            $companyId,
                            $cveId,
                            $priority,
                            json_encode($factors, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                            (string)($row['related_software'] ?? ''),
                            (string)($row['matched_watchlist'] ?? ''),
                            $importId,
                            $observedAt,
                            $importId,
                            $observedAt,
                            VmCases::dueDate($priority, $observedAt),
                        ]
                    );
                    $caseId = (int)$db->lastInsertId();
                    $labels = CveTvmImport::softwareLabels(
                        CveTvmImport::splitSoftware((string)($row['related_software'] ?? '')),
                        1
                    );
                    $this->addInitialFinding(
                        $caseId,
                        (string)($labels[0] ?? ''),
                        'defender-tvm',
                        'detected',
                        $observedAt,
                        $observedAt,
                        $importId
                    );
                    $this->vmLogEvent(
                        $caseId,
                        'created',
                        null,
                        VmCases::statusLabel('detected'),
                        'Caso creado desde la importación #' . $importId . '.'
                    );
                    $created++;
                    continue;
                }

                if ($plan['action'] === 'observe' && $existing !== null) {
                    $caseId = (int)$existing['id'];
                    CveDatabase::query(
                        "UPDATE vm_cases
                         SET last_seen_import_id = ?, last_seen_at = ?,
                             related_software = ?, matched_watchlist = ?,
                             updated_at = datetime('now')
                         WHERE id = ?",
                        [
                            $importId,
                            $plan['observed_at'],
                            (string)($row['related_software'] ?? ''),
                            (string)($row['matched_watchlist'] ?? ''),
                            $caseId,
                        ]
                    );
                    $this->vmLogEvent(
                        $caseId,
                        (string)$plan['event'],
                        (string)($existing['last_seen_at'] ?? ''),
                        $plan['observed_at'],
                        'Observado en la importación #' . $importId . '. '
                            . ($plan['event'] === 'reobserved'
                                ? 'El caso sigue cerrado: revisa si procede reabrirlo.'
                                : '')
                    );
                    if ($plan['event'] === 'reobserved') {
                        $reobserved++;
                    } else {
                        $observed++;
                    }
                    continue;
                }

                $skipped++;
            }

            $db->commit();

            log_activity('cve.vm_cases_created', [
                'import_id' => $importId,
                'company_id' => $companyId,
                'created' => $created,
                'observed' => $observed,
                'reobserved' => $reobserved,
            ]);

            $parts = [];
            if ($created > 0) {
                $parts[] = $created . ' caso(s) nuevo(s)';
            }
            if ($observed > 0) {
                $parts[] = $observed . ' actualizado(s)';
            }
            if ($reobserved > 0) {
                $parts[] = $reobserved . ' reobservado(s) tras cierre';
            }
            if ($parts === []) {
                $parts[] = 'Sin cambios en el seguimiento';
            }
            flash($created > 0 ? 'success' : 'info', implode(' · ', $parts) . '.');
        } catch (Throwable $e) {
            if (isset($db) && $db->inTransaction()) {
                $db->rollBack();
            }
            flash('error', 'No se pudieron crear los casos: ' . $e->getMessage());
        }

        redirect(base_url('modules/cve?tab=vm&company=' . $companyId));
    }

    /**
     * Crea casos a partir de los CVEs ya asignados a la empresa en «Mis CVE».
     * No requiere volver a importar el CSV: la prioridad sale del catálogo
     * (CVSS/EPSS/KEV/exploits) y el origen queda marcado como 'catalog'.
     * No modifica casos existentes ni inventa datos de exposición de TVM.
     */
    public function vmCreateCasesFromGroup(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $companyId = (int)($_POST['company_id'] ?? 0);
        $company = $companyId > 0 ? $this->getGroup($companyId) : null;
        $back = base_url('modules/cve?tab=vm' . ($companyId > 0 ? '&company=' . $companyId : ''));
        if ($company === null || (string)($company['kind'] ?? '') !== 'company') {
            flash('error', 'Selecciona una empresa válida.');
            redirect(base_url('modules/cve?tab=vm'));
        }

        $rows = $this->listCompanyAssignedCves($companyId);
        if ($rows === []) {
            flash('warning', 'La empresa no tiene CVEs asignados en Mis CVE.');
            redirect($back);
        }

        $exploitCounts = CveExploit::countsByCve(array_map(
            static fn(array $row): string => (string)$row['cve_id'],
            $rows
        ));
        $created = 0;
        $skipped = 0;
        $today = date('Y-m-d');

        try {
            $db = CveDatabase::getInstance();
            $db->beginTransaction();

            foreach ($rows as $row) {
                $cveId = (string)$row['cve_id'];
                $existing = CveDatabase::fetchOne(
                    "SELECT id FROM vm_cases WHERE group_id = ? AND cve_id = ?",
                    [$companyId, $cveId]
                );
                if ($existing !== null) {
                    $skipped++;
                    continue;
                }

                $factors = VmCases::factorsFromCatalog($row + [
                    'exploit_total' => (int)($exploitCounts[$cveId]['total'] ?? 0),
                ]);
                $priority = (string)$factors['priority'];
                $watchlist = $this->vmCompanyCveWatchlist($companyId, $cveId);
                $labels = [];
                $ids = [];
                foreach ($watchlist as $item) {
                    $ids[] = (int)$item['id'];
                    $vendor = trim((string)($item['vendor'] ?? ''));
                    $product = trim((string)($item['product'] ?? ($item['name'] ?? '')));
                    if ($product !== '') {
                        $labels[] = $vendor !== '' ? $vendor . ':' . $product : $product;
                    }
                }
                $labels = array_values(array_unique($labels));

                CveDatabase::query(
                    "INSERT INTO vm_cases
                     (group_id, cve_id, status, priority, priority_factors,
                      related_software, matched_watchlist, source,
                      first_seen_import_id, first_seen_at,
                      last_seen_import_id, last_seen_at, due_date)
                     VALUES (?, ?, 'detected', ?, ?, ?, ?, 'catalog', NULL, ?, NULL, ?, ?)",
                    [
                        $companyId,
                        $cveId,
                        $priority,
                        json_encode($factors, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                        implode(';', $labels),
                        $ids !== [] ? json_encode($ids) : null,
                        $today,
                        $today,
                        VmCases::dueDate($priority, $today),
                    ]
                );
                $caseId = (int)$db->lastInsertId();
                $this->addInitialFinding(
                    $caseId,
                    (string)($labels[0] ?? ''),
                    'catalog',
                    'detected',
                    $today,
                    $today,
                    null
                );
                $this->vmLogEvent(
                    $caseId,
                    'created',
                    null,
                    VmCases::statusLabel('detected'),
                    'Caso creado desde los CVEs asignados en Mis CVE (sin observación de TVM).'
                );
                $created++;
            }

            $db->commit();
            log_activity('cve.vm_cases_from_group', [
                'company_id' => $companyId,
                'created' => $created,
                'skipped' => $skipped,
            ]);

            if ($created === 0) {
                flash('info', 'Todos los CVEs asignados ya tienen caso de seguimiento.');
            } else {
                flash('success', $created . ' caso(s) creado(s) desde Mis CVE'
                    . ($skipped > 0 ? ' · ' . $skipped . ' ya existían' : '') . '.');
            }
        } catch (Throwable $e) {
            if (isset($db) && $db->inTransaction()) {
                $db->rollBack();
            }
            flash('error', 'No se pudieron crear los casos: ' . $e->getMessage());
        }

        redirect($back);
    }

    /**
     * Actualiza estado, prioridad, responsable, fecha objetivo y riesgo
     * aceptado. Cada cambio deja un evento de auditoría con valor anterior
     * y nuevo. El cierre «Corregida y verificada» exige verificación manual.
     */
    public function vmUpdateCase(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $caseId = (int)($_POST['case_id'] ?? 0);
        $case = $caseId > 0 ? $this->getVmCase($caseId) : null;
        if ($case === null) {
            flash('error', 'El caso no existe.');
            redirect(base_url('modules/cve?tab=vm'));
        }
        $back = base_url('modules/cve?tab=vm&company=' . (int)$case['group_id'] . '&case=' . $caseId);

        $input = [
            'status'          => (string)($_POST['status'] ?? $case['status']),
            'priority'        => trim((string)($_POST['priority'] ?? '')),
            'due_date'        => trim((string)($_POST['due_date'] ?? '')),
            'accepted_reason' => trim((string)($_POST['accepted_reason'] ?? '')),
            'accepted_until'  => trim((string)($_POST['accepted_until'] ?? '')),
            'accepted_by'     => trim((string)($_POST['accepted_by'] ?? '')),
            'accepted_approved_at' => trim((string)($_POST['accepted_approved_at'] ?? '')),
            'accepted_controls'    => trim((string)($_POST['accepted_controls'] ?? '')),
        ];
        if (!VmCases::isStatus($input['status'])) {
            $input['status'] = (string)$case['status'];
        }

        $comment = trim((string)($_POST['comment'] ?? ''));
        $verificationComment = trim((string)($_POST['verification_comment'] ?? ''));
        $verificationReference = trim((string)($_POST['verification_reference'] ?? ''));
        $ticket = trim((string)($_POST['external_ticket'] ?? ''));
        $assignee = trim((string)($_POST['assignee_name'] ?? ''));

        $verificationRow = CveDatabase::fetchOne(
            "SELECT COUNT(*) AS n FROM vm_case_evidence WHERE case_id = ? AND kind = 'verification'",
            [$caseId]
        );
        $hasVerification = (int)($verificationRow['n'] ?? 0) > 0 || $verificationComment !== '';

        $error = VmCases::validateUpdate($case, $input, $hasVerification);
        if ($error !== null) {
            flash('error', $error);
            redirect($back);
        }

        $oldStatus = (string)$case['status'];
        $oldPriority = (string)($case['priority'] ?? '');
        $oldDue = (string)($case['due_date'] ?? '');
        $oldAssignee = (string)($case['assignee_name'] ?? '');
        $oldTicket = (string)($case['external_ticket'] ?? '');

        $newDue = $input['due_date'];
        if ($newDue !== '' && $oldDue !== ''
            && strtotime($newDue) !== false && strtotime($oldDue) !== false
            && strtotime($newDue) > strtotime($oldDue)
            && $comment === '') {
            flash('error', 'Para ampliar la fecha objetivo indica el motivo de la prórroga.');
            redirect($back);
        }

        // Ningún cambio real y sin comentario: no se escribe nada.
        $noChanges = $input['status'] === $oldStatus
            && ($input['priority'] === '' || $input['priority'] === $oldPriority)
            && ($newDue === '' || $newDue === $oldDue)
            && $assignee === $oldAssignee
            && $ticket === $oldTicket
            && $comment === ''
            && $verificationComment === ''
            && $input['status'] !== 'risk_accepted';
        if ($noChanges) {
            flash('info', 'No hay cambios que guardar.');
            redirect($back);
        }

        try {
            $db = CveDatabase::getInstance();
            $db->beginTransaction();

            $set = ["updated_at = datetime('now')"];
            $params = [];

            if ($input['status'] !== $oldStatus) {
                $set[] = 'status = ?';
                $params[] = $input['status'];
                $resolved = in_array($input['status'], ['resolved_verified', 'false_positive'], true);
                $set[] = 'resolved_at = ?';
                $params[] = $resolved ? date('Y-m-d H:i:s') : null;
                $set[] = 'verification_kind = ?';
                $params[] = $input['status'] === 'resolved_verified' ? 'manual' : null;
                $this->vmLogEvent(
                    $caseId,
                    'status',
                    VmCases::statusLabel($oldStatus),
                    VmCases::statusLabel($input['status']),
                    $comment
                );
            }

            if ($input['status'] === 'risk_accepted') {
                $set[] = 'accepted_reason = ?';
                $params[] = $input['accepted_reason'];
                $set[] = 'accepted_until = ?';
                $params[] = $input['accepted_until'];
                $set[] = 'accepted_by = ?';
                $params[] = $input['accepted_by'] !== '' ? $input['accepted_by'] : null;
                $set[] = 'accepted_approved_at = ?';
                $params[] = $input['accepted_approved_at'] !== '' ? $input['accepted_approved_at'] : null;
                $set[] = 'accepted_controls = ?';
                $params[] = $input['accepted_controls'] !== '' ? $input['accepted_controls'] : null;
                if ($input['accepted_reason'] !== (string)($case['accepted_reason'] ?? '')
                    || $input['accepted_until'] !== (string)($case['accepted_until'] ?? '')) {
                    $this->vmLogEvent(
                        $caseId,
                        'risk_accepted',
                        (string)($case['accepted_until'] ?? ''),
                        $input['accepted_until'],
                        $input['accepted_reason'] . ($comment !== '' ? ' · ' . $comment : '')
                    );
                }
            } elseif (!empty($case['accepted_reason']) || !empty($case['accepted_until'])) {
                $set[] = 'accepted_reason = NULL';
                $set[] = 'accepted_until = NULL';
                $set[] = 'accepted_by = NULL';
                $set[] = 'accepted_approved_at = NULL';
                $set[] = 'accepted_controls = NULL';
            }

            if ($input['priority'] !== '' && $input['priority'] !== $oldPriority) {
                $set[] = 'priority = ?';
                $params[] = $input['priority'];
                $this->vmLogEvent(
                    $caseId,
                    'priority',
                    VmCases::priorityLabel($oldPriority),
                    VmCases::priorityLabel($input['priority']),
                    $comment
                );
            }

            if ($newDue !== '' && $newDue !== $oldDue) {
                $set[] = 'due_date = ?';
                $params[] = $newDue;
                $extend = $oldDue !== '' && strtotime($newDue) !== false
                    && strtotime($oldDue) !== false && strtotime($newDue) > strtotime($oldDue);
                $this->vmLogEvent(
                    $caseId,
                    $extend ? 'due_date_extend' : 'due_date',
                    $oldDue !== '' ? $oldDue : null,
                    $newDue,
                    $comment
                );
            }

            if ($assignee !== $oldAssignee) {
                $set[] = 'assignee_name = ?';
                $params[] = $assignee !== '' ? $assignee : null;
                $set[] = 'assignee_user_id = ?';
                $params[] = $assignee !== '' ? Auth::id() : null;
                $this->vmLogEvent(
                    $caseId,
                    'assignee',
                    $oldAssignee !== '' ? $oldAssignee : null,
                    $assignee !== '' ? $assignee : null,
                    $comment
                );
            }

            if ($ticket !== $oldTicket) {
                $set[] = 'external_ticket = ?';
                $params[] = $ticket !== '' ? $ticket : null;
                $this->vmLogEvent(
                    $caseId,
                    'ticket',
                    $oldTicket !== '' ? $oldTicket : null,
                    $ticket !== '' ? $ticket : null,
                    $comment
                );
            }

            $params[] = $caseId;
            CveDatabase::query(
                'UPDATE vm_cases SET ' . implode(', ', $set) . ' WHERE id = ?',
                $params
            );

            if ($verificationComment !== '') {
                $this->vmAddEvidenceRow(
                    $caseId,
                    'verification',
                    $verificationComment,
                    $verificationReference,
                    $input['status'] === 'resolved_verified' ? date('Y-m-d') : ''
                );
            } elseif ($comment !== '') {
                $this->vmLogEvent($caseId, 'note', null, null, $comment);
            }

            $db->commit();
            log_activity('cve.vm_case_updated', [
                'case_id' => $caseId,
                'status' => $input['status'],
                'priority' => $input['priority'],
            ]);
            flash('success', 'Caso actualizado.');
        } catch (Throwable $e) {
            if (isset($db) && $db->inTransaction()) {
                $db->rollBack();
            }
            flash('error', 'No se pudo actualizar el caso: ' . $e->getMessage());
        }

        redirect($back);
    }

    /** Registra una evidencia (plan, verificación manual o nota). */
    public function vmAddEvidence(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $caseId = (int)($_POST['case_id'] ?? 0);
        $case = $caseId > 0 ? $this->getVmCase($caseId) : null;
        if ($case === null) {
            flash('error', 'El caso no existe.');
            redirect(base_url('modules/cve?tab=vm'));
        }
        $back = base_url('modules/cve?tab=vm&company=' . (int)$case['group_id'] . '&case=' . $caseId);

        $kind = (string)($_POST['kind'] ?? 'note');
        if (!in_array($kind, ['plan', 'verification', 'note', 'detection', 'mitigation'], true)) {
            $kind = 'note';
        }
        $comment = trim((string)($_POST['comment'] ?? ''));
        $reference = trim((string)($_POST['reference'] ?? ''));
        if ($comment === '') {
            flash('error', 'La evidencia necesita un comentario.');
            redirect($back);
        }

        try {
            $this->vmAddEvidenceRow($caseId, $kind, $comment, $reference);
            log_activity('cve.vm_case_evidence', ['case_id' => $caseId, 'kind' => $kind]);
            flash('success', 'Evidencia registrada.');
        } catch (Throwable $e) {
            flash('error', 'No se pudo registrar la evidencia: ' . $e->getMessage());
        }

        redirect($back);
    }

    /**
     * Fija o desfija una nota del caso como punto clave (v0.3.22).
     * El estado vive en `vm_case_evidence.pinned`; no se duplica la nota.
     */
    public function vmPinEvidence(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-3 text-xs text-danger">Caso de seguimiento no encontrado.</div>';
            return;
        }
        $caseId = (int)$case['id'];
        $back = base_url('modules/cve?tab=vm&company=' . (int)$case['group_id'] . '&case=' . $caseId);

        $evidenceId = (int)($_POST['evidence_id'] ?? 0);
        $pinned = !empty($_POST['pinned']) ? 1 : 0;
        $row = CveDatabase::fetchOne(
            "SELECT id, pinned FROM vm_case_evidence WHERE id = ? AND case_id = ?",
            [$evidenceId, $caseId]
        );
        if ($row === null) {
            flash('error', 'La nota no pertenece a este caso.');
            redirect($back);
        }

        try {
            CveDatabase::query("UPDATE vm_case_evidence SET pinned = ? WHERE id = ?", [$pinned, $evidenceId]);
            $this->vmLogEvent(
                $caseId,
                'evidence_pin',
                (string)(int)$row['pinned'],
                (string)$pinned,
                $pinned ? 'Nota fijada como punto clave' : 'Nota desfijada'
            );
            flash('success', $pinned ? 'Nota fijada como punto clave.' : 'Nota desfijada.');
        } catch (Throwable $e) {
            flash('error', 'No se pudo actualizar la nota: ' . $e->getMessage());
        }

        redirect($back);
    }

    /**
     * Lanza un playbook del caso: registra la acción y abre el asistente con
     * el prompt construido en servidor (v0.3.22).
     */
    public function vmRunPlaybook(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-3 text-xs text-danger">Caso de seguimiento no encontrado.</div>';
            return;
        }
        $caseId = (int)$case['id'];
        $back = base_url('modules/cve?tab=vm&company=' . (int)$case['group_id'] . '&case=' . $caseId);

        $cveId = strtoupper((string)$case['cve_id']);
        $key = trim((string)($_POST['playbook'] ?? ''));
        $playbooks = VmCases::playbooks($cveId);
        if (!isset($playbooks[$key])) {
            flash('error', 'Playbook no válido.');
            redirect($back);
        }

        try {
            $this->vmLogEvent($caseId, 'ai_prompt', null, $key, 'Playbook IA: ' . $playbooks[$key]['title']);
        } catch (Throwable $e) {
            // El registro no debe impedir abrir el asistente.
        }

        $orgId = $this->vmPrimaryOrgId((int)$case['group_id']);
        redirect(base_url(
            'modules/remediation?tab=assistant'
            . '&cve=' . urlencode($cveId)
            . '&prompt=' . urlencode($playbooks[$key]['text'])
            . ($orgId > 0 ? '&org=' . $orgId : '')
        ));
    }

    /**
     * Marca o desmarca un elemento de la checklist de un plan (v0.3.22).
     * Solo acepta tareas de planes vinculados al caso.
     */
    public function vmTogglePlanCheck(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();
        header('Content-Type: application/json; charset=utf-8');

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo json_encode(['success' => false, 'error' => 'Caso no encontrado']);
            return;
        }

        $taskId = (int)($_POST['task_id'] ?? 0);
        $itemKey = trim((string)($_POST['item_key'] ?? ''));
        $checked = !empty($_POST['checked']) ? 1 : 0;
        if ($taskId <= 0 || $itemKey === '' || strlen($itemKey) > 64) {
            http_response_code(422);
            echo json_encode(['success' => false, 'error' => 'Elemento no válido']);
            return;
        }

        $data = $this->vmRemediationForCase($case);
        $allowed = array_map(static fn(array $task): int => (int)$task['id'], $data['tasks']);
        if (!in_array($taskId, $allowed, true)) {
            http_response_code(403);
            echo json_encode(['success' => false, 'error' => 'La tarea no pertenece a este caso']);
            return;
        }

        try {
            Database::query(
                "INSERT INTO remediation_task_checks (task_id, item_key, checked, user_id, updated_at)
                 VALUES (?, ?, ?, ?, datetime('now'))
                 ON CONFLICT(task_id, item_key) DO UPDATE SET
                     checked = excluded.checked,
                     user_id = excluded.user_id,
                     updated_at = datetime('now')",
                [$taskId, $itemKey, $checked, Auth::id()]
            );
            echo json_encode(['success' => true, 'checked' => $checked === 1]);
        } catch (Throwable $e) {
            http_response_code(500);
            echo json_encode(['success' => false, 'error' => 'No se pudo guardar el estado']);
        }
    }
    public function vmReopenCase(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $caseId = (int)($_POST['case_id'] ?? 0);
        $case = $caseId > 0 ? $this->getVmCase($caseId) : null;
        if ($case === null) {
            flash('error', 'El caso no existe.');
            redirect(base_url('modules/cve?tab=vm'));
        }
        $back = base_url('modules/cve?tab=vm&company=' . (int)$case['group_id'] . '&case=' . $caseId);

        $oldStatus = (string)$case['status'];
        if (!in_array($oldStatus, ['resolved_verified', 'false_positive', 'risk_accepted'], true)) {
            flash('warning', 'Solo se pueden reabrir casos cerrados o con riesgo aceptado.');
            redirect($back);
        }

        $comment = trim((string)($_POST['comment'] ?? ''));
        try {
            CveDatabase::query(
                "UPDATE vm_cases
                 SET status = 'in_review', resolved_at = NULL, verification_kind = NULL,
                     accepted_reason = NULL, accepted_until = NULL,
                     updated_at = datetime('now')
                 WHERE id = ?",
                [$caseId]
            );
            $this->vmLogEvent(
                $caseId,
                'reopened',
                VmCases::statusLabel($oldStatus),
                VmCases::statusLabel('in_review'),
                $comment !== '' ? $comment : 'Reapertura manual.'
            );
            log_activity('cve.vm_case_reopened', ['case_id' => $caseId]);
            flash('success', 'Caso reabierto; el historial se conserva.');
        } catch (Throwable $e) {
            flash('error', 'No se pudo reabrir el caso: ' . $e->getMessage());
        }

        redirect($back);
    }

    /**
     * Informe ejecutivo del seguimiento. Todos los números se calculan en
     * backend sobre los casos guardados; no se envía nada a la IA.
     */
    public function vmAttackLayer(array $params = []): void
    {
        Auth::require();

        $filters = [
            'company'  => max(0, (int)($_GET['company'] ?? 0)),
            'status'   => trim((string)($_GET['vm_status'] ?? '')),
            'priority' => trim((string)($_GET['vm_priority'] ?? '')),
            'due'      => trim((string)($_GET['vm_due'] ?? '')),
            'q'        => trim((string)($_GET['vm_q'] ?? '')),
            'sort'     => trim((string)($_GET['vm_sort'] ?? 'due')),
            'group'    => trim((string)($_GET['vm_group'] ?? 'cve')) === 'software' ? 'software' : 'cve',
        ];
        $onlyOpen = (string)($_GET['open'] ?? '1') !== '0';
        $cases = $this->listVmCases($filters);

        $items = [];
        foreach ($cases as $case) {
            $status = (string)($case['status'] ?? 'detected');
            if ($onlyOpen && class_exists('VmCases') && VmCases::isClosed($status)) {
                continue;
            }
            $cveId = strtoupper(trim((string)($case['cve_id'] ?? '')));
            if ($cveId === '') continue;
            $cweIds = [];
            $cveRow = CveDatabase::fetchOne("SELECT cve_id, description, cvss_v3_vector, cvss_v3_score FROM cve_catalog WHERE cve_id = ?", [$cveId]);
            if (is_array($cveRow)) {
                $decoded = json_decode((string)($cveRow['cwe_ids'] ?? '[]'), true);
                $cweIds = is_array($decoded) ? $decoded : [];
            }
            $score = class_exists('CveScore') ? CveScore::calculate([
                'cvss' => $case['catalog_cvss'] ?? ($cveRow['cvss_v3_score'] ?? null),
                'epss' => $case['catalog_epss'] ?? null,
                'kev'  => !empty($case['kev_id']),
                'has_exploit' => !empty($case['has_exploit']),
                'has_alerts' => !empty($case['has_alerts']),
                'exposed_machines' => (int)($case['exposed_machines'] ?? 0),
            ]) : ['final' => 0];
            $techniques = class_exists('CveAttackMap') ? CveAttackMap::techniques(
                is_array($cveRow) ? $cveRow : ['cve_id' => $cveId],
                [
                    'cve_id' => $cveId,
                    'cwes' => $cweIds,
                    'kev' => !empty($case['kev_id']),
                    'description' => (string)($cveRow['description'] ?? ''),
                    'cvss_vector' => (string)($cveRow['cvss_v3_vector'] ?? ''),
                ]
            ) : [];
            if ($techniques === []) continue;
            $items[] = [
                'cve_id' => $cveId,
                'score' => (int)($score['final'] ?? 0),
                'comment' => $cveId . ' (score ' . (int)($score['final'] ?? 0) . ')',
                'techniques' => $techniques,
            ];
        }

        $layer = class_exists('CveAttackMap')
            ? CveAttackMap::toNavigatorLayer($items, [
                'name' => 'EntraID TI - Mesa de trabajo CVE',
                'description' => 'Capa ATT&CK generada desde la Mesa de trabajo (casos abiertos). Score contextual 0-100.',
            ])
            : ['error' => 'CveAttackMap no disponible'];

        $json = json_encode($layer, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="attack-layer-vm.json"');
        header('Cache-Control: no-store');
        echo $json !== false ? $json : '{"error":"No se pudo generar la capa"}';
        exit;
    }

    public function vmReport(array $params = []): void
    {
        Auth::require();

        $company = max(0, (int)($_GET['company'] ?? 0));
        $days = max(1, min(365, (int)($_GET['days'] ?? 30)));
        $cases = $this->listVmCases(['company' => $company, 'sort' => 'priority']);
        $kpi = VmCases::kpis($cases);

        $groups = $this->groupTree();
        $companyName = '';
        foreach ($groups as $group) {
            if ((int)$group['id'] === $company) {
                $companyName = (string)$group['name'];
                break;
            }
        }

        $since = date('Y-m-d H:i:s', strtotime('-' . $days . ' days'));
        $events = CveDatabase::fetchAll(
            "SELECT e.*, c.cve_id, c.group_id
             FROM vm_case_events e
             JOIN vm_cases c ON c.id = e.case_id
             WHERE (? = 0 OR c.group_id = ?) AND e.created_at >= ?
             ORDER BY e.created_at DESC
             LIMIT 500",
            [$company, $company, $since]
        );

        $imports = CveDatabase::fetchAll(
            "SELECT i.*, g.name AS company_name
             FROM cve_tvm_imports i
             LEFT JOIN software_groups g ON g.id = i.company_id
             WHERE (? = 0 OR i.company_id = ?)
             ORDER BY i.created_at DESC, i.id DESC
             LIMIT 10",
            [$company, $company]
        );

        echo $this->page('vm_report', [
            'vmCompany'     => $company,
            'vmCompanyName' => $companyName,
            'vmDays'        => $days,
            'vmCases'       => $cases,
            'vmKpis'        => $kpi,
            'vmEvents'      => $events,
            'tvmImports'    => $imports,
        ]);
    }

    /**
     * Fragmento HTML del caso para el panel inline (sin recargar la página).
     */
    public function vmCasePanel(array $params = []): void
    {
        Auth::require();
        if (!Auth::isAdmin()) {
            http_response_code(403);
            echo '<div class="p-4 text-sm text-ink-muted">Solo un administrador puede ver el seguimiento.</div>';
            return;
        }

        $caseId = max(0, (int)($params['caseId'] ?? 0));
        $vmCase = $caseId > 0 ? $this->getVmCase($caseId) : null;
        if ($vmCase === null) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $vmEvents = $this->listVmCaseEvents($caseId);
        $vmEvidence = $this->listVmCaseEvidence($caseId);
        $vmCaseImportIndex = $this->vmLatestImportIndex((int)($vmCase['group_id'] ?? 0));
        $vmAbsentInImport = $this->vmCaseIsAbsent($vmCase, $vmCaseImportIndex);
        $vmAbsentImportAt = (string)($vmCaseImportIndex['import']['created_at'] ?? '');
        require __DIR__ . '/views/_vm_case_panel.php';
    }

    /**
     * Información del CVE para el caso: ficha del catálogo o fallback con la
     * opción de generar un informe. Se carga debajo del caso sin navegar.
     */
    public function vmCveInfo(array $params = []): void
    {
        Auth::require();
        if (!Auth::isAdmin()) {
            http_response_code(403);
            echo '<div class="p-4 text-sm text-ink-muted">Solo un administrador puede ver esta información.</div>';
            return;
        }

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $cveId = strtoupper((string)$case['cve_id']);
        if ($this->renderCatalogPanel($cveId)) {
            return;
        }

        $report = $this->findVmCveReport((int)$case['group_id'], $cveId);
        require __DIR__ . '/views/_vm_cve_fallback.php';
    }

    /**
     * Genera (o muestra) el informe del CVE asociado al caso, bajo demanda.
     * Reutiliza el pipeline de informes IA existente; nunca se ejecuta solo.
     */
    public function vmGenerateCveReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-3 text-xs text-danger">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $companyId = (int)$case['group_id'];
        $company = $companyId > 0 ? $this->getGroup($companyId) : null;
        if ($company === null || (string)($company['kind'] ?? '') !== 'company') {
            echo '<div class="p-3 text-xs text-danger">El caso no tiene una empresa válida.</div>';
            return;
        }

        $cveId = strtoupper((string)$case['cve_id']);
        $existing = $this->findVmCveReport($companyId, $cveId);
        if ($existing !== null && trim((string)($existing['data_json'] ?? '')) !== '') {
            $this->renderAiReportPanel((int)$existing['id']);
            return;
        }

        $noAi = !empty($_POST['no_ai']);
        $profileId = (int)(llm_task_profile('cve_report') ?? 0);
        if (!$noAi) {
            $llm = class_exists('Module_Llm') ? new Module_Llm() : null;
            if ($llm === null || !$llm->isConfigured($profileId > 0 ? $profileId : null)) {
                echo '<div class="p-3 rounded-lg text-[11px] text-amber-700 bg-amber-50 dark:bg-amber-900/20 dark:text-amber-300">'
                    . 'La IA no está configurada. Añade un perfil en <strong>Admin → APIs</strong> o usa «Solo datos locales».'
                    . '</div>';
                return;
            }
        }

        try {
            $companyName = (string)($company['name'] ?? 'Cliente');
            $title = 'Informe CVE · ' . $companyName . ' · ' . $cveId . ' · Seguimiento ' . date('d/m/Y');

            if ($existing !== null) {
                $reportId = (int)$existing['id'];
                CveDatabase::query(
                    "UPDATE cve_ai_reports
                     SET status = 'pending', no_ai = ?, ai_profile_id = ?, generated_by = ?,
                         title = ?, updated_at = datetime('now')
                     WHERE id = ?",
                    [
                        $noAi ? 1 : 0,
                        $profileId > 0 ? $profileId : null,
                        Auth::id(),
                        $title,
                        $reportId,
                    ]
                );
            } else {
                $reportId = CveDatabase::insert(
                    "INSERT INTO cve_ai_reports
                     (cve_ids, title, status, token, ai_profile_id, generated_by, no_ai,
                      mode, total_items, group_id)
                     VALUES (?, ?, 'pending', ?, ?, ?, ?, 'extended', 1, ?)",
                    [
                        $this->encodeJson([$cveId]),
                        $title,
                        bin2hex(random_bytes(24)),
                        $profileId > 0 ? $profileId : null,
                        Auth::id(),
                        $noAi ? 1 : 0,
                        $companyId,
                    ]
                );
            }
            CveReportAi::ensureReportItems($reportId);

            // La ejecución puede tardar: no mantener bloqueada la sesión.
            if (function_exists('release_session_lock')) {
                release_session_lock();
            }
            @set_time_limit(0);
            @ignore_user_abort(true);

            CveReportAi::runById($reportId);

            // Si el CVE no está en el catálogo, runById deja data_json vacío.
            // Se rellena con el contexto real del caso para que el informe
            // muestre el CVE sin inventar datos técnicos.
            if (CveReportAi::buildData([$cveId]) === []) {
                $factors = safe_json_decode((string)($case['priority_factors'] ?? ''), []);
                $eventCase = is_array($factors) ? $factors : [];
                $severity = strtolower((string)($eventCase['severity'] ?? ''));
                $data = [[
                    'cve_id'           => $cveId,
                    'description'      => 'Sin datos de catálogo local. Informe generado desde el caso de seguimiento; '
                        . 'completa el CVE desde NVD para enriquecer el análisis.',
                    'description_es'   => '',
                    'description_lang' => 'es',
                    'published_at'     => '',
                    'severity'         => $severity !== '' ? ucfirst($severity) : '',
                    'cvss'             => $eventCase['cvss'] ?? null,
                    'vector'           => '',
                    'nvd_url'          => '',
                    'epss'             => $eventCase['epss'] ?? null,
                    'epss_percentile'  => null,
                    'epss_date'        => '',
                    'kev'              => !empty($eventCase['kev']),
                    'kev_added'        => '',
                    'kev_due'          => '',
                    'kev_ransomware'   => '',
                    'kev_action'       => '',
                    'kev_action_es'    => '',
                    'kev_name'         => '',
                    'github'           => [],
                    'exploits'         => ['total' => 0],
                    'references'       => [],
                    'priority'         => null,
                ]];
                CveDatabase::query(
                    "UPDATE cve_ai_reports SET data_json = ? WHERE id = ?",
                    [$this->encodeJson($data), $reportId]
                );
            }

            log_activity('cve.vm_case_report', [
                'case_id'    => (int)$case['id'],
                'report_id'  => $reportId,
                'no_ai'      => $noAi,
            ]);

            $this->renderAiReportPanel($reportId);
        } catch (Throwable $e) {
            app_log('error', 'cve_vm', 'Error generando informe desde seguimiento', [
                'case_id' => (int)$case['id'],
                'error'   => $e->getMessage(),
            ]);
            echo '<div class="p-3 rounded-lg text-[11px] text-danger bg-danger-bg">'
                . 'No se pudo generar el informe: ' . e($e->getMessage()) . '</div>';
        }
    }

    /** Informe IA existente para un CVE dentro de una empresa. */
    private function findVmCveReport(int $companyId, string $cveId): ?array
    {
        if ($companyId <= 0 || $cveId === '') {
            return null;
        }
        return CveDatabase::fetchOne(
            "SELECT r.id, r.status, r.no_ai, r.data_json, r.created_at
             FROM cve_ai_reports r
             WHERE r.group_id = ? AND r.archived = 0
               AND (r.cve_ids LIKE ?
                    OR EXISTS (SELECT 1 FROM cve_ai_report_items i
                               WHERE i.report_id = r.id AND i.cve_id = ?))
             ORDER BY r.id DESC
             LIMIT 1",
            [$companyId, '%' . $cveId . '%', $cveId]
        );
    }

    /**
     * Lista editable de hallazgos del caso (fragmento para el drawer).
     */
    public function vmFindingsPanel(array $params = []): void
    {
        Auth::require();
        if (!Auth::isAdmin()) {
            http_response_code(403);
            echo '<div class="p-4 text-sm text-ink-muted">Solo un administrador puede ver los hallazgos.</div>';
            return;
        }

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $vmFindingCaseId = (int)$case['id'];
        $vmFindingCve = strtoupper((string)$case['cve_id']);
        $vmFindings = $this->listVmFindings($vmFindingCaseId);
        require __DIR__ . '/views/_vm_findings.php';
    }

    /**
     * Crea o actualiza un hallazgo local. No borra ni sobrescribe el caso.
     */
    public function vmSaveFinding(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-3 text-xs text-danger">Caso de seguimiento no encontrado.</div>';
            return;
        }
        $caseId = (int)$case['id'];

        $findingId = (int)($_POST['finding_id'] ?? 0);
        $input = [
            'asset_or_service'  => trim((string)($_POST['asset_or_service'] ?? '')),
            'environment'       => trim((string)($_POST['environment'] ?? '')),
            'product'           => trim((string)($_POST['product'] ?? '')),
            'product_version'   => trim((string)($_POST['product_version'] ?? '')),
            'owner_name'        => trim((string)($_POST['owner_name'] ?? '')),
            'source'            => (string)($_POST['source'] ?? 'manual'),
            'status'            => (string)($_POST['status'] ?? 'detected'),
            'first_detected_at' => trim((string)($_POST['first_detected_at'] ?? '')),
            'last_detected_at'  => trim((string)($_POST['last_detected_at'] ?? '')),
            'notes'             => trim((string)($_POST['notes'] ?? '')),
        ];

        $error = VmCases::validateFinding($input);
        if ($error !== null) {
            echo '<div class="p-3 rounded-lg text-[11px] text-danger bg-danger-bg">' . e($error) . '</div>';
            return;
        }

        try {
            if ($findingId > 0) {
                $existing = CveDatabase::fetchOne(
                    "SELECT * FROM vm_findings WHERE id = ? AND case_id = ?",
                    [$findingId, $caseId]
                );
                if ($existing === null) {
                    echo '<div class="p-3 rounded-lg text-[11px] text-danger bg-danger-bg">Hallazgo no encontrado.</div>';
                    return;
                }
                CveDatabase::query(
                    "UPDATE vm_findings
                     SET asset_or_service = ?, environment = ?, product = ?, product_version = ?,
                         owner_name = ?, source = ?, status = ?, first_detected_at = ?,
                         last_detected_at = ?, notes = ?, updated_at = datetime('now')
                     WHERE id = ? AND case_id = ?",
                    [
                        $input['asset_or_service'] !== '' ? $input['asset_or_service'] : null,
                        $input['environment'] !== '' ? $input['environment'] : null,
                        $input['product'] !== '' ? $input['product'] : null,
                        $input['product_version'] !== '' ? $input['product_version'] : null,
                        $input['owner_name'] !== '' ? $input['owner_name'] : null,
                        $input['source'],
                        $input['status'],
                        $input['first_detected_at'] !== '' ? $input['first_detected_at'] : null,
                        $input['last_detected_at'] !== '' ? $input['last_detected_at'] : null,
                        $input['notes'] !== '' ? $input['notes'] : null,
                        $findingId,
                        $caseId,
                    ]
                );
                $this->vmLogEvent(
                    $caseId,
                    'finding_updated',
                    VmCases::statusLabel((string)($existing['status'] ?? 'detected')),
                    VmCases::statusLabel($input['status']),
                    'Hallazgo #' . $findingId
                        . ($input['asset_or_service'] !== '' ? ' · ' . $input['asset_or_service'] : '')
                );
            } else {
                CveDatabase::query(
                    "INSERT INTO vm_findings
                     (case_id, asset_or_service, environment, product, product_version,
                      owner_name, source, status, first_detected_at, last_detected_at, notes)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        $caseId,
                        $input['asset_or_service'] !== '' ? $input['asset_or_service'] : null,
                        $input['environment'] !== '' ? $input['environment'] : null,
                        $input['product'] !== '' ? $input['product'] : null,
                        $input['product_version'] !== '' ? $input['product_version'] : null,
                        $input['owner_name'] !== '' ? $input['owner_name'] : null,
                        $input['source'],
                        $input['status'],
                        $input['first_detected_at'] !== '' ? $input['first_detected_at'] : null,
                        $input['last_detected_at'] !== '' ? $input['last_detected_at'] : null,
                        $input['notes'] !== '' ? $input['notes'] : null,
                    ]
                );
                $findingId = (int)CveDatabase::getInstance()->lastInsertId();
                $this->vmLogEvent(
                    $caseId,
                    'finding_created',
                    null,
                    VmCases::statusLabel($input['status']),
                    'Hallazgo #' . $findingId
                        . ($input['asset_or_service'] !== '' ? ' · ' . $input['asset_or_service'] : '')
                );
            }

            log_activity('cve.vm_finding_saved', [
                'case_id'    => $caseId,
                'finding_id' => $findingId,
                'status'     => $input['status'],
            ]);
        } catch (Throwable $e) {
            echo '<div class="p-3 rounded-lg text-[11px] text-danger bg-danger-bg">'
                . 'No se pudo guardar el hallazgo: ' . e($e->getMessage()) . '</div>';
            return;
        }

        $vmFindingCaseId = $caseId;
        $vmFindingCve = strtoupper((string)$case['cve_id']);
        $vmFindings = $this->listVmFindings($caseId);
        require __DIR__ . '/views/_vm_findings.php';
    }

    /** Hallazgos de un caso, en orden de creación. */
    private function listVmFindings(int $caseId): array    {
        if ($caseId <= 0) {
            return [];
        }
        return CveDatabase::fetchAll(
            "SELECT * FROM vm_findings WHERE case_id = ? ORDER BY id",
            [$caseId]
        );
    }

    /** Crea el hallazgo inicial de un caso recién creado (fuente del origen). */
    private function addInitialFinding(
        int $caseId,
        string $product,
        string $source,
        string $status,
        ?string $firstSeen,
        ?string $lastSeen,
        ?int $importId
    ): void {
        if ($caseId <= 0) {
            return;
        }
        CveDatabase::query(
            "INSERT INTO vm_findings
             (case_id, product, source, status, first_detected_at, last_detected_at, last_seen_import_id)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                $caseId,
                trim($product) !== '' ? trim($product) : null,
                $source,
                VmCases::isStatus($status) ? $status : 'detected',
                $firstSeen,
                $lastSeen,
                $importId,
            ]
        );
    }

    /**
     * Planes de remediación asociados al caso, para mostrarlos debajo.
     * Cruza database.sqlite (Remediation) con la empresa del caso sin FK
     * entre bases: primero por vínculo explícito y, si no hay, por la única
     * organización existente (respaldo para instalaciones de un solo usuario).
     */
    public function vmRemediationPlan(array $params = []): void
    {
        Auth::require();
        if (!Auth::isAdmin()) {
            http_response_code(403);
            echo '<div class="p-4 text-sm text-ink-muted">Solo un administrador puede ver esta información.</div>';
            return;
        }

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $data = $this->vmRemediationForCase($case);
        $vmRemediationOrgs = $data['orgs'];
        $vmRemediationTasks = $data['tasks'];
        $vmRemediationFallback = $data['fallback'];
        $vmRemediationError = $data['error'];
        $vmRemediationUnsavedCount = $data['unsaved_count'];
        $vmRemediationLastUnsaved = $data['last_unsaved'];
        $vmRemediationCaseId = (int)$case['id'];
        $vmRemediationCve = strtoupper((string)$case['cve_id']);
        $vmRemediationGroupId = $data['group_id'];
        $vmRemediationGroupName = $data['group_name'];
        $vmRemediationCanLink = $data['can_link'];
        $vmRemediationChecks = $this->vmPlanChecksForTasks($data['tasks']);
        require __DIR__ . '/views/_vm_remediation_plan.php';
    }

    /**
     * Guarda en el plan la última respuesta de IA del CVE que aún no estaba
     * guardada. Permite cerrar el círculo desde el propio caso, sin tener que
     * volver al asistente (útil para conversaciones anteriores a v0.3.7).
     */
    public function vmRemediationSavePlan(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-3 text-xs text-danger">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $data = $this->vmRemediationForCase($case);
        $last = $data['last_unsaved'];
        if ($last === null || trim((string)($last['content'] ?? '')) === '') {
            echo '<div class="p-3 rounded-lg text-[11px] text-ink-muted bg-muted">'
                . 'No hay respuestas nuevas del asistente que guardar para este CVE.</div>';
            return;
        }

        $orgId = (int)($last['org_id'] ?? 0);
        if ($orgId <= 0 && !empty($data['orgs'][0]['id'])) {
            $orgId = (int)$data['orgs'][0]['id'];
        }
        $cveId = strtoupper((string)$case['cve_id']);

        try {
            if ($orgId <= 0) {
                echo '<div class="p-3 rounded-lg text-[11px] text-danger bg-danger-bg">'
                    . 'No hay una organización de Remediation vinculada a esta empresa.</div>';
                return;
            }
            $taskId = RemediationPlan::appendForCve($orgId, $cveId, (string)$last['content'], (int)Auth::id());
            log_activity('cve.vm_plan_saved', [
                'case_id' => (int)$case['id'],
                'task_id' => $taskId,
                'org_id'  => $orgId,
            ]);
        } catch (Throwable $e) {
            echo '<div class="p-3 rounded-lg text-[11px] text-danger bg-danger-bg">'
                . 'No se pudo guardar el plan: ' . e($e->getMessage()) . '</div>';
            return;
        }

        $data = $this->vmRemediationForCase($case);
        $vmRemediationOrgs = $data['orgs'];
        $vmRemediationTasks = $data['tasks'];
        $vmRemediationFallback = $data['fallback'];
        $vmRemediationError = $data['error'];
        $vmRemediationUnsavedCount = $data['unsaved_count'];
        $vmRemediationLastUnsaved = $data['last_unsaved'];
        $vmRemediationCaseId = (int)$case['id'];
        $vmRemediationCve = $cveId;
        $vmRemediationGroupId = $data['group_id'];
        $vmRemediationGroupName = $data['group_name'];
        $vmRemediationCanLink = $data['can_link'];
        $vmRemediationChecks = $this->vmPlanChecksForTasks($data['tasks']);
        require __DIR__ . '/views/_vm_remediation_plan.php';
    }

    /**
     * Vincula la empresa del caso con una organización de Remediation.
     *
     * v0.3.21 — transparencia del flujo: si la empresa aún no tiene
     * organización, se crea con su nombre (o se reutiliza una existente con el
     * mismo nombre) y se enlaza por `software_group_id`. Solo se ejecuta por
     * acción explícita del usuario; nunca al leer el caso.
     */
    public function vmRemediationLinkOrg(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $case = $this->getVmCase((int)($params['caseId'] ?? 0));
        if ($case === null) {
            http_response_code(404);
            echo '<div class="p-3 text-xs text-danger">Caso de seguimiento no encontrado.</div>';
            return;
        }

        $companyId = (int)($case['group_id'] ?? 0);
        $returnUrl = base_url('modules/cve?tab=vm&company=' . $companyId . '&case=' . (int)$case['id']);
        if ($companyId <= 0) {
            flash('error', 'El caso no tiene empresa; no se puede vincular una organización.');
            redirect($returnUrl);
        }

        $companyName = 'Empresa ' . $companyId;
        try {
            $group = CveDatabase::fetchOne("SELECT name FROM software_groups WHERE id = ?", [$companyId]);
            if ($group !== null && trim((string)($group['name'] ?? '')) !== '') {
                $companyName = (string)$group['name'];
            }
        } catch (Throwable $e) {
            // Se mantiene el nombre de respaldo.
        }

        try {
            $linked = Database::fetchOne(
                "SELECT id FROM remediation_orgs WHERE software_group_id = ? LIMIT 1",
                [$companyId]
            );
            if ($linked !== null) {
                flash('info', 'Esta empresa ya tiene una organización de remediación vinculada.');
                redirect($returnUrl);
            }

            // Si ya existe una organización con el mismo nombre, se reutiliza:
            // evita duplicados y el UNIQUE de nombre.
            $byName = Database::fetchOne(
                "SELECT id FROM remediation_orgs WHERE name = ? LIMIT 1",
                [$companyName]
            );
            if ($byName !== null) {
                Database::query(
                    "UPDATE remediation_orgs SET software_group_id = ?, updated_at = datetime('now') WHERE id = ?",
                    [$companyId, (int)$byName['id']]
                );
                $orgId = (int)$byName['id'];
            } else {
                $orgId = Database::insert(
                    "INSERT INTO remediation_orgs (name, kind, software_group_id, created_by)
                     VALUES (?, 'manual', ?, ?)",
                    [$companyName, $companyId, Auth::id()]
                );
            }

            log_activity('cve.vm_remediation_linked', [
                'case_id' => (int)$case['id'],
                'org_id'  => $orgId,
                'group'   => $companyId,
            ]);
            flash('success', 'Organización de remediación vinculada a la empresa «' . $companyName . '».');
        } catch (Throwable $e) {
            flash('error', 'No se pudo vincular la organización: ' . $e->getMessage());
        }

        redirect($returnUrl);
    }

    /**
     * Acciones en lote de la cola (v0.3.23).
     *
     * Solo aplica estados operativos; el cierre verificado y el riesgo aceptado
     * exigen datos adicionales y se hacen caso a caso para no saltarse reglas.
     */
    public function vmBulkUpdate(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $companyId = max(0, (int)($_POST['company_id'] ?? 0));
        $action = (string)($_POST['action'] ?? '');
        $rawIds = $_POST['case_ids'] ?? [];
        if (!is_array($rawIds)) {
            $rawIds = [];
        }
        $ids = [];
        foreach ($rawIds as $rawId) {
            $id = (int)$rawId;
            if ($id > 0 && !in_array($id, $ids, true)) {
                $ids[] = $id;
            }
        }
        $ids = array_slice($ids, 0, 200);

        $back = base_url('modules/cve?tab=vm' . ($companyId > 0 ? '&company=' . $companyId : ''));
        if ($ids === []) {
            flash('error', 'Selecciona al menos un caso.');
            redirect($back);
        }

        $status = '';
        $assignee = '';
        $note = '';
        if ($action === 'status') {
            $status = (string)($_POST['bulk_status'] ?? '');
            if (!in_array($status, VmCases::BULK_STATUSES, true)) {
                flash('error', 'Ese estado no se puede aplicar en lote. El cierre verificado y el riesgo aceptado se hacen caso a caso.');
                redirect($back);
            }
        } elseif ($action === 'assignee') {
            $assignee = trim((string)($_POST['bulk_assignee'] ?? ''));
            if ($assignee === '') {
                flash('error', 'Indica un responsable.');
                redirect($back);
            }
            $assignee = truncate($assignee, 120, '');
        } elseif ($action === 'note') {
            $note = trim((string)($_POST['bulk_note'] ?? ''));
            if ($note === '') {
                flash('error', 'Escribe una nota.');
                redirect($back);
            }
            $note = truncate($note, 2000, '');
        } else {
            flash('error', 'Acción en lote no válida.');
            redirect($back);
        }

        $done = 0;
        $skipped = 0;
        $db = CveDatabase::getInstance();
        try {
            $db->beginTransaction();
            foreach ($ids as $id) {
                $case = $this->getVmCase($id);
                if ($case === null) {
                    $skipped++;
                    continue;
                }
                if ($companyId > 0 && (int)($case['group_id'] ?? 0) !== $companyId) {
                    $skipped++;
                    continue;
                }

                if ($action === 'status') {
                    $old = (string)($case['status'] ?? '');
                    if ($old === $status) {
                        $skipped++;
                        continue;
                    }
                    CveDatabase::query(
                        "UPDATE vm_cases SET status = ?, updated_at = datetime('now') WHERE id = ?",
                        [$status, $id]
                    );
                    $this->vmLogEvent(
                        $id,
                        'status',
                        VmCases::statusLabel($old),
                        VmCases::statusLabel($status),
                        'Cambio en lote'
                    );
                } elseif ($action === 'assignee') {
                    $old = (string)($case['assignee_name'] ?? '');
                    CveDatabase::query(
                        "UPDATE vm_cases SET assignee_name = ?, updated_at = datetime('now') WHERE id = ?",
                        [$assignee, $id]
                    );
                    $this->vmLogEvent($id, 'assignee', $old, $assignee, 'Asignación en lote');
                } else {
                    $this->vmAddEvidenceRow($id, 'note', $note);
                }
                $done++;
            }
            $db->commit();
            log_activity('cve.vm_bulk_update', [
                'action'  => $action,
                'done'    => $done,
                'skipped' => $skipped,
                'company' => $companyId,
            ]);
            flash(
                $done > 0 ? 'success' : 'warning',
                $done . ' caso(s) actualizado(s)' . ($skipped > 0 ? '; ' . $skipped . ' sin cambios' : '') . '.'
            );
        } catch (Throwable $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            flash('error', 'No se pudo aplicar la acción en lote: ' . $e->getMessage());
        }

        redirect($back);
    }

    /**
     * Última importación completada de la empresa y su índice de CVEs.
     *
     * @return array{cves: array<string, bool>, import: array<string, mixed>|null}
     */
    private function vmLatestImportIndex(int $companyId): array
    {
        if ($companyId <= 0) {
            return ['cves' => [], 'import' => null];
        }
        try {
            $import = CveDatabase::fetchOne(
                "SELECT id, created_at, status FROM cve_tvm_imports
                 WHERE company_id = ? AND status = 'done'
                 ORDER BY id DESC LIMIT 1",
                [$companyId]
            );
            if ($import === null) {
                return ['cves' => [], 'import' => null];
            }
            $rows = CveDatabase::fetchAll(
                "SELECT cve_id FROM cve_tvm_import_rows WHERE import_id = ?",
                [(int)$import['id']]
            );
            $cves = [];
            foreach ($rows as $row) {
                $cve = strtoupper(trim((string)($row['cve_id'] ?? '')));
                if ($cve !== '') {
                    $cves[$cve] = true;
                }
            }
            return ['cves' => $cves, 'import' => $import];
        } catch (Throwable $e) {
            return ['cves' => [], 'import' => null];
        }
    }

    /** El caso no aparece en la última importación. Nunca implica cierre. */
    private function vmCaseIsAbsent(array $case, array $index): bool
    {
        if (($index['import'] ?? null) === null) {
            return false;
        }
        if (VmCases::isClosed((string)($case['status'] ?? ''))) {
            return false;
        }
        $cve = strtoupper(trim((string)($case['cve_id'] ?? '')));
        return $cve !== '' && !isset($index['cves'][$cve]);
    }

    /** Organización de Remediation principal de una empresa (0 si no hay). */
    private function vmPrimaryOrgId(int $companyId): int
    {
        if ($companyId <= 0) {
            return 0;
        }
        try {
            $org = Database::fetchOne(
                "SELECT id FROM remediation_orgs WHERE software_group_id = ? ORDER BY id LIMIT 1",
                [$companyId]
            );
            if ($org !== null) {
                return (int)$org['id'];
            }
            $all = Database::fetchAll("SELECT id, software_group_id FROM remediation_orgs ORDER BY id");
            if (count($all) === 1 && (int)($all[0]['software_group_id'] ?? 0) === 0) {
                return (int)$all[0]['id'];
            }
        } catch (Throwable $e) {
            return 0;
        }
        return 0;
    }

    /**
     * Estado guardado de las checklists de los planes del caso.
     *
     * @return array<int, array<string, int>> task_id => item_key => 0|1
     */
    private function vmPlanChecksForTasks(array $tasks): array
    {
        $ids = [];
        foreach ($tasks as $task) {
            $id = (int)($task['id'] ?? 0);
            if ($id > 0) {
                $ids[] = $id;
            }
        }
        if ($ids === []) {
            return [];
        }
        try {
            $placeholders = implode(',', array_fill(0, count($ids), '?'));
            $rows = Database::fetchAll(
                "SELECT task_id, item_key, checked FROM remediation_task_checks
                 WHERE task_id IN (" . $placeholders . ")",
                $ids
            );
            $out = [];
            foreach ($rows as $row) {
                $out[(int)$row['task_id']][(string)$row['item_key']] = (int)$row['checked'];
            }
            return $out;
        } catch (Throwable $e) {
            return [];
        }
    }

    /**
     * @return array{orgs: array<int, array<string, mixed>>, tasks: array<int, array<string, mixed>>, fallback: bool, error: string, unsaved_count: int, last_unsaved: array<string, mixed>|null, group_id: int, group_name: string, can_link: bool}
     */
    private function vmRemediationForCase(array $case): array
    {
        $companyId = (int)($case['group_id'] ?? 0);
        $cveId = strtoupper((string)($case['cve_id'] ?? ''));

        $groupName = '';
        if ($companyId > 0) {
            try {
                $group = CveDatabase::fetchOne("SELECT name FROM software_groups WHERE id = ?", [$companyId]);
                $groupName = (string)($group['name'] ?? '');
            } catch (Throwable $e) {
                $groupName = '';
            }
        }

        $empty = [
            'orgs' => [], 'tasks' => [], 'fallback' => false, 'error' => '',
            'unsaved_count' => 0, 'last_unsaved' => null,
            'group_id' => $companyId, 'group_name' => $groupName, 'can_link' => $companyId > 0,
        ];

        if ($companyId <= 0 || $cveId === '') {
            $empty['error'] = 'El caso no tiene empresa o CVE válidos.';
            return $empty;
        }

        try {
            $orgs = Database::fetchAll(
                "SELECT id, name FROM remediation_orgs
                 WHERE software_group_id = ?
                 ORDER BY name",
                [$companyId]
            );
            $fallback = false;
            if ($orgs === []) {
                $all = Database::fetchAll(
                    "SELECT id, name, software_group_id FROM remediation_orgs ORDER BY id"
                );
                if (count($all) === 1 && (int)($all[0]['software_group_id'] ?? 0) === 0) {
                    $orgs = [['id' => (int)$all[0]['id'], 'name' => (string)$all[0]['name']]];
                    $fallback = true;
                }
            }
            if ($orgs === []) {
                return $empty;
            }

            $ids = array_map(static fn(array $org): int => (int)$org['id'], $orgs);
            $placeholders = implode(',', array_fill(0, count($ids), '?'));
            $tasks = Database::fetchAll(
                "SELECT id, org_id, title, status, plan, due_at, updated_at
                 FROM remediation_tasks
                 WHERE cve_id = ?
                   AND org_id IN (" . $placeholders . ")
                   AND plan IS NOT NULL AND TRIM(plan) <> ''
                 ORDER BY updated_at DESC, id DESC",
                array_merge([$cveId], $ids)
            );

            // Respuestas del asistente sobre este CVE que no están en el plan.
            $chats = Database::fetchAll(
                "SELECT id, org_id, title, updated_at
                 FROM remediation_chats
                 WHERE context_type = 'cve' AND context_ref = ?
                   AND org_id IN (" . $placeholders . ")
                 ORDER BY updated_at DESC, id DESC",
                array_merge([$cveId], $ids)
            );

            $unsavedCount = 0;
            $lastUnsaved = null;
            if ($chats !== []) {
                $chatIds = array_map(static fn(array $chat): int => (int)$chat['id'], $chats);
                $chatOrg = [];
                foreach ($chats as $chat) {
                    $chatOrg[(int)$chat['id']] = (int)$chat['org_id'];
                }
                $chatPlaceholders = implode(',', array_fill(0, count($chatIds), '?'));
                $messages = Database::fetchAll(
                    "SELECT id, chat_id, content, created_at
                     FROM remediation_messages
                     WHERE chat_id IN (" . $chatPlaceholders . ") AND role = 'assistant'
                     ORDER BY created_at DESC, id DESC
                     LIMIT 30",
                    $chatIds
                );

                $planText = implode("\n---\n", array_map(
                    static fn(array $task): string => (string)($task['plan'] ?? ''),
                    $tasks
                ));
                foreach ($messages as $message) {
                    $content = trim((string)($message['content'] ?? ''));
                    if ($content === '') {
                        continue;
                    }
                    $needle = substr($content, 0, 120);
                    if (strpos($planText, $needle) !== false) {
                        continue;
                    }
                    $unsavedCount++;
                    if ($lastUnsaved === null) {
                        $lastUnsaved = [
                            'chat_id'    => (int)$message['chat_id'],
                            'org_id'     => $chatOrg[(int)$message['chat_id']] ?? 0,
                            'content'    => $content,
                            'created_at' => (string)($message['created_at'] ?? ''),
                        ];
                    }
                }
            }

            return [
                'orgs'          => $orgs,
                'tasks'         => $tasks,
                'fallback'      => $fallback,
                'error'         => '',
                'unsaved_count' => $unsavedCount,
                'last_unsaved'  => $lastUnsaved,
                'group_id'      => $companyId,
                'group_name'    => $groupName,
                'can_link'      => false,
            ];
        } catch (Throwable $e) {
            $empty['error'] = $e->getMessage();
            return $empty;
        }
    }

    /**
     * Claves "empresa|CVE" con plan de remediación, para la etiqueta de la cola.
     * Sin empresa seleccionada solo se marcan los vínculos explícitos.
     *
     * @return array<string, bool>
     */
    private function vmPlanKeyMap(int $companyId = 0): array
    {
        try {
            $orgs = Database::fetchAll("SELECT id, software_group_id FROM remediation_orgs");
            if ($orgs === []) {
                return [];
            }

            $orgToCompany = [];
            $singleFallbackOrg = 0;
            if (count($orgs) === 1 && (int)($orgs[0]['software_group_id'] ?? 0) === 0) {
                $singleFallbackOrg = (int)$orgs[0]['id'];
            }
            foreach ($orgs as $org) {
                $linked = (int)($org['software_group_id'] ?? 0);
                if ($linked > 0) {
                    $orgToCompany[(int)$org['id']] = $linked;
                }
            }

            $rows = Database::fetchAll(
                "SELECT cve_id, org_id FROM remediation_tasks
                 WHERE plan IS NOT NULL AND TRIM(plan) <> ''"
            );
            $keys = [];
            foreach ($rows as $row) {
                $orgId = (int)$row['org_id'];
                $cve = strtoupper((string)$row['cve_id']);
                if (isset($orgToCompany[$orgId])) {
                    $keys[$orgToCompany[$orgId] . '|' . $cve] = true;
                } elseif ($singleFallbackOrg > 0 && $orgId === $singleFallbackOrg && $companyId > 0) {
                    $keys[$companyId . '|' . $cve] = true;
                }
            }
            return $keys;
        } catch (Throwable $e) {
            return [];
        }
    }

    /** Fuente de factores de prioridad: CSV primero, catálogo como respaldo. */
    private function vmFactorSource(array $row): array
    {
        $cvss = $row['cvss'] ?? null;
        if ($cvss === null || $cvss === '') {
            $cvss = $row['catalog_cvss'] ?? null;
        }
        $epss = $row['epss'] ?? null;
        if ($epss === null || $epss === '') {
            $epss = $row['catalog_epss'] ?? null;
        }
        return [
            'severity'         => (string)($row['severity'] ?? ($row['catalog_severity'] ?? '')),
            'cvss'             => $cvss,
            'epss'             => $epss,
            'kev'              => !empty($row['kev_id']),
            'has_exploit'      => !empty($row['has_exploit']),
            'has_alerts'       => !empty($row['has_alerts']),
            'has_known_threats'=> !empty($row['has_known_threats']),
            'exposed_machines' => (int)($row['exposed_machines'] ?? 0),
        ];
    }

    /** Inserta un evento de auditoría con el usuario actual. */
    private function vmLogEvent(int $caseId, string $type, ?string $oldValue, ?string $newValue, string $comment = ''): void
    {
        $user = Auth::user();
        $username = '';
        if (is_array($user)) {
            $username = trim((string)($user['display_name'] ?? $user['username'] ?? ''));
        }
        CveDatabase::query(
            "INSERT INTO vm_case_events (case_id, user_id, username, event_type, old_value, new_value, comment)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            [$caseId, Auth::id(), $username !== '' ? $username : null, $type, $oldValue, $newValue, $comment !== '' ? $comment : null]
        );
    }

    /** Inserta una evidencia y su evento asociado. */
    private function vmAddEvidenceRow(int $caseId, string $kind, string $comment, string $reference = '', string $occurredAt = ''): void
    {
        $user = Auth::user();
        $username = '';
        if (is_array($user)) {
            $username = trim((string)($user['display_name'] ?? $user['username'] ?? ''));
        }
        CveDatabase::query(
            "INSERT INTO vm_case_evidence
             (case_id, kind, source, user_id, username, comment, reference, occurred_at)
             VALUES (?, ?, 'manual', ?, ?, ?, ?, ?)",
            [
                $caseId,
                $kind,
                Auth::id(),
                $username !== '' ? $username : null,
                $comment,
                $reference !== '' ? $reference : null,
                $occurredAt !== '' ? $occurredAt : date('Y-m-d'),
            ]
        );
        $this->vmLogEvent(
            $caseId,
            $kind === 'verification' ? 'verification' : 'evidence',
            null,
            null,
            $comment . ($reference !== '' ? ' · Ref: ' . $reference : '')
        );
    }

    // ============================================================
    // Seguimiento VM: consultas
    // ============================================================

    /**
     * CVEs asignados a la empresa en «Mis CVE»: al propio grupo empresa y a
     * los grupos de aplicaciones vinculados (company_id = empresa).
     */
    private function listCompanyAssignedCves(int $companyId): array
    {
        if ($companyId <= 0) {
            return [];
        }
        return CveDatabase::fetchAll(
            "SELECT i.cve_id, MAX(i.updated_at) AS assigned_at,
                    c.severity, c.cvss_v3_score, c.cvss_v2_score,
                    k.cve_id AS kev_id, e.epss
             FROM cve_ai_report_items i
             LEFT JOIN cve_catalog c ON c.cve_id = i.cve_id
             LEFT JOIN cve_kev k ON k.cve_id = i.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = i.cve_id
             LEFT JOIN software_groups g ON g.id = i.group_id
             WHERE g.id = ? OR g.company_id = ?
             GROUP BY i.cve_id
             ORDER BY COALESCE(c.cvss_v3_score, c.cvss_v2_score) DESC, i.cve_id ASC",
            [$companyId, $companyId]
        );
    }

    /** Software del inventario de la empresa que coincide con un CVE. */
    private function vmCompanyCveWatchlist(int $companyId, string $cveId): array
    {
        if ($companyId <= 0 || $cveId === '') {
            return [];
        }
        return CveDatabase::fetchAll(
            "SELECT DISTINCT w.id, w.name, w.vendor, w.product
             FROM cve_watchlist_match m
             JOIN software_watchlist w ON w.id = m.watchlist_id
             LEFT JOIN software_groups g ON g.id = w.group_id
             WHERE m.cve_id = ? AND (g.id = ? OR g.company_id = ?)",
            [$cveId, $companyId, $companyId]
        );
    }

    /**
     * Cuántos CVEs asignados a la empresa aún no tienen caso de seguimiento.
     */
    private function countVmPendingCases(int $companyId): int
    {
        if ($companyId <= 0) {
            return 0;
        }
        $assigned = $this->listCompanyAssignedCves($companyId);
        if ($assigned === []) {
            return 0;
        }
        $existing = CveDatabase::fetchAll(
            "SELECT cve_id FROM vm_cases WHERE group_id = ?",
            [$companyId]
        );
        $set = [];
        foreach ($existing as $row) {
            $set[(string)$row['cve_id']] = true;
        }
        $pending = 0;
        foreach ($assigned as $row) {
            if (!isset($set[(string)$row['cve_id']])) {
                $pending++;
            }
        }
        return $pending;
    }

    /**
     * Cola de casos con filtros. Los KPI se calculan aparte sobre el conjunto
     * completo de la empresa (no sobre la cola filtrada).
     */
    private function listVmCases(array $filters = []): array
    {
        $filters = array_merge([
            'company'  => 0,
            'status'   => '',
            'priority' => '',
            'due'      => '',
            'q'        => '',
            'sort'     => 'due',
        ], $filters);

        $where = ['1 = 1'];
        $params = [];

        $company = (int)$filters['company'];
        if ($company > 0) {
            $where[] = 'vm.group_id = ?';
            $params[] = $company;
        }

        $status = (string)$filters['status'];
        if (VmCases::isStatus($status)) {
            $where[] = 'vm.status = ?';
            $params[] = $status;
        }

        $priority = (string)$filters['priority'];
        if (VmCases::isPriority($priority)) {
            $where[] = 'vm.priority = ?';
            $params[] = $priority;
        }

        $q = trim((string)$filters['q']);
        if ($q !== '') {
            $where[] = '(vm.cve_id LIKE ?
                         OR vm.related_software LIKE ?
                         OR vm.assignee_name LIKE ?
                         OR EXISTS (SELECT 1 FROM cve_product p
                                    WHERE p.cve_id = vm.cve_id
                                      AND (p.vendor LIKE ? OR p.product LIKE ?))
                         OR EXISTS (SELECT 1 FROM vm_findings f
                                    WHERE f.case_id = vm.id
                                      AND (f.product LIKE ? OR f.asset_or_service LIKE ?)))';
            $like = '%' . $q . '%';
            for ($i = 0; $i < 7; $i++) {
                $params[] = $like;
            }
        }

        $due = (string)$filters['due'];
        if ($due === 'overdue') {
            $where[] = "vm.status NOT IN ('resolved_verified', 'false_positive')";
            $where[] = "((vm.status = 'risk_accepted' AND vm.accepted_until IS NOT NULL AND vm.accepted_until < date('now'))
                        OR ((vm.status <> 'risk_accepted' OR vm.accepted_until IS NULL)
                            AND vm.due_date IS NOT NULL AND vm.due_date < date('now')))";
        } elseif ($due === 'due_soon') {
            $where[] = "vm.status NOT IN ('resolved_verified', 'false_positive')";
            $where[] = "vm.due_date IS NOT NULL AND vm.due_date >= date('now') AND vm.due_date <= date('now', '+7 days')";
        } elseif ($due === 'exception') {
            $where[] = "vm.status = 'risk_accepted' AND vm.accepted_until IS NOT NULL AND vm.accepted_until < date('now')";
        }

        $sort = (string)$filters['sort'];
        $order = match ($sort) {
            'priority'  => "CASE vm.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC,
                            CASE WHEN vm.due_date IS NULL THEN 1 ELSE 0 END ASC, vm.due_date ASC",
            'last_seen' => 'vm.last_seen_at DESC, vm.updated_at DESC',
            'created'   => 'vm.created_at DESC',
            default     => "CASE WHEN vm.due_date IS NULL THEN 1 ELSE 0 END ASC, vm.due_date ASC,
                            CASE vm.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC",
        };

        return CveDatabase::fetchAll(
            "SELECT vm.*, g.name AS company_name,
                    (SELECT GROUP_CONCAT(p.vendor || ':' || p.product, '; ')
                     FROM cve_product p WHERE p.cve_id = vm.cve_id) AS catalog_products,
                    (SELECT GROUP_CONCAT(f.product, '; ')
                     FROM vm_findings f
                     WHERE f.case_id = vm.id AND TRIM(COALESCE(f.product, '')) <> '') AS finding_products,
                    c.severity AS catalog_severity, c.cvss_v3_score AS catalog_cvss,
                    c.published_at AS catalog_published_at, c.description AS catalog_description,
                    e.epss AS catalog_epss, k.cve_id AS kev_id,
                    i.filename AS import_filename, i.export_date AS import_export_date
             FROM vm_cases vm
             LEFT JOIN software_groups g ON g.id = vm.group_id
             LEFT JOIN cve_catalog c ON c.cve_id = vm.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = vm.cve_id
             LEFT JOIN cve_kev k ON k.cve_id = vm.cve_id
             LEFT JOIN cve_tvm_imports i ON i.id = vm.last_seen_import_id
             WHERE " . implode(' AND ', $where) . "
             ORDER BY " . $order . "
             LIMIT 500",
            $params
        );
    }

    private function getVmCase(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        return CveDatabase::fetchOne(
            "SELECT vm.*, g.name AS company_name,
                    (SELECT COUNT(*) FROM vm_findings f WHERE f.case_id = vm.id) AS findings_count,
                    c.severity AS catalog_severity, c.cvss_v3_score AS catalog_cvss,
                    c.cvss_v3_vector AS catalog_vector,
                    e.epss AS catalog_epss, e.percentile AS catalog_epss_percentile,
                    e.score_date AS catalog_epss_date,
                    k.cve_id AS kev_id, k.date_added AS kev_date,
                    i.filename AS import_filename, i.export_date AS import_export_date
             FROM vm_cases vm
             LEFT JOIN software_groups g ON g.id = vm.group_id
             LEFT JOIN cve_catalog c ON c.cve_id = vm.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = vm.cve_id
             LEFT JOIN cve_kev k ON k.cve_id = vm.cve_id
             LEFT JOIN cve_tvm_imports i ON i.id = vm.last_seen_import_id
             WHERE vm.id = ?",
            [$id]
        );
    }

    private function listVmCaseEvents(int $caseId): array
    {
        return CveDatabase::fetchAll(
            "SELECT * FROM vm_case_events WHERE case_id = ? ORDER BY created_at DESC, id DESC",
            [$caseId]
        );
    }

    private function listVmCaseEvidence(int $caseId): array
    {
        return CveDatabase::fetchAll(
            "SELECT * FROM vm_case_evidence WHERE case_id = ? ORDER BY created_at DESC, id DESC",
            [$caseId]
        );
    }

    private function latestTvmImport(int $companyId = 0): ?array
    {
        return CveDatabase::fetchOne(
            "SELECT i.*, g.name AS company_name
             FROM cve_tvm_imports i
             LEFT JOIN software_groups g ON g.id = i.company_id
             WHERE (? = 0 OR i.company_id = ?)
             ORDER BY i.created_at DESC, i.id DESC
             LIMIT 1",
            [$companyId, $companyId]
        );
    }

    // ============================================================
    // Importación TVM: consultas y utilidades
    // ============================================================

    private function listTvmImports(int $limit = 50): array
    {
        $limit = max(1, min(200, $limit));
        return CveDatabase::fetchAll(
            "SELECT i.*, g.name AS company_name, g.kind AS company_kind
             FROM cve_tvm_imports i
             LEFT JOIN software_groups g ON g.id = i.company_id
             ORDER BY i.created_at DESC, i.id DESC
             LIMIT ?",
            [$limit]
        );
    }

    private function getTvmImport(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        return CveDatabase::fetchOne(
            "SELECT i.*, g.name AS company_name, g.kind AS company_kind
             FROM cve_tvm_imports i
             LEFT JOIN software_groups g ON g.id = i.company_id
             WHERE i.id = ?",
            [$id]
        );
    }

    private function listTvmImportRows(int $importId): array
    {
        if ($importId <= 0) {
            return [];
        }
        return CveDatabase::fetchAll(
            "SELECT r.*,
                    c.severity AS catalog_severity, c.cvss_v3_score AS catalog_cvss,
                    c.published_at AS catalog_published,
                    e.epss AS catalog_epss, k.cve_id AS kev_id,
                    rep.id AS report_exists, rep.status AS report_status
             FROM cve_tvm_import_rows r
             LEFT JOIN cve_catalog c ON c.cve_id = r.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = r.cve_id
             LEFT JOIN cve_kev k ON k.cve_id = r.cve_id
             LEFT JOIN cve_ai_reports rep ON rep.id = r.report_id
             WHERE r.import_id = ?
             ORDER BY CASE r.severity
                        WHEN 'critical' THEN 0
                        WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2
                        WHEN 'low' THEN 3
                        ELSE 4
                      END ASC,
                      COALESCE(r.cvss, 0) DESC,
                      r.cve_id ASC",
            [$importId]
        );
    }

    /**
     * Inventario de software del cliente: el propio grupo empresa y los
     * grupos de aplicaciones vinculados a esa empresa.
     */
    private function tvmCompanyWatchlist(int $companyId): array
    {
        if ($companyId <= 0) {
            return [];
        }
        return CveDatabase::fetchAll(
            "SELECT w.id, w.name, w.vendor, w.product
             FROM software_watchlist w
             LEFT JOIN software_groups g ON g.id = w.group_id
             WHERE COALESCE(w.is_active, 1) = 1
               AND (g.id = ? OR g.company_id = ?)",
            [$companyId, $companyId]
        );
    }

    private function tvmCompanyAliases(int $companyId): array
    {
        if ($companyId <= 0) {
            return [];
        }
        $rows = CveDatabase::fetchAll(
            "SELECT a.watchlist_id, a.alias
             FROM software_alias a
             JOIN software_watchlist w ON w.id = a.watchlist_id
             LEFT JOIN software_groups g ON g.id = w.group_id
             WHERE g.id = ? OR g.company_id = ?",
            [$companyId, $companyId]
        );
        $out = [];
        foreach ($rows as $row) {
            $out[(int)$row['watchlist_id']][] = (string)$row['alias'];
        }
        return $out;
    }

    /**
     * Contexto de exposición para el prompt del informe, a partir de la fila
     * del CSV (misma forma que buildDefenderContext).
     */
    private function tvmDefenderContext(array $import, string $companyName, array $row): array
    {
        $cveId = (string)($row['cve_id'] ?? '');
        $labels = [];
        $decoded = safe_json_decode((string)($row['software_labels'] ?? ''), []);
        if (is_array($decoded)) {
            foreach ($decoded as $label) {
                if (is_scalar($label) && trim((string)$label) !== '') {
                    $labels[] = (string)$label;
                }
            }
        }

        return [
            'generated_at' => date('c'),
            'source'       => 'defender-tvm-csv',
            'company_id'   => (int)($import['company_id'] ?? 0),
            'company_name' => $companyName,
            'cves'         => [
                $cveId => [
                    'machine_total'    => (int)($row['exposed_machines'] ?? 0),
                    'exposed_machines' => (int)($row['exposed_machines'] ?? 0),
                    'public_exploit'   => !empty($row['has_exploit']),
                    'exploit_verified' => false,
                    'products'         => $labels,
                    'machines'         => [],
                    'tenants'          => [$companyName],
                    'tvm_status'       => (string)($row['tvm_status'] ?? ''),
                    'severity'         => (string)($row['severity'] ?? ''),
                    'cvss'             => $row['cvss'] !== null ? (float)$row['cvss'] : null,
                    'epss'             => $row['epss'] !== null ? (float)$row['epss'] : null,
                    'first_detected'   => (string)($row['first_detected_at'] ?? ''),
                ],
            ],
        ];
    }

    private function tvmUploadError(int $code): string
    {
        return match ($code) {
            UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => 'El CSV supera el tamaño permitido por el servidor.',
            UPLOAD_ERR_PARTIAL                         => 'La subida se interrumpió. Inténtalo de nuevo.',
            UPLOAD_ERR_NO_FILE                         => 'Selecciona un fichero CSV.',
            UPLOAD_ERR_NO_TMP_DIR                      => 'El servidor no tiene directorio temporal.',
            UPLOAD_ERR_CANT_WRITE                      => 'No se pudo escribir el fichero en el servidor.',
            default                                    => 'Error al subir el fichero (código ' . $code . ').',
        };
    }

    /**
     * Importa una lista de software pegada (una línea por producto) dentro de
     * una empresa o grupo de aplicaciones.
     *
     * Formatos por línea (separador «|», «;» o tabulador):
     *   Nombre
     *   Nombre | Fabricante
     *   Nombre | Fabricante | Versión
     *   Nombre<TAB>Plataforma<TAB>Fabricante  (copiado de un inventario)
     *
     * Si se marca «Resolver CPE», se asigna el mejor CPE encontrado. Los
     * productos sin resolución se crean igualmente y quedan pendientes de
     * revisión manual; la sincronización los detectará en cuanto tengan CPE.
     */
    public function importSoftwareList(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $groupId = (int)($_POST['group_id'] ?? 0);
        $rawList = trim((string)($_POST['software_list'] ?? ''));
        $autoCpe = !empty($_POST['auto_cpe']);

        $group = $groupId > 0 ? $this->getGroup($groupId) : null;
        if ($group === null || !in_array((string)($group['kind'] ?? ''), ['company', 'application'], true)) {
            flash('error', 'Selecciona una empresa o grupo de aplicaciones válido.');
            redirect(base_url('modules/cve?tab=software&import=1'));
        }

        $returnUrl = base_url('modules/cve?tab=software&group=' . $groupId);
        if ($rawList === '') {
            flash('error', 'Pega al menos un software en la lista.');
            redirect(base_url('modules/cve?tab=software&import=1&group=' . $groupId));
        }

        $lines = preg_split('/\r\n|\r|\n/', $rawList) ?: [];
        if (count($lines) > 80) {
            flash('error', 'La lista admite como máximo 80 líneas por importación.');
            redirect(base_url('modules/cve?tab=software&import=1&group=' . $groupId));
        }

        $entries = [];
        $ignored = 0;
        foreach ($lines as $line) {
            $entry = $this->parseSoftwareImportLine((string)$line);
            if ($entry === null) {
                if (trim((string)$line) !== '') {
                    $ignored++;
                }
                continue;
            }
            $key = $this->normalizeSoftwareToken($entry['name']) . '|' . $entry['version'];
            if (isset($entries[$key])) {
                $ignored++;
                continue;
            }
            $entries[$key] = $entry;
        }

        if ($entries === []) {
            flash('error', 'No se ha encontrado ningún software válido en la lista.');
            redirect(base_url('modules/cve?tab=software&import=1&group=' . $groupId));
        }

        if ($autoCpe) {
            @set_time_limit(0);
            @ignore_user_abort(true);
            if (function_exists('release_session_lock')) {
                release_session_lock();
            }
        }

        $created = 0;
        $withCpe = 0;
        $duplicates = 0;
        $completed = 0;
        $pending = [];
        $errors = [];

        // Presupuesto de consultas a NVD para no bloquear la petición: cada
        // entrada sin alias consume una búsqueda como máximo. Sin API key el
        // límite público de NVD es mucho menor.
        $lookupBudget = null;
        if ($autoCpe) {
            try {
                $lookupBudget = CveClient::fromSettings()->hasApiKey() ? 50 : 8;
            } catch (Throwable $e) {
                $lookupBudget = 8;
            }
        }

        foreach ($entries as $entry) {
            $name = (string)$entry['name'];
            $vendor = (string)$entry['vendor'];
            $version = (string)$entry['version'];

            try {
                $exists = CveDatabase::fetchOne(
                    "SELECT id FROM software_watchlist
                     WHERE group_id = ? AND name = ? AND version = ? AND environment = ''",
                    [$groupId, $name, $version]
                );
                if ($exists) {
                    $duplicates++;

                    // Si ya existe pero sigue sin CPE, completarlo ahora.
                    if ($autoCpe) {
                        $existingId = (int)$exists['id'];
                        $cpeCount = CveDatabase::fetchOne(
                            "SELECT COUNT(*) AS c FROM software_cpe WHERE watchlist_id = ?",
                            [$existingId]
                        );
                        if ((int)($cpeCount['c'] ?? 0) === 0) {
                            $resolution = $this->resolveSoftwareCpe($name, $vendor, $version, $lookupBudget);
                            $resolvedCpe = (string)($resolution['cpe'] ?? '');
                            if ($resolvedCpe !== '') {
                                CveDatabase::query(
                                    "INSERT OR IGNORE INTO software_cpe (watchlist_id, cpe_name, is_primary) VALUES (?, ?, 1)",
                                    [$existingId, $resolvedCpe]
                                );
                                $completed++;
                            } else {
                                $pending[] = $name;
                            }
                        }
                    }
                    continue;
                }

                $cpe = '';
                if ($autoCpe) {
                    $resolution = $this->resolveSoftwareCpe($name, $vendor, $version, $lookupBudget);
                    $cpe = (string)($resolution['cpe'] ?? '');
                    $version = (string)($resolution['version'] ?? $version);
                }

                $newId = CveDatabase::transaction(function (PDO $db) use ($groupId, $name, $vendor, $version, $cpe): int {
                    $stmt = $db->prepare(
                        "INSERT INTO software_watchlist
                         (group_id, name, vendor, product, version, environment, criticality, asset_count, notes)
                         VALUES (?, ?, ?, NULL, ?, '', 'medium', NULL, NULL)"
                    );
                    $stmt->execute([
                        $groupId,
                        $name,
                        $vendor !== '' ? $vendor : null,
                        $version,
                    ]);
                    $id = (int)$db->lastInsertId();

                    if ($cpe !== '') {
                        $cpeStmt = $db->prepare(
                            "INSERT OR IGNORE INTO software_cpe (watchlist_id, cpe_name, is_primary) VALUES (?, ?, 1)"
                        );
                        $cpeStmt->execute([$id, $cpe]);
                    }

                    return $id;
                });

                $created++;
                if ($cpe !== '') {
                    $withCpe++;
                } else {
                    $pending[] = $name;
                }
            } catch (Throwable $e) {
                $errors[] = $name;
            }
        }

        $summary = sprintf(
            'Importación completada: %d creados, %d con CPE, %d duplicados omitidos%s%s.',
            $created,
            $withCpe,
            $duplicates,
            $completed > 0 ? ', ' . $completed . ' CPE completados' : '',
            $ignored > 0 ? ', ' . $ignored . ' líneas ignoradas' : ''
        );
        flash($created > 0 || $completed > 0 ? 'success' : 'warning', $summary);

        if ($pending !== []) {
            flash('warning', 'Sin CPE resuelto (pendiente de revisión manual): '
                . implode(', ', array_slice($pending, 0, 15))
                . (count($pending) > 15 ? '…' : '')
                . ' Puedes completarlos editando cada producto o volver a importar la lista con una API key de NVD configurada.');
        }
        if ($errors !== []) {
            flash('error', 'No se pudieron crear: ' . implode(', ', array_slice($errors, 0, 10))
                . (count($errors) > 10 ? '…' : ''));
        }

        log_activity('cve.software_imported', [
            'group_id'   => $groupId,
            'created'    => $created,
            'with_cpe'   => $withCpe,
            'completed'  => $completed,
            'duplicates' => $duplicates,
        ]);

        redirect($returnUrl);
    }

    // ============================================================
    // Catálogo
    // ============================================================

    public function detail(array $params = []): void
    {
        Auth::require();

        $cveId = strtoupper(rawurldecode((string)($params['cveId'] ?? '')));
        $data = $this->loadCveDetailData($cveId);

        http_response_code($data !== null ? 200 : 404);
        echo $this->page('detail', $data ?? [
            'cveId'      => $cveId,
            'cve'        => null,
            'products'   => [],
            'references' => [],
            'cwes'       => [],
            'kev'        => null,
            'epss'       => null,
            'priority'   => null,
            'ssvc'       => null,
        ]);
    }

    /**
     * Panel inline del catálogo: mismo contenido y acciones que la ficha
     * completa, sin la cabecera de página.
     */
    public function catalogPanel(array $params = []): void
    {
        Auth::require();

        $cveId = strtoupper(rawurldecode((string)($params['cveId'] ?? '')));
        $data = $this->loadCveDetailData($cveId);

        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate');

        if ($data === null) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">No hay datos para este CVE en el catálogo local.</div>';
            return;
        }

        $isInline = true;
        extract($data);
        echo '<div class="p-4 bg-muted/70 dark:bg-gray-900/40 border-t border-line-subtle">';
        require __DIR__ . '/views/_cve_detail_content.php';
        echo '</div>';
    }

    /**
     * Datos comunes de la ficha completa y del panel inline del catálogo.
     */
    private function loadCveDetailData(string $cveId): ?array
    {
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
            return null;
        }

        $cve = $this->getCatalogCve($cveId);
        if ($cve === null) {
            return null;
        }

        $products = CveDatabase::fetchAll(
            "SELECT vendor, product FROM cve_product WHERE cve_id = ? ORDER BY vendor ASC, product ASC",
            [$cveId]
        );
        $references = safe_json_decode($cve['references_json'] ?? '[]', []);
        $cwes = safe_json_decode($cve['cwe_ids'] ?? '[]', []);
        $kev = CveDatabase::fetchOne("SELECT * FROM cve_kev WHERE cve_id = ?", [$cveId]);
        $epss = CveDatabase::fetchOne("SELECT * FROM cve_epss WHERE cve_id = ?", [$cveId]);
        $exploits = CveExploit::getForCve($cveId);
        $exploitIndex = CveDatabase::fetchAll(
            "SELECT source, COUNT(*) AS c FROM cve_exploit_index WHERE cve_id = ? GROUP BY source",
            [$cveId]
        );
        $exploitIndex = is_array($exploitIndex) ? $exploitIndex : [];
        $msfCount = 0;
        $exploitDbCount = 0;
        foreach ($exploitIndex as $er) {
            if ((string)($er['source'] ?? '') === 'metasploit') $msfCount = (int)($er['c'] ?? 0);
            if ((string)($er['source'] ?? '') === 'exploitdb') $exploitDbCount = (int)($er['c'] ?? 0);
        }

        $cvssForPriority = $cve['cvss_v3_score'] !== null
            ? (float)$cve['cvss_v3_score']
            : ($cve['cvss_v2_score'] !== null ? (float)$cve['cvss_v2_score'] : null);
        $priority = CveReportAi::calculatePriority(
            $cvssForPriority,
            $epss !== null && $epss['epss'] !== null ? (float)$epss['epss'] : null,
            $kev !== null,
            (int)($exploits['total'] ?? 0) > 0
        );
        // Solo caché: abrir una ficha no debe esperar a GitHub. El cron y el
        // análisis de grupo son los que rellenan Vulnrichment.
        $ssvc = CveVulnrichment::forCveWithContext(
            $cveId,
            CveVulnrichment::mwiForCve($cveId),
            false
        );

        $sourceDescription = (string)($cve['description'] ?? '');
        $cachedEs = trim((string)($cve['description_es'] ?? ''));
        if ($cachedEs !== '' && hash_equals((string)($cve['description_es_hash'] ?? ''), sha1($sourceDescription))) {
            $cve['description_display'] = $cachedEs;
            $cve['description_display_lang'] = 'es';
        } else {
            $cve['description_display'] = $sourceDescription;
            $cve['description_display_lang'] = (string)($cve['description_lang'] ?? 'en');
        }

        $attackTechniques = [];
        if (class_exists('CveAttackMap')) {
            $attackTechniques = CveAttackMap::techniques(
                is_array($cve) ? $cve : [],
                [
                    'cve_id' => $cveId,
                    'cwes' => $cwes,
                    'kev' => $kev !== null,
                    'description' => (string)($cve['description'] ?? ''),
                    'cvss_vector' => (string)($cve['cvss_v3_vector'] ?? ''),
                ]
            );
        }

        return [
            'cveId'      => $cveId,
            'cve'        => $cve,
            'products'   => is_array($products) ? $products : [],
            'references' => is_array($references) ? $references : [],
            'cwes'       => is_array($cwes) ? $cwes : [],
            'kev'        => $kev,
            'epss'       => $epss,
            'priority'   => $priority,
            'ssvc'       => $ssvc,
            'score'      => $score ?? null,
            'attackTechniques' => $attackTechniques,
        ];
    }

    /**
     * Panel compacto de un CVE para insertarlo bajo la fila de CVEs asignados.
     */
    public function detailPanel(array $params = []): void
    {
        Auth::require();

        $cveId = strtoupper(rawurldecode((string)($params['cveId'] ?? '')));
        if (!$this->renderCatalogPanel($cveId)) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">No hay datos para este CVE en el catálogo local.</div>';
        }
    }

    /**
     * Renderiza la ficha del catálogo como fragmento (sin layout).
     * Reutilizado por el panel del catálogo y por el seguimiento.
     * Devuelve false si el CVE no existe en el catálogo local.
     */
    private function renderCatalogPanel(string $cveId): bool
    {
        $valid = (bool)preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId);
        $cve = $valid ? $this->getCatalogCve($cveId) : null;

        if ($cve === null) {
            return false;
        }

        $products = CveDatabase::fetchAll(
            "SELECT vendor, product FROM cve_product WHERE cve_id = ? ORDER BY vendor ASC, product ASC",
            [$cveId]
        );
        $references = safe_json_decode($cve['references_json'] ?? '[]', []);
        $cwes = safe_json_decode($cve['cwe_ids'] ?? '[]', []);
        $references = is_array($references) ? $references : [];
        $cwes = is_array($cwes) ? $cwes : [];
        $kev = CveDatabase::fetchOne("SELECT * FROM cve_kev WHERE cve_id = ?", [$cveId]);
        $epss = CveDatabase::fetchOne("SELECT * FROM cve_epss WHERE cve_id = ?", [$cveId]);
        $exploits = CveExploit::getForCve($cveId);
        $cvssForPriority = $cve['cvss_v3_score'] !== null
            ? (float)$cve['cvss_v3_score']
            : ($cve['cvss_v2_score'] !== null ? (float)$cve['cvss_v2_score'] : null);
        $priority = CveReportAi::calculatePriority(
            $cvssForPriority,
            $epss !== null && $epss['epss'] !== null ? (float)$epss['epss'] : null,
            $kev !== null,
            (int)($exploits['total'] ?? 0) > 0
        );
        $ssvc = CveVulnrichment::forCveWithContext(
            $cveId,
            CveVulnrichment::mwiForCve($cveId),
            false
        );

        $sourceDescription = (string)($cve['description'] ?? '');
        $cachedEs = trim((string)($cve['description_es'] ?? ''));
        if ($cachedEs !== '' && hash_equals((string)($cve['description_es_hash'] ?? ''), sha1($sourceDescription))) {
            $cve['description_display'] = $cachedEs;
            $cve['description_display_lang'] = 'es';
        } else {
            $cve['description_display'] = $sourceDescription;
            $cve['description_display_lang'] = (string)($cve['description_lang'] ?? 'en');
        }

        $isAdmin = Auth::isAdmin();
        require __DIR__ . '/views/_cve_inline_panel.php';
        return true;
    }

    /**
     * Busca exploits solo para un CVE concreto (botón «Buscar ahora»).
     */
    public function refreshExploits(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $ids = CveReportAi::normalizeCveIds($input['cve_id'] ?? '', 1);
            $cveId = (string)($ids[0] ?? '');
            if ($cveId === '') {
                json_response(['success' => false, 'error' => 'CVE no válido.'], 400);
            }

            $stats = CveExploit::enrich([$cveId]);
            $counts = CveExploit::countsByCve([$cveId]);
            $data = $counts[$cveId] ?? ['total' => 0, 'sources' => []];

            json_response([
                'success'  => true,
                'cve_id'   => $cveId,
                'stats'    => $stats,
                'total'    => (int)($data['total'] ?? 0),
                'sources'  => $data['sources'] ?? [],
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_exploit', 'Error buscando exploits de un CVE', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * HTML de la lista de informes para actualizarla por AJAX.
     */
    public function aiReportList(array $params = []): void
    {
        Auth::require();

        $isAdmin = Auth::isAdmin();
        $requestedAssignment = (string)($_GET['assignment'] ?? 'unassigned');
        $assignmentFilter = in_array($requestedAssignment, ['unassigned', 'assigned', 'all'], true)
            ? $requestedAssignment
            : 'unassigned';
        $aiReports = $this->listAiReports(100, $assignmentFilter);
        if (!$isAdmin) {
            $aiReports = array_values(array_filter(
                $aiReports,
                static fn(array $row): bool => empty($row['has_defender'])
            ));
        }
        $llmProfiles = llm_profile_list();
        $selectedAiId = 0;

        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        require __DIR__ . '/views/_ai_report_list.php';
    }

    /**
     * Busca informes recientes para los CVEs antes de crear otros nuevos.
     */
    public function aiReportDuplicates(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $cveIds = CveReportAi::normalizeCveIds($input['cve_ids'] ?? '', 20);
            if ($cveIds === []) {
                json_response(['success' => false, 'error' => 'Introduce al menos un CVE válido.'], 400);
            }

            $days = defined('CVE_AI_RECENT_DAYS') ? max(1, (int)CVE_AI_RECENT_DAYS) : 30;
            $placeholders = implode(',', array_fill(0, count($cveIds), '?'));
            $rows = CveDatabase::fetchAll(
                "SELECT i.cve_id, r.id AS report_id, r.title, r.status, r.created_at,
                        r.ai_profile_id, r.ai_model, r.ai_error,
                        COALESCE(i.group_id, r.group_id) AS group_id,
                        g.name AS group_name, g.kind AS group_kind
                 FROM cve_ai_report_items i
                 JOIN cve_ai_reports r ON r.id = i.report_id
                 LEFT JOIN software_groups g ON g.id = COALESCE(i.group_id, r.group_id)
                 WHERE i.cve_id IN ($placeholders)
                   AND COALESCE(r.archived, 0) = 0
                   AND r.created_at >= datetime('now', ?)
                 ORDER BY i.cve_id ASC, r.created_at DESC, r.id DESC",
                array_merge($cveIds, ['-' . $days . ' days'])
            );

            $duplicates = [];
            foreach ($rows as $row) {
                $cveId = (string)($row['cve_id'] ?? '');
                if ($cveId === '' || isset($duplicates[$cveId])) {
                    continue;
                }
                $duplicates[$cveId] = [
                    'cve_id'       => $cveId,
                    'report_id'    => (int)($row['report_id'] ?? 0),
                    'title'        => (string)($row['title'] ?? ''),
                    'status'       => (string)($row['status'] ?? ''),
                    'created_at'   => (string)($row['created_at'] ?? ''),
                    'ai_profile_id'=> (int)($row['ai_profile_id'] ?? 0),
                    'ai_model'     => (string)($row['ai_model'] ?? ''),
                    'ai_error'     => (string)($row['ai_error'] ?? ''),
                    'group_id'     => (int)($row['group_id'] ?? 0),
                    'group_name'   => (string)($row['group_name'] ?? ''),
                    'group_kind'   => (string)($row['group_kind'] ?? ''),
                ];
            }

            // Fallback para informes antiguos sin filas de items.
            $missing = array_values(array_diff($cveIds, array_keys($duplicates)));
            if ($missing !== []) {
                $recent = CveDatabase::fetchAll(
                    "SELECT id, cve_ids, title, status, created_at, ai_profile_id, ai_model, ai_error, group_id
                     FROM cve_ai_reports
                     WHERE COALESCE(archived, 0) = 0
                       AND created_at >= datetime('now', ?)
                     ORDER BY created_at DESC, id DESC",
                    ['-' . $days . ' days']
                );
                foreach ($recent as $report) {
                    $reportCves = safe_json_decode((string)($report['cve_ids'] ?? ''), []);
                    if (!is_array($reportCves)) {
                        continue;
                    }
                    $groupId = (int)($report['group_id'] ?? 0);
                    $group = $groupId > 0 ? $this->getGroup($groupId) : null;
                    foreach ($reportCves as $reportCve) {
                        $cveId = strtoupper(trim((string)$reportCve));
                        if (!in_array($cveId, $missing, true) || isset($duplicates[$cveId])) {
                            continue;
                        }
                        $duplicates[$cveId] = [
                            'cve_id'       => $cveId,
                            'report_id'    => (int)($report['id'] ?? 0),
                            'title'        => (string)($report['title'] ?? ''),
                            'status'       => (string)($report['status'] ?? ''),
                            'created_at'   => (string)($report['created_at'] ?? ''),
                            'ai_profile_id'=> (int)($report['ai_profile_id'] ?? 0),
                            'ai_model'     => (string)($report['ai_model'] ?? ''),
                            'ai_error'     => (string)($report['ai_error'] ?? ''),
                            'group_id'     => $groupId,
                            'group_name'   => (string)($group['name'] ?? ''),
                            'group_kind'   => (string)($group['kind'] ?? ''),
                        ];
                    }
                }
            }

            ksort($duplicates);
            json_response([
                'success'    => true,
                'days'       => $days,
                'duplicates' => array_values($duplicates),
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error buscando informes recientes', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Último análisis de prioridad de parcheo de una empresa/grupo.
     */
    private function getGroupPriorityAnalysis(int $groupId): ?array
    {
        if ($groupId <= 0) {
            return null;
        }
        $row = CveDatabase::fetchOne(
            "SELECT * FROM cve_ai_group_analyses WHERE group_id = ?",
            [$groupId]
        );
        if ($row === null) {
            return null;
        }
        $row['cve_ids_array'] = safe_json_decode((string)($row['cve_ids'] ?? ''), []);
        if (!is_array($row['cve_ids_array'])) {
            $row['cve_ids_array'] = [];
        }

        // Repara análisis guardados con versiones anteriores: si el modelo
        // envolvió todo en un fence o el HTML quedó vacío, se normaliza y se
        // regenera el HTML para que también sirva en futuras exportaciones.
        $contentText = (string)($row['content_text'] ?? '');
        if (trim($contentText) !== '') {
            $normalized = normalize_ai_markdown($contentText);
            $rendered = function_exists('render_ai_markdown')
                ? render_ai_markdown($normalized)
                : render_markdown($normalized);
            $storedHtml = (string)($row['content_html'] ?? '');
            $row['content_text'] = $normalized;
            $row['content_html'] = $rendered;
            if ($normalized !== $contentText || $rendered !== $storedHtml) {
                try {
                    CveDatabase::query(
                        "UPDATE cve_ai_group_analyses
                         SET content_text = ?, content_html = ?
                         WHERE group_id = ?",
                        [$normalized, $rendered, $groupId]
                    );
                } catch (Throwable $e) {
                    app_log('warning', 'cve_ai', 'No se pudo reparar el HTML del análisis de prioridad', [
                        'group_id' => $groupId,
                        'error'    => $e->getMessage(),
                    ]);
                }
            }
        }

        return $row;
    }

    /**
     * Genera (o recalcula) el análisis de prioridad de parcheo para una
     * empresa/grupo concreto. Solo usa los CVEs asignados directamente a ese
     * group_id, nunca una lista enviada por el cliente.
     */
    public function generateGroupPriorityAnalysis(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $groupId = (int)($input['group_id'] ?? 0);
            $profileId = max(0, (int)($input['profile_id'] ?? 0));
            $group = $groupId > 0 ? $this->getGroup($groupId) : null;
            if ($group === null) {
                json_response(['success' => false, 'error' => 'La empresa o grupo no existe.'], 404);
            }

            if ($profileId > 0 && llm_profile_get($profileId) === null) {
                json_response(['success' => false, 'error' => 'El perfil de IA seleccionado no existe.'], 400);
            }
            if (!class_exists('Module_Llm')) {
                json_response(['success' => false, 'error' => 'El módulo de IA no está activo.'], 400);
            }
            $llm = new Module_Llm();
            if (!$llm->isConfigured($profileId > 0 ? $profileId : null)) {
                json_response(['success' => false, 'error' => 'La IA no está configurada. Revisa Admin → APIs.'], 400);
            }

            $rows = CveDatabase::fetchAll(
                "SELECT DISTINCT cve_id
                 FROM cve_ai_report_items
                 WHERE group_id = ?
                 ORDER BY cve_id",
                [$groupId]
            );
            $cveIds = array_values(array_filter(array_map(
                static fn(array $row): string => strtoupper((string)($row['cve_id'] ?? '')),
                $rows
            )));
            $cveIds = array_values(array_unique(array_filter($cveIds, static fn(string $id): bool => $id !== '')));
            if ($cveIds === []) {
                json_response([
                    'success' => false,
                    'error'   => 'No hay CVEs asignados directamente a esta empresa/grupo.',
                ], 400);
            }

            $totalCves = count($cveIds);

            // Contexto SSVC: criticidad máxima del grupo/empresa. La decisión
            // se calcula en PHP; el modelo no la reinterpreta. La precarga es
            // acotada y nunca bloquea el análisis si GitHub no responde.
            $mwi = CveVulnrichment::mwiForGroup($groupId);
            CveVulnrichment::prefetch($cveIds, 80, 3, 8);

            // Recopila datos de TODOS los CVEs. No se recorta la lista: si el
            // contexto es grande se compactan los detalles; si aun así no cabe,
            // se devuelve un error claro en vez de analizar solo una parte.
            $factRows = [];
            foreach ($cveIds as $cveId) {
                $catalog = CveDatabase::fetchOne(
                    "SELECT cve_id, description, severity, cvss_v3_score, cvss_v2_score, published_at
                     FROM cve_catalog WHERE cve_id = ?",
                    [$cveId]
                );
                $kev = CveDatabase::fetchOne("SELECT cve_id, date_added FROM cve_kev WHERE cve_id = ?", [$cveId]);
                $epss = CveDatabase::fetchOne("SELECT epss, percentile FROM cve_epss WHERE cve_id = ?", [$cveId]);
                $products = CveDatabase::fetchAll(
                    "SELECT vendor, product FROM cve_product WHERE cve_id = ? ORDER BY vendor, product",
                    [$cveId]
                );
                $productLabels = [];
                foreach ($products as $product) {
                    $label = trim((string)($product['vendor'] ?? '') . ' ' . (string)($product['product'] ?? ''));
                    if ($label !== '') {
                        $productLabels[$label] = true;
                    }
                }
                $productLabels = array_keys($productLabels);

                $items = CveDatabase::fetchAll(
                    "SELECT i.tags, i.ai_text, i.sections_json,
                            r.id AS report_id, r.title, r.status, r.created_at
                     FROM cve_ai_report_items i
                     JOIN cve_ai_reports r ON r.id = i.report_id
                     WHERE i.group_id = ? AND i.cve_id = ?
                     ORDER BY r.created_at DESC, r.id DESC
                     LIMIT 5",
                    [$groupId, $cveId]
                );
                $tags = [];
                $reportLabels = [];
                $previousSummary = '';
                foreach ($items as $item) {
                    foreach (CveReportAi::decodeTags((string)($item['tags'] ?? '')) as $tag) {
                        $tags[$tag] = true;
                    }
                    $reportTitle = trim((string)(preg_replace('/\s+/u', ' ', (string)($item['title'] ?? '')) ?? ''));
                    $reportLabels[] = '#' . (int)$item['report_id']
                        . ($reportTitle !== '' ? ' ' . truncate($reportTitle, 70) : '');
                    if ($previousSummary === '') {
                        $previousSummary = trim((string)($item['ai_text'] ?? ''));
                        if ($previousSummary === '') {
                            $sections = safe_json_decode((string)($item['sections_json'] ?? ''), []);
                            if (is_array($sections)) {
                                $parts = [];
                                foreach (array_slice($sections, 0, 2) as $section) {
                                    $title = trim((string)($section['title'] ?? ''));
                                    $bullets = is_array($section['bullets'] ?? null) ? $section['bullets'] : [];
                                    if ($title !== '') {
                                        $parts[] = $title;
                                    }
                                    foreach (array_slice($bullets, 0, 2) as $bullet) {
                                        $parts[] = trim((string)$bullet);
                                    }
                                }
                                $previousSummary = implode(' ', $parts);
                            }
                        }
                    }
                }
                if ($previousSummary !== '') {
                    $previousSummary = trim((string)(preg_replace('/\s+/u', ' ', $previousSummary) ?? $previousSummary));
                }

                $exploits = CveExploit::getForCve($cveId);
                $exploitSources = [];
                foreach (($exploits['by_source'] ?? []) as $source => $sourceItems) {
                    $exploitSources[] = $source . ':' . count($sourceItems);
                }

                $cvss = $catalog['cvss_v3_score'] ?? $catalog['cvss_v2_score'] ?? null;
                $priority = CveReportAi::calculatePriority(
                    $cvss !== null ? (float)$cvss : null,
                    ($epss['epss'] ?? null) !== null ? (float)$epss['epss'] : null,
                    $kev !== null,
                    (int)($exploits['total'] ?? 0) > 0
                );
                $ssvc = CveVulnrichment::forCveWithContext($cveId, $mwi, false);
                $ssvcFact = 'sin datos';
                if (($ssvc['points'] ?? null) !== null) {
                    $points = $ssvc['points'];
                    $ssvcFact = ($ssvc['decision'] !== null
                            ? CveVulnrichment::decisionLabel($ssvc['decision'])
                            : 'sin decisión')
                        . ' (E=' . (string)($points['exploitation'] ?? '?')
                        . ', A=' . (string)($points['automatable'] ?? '?')
                        . ', TI=' . (string)($points['technical_impact'] ?? '?')
                        . ($ssvc['mwi'] !== null ? ', contexto=' . $ssvc['mwi'] : '')
                        . '; ' . CveVulnrichment::sourceLabel($ssvc['source'] ?? null) . ')';
                }
                $factRows[] = [
                    'cve_id'   => $cveId,
                    'severity' => (string)($catalog['severity'] ?? 'sin datos'),
                    'cvss'     => $cvss !== null ? number_format((float)$cvss, 1) : 'sin datos',
                    'epss'     => ($epss['epss'] ?? null) !== null ? number_format((float)$epss['epss'] * 100, 1) . '%' : 'sin datos',
                    'kev'      => $kev !== null ? 'Sí (' . (string)($kev['date_added'] ?? '') . ')' : 'No',
                    'priority' => $priority ?? 'sin datos',
                    'ssvc'     => $ssvcFact,
                    'exploits' => (int)($exploits['total'] ?? 0),
                    'sources'  => $exploitSources,
                    'products' => $productLabels,
                    'tags'     => array_keys($tags),
                    'reports'  => $reportLabels,
                    'summary'  => truncate($previousSummary, 200),
                ];
            }

            $groupLabel = ((string)($group['kind'] ?? '') === 'company' ? 'Empresa' : 'Grupo de aplicaciones')
                . ' «' . (string)$group['name'] . '»';
            $system = "Eres un analista sénior de vulnerabilidades y gestión de parcheo. "
                . "Trabajas SOLO con los CVEs proporcionados. No inventes CVEs ni incluyas otros fuera de la lista. "
                . "Hay exactamente " . $totalCves . " CVEs. Debes clasificar los " . $totalCves . "; no omitas ninguno. "
                . "Responde en español y en Markdown directo, sin envolver la respuesta en bloques de código ni fences, con estas secciones exactas:\n"
                . "## Resumen ejecutivo\n"
                . "## Clasificación por prioridad\n"
                . "## Prioridad por software\n"
                . "## Plan de parcheo\n\n"
                . "Cada CVE trae ya calculadas la Prioridad (A+ a D) y la decisión SSVC (Act, Attend, Track* o Track). "
                . "No recalcules ni cambies ninguna de las dos: úsalas tal cual para clasificar y ordenar. "
                . "Si un CVE no tiene prioridad o SSVC, indícalo como «sin datos» y no lo inventes. "
                . "Plazos recomendados: A+ inmediato (48 h), A hasta 7 días, B hasta 30 días, C hasta 90 días y D siguiente ciclo. "
                . "En «Clasificación por prioridad» lista TODOS los " . $totalCves . " CVE de cada categoría, sin omitir ninguno. "
                . "Sé conciso para que el informe completo quepa en la respuesta. "
                . "En «Prioridad por software» agrupa por producto/software y ordena por criticidad. "
                . "En «Plan de parcheo» propón el orden de actuación y las acciones concretas.";

            $formatFact = static function (array $row, int $productLimit, int $tagLimit, int $reportLimit, int $summaryLimit): string {
                $parts = [
                    '- ' . $row['cve_id'],
                    'Severidad: ' . $row['severity'],
                    'CVSS: ' . $row['cvss'],
                    'EPSS: ' . $row['epss'],
                    'KEV: ' . $row['kev'],
                    'Prioridad: ' . $row['priority'],
                    'SSVC: ' . $row['ssvc'],
                    'Exploits: ' . $row['exploits']
                        . ($row['sources'] !== [] ? ' (' . implode(', ', array_slice($row['sources'], 0, 3)) . ')' : ''),
                    'Productos: ' . ($row['products'] !== []
                        ? implode(', ', array_slice($row['products'], 0, $productLimit))
                        : 'sin datos'),
                ];
                if ($tagLimit > 0) {
                    $parts[] = 'Tags: ' . ($row['tags'] !== []
                        ? implode(', ', array_slice($row['tags'], 0, $tagLimit))
                        : 'sin tags');
                }
                if ($reportLimit > 0) {
                    $parts[] = 'Informes: ' . ($row['reports'] !== []
                        ? implode('; ', array_slice($row['reports'], 0, $reportLimit))
                        : 'sin informe');
                }
                if ($summaryLimit > 0) {
                    $parts[] = 'Análisis previo: ' . ($row['summary'] !== ''
                        ? truncate($row['summary'], $summaryLimit)
                        : 'sin análisis');
                }
                return implode(' | ', $parts);
            };

            $variants = [
                ['name' => '', 'products' => 4, 'tags' => 5, 'reports' => 2, 'summary' => 200],
                ['name' => 'compacto', 'products' => 3, 'tags' => 3, 'reports' => 1, 'summary' => 120],
                ['name' => 'mínimo', 'products' => 2, 'tags' => 0, 'reports' => 0, 'summary' => 0],
            ];
            $user = '';
            $contextMode = '';
            foreach ($variants as $variant) {
                $facts = [];
                foreach ($factRows as $row) {
                    $facts[] = $formatFact($row, $variant['products'], $variant['tags'], $variant['reports'], $variant['summary']);
                }
                $candidate = "Contexto: " . $groupLabel . ". "
                    . "CVEs asignados directamente: " . $totalCves . ".\n"
                    . "Debes cubrir los " . $totalCves . " CVEs; no omitas ninguno.\n"
                    . ($variant['name'] !== ''
                        ? "Nota: datos en modo " . $variant['name'] . " para incluir todos los CVEs.\n"
                        : '')
                    . "\nDatos de los CVEs:\n" . implode("\n", $facts)
                    . "\n\nNo menciones CVEs que no estén en esta lista. "
                    . "Si falta un dato, indícalo como «sin datos» y no lo inventes.";
                $user = $candidate;
                $contextMode = $variant['name'];
                if (strlen($candidate) <= 70000) {
                    break;
                }
            }
            if (strlen($system . "\n" . $user) > 90000) {
                json_response([
                    'success' => false,
                    'error'   => 'El grupo tiene ' . $totalCves . ' CVEs y el contexto generado es demasiado grande para el modelo. Reduce el grupo o usa un modelo con más contexto.',
                ], 400);
            }

            if (function_exists('release_session_lock')) {
                release_session_lock();
            }
            @set_time_limit(0);
            // Más CVEs requieren más tokens de salida. El timeout ampliado solo
            // se aplica a este análisis; el resto de llamadas mantiene 120 s.
            $maxTokens = min(6000, max(3000, 2000 + 40 * $totalCves));
            $result = $llm->chat(
                $system,
                $user,
                ['max_tokens' => $maxTokens, 'temperature' => 0.2, 'timeout' => 300],
                $profileId > 0 ? $profileId : null
            );
            if (empty($result['success'])) {
                json_response([
                    'success' => false,
                    'error'   => (string)($result['error'] ?? 'La IA no pudo completar el análisis.'),
                ], 502);
            }

            $content = normalize_ai_markdown((string)($result['content'] ?? ''));
            if ($content === '') {
                json_response(['success' => false, 'error' => 'La IA devolvió un análisis vacío.'], 502);
            }
            // El HTML se genera siempre desde el texto normalizado. Así no se
            // guarda un <pre><code> cuando el modelo envuelve el informe en un
            // fence de Markdown.
            $contentHtml = function_exists('render_ai_markdown')
                ? render_ai_markdown($content)
                : render_markdown($content);
            $model = (string)($result['model'] ?? '');

            CveDatabase::query(
                "INSERT OR REPLACE INTO cve_ai_group_analyses
                 (group_id, generated_at, updated_at, profile_id, model, cve_count, cve_ids,
                  content_text, content_html, generated_by)
                 VALUES (?, datetime('now'), datetime('now'), ?, ?, ?, ?, ?, ?, ?)",
                [
                    $groupId,
                    $profileId > 0 ? $profileId : null,
                    $model !== '' ? $model : null,
                    $totalCves,
                    json_encode($cveIds, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                    $content,
                    $contentHtml,
                    Auth::id(),
                ]
            );

            log_activity('cve.ai_group_priority', [
                'group_id'     => $groupId,
                'cves'         => $totalCves,
                'profile_id'   => $profileId,
                'model'        => $model,
                'context_mode' => $contextMode,
            ]);

            json_response([
                'success' => true,
                'analysis' => [
                    'group_id'     => $groupId,
                    'generated_at' => date('c'),
                    'profile_id'   => $profileId,
                    'model'        => $model,
                    'cve_count'    => $totalCves,
                    'cve_ids'      => $cveIds,
                    'truncated'    => false,
                    'total'        => $totalCves,
                    'context_mode' => $contextMode,
                    'content_text' => $content,
                    'content_html' => $contentHtml,
                ],
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error generando análisis de prioridad', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Cuerpo de un informe para el panel inline de CVEs asignados.
     */
    public function aiReportPanel(array $params = []): void
    {
        Auth::require();

        $id = (int)($params['id'] ?? 0);
        if (!$this->renderAiReportPanel($id)) {
            http_response_code(404);
            echo '<div class="p-4 text-sm text-ink-muted">Informe no encontrado o sin acceso.</div>';
        }
    }

    /**
     * Renderiza el cuerpo de un informe IA como fragmento (sin layout).
     * Devuelve false si no existe o no hay acceso.
     */
    private function renderAiReportPanel(int $id): bool
    {
        $payload = $id > 0 ? $this->aiReportPayload($id) : null;
        if ($payload === null) {
            return false;
        }

        $report = $payload['report'];
        $items = $payload['items'];
        $aiText = $payload['aiText'];
        $sections = $payload['sections'];
        $defender = $payload['defender'] ?? null;
        $perItemMode = !empty($payload['perItemMode']);
        $reportMd = (string)($payload['reportMd'] ?? '');
        $reportWordHtml = (string)($payload['reportWordHtml'] ?? '');
        $interactive = false;
        $isAdmin = Auth::isAdmin();

        echo '<div class="no-print mb-3 flex items-center justify-between gap-2">'
            . '<span class="text-xs text-ink-muted">Informe #' . (int)$id . '</span>'
            . '<a href="' . e(base_url('modules/cve/report-ai/' . (int)$id)) . '" class="text-xs text-primary hover:underline">Abrir informe completo</a>'
            . '</div>';
        require __DIR__ . '/views/_ai_report_body.php';
        return true;
    }

    // ============================================================
    // Sincronización NVD
    // ============================================================

    public function triggerSync(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
            $mode = null;
            if (is_array($input) && isset($input['mode'])) {
                $mode = (string)$input['mode'];
            } elseif (isset($_POST['mode'])) {
                $mode = (string)$_POST['mode'];
            }
            // stream=1: el propio navegador procesará los tramos (descarga
            // continua); no lanzamos el worker HTTP para evitar dos procesos
            // compitiendo por el mismo token.
            $stream = (is_array($input) && !empty($input['stream'])) || !empty($_POST['stream']);

            $mode = in_array($mode, ['auto', 'full', 'kev', 'nvd'], true) ? $mode : 'auto';

            // Acción normal y única: CVE.org (delta + revalidación + completar).
            if ($mode === 'auto') {
                json_response($this->runCatalogUpdate());
            }

            // KEV / EPSS directos: sin job ni NVD.
            if ($mode === 'kev') {
                $sync = new CveSync();
                $kev = $sync->syncKev();
                $epss = $sync->syncEpss();
                json_response([
                    'success'  => true,
                    'done_now' => true,
                    'source'   => 'kev',
                    'message'  => 'CISA KEV y EPSS actualizados.',
                    'counts'   => ['kev' => $kev, 'epss' => $epss],
                ]);
            }

            // Modos NVD (sincronización clásica o reconstrucción).
            $probe = CveClient::fromSettings()->probeNvd();
            if (empty($probe['ok'])) {
                json_response([
                    'success' => false,
                    'error'   => 'NVD no responde (' . (string)$probe['error']
                        . '). Usa «Actualizar catálogo» (CVE.org) o reintenta en unos minutos.',
                ]);
            }

            json_response((new CveSync())->start($mode, !$stream));
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Aplica el delta diario de CVE List V5 (CVE.org) al catálogo.
     * No depende de NVD y no necesita API key.
     */
    private function applyCveListDelta(): array
    {
        try {
            $dl = CveListFeed::downloadDelta();
            if (empty($dl['ok'])) {
                return [
                    'ok'    => false,
                    'error' => (string)($dl['error'] ?? 'No se pudo descargar el delta de CVE List V5.'),
                ];
            }
            $records = CveListFeed::iterateRecords((string)($dl['path'] ?? ''));
            $res = (new CveSync())->applyCveListRecords($records);

            setting_set('cve_list_last_release', (string)($dl['release'] ?? ''));
            setting_set('cve_list_last_run', gmdate('Y-m-d H:i:s'));

            $message = 'CVE.org: ' . (int)$res['checked'] . ' CVEs en el delta ('
                . (int)$res['inserted'] . ' nuevos, ' . (int)$res['updated'] . ' actualizados'
                . ((int)$res['errors'] > 0 ? ', ' . (int)$res['errors'] . ' con error' : '') . ').';

            app_log('info', 'cve', 'Delta de CVE List V5 aplicado', [
                'checked'  => (int)$res['checked'],
                'inserted' => (int)$res['inserted'],
                'updated'  => (int)$res['updated'],
                'skipped'  => (int)$res['skipped'],
                'errors'   => (int)$res['errors'],
                'release'  => (string)($dl['release'] ?? ''),
                'records'  => (int)$res['checked'],
            ]);

            return ['ok' => true, 'message' => $message, 'counts' => $res];
        } catch (Throwable $e) {
            app_log('error', 'cve', 'Error aplicando el delta de CVE List V5', ['error' => $e->getMessage()]);
            return ['ok' => false, 'error' => $e->getMessage()];
        }
    }

    /**
     * Actualización unificada del catálogo desde CVE.org.
     *
     * Es la ÚNICA acción de actualización normal: aplica el delta diario,
     * revalida una tanda del catálogo (CVE.org manda) y completa los CVEs
     * incompletos. Devuelve siempre un resumen, nunca deja la UI sin saber
     * qué ha pasado.
     */
    private function runCatalogUpdate(): array
    {
        if (function_exists('release_session_lock')) {
            release_session_lock();
        }
        @set_time_limit(0);
        @ignore_user_abort(true);

        $source = strtolower((string)setting_get('cve_source', 'cvelist'));
        $parts = [];
        $sync = new CveSync();

        $delta = $this->applyCveListDelta();
        $parts[] = !empty($delta['ok'])
            ? (string)($delta['message'] ?? '')
            : 'CVE.org: ' . (string)($delta['error'] ?? 'no se pudo descargar el delta');

        if ($source !== 'nvd') {
            // Tanda corta y prioritaria (informes + inventario): la petición
            // debe responder en segundos, no en minutos.
            $reval = $sync->refreshPriority(15);
            if ((int)$reval['checked'] > 0) {
                $parts[] = 'Revalidados ' . (int)$reval['updated'] . '/' . (int)$reval['checked'] . ' CVEs prioritarios';
            }
            $enrich = $sync->enrichIncomplete(15);
            if ((int)$enrich['updated'] > 0) {
                $parts[] = 'Completados ' . (int)$enrich['updated'] . ' CVEs incompletos';
            }
        }

        $message = implode('. ', array_filter($parts)) . '.';
        setting_set('cve_list_last_run', gmdate('Y-m-d H:i:s'));
        try {
            CveDatabase::query(
                "UPDATE cve_sync_state
                 SET status = 'idle', message = ?, last_success_at = datetime('now'), updated_at = datetime('now')
                 WHERE id = 1",
                [mb_substr($message, 0, 500)]
            );
        } catch (Throwable $e) {
            // El estado es informativo; no impide la actualización.
        }

        return [
            'success'  => true,
            'done_now' => true,
            'source'   => $source,
            'message'  => $message,
        ];
    }

    /**
     * Descarga continua por web (sin cron ni loopback).
     *
     * Emite NDJSON con el progreso y procesa tramos hasta que el job termina
     * o se agota la ventana de esta petición (~45 s). Si el hosting corta la
     * conexión, el navegador reconecta y el job sigue desde el último cursor.
     */
    public function streamSync(array $params = []): void
    {
        // Autenticación propia para poder responder NDJSON (y 401) en vez de
        // una redirección HTML si la sesión caduca a mitad de la descarga.
        if (!Auth::check() || !Auth::isAdmin()) {
            $this->ndjsonStart();
            http_response_code(401);
            $this->ndjsonEmit(['type' => 'error', 'error' => 'Sesión expirada. Vuelve a iniciar sesión.']);
            exit;
        }
        Csrf::validateOrFail();
        @set_time_limit(0);
        release_session_lock();

        $sync = new CveSync();
        $state = $sync->state();

        $seconds = (int)($_GET['seconds'] ?? $_POST['seconds'] ?? CVE_STEP_SECONDS);
        $seconds = max(10, min((int)CVE_STEP_SECONDS_MAX, $seconds));

        $this->ndjsonStart();

        if (
            !$state
            || !in_array((string)($state['status'] ?? ''), ['queued', 'running'], true)
            || empty($state['token'])
        ) {
            $this->ndjsonEmit([
                'type'  => 'idle',
                'state' => $sync->publicState($state),
            ]);
            exit;
        }

        $token = (string)$state['token'];
        $this->ndjsonEmit(['type' => 'start', 'state' => $sync->publicState($state)]);

        $deadline = microtime(true) + $seconds;
        $emittedError = false;

        try {
            while (microtime(true) < $deadline) {
                $remaining = max(1.0, $deadline - microtime(true));
                $chunk = $sync->runChunk(
                    $token,
                    $remaining,
                    function (array $payload) use (&$emittedError): void {
                        if (($payload['type'] ?? '') === 'error') {
                            $emittedError = true;
                        }
                        $this->ndjsonEmit($payload);
                    }
                );

                if (!empty($chunk['error'])) {
                    if (!$emittedError) {
                        $this->ndjsonEmit([
                            'type'     => 'error',
                            'error'    => (string)$chunk['error'],
                            'error_id' => (int)($chunk['error_id'] ?? 0),
                        ]);
                    }
                    exit;
                }

                if (!empty($chunk['done'])) {
                    $fresh = $sync->state();
                    $this->ndjsonEmit([
                        'type'   => 'done',
                        'state'  => $sync->publicState($fresh),
                        'counts' => $sync->counts(),
                    ]);
                    exit;
                }

                $fresh = $sync->state();
                if ($fresh === null || !hash_equals((string)($fresh['token'] ?? ''), $token)) {
                    $this->ndjsonEmit(['type' => 'done', 'state' => $sync->publicState($fresh)]);
                    exit;
                }
            }

            $this->ndjsonEmit([
                'type'            => 'partial',
                'state'           => $sync->publicState($sync->state()),
                'resume_after_ms' => 200,
            ]);
            exit;
        } catch (Throwable $e) {
            $this->ndjsonEmit(['type' => 'error', 'error' => $e->getMessage()]);
            exit;
        }
    }

    private function ndjsonStart(): void
    {
        header('Content-Type: application/x-ndjson; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('X-Accel-Buffering: no');
        @ini_set('zlib.output_compression', '0');
        @ini_set('output_buffering', '0');
        @ini_set('implicit_flush', '1');
        while (ob_get_level() > 0) {
            @ob_end_flush();
        }
        @ob_implicit_flush(true);
    }

    private function ndjsonEmit(array $payload): void
    {
        echo json_encode(
            $payload,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
        ) . "\n";
        @flush();
    }

    public function syncStatus(array $params = []): void
    {
        Auth::require();

        try {
            json_response((new CveSync())->status());
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Endpoint ligero para el badge global (sin contadores).
     */
    public function syncActive(array $params = []): void
    {
        Auth::require();

        try {
            json_response((new CveSync())->activeStatus());
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Busca CPE en NVD para el formulario de software.
     */
    public function cpeSearch(array $params = []): void
    {
        Auth::requireAdmin();

        $q = trim((string)($_GET['q'] ?? ''));
        if ($this->textLength($q) < 2) {
            json_response(['success' => true, 'results' => []]);
        }

        try {
            $results = CveClient::fromSettings()->searchCpes($q, 20);
            json_response(['success' => true, 'results' => $results]);
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage(), 'results' => []]);
        }
    }

    public function cancelSync(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            json_response((new CveSync())->cancel());
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Fallback manual cuando el hosting no permite el loopback del worker.
     */
    public function stepSync(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();
        @set_time_limit(0);
        release_session_lock();

        try {
            $raw = file_get_contents('php://input');
            $input = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
            $seconds = 0;
            if (is_array($input) && isset($input['seconds'])) {
                $seconds = (int)$input['seconds'];
            } elseif (isset($_POST['seconds'])) {
                $seconds = (int)$_POST['seconds'];
            }

            $sync = new CveSync();
            $state = $sync->state();
            if (!$state || !in_array((string)$state['status'], ['queued', 'running'], true) || empty($state['token'])) {
                json_response(['success' => false, 'error' => 'No hay una sincronización activa.']);
            }

            $token = (string)$state['token'];
            $result = null;

            if ($seconds > 0) {
                // Varios tramos en la misma petición (respaldo sin streaming).
                $deadline = microtime(true) + max(5, min((int)CVE_STEP_SECONDS_MAX, $seconds));
                do {
                    $result = $sync->runChunk($token, max(1.0, $deadline - microtime(true)));
                    if (!empty($result['done']) || !empty($result['error'])) {
                        break;
                    }
                    $state = $sync->state();
                } while (
                    microtime(true) < $deadline
                    && $state !== null
                    && in_array((string)($state['status'] ?? ''), ['queued', 'running'], true)
                    && hash_equals((string)($state['token'] ?? ''), $token)
                );
            } else {
                $result = $sync->runChunk($token);
            }

            $result = is_array($result) ? $result : ['done' => false];
            unset($result['token'], $result['base_url']);
            if (isset($result['state']) && is_array($result['state'])) {
                $result['state'] = $sync->publicState($result['state']);
            }
            json_response([
                'success' => empty($result['error']),
                'result'  => $result,
                'error'   => $result['error'] ?? null,
                'error_id'=> $result['error_id'] ?? 0,
            ]);
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    // ============================================================
    // Informes
    // ============================================================

    public function generateReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }
            json_response($this->createReport($input));
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        }
    }

    public function reportView(array $params = []): void
    {
        Auth::require();

        $id = (int)($params['id'] ?? 0);
        $report = $id > 0 ? $this->getReport($id) : null;
        if ($report === null) {
            http_response_code(404);
        }

        $data = is_array($report['data'] ?? null) ? $report['data'] : [];
        $summary = is_array($report['summary'] ?? null) ? $report['summary'] : [];

        echo $this->page('report', [
            'report'  => $report,
            'data'    => $data,
            'summary' => $summary,
        ]);
    }

    public function reportCsv(array $params = []): void
    {
        Auth::require();

        $id = (int)($params['id'] ?? 0);
        $report = $id > 0 ? $this->getReport($id) : null;
        if ($report === null || !is_array($report['data'] ?? null)) {
            http_response_code(404);
            echo 'Informe no encontrado.';
            return;
        }

        $filename = 'cve-report-' . $id . '-' . date('Ymd-His') . '.csv';
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Cache-Control: no-store, no-cache, must-revalidate');

        $out = fopen('php://output', 'w');
        if ($out === false) {
            return;
        }
        fwrite($out, "\xEF\xBB\xBF");
        fputcsv($out, [
            'Grupo', 'Software', 'Versión', 'Entorno', 'Criticidad', 'Activos',
            'CVE', 'Severidad', 'CVSS', 'EPSS', 'Percentil EPSS',
            'KEV', 'Fecha KEV', 'Vencimiento KEV', 'Ransomware',
            'Publicado', 'Primera detección', 'Coincidencia', 'CPE',
            'Versiones afectadas', 'Descripción', 'Acción requerida', 'URL NVD',
        ], ',', '"', '');

        $softwareSections = is_array($report['data']['software'] ?? null) ? $report['data']['software'] : [];
        foreach ($softwareSections as $section) {
            $affected = is_array($section['cves'] ?? null) ? $section['cves'] : [];
            foreach ($affected as $cve) {
                $versions = is_array($cve['affected_versions'] ?? null) ? $cve['affected_versions'] : [];
                $row = [
                    (string)($section['group'] ?? ''),
                    (string)($section['name'] ?? ''),
                    (string)($section['version'] ?? ''),
                    (string)($section['environment'] ?? ''),
                    (string)($section['criticality'] ?? ''),
                    ($section['asset_count'] ?? null) !== null ? (string)$section['asset_count'] : '',
                    (string)($cve['cve_id'] ?? ''),
                    (string)($cve['severity'] ?? ''),
                    ($cve['cvss'] ?? null) !== null ? (string)$cve['cvss'] : '',
                    ($cve['epss'] ?? null) !== null ? (string)$cve['epss'] : '',
                    ($cve['percentile'] ?? null) !== null ? (string)$cve['percentile'] : '',
                    !empty($cve['kev']) ? 'Sí' : 'No',
                    (string)($cve['kev_date'] ?? ''),
                    (string)($cve['kev_due'] ?? ''),
                    (string)($cve['kev_ransomware'] ?? ''),
                    (string)($cve['published_at'] ?? ''),
                    (string)($cve['first_seen_at'] ?? ''),
                    (string)($cve['version_match'] ?? ''),
                    (string)($cve['matched_cpe'] ?? ''),
                    implode('; ', array_map('strval', $versions)),
                    (string)($cve['description'] ?? ''),
                    (string)($cve['kev_action'] ?? ''),
                    (string)($cve['nvd_url'] ?? ''),
                ];
                fputcsv($out, array_map([$this, 'csvSafe'], $row), ',', '"', '');
            }
        }

        fclose($out);
        exit;
    }

    public function createScheduledReport(array $input): array
    {
        return $this->createReport($input, null);
    }

    // ============================================================
    // Informes de CVE con IA (formato SploitScan)
    // ============================================================

    public function startAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $ids = CveReportAi::normalizeCveIds($input['cve_ids'] ?? '');
            if ($ids === []) {
                json_response([
                    'success' => false,
                    'error'   => 'Introduce al menos un CVE válido con formato CVE-AAAA-NNNN.',
                ], 400);
            }

            // Datos del CVE siempre desde CVE.org: se completa lo que falte y,
            // si el CVE no existe, se crea. Una sola ruta para todo.
            $found = [];
            $missing = [];
            $toRefresh = [];
            $limit = defined('CVE_ORG_ENRICH_LIMIT') ? max(1, (int)CVE_ORG_ENRICH_LIMIT) : 10;
            foreach ($ids as $cveId) {
                $row = CveDatabase::fetchOne(
                    "SELECT cve_id, description, severity, cvss_v3_score, cvss_v2_score, cwe_ids
                     FROM cve_catalog WHERE cve_id = ?",
                    [$cveId]
                );
                $incomplete = $row === null
                    || trim((string)($row['description'] ?? '')) === ''
                    || ($row['cvss_v3_score'] === null && $row['cvss_v2_score'] === null)
                    || trim((string)($row['cwe_ids'] ?? '[]')) === '[]';
                if ($incomplete && count($toRefresh) < $limit) {
                    $toRefresh[] = $cveId;
                }
            }
            if ($toRefresh !== []) {
                try {
                    (new CveSync())->refreshCves($toRefresh);
                } catch (Throwable $e) {
                    app_log('warning', 'cve_ai', 'No se pudieron completar CVEs desde CVE.org', [
                        'cves'  => $toRefresh,
                        'error' => $e->getMessage(),
                    ]);
                }
            }
            foreach ($ids as $cveId) {
                $row = CveDatabase::fetchOne("SELECT cve_id FROM cve_catalog WHERE cve_id = ?", [$cveId]);
                if ($row === null) {
                    $missing[] = $cveId;
                } else {
                    $found[] = $cveId;
                }
            }
            if ($missing !== []) {
                json_response([
                    'success' => false,
                    'error'   => 'No se pudieron obtener de CVE.org ni del catálogo local: ' . implode(', ', $missing)
                        . '. Revisa el identificador o inténtalo de nuevo en unos minutos.',
                ], 400);
            }

            $noAi = !empty($input['no_ai']);
            $tags = CveReportAi::normalizeTags($input['tags'] ?? []);
            $mode = ((string)($input['mode'] ?? 'extended')) === 'summary' ? 'summary' : 'extended';
            $profileId = (int)($input['profile_id'] ?? 0);
            if ($profileId <= 0) {
                $profileId = (int)(llm_task_profile('cve_report') ?? 0);
            }
            if (!$noAi) {
                $llm = class_exists('Module_Llm') ? new Module_Llm() : null;
                if ($llm === null || !$llm->isConfigured($profileId > 0 ? $profileId : null)) {
                    json_response([
                        'success' => false,
                        'error'   => 'La IA no está configurada. Añade un perfil en Admin → APIs o marca «Solo datos locales».',
                    ], 400);
                }
            }

            // Un informe independiente por CVE: cada uno se puede mover a su
            // empresa/grupo y la lista muestra una entrada por CVE.
            $reportIds = CveDatabase::transaction(function () use ($found, $profileId, $noAi, $tags, $mode): array {
                $ids = [];
                foreach ($found as $cveId) {
                    $created = $this->queueAiReport([$cveId], $profileId, $noAi, null, $tags, $mode);
                    $ids[] = (int)$created['report_id'];
                }
                return $ids;
            });
            $firstId = (int)($reportIds[0] ?? 0);
            $useFpm = function_exists('fastcgi_finish_request');
            $result = [
                'success'    => true,
                'report_id'  => $firstId,
                'report_ids' => $reportIds,
                'count'      => count($reportIds),
                'status'     => 'pending',
                'no_ai'      => $noAi,
                'defender'   => false,
                'queued'     => !$noAi,
                'worker'     => $useFpm ? 'fpm' : 'none',
                'url'        => base_url('modules/cve/report-ai/' . $firstId),
            ];
            app_log('info', 'cve_ai', 'Informes individuales creados', [
                'ids'    => $reportIds,
                'cves'   => $found,
                'no_ai'  => $noAi,
                'profile'=> $profileId,
            ]);
            log_activity('cve.ai_report_created', [
                'report_id'  => $firstId,
                'report_ids' => $reportIds,
                'cves'       => $found,
            ]);

            // La cola se drena en el SERVIDOR: el navegador solo observa. Con
            // PHP-FPM se responde 202 y se sigue trabajando en este proceso
            // (si se cierra la pestaña, la cola continúa). Sin FPM queda para
            // el worker/cron y el botón «Generar pendientes».
            if (!$noAi && $useFpm) {
                @ignore_user_abort(true);
                @set_time_limit(0);
                if (function_exists('release_session_lock')) {
                    release_session_lock();
                }
                json_response_continue($result, 202);
                try {
                    CveReportAi::runQueue('cve-queue');
                } catch (Throwable $e) {
                    app_log('error', 'cve_ai', 'Error drenando la cola de informes', ['error' => $e->getMessage()]);
                }
                exit;
            }

            json_response($result);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error creando el informe', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        }
    }

    /**
     * Ejecuta el informe en la propia petición HTTP (sin worker ni loopback).
     * El navegador espera la respuesta y, si el proxy la corta, el trabajo
     * continúa gracias a ignore_user_abort() y el JS cae a polling.
     */
    public function runAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $id = (int)($params['id'] ?? 0);
        if ($id <= 0) {
            json_response(['success' => false, 'error' => 'Informe no válido.'], 400);
        }

        app_log('info', 'cve_ai', 'Petición de ejecución recibida', [
            'id'      => $id,
            'ajax'    => is_ajax(),
            'request' => ($_SERVER['REQUEST_METHOD'] ?? '') . ' ' . ($_SERVER['REQUEST_URI'] ?? ''),
        ]);

        // La llamada a la IA puede tardar: liberar la sesión y ampliar el límite.
        if (function_exists('release_session_lock')) {
            release_session_lock();
        }
        @set_time_limit(0);
        @ignore_user_abort(true);

        try {
            $result = CveReportAi::runById($id);
            $result['item_errors'] = $this->failedItemErrors($id);
            $result['url'] = base_url('modules/cve/report-ai/' . $id);
            json_response($result);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error ejecutando el informe', ['id' => $id, 'error' => $e->getMessage()]);
            json_response([
                'success'     => false,
                'id'          => $id,
                'status'      => 'error',
                'error'       => $e->getMessage(),
                'item_errors' => [],
                'url'         => base_url('modules/cve/report-ai/' . $id),
            ], 500);
        }
    }

    /**
     * Drena la cola de informes pendientes en el servidor (botón «Generar
     * pendientes» y worker/cron). Respeta el cerrojo único de IA.
     *
     * Con PHP-FPM responde 202 al instante y sigue trabajando en este mismo
     * proceso: un drenado largo ya no provoca un 524 del proxy. Sin FPM se
     * procesa un lote pequeño por petición y el navegador vuelve a pedir.
     */
    public function runAiQueue(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $useFpm = function_exists('fastcgi_finish_request');
        $pending = $this->countPendingAiReports();

        if ($useFpm) {
            @ignore_user_abort(true);
            @set_time_limit(0);
            if (function_exists('release_session_lock')) {
                release_session_lock();
            }

            // La respuesta sale ya: el proxy no espera al drenado.
            json_response_continue([
                'success' => true,
                'queued'  => true,
                'worker'  => 'fpm',
                'pending' => $pending,
            ], 202);

            try {
                CveReportAi::runQueue('cve-queue');
            } catch (Throwable $e) {
                app_log('error', 'cve_ai', 'Error drenando la cola de informes', ['error' => $e->getMessage()]);
            }
            exit;
        }

        if (function_exists('release_session_lock')) {
            release_session_lock();
        }
        @set_time_limit(0);
        @ignore_user_abort(true);

        try {
            // Sin FPM el trabajo no puede continuar tras la respuesta: lote
            // acotado para no superar el tiempo del proxy.
            $res = CveReportAi::runQueue('cve-queue', 2);
            $res['pending'] = $this->countPendingAiReports();
            $res['worker'] = 'inline';
            json_response($res);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error drenando la cola de informes', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /** Informes todavía en cola (para el botón y el estado del cerrojo). */
    private function countPendingAiReports(): int
    {
        try {
            $row = CveDatabase::fetchOne(
                "SELECT COUNT(*) AS c FROM cve_ai_reports WHERE status IN ('pending','running')"
            );
            return (int)($row['c'] ?? 0);
        } catch (Throwable $e) {
            return 0;
        }
    }

    /**
     * Recrea en lote los informes seleccionados: los reencola (pending), los
     * marca para regeneración completa y drena la cola en el servidor.
     *
     * Una sola petición para N informes; se procesan 1 a 1 en la cola. Con
     * FPM responde 202 y sigue trabajando en su proceso; sin FPM el navegador
     * pide el drenado (cada llamada es corta).
     */
    public function recreateAiReportsBulk(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $raw = file_get_contents('php://input');
        $input = json_decode((string)$raw, true);
        if (!is_array($input)) {
            $input = $_POST;
        }

        $ids = [];
        foreach ((array)($input['ids'] ?? []) as $id) {
            $id = (int)$id;
            if ($id > 0) {
                $ids[$id] = true;
            }
        }
        $ids = array_slice(array_keys($ids), 0, 200);
        if ($ids === []) {
            json_response(['success' => false, 'error' => 'Selecciona al menos un informe.'], 400);
        }

        $profileId = max(0, (int)($input['profile_id'] ?? 0));
        $regenerateAll = !array_key_exists('regenerate_all', $input) || !empty($input['regenerate_all']);

        $queued = 0;
        $skipped = 0;
        foreach ($ids as $id) {
            $row = CveDatabase::fetchOne("SELECT id, status FROM cve_ai_reports WHERE id = ?", [$id]);
            if ($row === null || in_array((string)$row['status'], ['pending', 'running'], true)) {
                $skipped++;
                continue;
            }

            $token = bin2hex(random_bytes(24));
            CveDatabase::update(
                "UPDATE cve_ai_reports
                 SET status = 'pending', token = ?, ai_profile_id = ?, ai_error = NULL, ai_model = NULL,
                     ai_text = NULL, content_text = NULL, finished_at = NULL, started_at = NULL,
                     processed_items = 0, updated_at = datetime('now')
                 WHERE id = ?",
                [$token, $profileId > 0 ? $profileId : null, $id]
            );
            CveDatabase::query(
                $regenerateAll
                    ? "UPDATE cve_ai_report_items
                       SET status = 'pending', ai_error = NULL, ai_text = NULL, sections_json = NULL,
                           ai_model = NULL, started_at = NULL, finished_at = NULL
                       WHERE report_id = ?"
                    : "UPDATE cve_ai_report_items
                       SET status = 'pending', ai_error = NULL, ai_text = NULL, sections_json = NULL,
                           ai_model = NULL, started_at = NULL, finished_at = NULL
                       WHERE report_id = ? AND status IN ('error','running','pending')",
                [$id]
            );
            $queued++;
        }

        app_log('info', 'cve_ai', 'Informes reencolados en lote', [
            'selected' => count($ids),
            'queued'   => $queued,
            'skipped'  => $skipped,
            'profile'  => $profileId,
        ]);
        log_activity('cve.ai_reports_recreated', [
            'selected' => count($ids),
            'queued'   => $queued,
            'profile_id' => $profileId,
        ]);

        $ack = [
            'success' => true,
            'queued'  => $queued,
            'skipped' => $skipped,
            'pending' => $queued,
            'worker'  => function_exists('fastcgi_finish_request') ? 'fpm' : 'none',
        ];

        if (function_exists('fastcgi_finish_request')) {
            @ignore_user_abort(true);
            @set_time_limit(0);
            if (function_exists('release_session_lock')) {
                release_session_lock();
            }
            json_response_continue($ack, 202);
            try {
                CveReportAi::runQueue('cve-queue');
            } catch (Throwable $e) {
                app_log('error', 'cve_ai', 'Error drenando la cola de informes', ['error' => $e->getMessage()]);
            }
            exit;
        }

        json_response($ack);
    }

    /**
     * Motivos reales de los análisis que fallaron en un informe (para que la
     * pantalla no se quede en «N con error» sin explicar por qué).
     *
     * @return array<int,array{cve_id:string,error:string}>
     */
    private function failedItemErrors(int $reportId, int $limit = 10): array
    {
        if ($reportId <= 0) {
            return [];
        }
        try {
            $rows = CveDatabase::fetchAll(
                "SELECT cve_id, ai_error FROM cve_ai_report_items
                 WHERE report_id = ? AND status = 'error'
                 ORDER BY position, id LIMIT ?",
                [$reportId, max(1, min(50, $limit))]
            );
        } catch (Throwable $e) {
            return [];
        }

        $out = [];
        foreach ($rows as $row) {
            $error = trim((string)($row['ai_error'] ?? ''));
            if ($error === '') {
                continue;
            }
            $out[] = [
                'cve_id' => (string)($row['cve_id'] ?? ''),
                'error'  => truncate($error, 400),
            ];
        }
        return $out;
    }

    public function retryAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $id = (int)($params['id'] ?? 0);
            $row = $id > 0 ? CveDatabase::fetchOne("SELECT * FROM cve_ai_reports WHERE id = ?", [$id]) : null;
            if ($row === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $ids = safe_json_decode((string)($row['cve_ids'] ?? ''), []);
            if (!is_array($ids) || $ids === []) {
                json_response(['success' => false, 'error' => 'El informe no tiene CVEs válidos.'], 400);
            }

            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $profileId = max(0, (int)($input['profile_id'] ?? 0));
            $regenerateAll = !empty($input['regenerate_all']);
            $profileName = 'Automático';
            if ($profileId > 0) {
                $profile = llm_profile_get($profileId);
                if ($profile === null) {
                    json_response(['success' => false, 'error' => 'El perfil de IA seleccionado no existe.'], 400);
                }
                $profileName = (string)($profile['name'] ?? ('Perfil #' . $profileId));
            }

            $oldProfileId = (int)($row['ai_profile_id'] ?? 0);
            $token = bin2hex(random_bytes(24));
            CveDatabase::update(
                "UPDATE cve_ai_reports
                 SET status = 'pending', token = ?, ai_profile_id = ?, ai_error = NULL, ai_model = NULL,
                     ai_text = NULL, content_text = NULL, finished_at = NULL, started_at = NULL,
                     processed_items = 0
                 WHERE id = ?",
                [$token, $profileId > 0 ? $profileId : null, $id]
            );

            if ($regenerateAll) {
                // Regenerar todos los CVEs del informe.
                CveDatabase::query(
                    "UPDATE cve_ai_report_items
                     SET status = 'pending', ai_error = NULL, ai_text = NULL, sections_json = NULL,
                         ai_model = NULL, started_at = NULL, finished_at = NULL
                     WHERE report_id = ?",
                    [$id]
                );
            } else {
                // Reintentar solo los análisis que no terminaron; los «done» se conservan.
                CveDatabase::query(
                    "UPDATE cve_ai_report_items
                     SET status = 'pending', ai_error = NULL, ai_text = NULL, sections_json = NULL,
                         ai_model = NULL, started_at = NULL, finished_at = NULL
                     WHERE report_id = ? AND status IN ('error','running','pending')",
                    [$id]
                );
            }

            app_log('info', 'cve_ai', 'Informe reencolado', [
                'id'             => $id,
                'old_profile_id' => $oldProfileId,
                'profile_id'     => $profileId,
                'profile'        => $profileName,
                'regenerate_all' => $regenerateAll,
            ]);
            log_activity('cve.ai_report_retried', [
                'report_id'      => $id,
                'old_profile_id' => $oldProfileId,
                'profile_id'     => $profileId,
                'profile'        => $profileName,
                'regenerate_all' => $regenerateAll,
            ]);

            json_response([
                'success'        => true,
                'report_id'      => $id,
                'status'         => 'pending',
                'profile_id'     => $profileId,
                'profile_name'   => $profileName,
                'regenerate_all' => $regenerateAll,
                'url'            => base_url('modules/cve/report-ai/' . $id),
            ]);
        } catch (Throwable $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        }
    }

    public function aiReportStatus(array $params = []): void
    {
        // Nunca redirigir a HTML: el cliente espera JSON.
        if (!Auth::check()) {
            json_response(['success' => false, 'error' => 'Sesión caducada. Recarga la página.'], 401);
        }

        try {
            $id = (int)($params['id'] ?? 0);
            $row = $id > 0
                ? CveDatabase::fetchOne(
                    "SELECT id, status, ai_error, created_at, started_at, defender_json,
                            mode, processed_items, total_items
                     FROM cve_ai_reports WHERE id = ?",
                    [$id]
                )
                : null;
            if ($row === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }
            if (!empty($row['defender_json']) && !Auth::isAdmin()) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            // Autosalud: ni «pending» ni «running» deben quedarse eternos.
            $currentStatus = (string)$row['status'];
            if (in_array($currentStatus, ['pending', 'running'], true)) {
                $ref = $currentStatus === 'running' && !empty($row['started_at'])
                    ? (string)$row['started_at']
                    : (string)($row['created_at'] ?? '');
                $started = strtotime(str_contains($ref, 'Z') ? $ref : $ref . ' UTC');
                $limit = $currentStatus === 'running'
                    ? (((string)($row['mode'] ?? 'extended')) === 'extended' ? 3600 : 1800)
                    : 600;

                if ($started !== false && (time() - $started) > $limit) {
                    $message = $currentStatus === 'running'
                        ? 'La generación no terminó a tiempo. Puedes reintentarlo.'
                        : 'El informe no llegó a ejecutarse (10 minutos en cola). Pulsa Reintentar.';
                    CveDatabase::query(
                        "UPDATE cve_ai_reports
                         SET status = 'error', ai_error = ?, token = NULL, finished_at = datetime('now')
                         WHERE id = ? AND status = ?",
                        [$message, $id, $currentStatus]
                    );
                    $row['status'] = 'error';
                    $row['ai_error'] = $message;
                    app_log('warning', 'cve_ai', 'Informe atascado marcado como error', [
                        'id'     => $id,
                        'status' => $currentStatus,
                        'min'    => (int)round((time() - $started) / 60),
                    ]);
                }
            }

            $failedItems = (int)(CveDatabase::fetchOne(
                "SELECT COUNT(*) AS c FROM cve_ai_report_items WHERE report_id = ? AND status = 'error'",
                [$id]
            )['c'] ?? 0);
            $totalItems = (int)($row['total_items'] ?? 0);
            $processedItems = (int)($row['processed_items'] ?? 0);

            json_response([
                'success'   => true,
                'report_id' => $id,
                'status'    => (string)$row['status'],
                'error'     => (string)($row['ai_error'] ?? ''),
                'item_errors' => $this->failedItemErrors($id),
                'mode'      => (string)($row['mode'] ?? 'extended'),
                'processed' => $processedItems,
                'total'     => $totalItems,
                'failed'    => $failedItems,
                'progress'  => $totalItems > 0 ? min(100, (int)round($processedItems * 100 / $totalItems)) : 0,
                'url'       => base_url('modules/cve/report-ai/' . $id),
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error consultando el estado', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => 'Error interno: ' . $e->getMessage()], 500);
        }
    }

    public function aiReportView(array $params = []): void
    {
        Auth::require();

        $id = (int)($params['id'] ?? 0);
        $data = $this->aiReportPayload($id);
        if ($data !== null) {
            $data['isAdmin'] = Auth::isAdmin();
        }

        if (!empty($_GET['partial'])) {
            // Documento aislado para inyectarlo en el panel derecho del workspace.
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            if ($data === null) {
                http_response_code(404);
                echo '<div class="p-6 text-sm text-danger">Informe no encontrado.</div>';
                return;
            }
            extract($data);
            $interactive = true;
            require __DIR__ . '/views/_ai_report_body.php';
            return;
        }

        if ($data === null) {
            http_response_code(404);
            $data = [
                'report'      => null,
                'items'       => [],
                'aiText'      => '',
                'sections'    => [],
                'defender'    => null,
                'perItemMode' => false,
                'isAdmin'     => Auth::isAdmin(),
            ];
        }

        echo $this->page('ai_report', $data);
    }

    public function cancelAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $id = (int)($params['id'] ?? 0);
            $row = $id > 0 ? CveDatabase::fetchOne("SELECT id, status FROM cve_ai_reports WHERE id = ?", [$id]) : null;
            if ($row === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $updated = CveDatabase::update(
                "UPDATE cve_ai_reports
                 SET status = 'canceled', token = NULL, finished_at = datetime('now'),
                     ai_error = 'Cancelado por el usuario.'
                 WHERE id = ? AND status IN ('pending','running')",
                [$id]
            );

            if ($updated === 0) {
                json_response([
                    'success' => false,
                    'id'      => $id,
                    'status'  => (string)$row['status'],
                    'error'   => 'El informe ya había terminado (' . (string)$row['status'] . ').',
                ], 409);
            }

            app_log('info', 'cve_ai', 'Informe cancelado', ['id' => $id]);
            json_response(['success' => true, 'id' => $id, 'status' => 'canceled']);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error cancelando el informe', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    public function deleteAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $id = (int)($params['id'] ?? 0);
            $row = $id > 0
                ? CveDatabase::fetchOne("SELECT id, status, cve_ids FROM cve_ai_reports WHERE id = ?", [$id])
                : null;
            if ($row === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            // Si sigue en curso, invalidar el resultado antes de borrar.
            CveDatabase::query(
                "UPDATE cve_ai_reports SET status = 'canceled', token = NULL
                 WHERE id = ? AND status IN ('pending','running')",
                [$id]
            );
            CveDatabase::query("DELETE FROM cve_ai_reports WHERE id = ?", [$id]);

            app_log('info', 'cve_ai', 'Informe eliminado', [
                'id'     => $id,
                'status' => (string)$row['status'],
                'cves'   => (string)($row['cve_ids'] ?? ''),
            ]);

            json_response(['success' => true, 'id' => $id]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error eliminando el informe', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Elimina varios informes con IA de una vez.
     */
    public function deleteAiReportsBulk(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $ids = $this->normalizeItemIds($input['ids'] ?? []);
            if ($ids === []) {
                json_response(['success' => false, 'error' => 'Selecciona al menos un informe.'], 400);
            }

            $deleted = 0;
            $skipped = 0;
            foreach ($ids as $id) {
                $row = CveDatabase::fetchOne(
                    "SELECT id, status, cve_ids FROM cve_ai_reports WHERE id = ?",
                    [$id]
                );
                if ($row === null) {
                    $skipped++;
                    continue;
                }

                // Si sigue en curso, invalidar el resultado antes de borrar.
                CveDatabase::query(
                    "UPDATE cve_ai_reports SET status = 'canceled', token = NULL
                     WHERE id = ? AND status IN ('pending','running')",
                    [$id]
                );
                CveDatabase::query("DELETE FROM cve_ai_reports WHERE id = ?", [$id]);
                $deleted++;
            }

            app_log('info', 'cve_ai', 'Informes eliminados en lote', [
                'ids'     => $ids,
                'deleted' => $deleted,
                'skipped' => $skipped,
            ]);
            log_activity('cve.ai_reports_deleted_bulk', [
                'ids'     => $ids,
                'deleted' => $deleted,
            ]);

            json_response([
                'success' => true,
                'deleted' => $deleted,
                'skipped' => $skipped,
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error eliminando informes en lote', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Actualiza los datos del informe desde el catálogo local y, si han
     * cambiado, incrementa la revisión y lo vuelve a encolar.
     */
    public function refreshAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $id = (int)($params['id'] ?? 0);
            $row = $id > 0 ? CveDatabase::fetchOne("SELECT * FROM cve_ai_reports WHERE id = ?", [$id]) : null;
            if ($row === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $status = (string)($row['status'] ?? '');
            if (in_array($status, ['pending', 'running'], true)) {
                json_response([
                    'success' => false,
                    'error'   => 'El informe está en curso. Espera a que termine o cancélalo.',
                ], 409);
            }

            $ids = safe_json_decode((string)($row['cve_ids'] ?? ''), []);
            if (!is_array($ids) || $ids === []) {
                json_response(['success' => false, 'error' => 'El informe no tiene CVEs válidos.'], 400);
            }

            // Datos frescos de CVE.org para los CVEs del informe (máx. 25 para
            // no eternizar la actualización): CVE.org manda en los datos.
            try {
                (new CveSync())->refreshCves(array_slice(array_values($ids), 0, 25));
            } catch (Throwable $e) {
                app_log('warning', 'cve_ai', 'No se pudieron refrescar los CVEs del informe', [
                    'id'    => $id,
                    'error' => $e->getMessage(),
                ]);
            }

            try {
                CveExploit::enrich($ids);
            } catch (Throwable $e) {
                app_log('warning', 'cve_exploit', 'No se pudieron actualizar los exploits', [
                    'id'    => $id,
                    'error' => $e->getMessage(),
                ]);
            }

            $items = CveReportAi::buildData($ids);
            if ($items === []) {
                json_response(['success' => false, 'error' => 'Ninguno de los CVEs está en el catálogo local.'], 400);
            }

            // Traducir descripciones/acciones KEV pendientes antes de comparar:
            // así «Actualizar» incorpora la traducción a informes antiguos.
            if (empty($row['no_ai'])) {
                $profileId = (int)($row['ai_profile_id'] ?? 0);
                $llm = class_exists('Module_Llm') ? new Module_Llm() : null;
                if ($llm !== null && $llm->isConfigured($profileId > 0 ? $profileId : null)) {
                    CveReportAi::ensureSpanishTexts($items, $profileId > 0 ? $profileId : null);
                }
            }

            $newJson = json_encode($items, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            if ($newJson === false) {
                json_response(['success' => false, 'error' => 'No se pudieron serializar los datos.'], 500);
            }

            $changed = ((string)($row['data_json'] ?? '')) !== $newJson;

            // Exposición de Defender: se recalcula y también cuenta como cambio.
            $defenderSave = $row['defender_json'] ?? null;
            if (!empty($row['defender_json'])) {
                $oldDefender = safe_json_decode((string)$row['defender_json'], []);
                if (!is_array($oldDefender)) {
                    $oldDefender = [];
                }
                $newDefender = $this->buildDefenderContext(
                    $ids,
                    (int)($oldDefender['tenant_id'] ?? 0),
                    (string)($oldDefender['tenant_name'] ?? '')
                );
                $newDefenderJson = json_encode(
                    $newDefender,
                    JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
                );
                if ($newDefenderJson !== false) {
                    $oldCves = is_array($oldDefender['cves'] ?? null) ? $oldDefender['cves'] : [];
                    if ($this->encodeJson($newDefender['cves']) !== $this->encodeJson($oldCves)) {
                        $changed = true;
                        $defenderSave = $newDefenderJson;
                    }
                }
            }

            // Sin cambios y ya está listo: no se gasta ninguna llamada a la IA.
            if (!$changed && $status === 'done') {
                json_response([
                    'success'  => true,
                    'id'       => $id,
                    'changed'  => false,
                    'status'   => 'done',
                    'revision' => (int)($row['revision'] ?? 1),
                    'message'  => 'Sin cambios desde la última versión.',
                ]);
            }

            $token = bin2hex(random_bytes(24));

            if ($changed) {
                CveDatabase::update(
                    "UPDATE cve_ai_reports
                     SET data_json = ?, defender_json = ?, status = 'pending', token = ?, ai_error = NULL,
                         started_at = NULL, finished_at = NULL, updated_at = NULL,
                         processed_items = 0, revision = revision + 1
                     WHERE id = ?",
                    [$newJson, $defenderSave, $token, $id]
                );
            } else {
                // Mismos datos (error/cancelado): reintento sin subir revisión.
                CveDatabase::update(
                    "UPDATE cve_ai_reports
                     SET status = 'pending', token = ?, ai_error = NULL,
                         started_at = NULL, finished_at = NULL, processed_items = 0
                     WHERE id = ?",
                    [$token, $id]
                );
            }

            // Actualizar implica recalcular los análisis individuales.
            CveDatabase::query(
                "UPDATE cve_ai_report_items
                 SET status = 'pending', ai_error = NULL, sections_json = NULL, ai_text = NULL
                 WHERE report_id = ?",
                [$id]
            );

            app_log('info', 'cve_ai', 'Informe actualizado desde el catálogo', [
                'id'      => $id,
                'changed' => $changed,
                'cves'    => $ids,
            ]);

            json_response([
                'success'  => true,
                'id'       => $id,
                'changed'  => $changed,
                'status'   => 'pending',
                'revision' => $changed ? (int)($row['revision'] ?? 1) + 1 : (int)($row['revision'] ?? 1),
                'message'  => $changed
                    ? 'Datos actualizados; se regenerará el análisis.'
                    : 'Sin cambios en los datos; se regenerará el análisis.',
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error actualizando el informe', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Resuelve el destino de un informe: un grupo existente o uno nuevo.
     * Devuelve ['id' => int, 'name' => string]. El id 0 significa «sin grupo».
     *
     * @return array{id:int,name:string}
     */
    private function resolveReportGroup(
        int $groupId,
        string $newName,
        string $newKind = 'application',
        string $source = 'report'
    ): array {
        $newKind = strtolower(trim($newKind));
        if (!in_array($newKind, ['company', 'application'], true)) {
            $newKind = 'application';
        }

        if ($newName !== '') {
            if ($this->textLength($newName) > 120) {
                throw new InvalidArgumentException('El nombre del grupo es demasiado largo (máximo 120).');
            }
            $existing = CveDatabase::fetchOne(
                "SELECT id, name FROM software_groups
                 WHERE lower(name) = lower(?) AND kind = ?
                 ORDER BY id LIMIT 1",
                [$newName, $newKind]
            );
            if ($existing !== null) {
                return ['id' => (int)$existing['id'], 'name' => (string)$existing['name']];
            }
            $id = CveDatabase::insert(
                "INSERT INTO software_groups (name, parent_id, position, kind, company_id)
                 VALUES (?, NULL, 0, ?, NULL)",
                [$newName, $newKind]
            );
            log_activity('cve.group_created', [
                'id'     => $id,
                'name'   => $newName,
                'kind'   => $newKind,
                'from'   => $source,
            ]);
            return ['id' => $id, 'name' => $newName];
        }

        if ($groupId > 0) {
            $group = CveDatabase::fetchOne("SELECT id, name, kind FROM software_groups WHERE id = ?", [$groupId]);
            if ($group === null) {
                throw new InvalidArgumentException('El grupo seleccionado no existe.');
            }
            if (!in_array((string)($group['kind'] ?? 'application'), ['company', 'application'], true)) {
                throw new InvalidArgumentException('El grupo seleccionado no es válido.');
            }
            return ['id' => (int)$group['id'], 'name' => (string)$group['name']];
        }

        return ['id' => 0, 'name' => ''];
    }

    /**
     * Asigna el informe a una empresa o a un grupo de aplicaciones (lo crea si no existe).
     */
    public function assignAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $id = (int)($params['id'] ?? 0);
            $row = $id > 0
                ? CveDatabase::fetchOne("SELECT id, group_id FROM cve_ai_reports WHERE id = ?", [$id])
                : null;
            if ($row === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $oldGroupId = (int)($row['group_id'] ?? 0);
            // Informes antiguos: asegurar las filas por CVE antes de asignar.
            CveReportAi::ensureReportItems($id);

            $groupId = (int)($input['group_id'] ?? 0);
            $newName = trim((string)($input['new_group'] ?? ''));
            $newKind = (string)($input['new_group_kind'] ?? 'application');

            app_log('info', 'cve_ai', 'Asignación de grupo solicitada', [
                'id'             => $id,
                'group_id'       => $groupId,
                'new_group'      => $newName,
                'new_group_kind' => $newKind,
            ]);

            $target = $this->resolveReportGroup($groupId, $newName, $newKind, 'report');
            $groupId = $target['id'];
            $groupName = $target['name'];

            CveDatabase::update(
                "UPDATE cve_ai_reports SET group_id = ? WHERE id = ?",
                [$groupId > 0 ? $groupId : null, $id]
            );
            if ($groupId > 0) {
                if ($oldGroupId > 0 && $oldGroupId !== $groupId) {
                    // Mueve los CVEs que heredaban el grupo anterior; conserva
                    // los que tenían un grupo propio distinto.
                    CveDatabase::query(
                        "UPDATE cve_ai_report_items SET group_id = ?, updated_at = datetime('now')
                         WHERE report_id = ? AND (group_id IS NULL OR group_id = ?)",
                        [$groupId, $id, $oldGroupId]
                    );
                } else {
                    // Los CVEs sin grupo propio heredan el grupo del informe.
                    CveDatabase::query(
                        "UPDATE cve_ai_report_items SET group_id = ?, updated_at = datetime('now')
                         WHERE report_id = ? AND group_id IS NULL",
                        [$groupId, $id]
                    );
                }
            } elseif ($oldGroupId > 0) {
                // El informe pasa a «sin grupo»: se limpia el grupo heredado.
                CveDatabase::query(
                    "UPDATE cve_ai_report_items SET group_id = NULL, updated_at = datetime('now')
                     WHERE report_id = ? AND group_id = ?",
                    [$id, $oldGroupId]
                );
            }

            app_log('info', 'cve_ai', 'Informe asignado a grupo', [
                'id'    => $id,
                'group' => $groupName,
            ]);

            json_response([
                'success'    => true,
                'id'         => $id,
                'group_id'   => $groupId,
                'group_name' => $groupName,
            ]);
        } catch (InvalidArgumentException $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error asignando el informe', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Aplica tags a los CVEs seleccionados de un informe.
     */
    public function updateAiItemTags(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $reportId = (int)($input['report_id'] ?? 0);
            $report = $reportId > 0
                ? CveDatabase::fetchOne("SELECT id FROM cve_ai_reports WHERE id = ?", [$reportId])
                : null;
            if ($report === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $itemIds = $this->normalizeItemIds($input['item_ids'] ?? []);
            if ($itemIds === []) {
                json_response(['success' => false, 'error' => 'Selecciona al menos un CVE.'], 400);
            }

            $tags = CveReportAi::normalizeTags($input['tags'] ?? []);
            $append = !empty($input['append']);
            $updated = 0;

            foreach ($itemIds as $itemId) {
                $item = CveDatabase::fetchOne(
                    "SELECT id, tags FROM cve_ai_report_items WHERE id = ? AND report_id = ?",
                    [$itemId, $reportId]
                );
                if ($item === null) {
                    continue;
                }
                $newTags = $append
                    ? array_merge(CveReportAi::decodeTags((string)($item['tags'] ?? '')), $tags)
                    : $tags;
                CveDatabase::update(
                    "UPDATE cve_ai_report_items SET tags = ?, updated_at = datetime('now')
                     WHERE id = ? AND report_id = ?",
                    [CveReportAi::tagsJson($newTags), $itemId, $reportId]
                );
                $updated++;
            }

            log_activity('cve.ai_report_items_tagged', [
                'report_id' => $reportId,
                'items'     => $itemIds,
                'tags'      => $tags,
            ]);

            json_response([
                'success' => true,
                'updated' => $updated,
                'tags'    => $tags,
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error etiquetando CVEs', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Envía los CVEs seleccionados de un informe a un grupo de aplicaciones.
     */
    public function assignAiReportItems(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $reportId = (int)($input['report_id'] ?? 0);
            $report = $reportId > 0
                ? CveDatabase::fetchOne("SELECT id FROM cve_ai_reports WHERE id = ?", [$reportId])
                : null;
            if ($report === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $itemIds = $this->normalizeItemIds($input['item_ids'] ?? []);
            if ($itemIds === []) {
                json_response(['success' => false, 'error' => 'Selecciona al menos un CVE.'], 400);
            }

            $groupId = (int)($input['group_id'] ?? 0);
            $newName = trim((string)($input['new_group'] ?? ''));
            $newKind = (string)($input['new_group_kind'] ?? 'application');

            app_log('info', 'cve_ai', 'Asignación de grupo a CVEs solicitada', [
                'report_id'      => $reportId,
                'items'          => $itemIds,
                'group_id'       => $groupId,
                'new_group'      => $newName,
                'new_group_kind' => $newKind,
            ]);

            $target = $this->resolveReportGroup($groupId, $newName, $newKind, 'report_items');
            $groupId = $target['id'];
            $groupName = $target['name'];

            $updated = 0;
            foreach ($itemIds as $itemId) {
                $updated += CveDatabase::update(
                    "UPDATE cve_ai_report_items SET group_id = ?, updated_at = datetime('now')
                     WHERE id = ? AND report_id = ?",
                    [$groupId > 0 ? $groupId : null, $itemId, $reportId]
                );
            }

            app_log('info', 'cve_ai', 'CVEs enviados a grupo', [
                'report_id' => $reportId,
                'items'     => $itemIds,
                'group'     => $groupName,
            ]);

            json_response([
                'success'    => true,
                'group_id'   => $groupId,
                'group_name' => $groupName,
                'updated'    => $updated,
            ]);
        } catch (InvalidArgumentException $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error enviando CVEs a grupo', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Crea tareas de Remediación para los CVEs seleccionados de un informe IA.
     *
     * La organización se resuelve, en orden: creada/vinculada desde la empresa,
     * vinculada a la empresa de los ítems, org elegida, o la única existente.
     * Las tareas son idempotentes (una por organización + CVE).
     */
    public function sendAiReportToRemediation(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $id = (int)($params['id'] ?? 0);
            $report = $id > 0
                ? CveDatabase::fetchOne("SELECT id FROM cve_ai_reports WHERE id = ?", [$id])
                : null;
            if ($report === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $sendAll = !empty($input['all']);
            $itemIds = $this->normalizeItemIds($input['item_ids'] ?? []);
            if (!$sendAll && $itemIds === []) {
                json_response(['success' => false, 'error' => 'Selecciona al menos un CVE o marca «Enviar todos los CVEs del informe».'], 400);
            }

            /* Informes antiguos: asegurar las filas por CVE. */
            CveReportAi::ensureReportItems($id);

            $selectSql = "SELECT i.id, i.cve_id, i.group_id, g.kind AS group_kind, g.name AS group_name
                          FROM cve_ai_report_items i
                          LEFT JOIN software_groups g ON g.id = i.group_id
                          WHERE i.report_id = ?";

            if ($sendAll) {
                $rows = CveDatabase::fetchAll($selectSql . " ORDER BY i.position, i.id", [$id]);
            } else {
                $placeholders = implode(',', array_fill(0, count($itemIds), '?'));
                $rows = CveDatabase::fetchAll(
                    $selectSql . " AND i.id IN ($placeholders)",
                    array_merge([$id], $itemIds)
                );
            }
            if ($rows === []) {
                json_response(['success' => false, 'error' => 'El informe no tiene CVEs para enviar.'], 400);
            }

            $companyGroups = [];
            foreach ($rows as $row) {
                if ((string)($row['group_kind'] ?? '') === 'company' && (int)($row['group_id'] ?? 0) > 0) {
                    $companyGroups[(int)$row['group_id']] = (string)($row['group_name'] ?? '');
                }
            }
            $companyId = count($companyGroups) === 1 ? (int)array_key_first($companyGroups) : 0;
            $companyName = $companyId > 0 ? (string)$companyGroups[$companyId] : '';

            $orgId = (int)($input['org_id'] ?? 0);
            $orgCreated = false;
            $linked = false;

            /* Crear y vincular la organización de la empresa. */
            if (!empty($input['create_org']) && $companyId > 0 && $companyName !== '') {
                $byName = Database::fetchOne("SELECT id FROM remediation_orgs WHERE name = ? LIMIT 1", [$companyName]);
                if ($byName !== null) {
                    $orgId = (int)$byName['id'];
                    Database::query(
                        "UPDATE remediation_orgs SET software_group_id = ?, updated_at = datetime('now') WHERE id = ?",
                        [$companyId, $orgId]
                    );
                } else {
                    $orgId = Database::insert(
                        "INSERT INTO remediation_orgs (name, kind, software_group_id, created_by)
                         VALUES (?, 'manual', ?, ?)",
                        [$companyName, $companyId, (int)Auth::id()]
                    );
                    $orgCreated = true;
                }
                $linked = true;
            }

            /* Empresa ya vinculada. */
            if ($orgId <= 0 && $companyId > 0) {
                $linkedOrg = Database::fetchOne(
                    "SELECT id FROM remediation_orgs WHERE software_group_id = ? LIMIT 1",
                    [$companyId]
                );
                if ($linkedOrg !== null) {
                    $orgId = (int)$linkedOrg['id'];
                }
            }

            /* Una sola organización disponible: respaldo. */
            if ($orgId <= 0) {
                $count = (int)(Database::fetchOne("SELECT COUNT(*) AS c FROM remediation_orgs")['c'] ?? 0);
                if ($count === 1) {
                    $only = Database::fetchOne("SELECT id FROM remediation_orgs ORDER BY id LIMIT 1");
                    if ($only !== null) {
                        $orgId = (int)$only['id'];
                    }
                }
            }

            if ($orgId <= 0) {
                json_response([
                    'success' => false,
                    'error'   => 'Selecciona una organización de Remediación.',
                    'need_org' => true,
                ], 400);
            }

            $org = Database::fetchOne("SELECT id, name FROM remediation_orgs WHERE id = ?", [$orgId]);
            if ($org === null) {
                json_response(['success' => false, 'error' => 'La organización seleccionada no existe.'], 400);
            }

            $created = 0;
            $skipped = 0;
            foreach ($rows as $row) {
                $cveId = (string)($row['cve_id'] ?? '');
                if ($cveId === '') {
                    continue;
                }
                $before = RemediationPlan::findTask($orgId, $cveId);
                RemediationPlan::ensureTask($orgId, $cveId, (int)Auth::id());
                if ($before === null) {
                    $created++;
                } else {
                    $skipped++;
                }
            }

            log_activity('cve.ai_report_remediation', [
                'report_id' => $id,
                'org_id'    => $orgId,
                'items'     => $itemIds,
                'all'       => $sendAll,
                'created'   => $created,
                'skipped'   => $skipped,
                'linked'    => $linked,
            ]);

            json_response([
                'success'     => true,
                'created'     => $created,
                'skipped'     => $skipped,
                'org_id'      => $orgId,
                'org_name'    => (string)$org['name'],
                'org_created' => $orgCreated,
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error enviando informe a Remediación', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Asigna varios informes completos (y todos sus CVEs) a una empresa o
     * a un grupo de aplicaciones, sin abrir cada informe.
     */
    public function assignAiReportsBulk(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $ids = $this->normalizeItemIds($input['ids'] ?? []);
            if ($ids === []) {
                json_response(['success' => false, 'error' => 'Selecciona al menos un informe.'], 400);
            }

            $placeholders = implode(',', array_fill(0, count($ids), '?'));
            $rows = CveDatabase::fetchAll(
                "SELECT id, status FROM cve_ai_reports WHERE id IN ($placeholders)",
                $ids
            );
            if ($rows === []) {
                json_response(['success' => false, 'error' => 'No se encontraron los informes seleccionados.'], 404);
            }

            $eligible = [];
            $skipped = [];
            foreach ($rows as $row) {
                $reportId = (int)$row['id'];
                if (in_array((string)($row['status'] ?? ''), ['pending', 'running'], true)) {
                    $skipped[] = $reportId;
                    continue;
                }
                $eligible[] = $reportId;
            }
            if ($eligible === []) {
                json_response([
                    'success' => false,
                    'error'   => 'Los informes seleccionados están en curso. Espera a que terminen.',
                    'skipped' => $skipped,
                ], 400);
            }

            // Informes antiguos: reconstruir sus CVEs antes de asignar.
            foreach ($eligible as $reportId) {
                CveReportAi::ensureReportItems($reportId);
            }

            $groupId = (int)($input['group_id'] ?? 0);
            $newName = trim((string)($input['new_group'] ?? ''));
            $newKind = (string)($input['new_group_kind'] ?? 'application');

            app_log('info', 'cve_ai', 'Asignación masiva de informes solicitada', [
                'reports'        => $eligible,
                'skipped'        => $skipped,
                'group_id'       => $groupId,
                'new_group'      => $newName,
                'new_group_kind' => $newKind,
            ]);

            $target = $this->resolveReportGroup($groupId, $newName, $newKind, 'reports_bulk');
            $targetId = $target['id'];
            $groupName = $target['name'];

            $reportCount = 0;
            $itemCount = 0;
            CveDatabase::transaction(function (PDO $db) use ($eligible, $targetId, &$reportCount, &$itemCount): void {
                $updateReport = $db->prepare(
                    "UPDATE cve_ai_reports SET group_id = ?, updated_at = datetime('now') WHERE id = ?"
                );
                $updateItems = $db->prepare(
                    "UPDATE cve_ai_report_items SET group_id = ?, updated_at = datetime('now') WHERE report_id = ?"
                );
                foreach ($eligible as $reportId) {
                    $updateReport->execute([$targetId > 0 ? $targetId : null, $reportId]);
                    $reportCount += $updateReport->rowCount();
                    $updateItems->execute([$targetId > 0 ? $targetId : null, $reportId]);
                    $itemCount += $updateItems->rowCount();
                }
            });

            $cveCount = 0;
            if ($eligible !== []) {
                $placeholders = implode(',', array_fill(0, count($eligible), '?'));
                $cveCount = (int)(CveDatabase::fetchOne(
                    "SELECT COUNT(DISTINCT cve_id) AS c
                     FROM cve_ai_report_items
                     WHERE report_id IN ($placeholders)",
                    $eligible
                )['c'] ?? 0);
            }

            log_activity('cve.reports_assigned_bulk', [
                'reports' => $eligible,
                'group'   => $groupName,
                'items'   => $itemCount,
                'cves'    => $cveCount,
            ]);

            json_response([
                'success'      => true,
                'group_id'     => $targetId,
                'group_name'   => $groupName,
                'reports'      => $reportCount,
                'items'        => $itemCount,
                'cves'         => $cveCount,
                'skipped'      => $skipped,
            ]);
        } catch (InvalidArgumentException $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error asignando informes en lote', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Separa un informe agrupado en un informe individual por CVE.
     */
    public function splitAiReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $id = (int)($params['id'] ?? 0);
            $result = CveReportSplit::splitReport($id);
            json_response([
                'success'    => true,
                'id'         => $id,
                'report_ids' => $result['report_ids'],
                'pending'    => (int)$result['pending'],
                'count'      => count($result['report_ids']),
            ]);
        } catch (InvalidArgumentException $e) {
            json_response(['success' => false, 'error' => $e->getMessage()], 400);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error separando un informe', [
                'id'    => $params['id'] ?? null,
                'error' => $e->getMessage(),
            ]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Quita un CVE de una empresa/grupo concreto sin borrar el informe.
     */
    public function unassignAiCve(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        $groupId = (int)($_POST['group_id'] ?? 0);
        $cveIds = CveReportAi::normalizeCveIds((string)($_POST['cve_id'] ?? ''), 1);
        $cveId = (string)($cveIds[0] ?? '');
        $backUrl = base_url('modules/cve?tab=software' . ($groupId > 0 ? '&group=' . $groupId : ''));

        if ($groupId <= 0 || $cveId === '') {
            flash('error', 'No se pudo identificar el CVE o el grupo.');
            redirect($backUrl);
        }

        $group = $this->getGroup($groupId);
        if ($group === null) {
            flash('error', 'La empresa o grupo ya no existe.');
            redirect(base_url('modules/cve?tab=software'));
        }

        try {
            $affected = 0;
            CveDatabase::transaction(function (PDO $db) use ($groupId, $cveId, &$affected): void {
                $reportsStmt = $db->prepare(
                    "SELECT DISTINCT report_id
                     FROM cve_ai_report_items
                     WHERE group_id = ? AND cve_id = ?"
                );
                $reportsStmt->execute([$groupId, $cveId]);
                $reportIds = array_map(
                    static fn(array $row): int => (int)$row['report_id'],
                    $reportsStmt->fetchAll()
                );

                $update = $db->prepare(
                    "UPDATE cve_ai_report_items
                     SET group_id = NULL, updated_at = datetime('now')
                     WHERE group_id = ? AND cve_id = ?"
                );
                $update->execute([$groupId, $cveId]);
                $affected = $update->rowCount();

                $remaining = $db->prepare(
                    "SELECT COUNT(*) AS c
                     FROM cve_ai_report_items
                     WHERE report_id = ? AND group_id = ?"
                );
                $clearReport = $db->prepare(
                    "UPDATE cve_ai_reports
                     SET group_id = NULL, updated_at = datetime('now')
                     WHERE id = ? AND group_id = ?"
                );
                foreach ($reportIds as $reportId) {
                    $remaining->execute([$reportId, $groupId]);
                    if ((int)($remaining->fetch()['c'] ?? 0) === 0) {
                        $clearReport->execute([$reportId, $groupId]);
                    }
                }
            });

            log_activity('cve.cve_unassigned', [
                'group_id' => $groupId,
                'cve_id'   => $cveId,
                'items'    => $affected,
            ]);

            flash('success', $affected > 0
                ? 'CVE ' . $cveId . ' quitado de «' . (string)$group['name'] . '».'
                : 'El CVE no estaba asignado a esta empresa/grupo.');
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error quitando un CVE del grupo', [
                'group_id' => $groupId,
                'cve_id'   => $cveId,
                'error'    => $e->getMessage(),
            ]);
            flash('error', 'No se pudo quitar el CVE: ' . $e->getMessage());
        }

        redirect($backUrl);
    }

    /**
     * Sugerencias de tags y grupos para los CVEs seleccionados.
     */
    public function aiTagSuggestions(array $params = []): void
    {
        if (!Auth::check()) {
            json_response(['success' => false, 'error' => 'Sesión caducada. Recarga la página.'], 401);
        }

        try {
            $reportId = (int)($_GET['report_id'] ?? 0);
            $report = $reportId > 0
                ? CveDatabase::fetchOne("SELECT id, tags, defender_json FROM cve_ai_reports WHERE id = ?", [$reportId])
                : null;
            if ($report === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }
            if (!empty($report['defender_json']) && !Auth::isAdmin()) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }

            $itemIds = $this->normalizeItemIds($_GET['item_ids'] ?? []);
            $where = 'report_id = ?';
            $sqlParams = [$reportId];
            if ($itemIds !== []) {
                $ph = implode(',', array_fill(0, count($itemIds), '?'));
                $where .= " AND id IN ($ph)";
                $sqlParams = array_merge($sqlParams, $itemIds);
            }

            $rows = CveDatabase::fetchAll(
                "SELECT cve_id, tags FROM cve_ai_report_items WHERE $where ORDER BY position, id",
                $sqlParams
            );

            $cveIds = [];
            $tags = CveReportAi::decodeTags((string)($report['tags'] ?? ''));
            foreach ($rows as $row) {
                $cveIds[] = (string)$row['cve_id'];
                $tags = array_merge($tags, CveReportAi::decodeTags((string)($row['tags'] ?? '')));
            }
            $cveIds = array_values(array_unique(array_filter($cveIds)));

            // Vocabulario de tags ya usado en este informe (aunque no esté seleccionado).
            foreach (CveDatabase::fetchAll(
                "SELECT tags FROM cve_ai_report_items WHERE report_id = ? AND tags IS NOT NULL",
                [$reportId]
            ) as $row) {
                $tags = array_merge($tags, CveReportAi::decodeTags((string)$row['tags']));
            }

            $groups = [];
            if ($cveIds !== []) {
                $ph = implode(',', array_fill(0, count($cveIds), '?'));
                $groupRows = CveDatabase::fetchAll(
                    "SELECT DISTINCT g.name
                     FROM cve_watchlist_match m
                     JOIN software_watchlist w ON w.id = m.watchlist_id
                     JOIN software_groups g ON g.id = w.group_id
                     WHERE m.cve_id IN ($ph)
                     ORDER BY g.name
                     LIMIT 50",
                    $cveIds
                );
                foreach ($groupRows as $row) {
                    $name = trim((string)($row['name'] ?? ''));
                    if ($name !== '') {
                        $groups[] = $name;
                    }
                }
            }

            json_response([
                'success' => true,
                'tags'    => CveReportAi::normalizeTags($tags, 50),
                'groups'  => array_values(array_unique($groups)),
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error obteniendo sugerencias de tags', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Reintenta el análisis de un único CVE.
     */
    public function retryAiReportItem(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $reportId = (int)($params['id'] ?? 0);
            $itemId = (int)($params['itemId'] ?? 0);
            $report = $reportId > 0
                ? CveDatabase::fetchOne("SELECT id, status, mode FROM cve_ai_reports WHERE id = ?", [$reportId])
                : null;
            if ($report === null) {
                json_response(['success' => false, 'error' => 'Informe no encontrado.'], 404);
            }
            if (in_array((string)$report['status'], ['pending', 'running'], true)) {
                json_response(['success' => false, 'error' => 'El informe está en curso.'], 409);
            }
            if ((string)($report['mode'] ?? 'extended') === 'summary') {
                json_response(['success' => false, 'error' => 'Este informe usa análisis global; reintenta el informe completo.'], 400);
            }

            $item = CveDatabase::fetchOne(
                "SELECT id FROM cve_ai_report_items WHERE id = ? AND report_id = ?",
                [$itemId, $reportId]
            );
            if ($item === null) {
                json_response(['success' => false, 'error' => 'CVE no encontrado en el informe.'], 404);
            }

            $token = bin2hex(random_bytes(24));
            CveDatabase::update(
                "UPDATE cve_ai_reports
                 SET status = 'pending', token = ?, ai_error = NULL, started_at = NULL, finished_at = NULL
                 WHERE id = ?",
                [$token, $reportId]
            );
            CveDatabase::update(
                "UPDATE cve_ai_report_items
                 SET status = 'pending', ai_error = NULL, sections_json = NULL, ai_text = NULL
                 WHERE id = ? AND report_id = ?",
                [$itemId, $reportId]
            );

            $result = CveReportAi::runById($reportId);
            $result['url'] = base_url('modules/cve/report-ai/' . $reportId);
            json_response($result);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error reintentando un CVE', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Normaliza IDs de cve_ai_report_items recibidos como array o texto.
     *
     * @return int[]
     */
    private function normalizeItemIds(mixed $raw): array
    {
        $parts = is_array($raw) ? $raw : preg_split('/[\s,;]+/', (string)$raw);
        $ids = [];
        foreach ($parts ?: [] as $part) {
            if (!is_scalar($part)) {
                continue;
            }
            $id = (int)$part;
            if ($id > 0) {
                $ids[$id] = true;
            }
            if (count($ids) >= 200) {
                break;
            }
        }
        return array_keys($ids);
    }

    /**
     * Crea un informe a partir de la exposición real de Defender for Endpoint.
     */
    public function startAiReportDefender(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $raw = file_get_contents('php://input');
            $input = json_decode((string)$raw, true);
            if (!is_array($input)) {
                $input = $_POST;
            }

            $ids = CveReportAi::normalizeCveIds($input['cve_ids'] ?? '');
            if ($ids === []) {
                json_response(['success' => false, 'error' => 'Selecciona al menos un CVE.'], 400);
            }

            $missing = [];
            foreach ($ids as $cveId) {
                if (CveDatabase::fetchOne("SELECT cve_id FROM cve_catalog WHERE cve_id = ?", [$cveId]) === null) {
                    $missing[] = $cveId;
                }
            }

            if ($missing !== []) {
                if (count($missing) > 10) {
                    json_response([
                        'success' => false,
                        'error'   => 'Como máximo se pueden descargar 10 CVEs nuevos por informe. Reduce la selección o sincroniza el catálogo.',
                    ], 400);
                }

                @set_time_limit(0);
                $sync = new CveSync();
                $failed = [];
                foreach ($missing as $cveId) {
                    try {
                        $sync->fetchAndStoreCve($cveId);
                        app_log('info', 'cve_ai', 'CVE descargado para el informe', ['cve' => $cveId]);
                    } catch (Throwable $e) {
                        $failed[] = $cveId . ' (' . $e->getMessage() . ')';
                    }
                }
                if ($failed !== []) {
                    json_response([
                        'success' => false,
                        'error'   => 'No se pudieron descargar de NVD: ' . implode('; ', $failed)
                            . '. Revisa la API key y el límite de peticiones en Admin → APIs.',
                    ], 400);
                }
            }

            $tenantId = max(0, (int)($input['tenant_id'] ?? 0));
            $tenantName = '';
            if ($tenantId > 0) {
                $tenant = Database::fetchOne("SELECT name FROM tenants WHERE id = ?", [$tenantId]);
                if ($tenant === null) {
                    json_response(['success' => false, 'error' => 'El tenant seleccionado no existe.'], 400);
                }
                $tenantName = (string)$tenant['name'];
            }

            $noAi = !empty($input['no_ai']);
            $tags = CveReportAi::normalizeTags($input['tags'] ?? []);
            $mode = ((string)($input['mode'] ?? 'extended')) === 'summary' ? 'summary' : 'extended';
            $profileId = (int)($input['profile_id'] ?? 0);
            if ($profileId <= 0) {
                $profileId = (int)(llm_task_profile('cve_report') ?? 0);
            }
            if (!$noAi) {
                $llm = class_exists('Module_Llm') ? new Module_Llm() : null;
                if ($llm === null || !$llm->isConfigured($profileId > 0 ? $profileId : null)) {
                    json_response([
                        'success' => false,
                        'error'   => 'La IA no está configurada. Añade un perfil en Admin → APIs o marca «Solo datos locales».',
                    ], 400);
                }
            }

            $defender = $this->buildDefenderContext($ids, $tenantId, $tenantName);
            $defenderJson = json_encode(
                $defender,
                JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
            );
            if ($defenderJson === false) {
                json_response(['success' => false, 'error' => 'No se pudo serializar la exposición de Defender.'], 500);
            }

            $result = $this->queueAiReport($ids, $profileId, $noAi, $defenderJson, $tags, $mode);
            app_log('info', 'cve_ai', 'Informe creado desde Defender', [
                'id'       => (int)$result['report_id'],
                'cves'     => $ids,
                'tenant'   => $tenantName,
                'no_ai'    => $noAi,
            ]);
            log_activity('cve.ai_report_created', [
                'report_id' => (int)$result['report_id'],
                'cves'      => $ids,
                'source'    => 'defender',
            ]);

            json_response($result);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error creando el informe desde Defender', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Lista agregada de CVEs expuestos según Defender, con filtros.
     */
    public function defenderList(array $params = []): void
    {
        Auth::requireAdmin();

        try {
            $tenantId = max(0, (int)($_GET['tenant_id'] ?? 0));
            $epssRaw = trim((string)($_GET['epss_min'] ?? ''));

            $out = $this->defenderEnrichedRows($tenantId, trim((string)($_GET['q'] ?? '')), 800, [
                'severity'     => strtoupper(trim((string)($_GET['severity'] ?? ''))),
                'exploited'    => !empty($_GET['exploited']),
                'kev'          => !empty($_GET['kev']),
                'epss_min'     => $epssRaw !== '' && is_numeric($epssRaw) ? max(0.0, min(1.0, (float)$epssRaw)) : null,
                'min_machines' => max(0, (int)($_GET['min_machines'] ?? 0)),
            ]);

            $out = array_slice($out, 0, 200);
            $missingCatalog = count(array_filter($out, static fn($r) => empty($r['in_catalog'])));

            $tenants = Database::fetchAll("SELECT id, name FROM tenants ORDER BY name");
            $nvdKey = false;
            try {
                $nvdKey = CveClient::fromSettings()->hasApiKey();
            } catch (Throwable $e) {
                $nvdKey = false;
            }

            json_response([
                'success'         => true,
                'cves'            => $out,
                'total'           => count($out),
                'missing_catalog' => $missingCatalog,
                'tenants'         => $tenants,
                'nvd_key'         => $nvdKey,
            ]);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error listando vulnerabilidades de Defender', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Agrega, enriquece (catálogo/KEV), filtra y ordena las vulnerabilidades de Defender.
     *
     * @param array{severity?:string,exploited?:bool,kev?:bool,epss_min?:float|null,min_machines?:int} $filters
     */
    private function defenderEnrichedRows(int $tenantId, string $q, int $limit = 800, array $filters = []): array
    {
        $rows = $this->aggregateDefenderVulns($tenantId, $q, $limit);
        $ids = array_values(array_unique(array_map(static fn($r) => (string)$r['cve_id'], $rows)));

        $inCatalog = [];
        $inKev = [];
        if ($ids !== []) {
            $ph = implode(',', array_fill(0, count($ids), '?'));
            foreach (CveDatabase::fetchAll("SELECT cve_id FROM cve_catalog WHERE cve_id IN ($ph)", $ids) as $r) {
                $inCatalog[(string)$r['cve_id']] = true;
            }
            foreach (CveDatabase::fetchAll("SELECT cve_id FROM cve_kev WHERE cve_id IN ($ph)", $ids) as $r) {
                $inKev[(string)$r['cve_id']] = true;
            }
        }

        $severity = strtoupper((string)($filters['severity'] ?? ''));
        $exploited = !empty($filters['exploited']);
        $kevOnly = !empty($filters['kev']);
        $epssMin = array_key_exists('epss_min', $filters) ? $filters['epss_min'] : null;
        $minMachines = (int)($filters['min_machines'] ?? 0);

        $out = [];
        foreach ($rows as $row) {
            $cveId = (string)$row['cve_id'];
            $isKev = isset($inKev[$cveId]);
            $isCatalog = isset($inCatalog[$cveId]);

            if ($severity !== '' && strtoupper((string)$row['severity']) !== $severity) {
                continue;
            }
            if ($exploited && empty($row['public_exploit'])) {
                continue;
            }
            if ($kevOnly && !$isKev) {
                continue;
            }
            if ($epssMin !== null && (float)$row['epss'] < (float)$epssMin) {
                continue;
            }
            if ($minMachines > 0 && (int)$row['machine_count'] < $minMachines) {
                continue;
            }

            $out[] = [
                'cve_id'           => $cveId,
                'severity'         => (string)$row['severity'],
                'cvss'             => $row['cvss'] !== null ? (float)$row['cvss'] : null,
                'epss'             => $row['epss'] !== null ? (float)$row['epss'] : null,
                'public_exploit'   => !empty($row['public_exploit']),
                'exploit_verified' => !empty($row['exploit_verified']),
                'exposed_machines' => (int)($row['exposed_machines'] ?? 0),
                'machine_count'    => (int)($row['machine_count'] ?? 0),
                'products'         => is_array($row['products']) ? $row['products'] : [],
                'vendors'          => is_array($row['vendors']) ? $row['vendors'] : [],
                'tenants'          => is_array($row['tenants']) ? $row['tenants'] : [],
                'in_catalog'       => $isCatalog,
                'in_kev'           => $isKev,
            ];
        }

        usort($out, static function (array $a, array $b): int {
            foreach (['exploit_verified', 'public_exploit', 'in_kev', 'cvss', 'epss', 'machine_count'] as $key) {
                $av = $a[$key] ?? 0;
                $bv = $b[$key] ?? 0;
                if ($av == $bv) {
                    continue;
                }
                return $bv <=> $av;
            }
            return strcmp($a['cve_id'], $b['cve_id']);
        });

        return $out;
    }

    /**
     * Genera el informe automático desde Defender (cron o «Generar ahora»).
     * Selecciona los N CVEs de mayor riesgo, descarga los que falten y lo ejecuta.
     */
    public function createScheduledDefenderReport(array $options = []): array
    {
        $limit = max(1, min(50, (int)($options['limit'] ?? 10)));
        $tenantId = max(0, (int)($options['tenant_id'] ?? 0));
        $groupId = max(0, (int)($options['group_id'] ?? 0));
        $noAi = !empty($options['no_ai']);
        $dryRun = !empty($options['dry_run']);

        $rows = $this->defenderEnrichedRows($tenantId, '', 800, [
            'severity'  => (string)($options['severity'] ?? ''),
            'exploited' => !empty($options['exploited']),
            'kev'       => !empty($options['kev']),
        ]);
        $rows = array_slice($rows, 0, $limit);

        if ($rows === []) {
            return [
                'success' => true,
                'created' => false,
                'cves'    => [],
                'message' => 'Sin CVEs de Defender que cumplan los filtros.',
            ];
        }

        $cveIds = array_values(array_map(static fn($row) => (string)$row['cve_id'], $rows));

        if ($dryRun) {
            return [
                'success'  => true,
                'dry_run'  => true,
                'count'    => count($cveIds),
                'cves'     => $cveIds,
            ];
        }

        $tenantName = '';
        if ($tenantId > 0) {
            $tenant = Database::fetchOne("SELECT name FROM tenants WHERE id = ?", [$tenantId]);
            if ($tenant === null) {
                return ['success' => false, 'error' => 'El tenant configurado no existe.'];
            }
            $tenantName = (string)$tenant['name'];
        }

        if (!$noAi) {
            $llm = class_exists('Module_Llm') ? new Module_Llm() : null;
            if ($llm === null || !$llm->isConfigured()) {
                return [
                    'success' => false,
                    'error'   => 'La IA no está configurada. Configura un perfil en Admin → APIs o activa «solo datos locales».',
                ];
            }
        }

        @set_time_limit(0);
        $sync = new CveSync();
        $available = [];
        $fetched = [];
        $failed = [];

        foreach ($cveIds as $cveId) {
            if (CveDatabase::fetchOne("SELECT cve_id FROM cve_catalog WHERE cve_id = ?", [$cveId]) !== null) {
                $available[] = $cveId;
                continue;
            }
            try {
                $sync->fetchAndStoreCve($cveId);
                $available[] = $cveId;
                $fetched[] = $cveId;
            } catch (Throwable $e) {
                $failed[] = $cveId . ' (' . $e->getMessage() . ')';
            }
        }

        if ($available === []) {
            return [
                'success' => false,
                'error'   => 'No se pudo descargar ninguno de los CVEs seleccionados.',
                'failed'  => $failed,
            ];
        }

        $defender = $this->buildDefenderContext($available, $tenantId, $tenantName);
        $defenderJson = $this->encodeJson($defender);
        $scheduledTags = ['Defender'];
        if ($tenantName !== '') {
            $scheduledTags[] = $tenantName;
        }
        $queued = $this->queueAiReport($available, 0, $noAi, $defenderJson, $scheduledTags, 'extended');
        $id = (int)$queued['report_id'];

        if ($groupId > 0) {
            $group = CveDatabase::fetchOne("SELECT id FROM software_groups WHERE id = ?", [$groupId]);
            if ($group !== null) {
                CveDatabase::update("UPDATE cve_ai_reports SET group_id = ? WHERE id = ?", [$groupId, $id]);
            }
        }

        $run = CveReportAi::runById($id);

        app_log('info', 'cve_ai', 'Informe automático desde Defender', [
            'id'       => $id,
            'cves'     => $available,
            'fetched'  => $fetched,
            'failed'   => $failed,
            'status'   => (string)($run['status'] ?? ''),
            'group_id' => $groupId,
        ]);

        return [
            'success'   => (string)($run['status'] ?? '') === 'done',
            'created'   => true,
            'report_id' => $id,
            'url'       => base_url('modules/cve/report-ai/' . $id),
            'status'    => (string)($run['status'] ?? ''),
            'cves'      => $available,
            'fetched'   => $fetched,
            'failed'    => $failed,
            'error'     => $run['error'] ?? null,
        ];
    }

    /**
     * Endpoint «Generar ahora» con la configuración guardada.
     */
    public function runScheduledDefenderReport(array $params = []): void
    {
        Auth::requireAdmin();
        Csrf::validateOrFail();

        try {
            $result = $this->createScheduledDefenderReport([
                'limit'     => (int)setting_get('cve_def_report_limit', '10'),
                'tenant_id' => (int)setting_get('cve_def_report_tenant', '0'),
                'group_id'  => (int)setting_get('cve_def_report_group', '0'),
                'severity'  => (string)setting_get('cve_def_report_severity', ''),
                'exploited' => setting_get('cve_def_report_exploited', '0') === '1',
                'kev'       => setting_get('cve_def_report_kev', '0') === '1',
                'no_ai'     => setting_get('cve_def_report_no_ai', '0') === '1',
            ]);
            json_response($result);
        } catch (Throwable $e) {
            app_log('error', 'cve_ai', 'Error en el informe automático de Defender', ['error' => $e->getMessage()]);
            json_response(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Agrega las vulnerabilidades de Defender por CVE (BBDD principal).
     */
    private function aggregateDefenderVulns(int $tenantId, string $q, int $limit = 500): array
    {
        $where = [];
        $params = [];
        if ($tenantId > 0) {
            $where[] = 'v.tenant_id = ?';
            $params[] = $tenantId;
        }
        if ($q !== '') {
            $where[] = 'v.cve_id LIKE ?';
            $params[] = '%' . strtoupper($q) . '%';
        }
        $whereSql = $where !== [] ? 'WHERE ' . implode(' AND ', $where) : '';
        $limit = max(1, min(1000, $limit));

        $rows = Database::fetchAll(
            "SELECT v.cve_id,
                    MAX(CASE UPPER(COALESCE(v.severity, ''))
                        WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END) AS sev_rank,
                    MAX(v.cvss_v3) AS cvss,
                    MAX(v.epss) AS epss,
                    MAX(v.public_exploit) AS public_exploit,
                    MAX(v.exploit_verified) AS exploit_verified,
                    MAX(v.exposed_machines) AS exposed_machines,
                    COUNT(DISTINCT v.machine_id) AS machine_count,
                    GROUP_CONCAT(DISTINCT v.product_name) AS products,
                    GROUP_CONCAT(DISTINCT v.product_vendor) AS vendors,
                    GROUP_CONCAT(DISTINCT t.name) AS tenants
             FROM vulnerabilities v
             LEFT JOIN machines m ON m.id = v.machine_id
             LEFT JOIN tenants t ON t.id = v.tenant_id
             $whereSql
             GROUP BY v.cve_id
             ORDER BY public_exploit DESC, exploit_verified DESC, cvss DESC, epss DESC, machine_count DESC
             LIMIT $limit",
            $params
        );

        $labels = [4 => 'Critical', 3 => 'High', 2 => 'Medium', 1 => 'Low', 0 => ''];
        foreach ($rows as &$row) {
            $row['severity'] = $labels[(int)$row['sev_rank']] ?? '';
            $row['products'] = $this->splitCommaList((string)($row['products'] ?? ''));
            $row['vendors'] = $this->splitCommaList((string)($row['vendors'] ?? ''));
            $row['tenants'] = $this->splitCommaList((string)($row['tenants'] ?? ''));
            unset($row['sev_rank']);
        }
        unset($row);

        return $rows;
    }

    /**
     * Construye la foto de exposición (equipos, productos y tenants) por CVE.
     */
    private function buildDefenderContext(array $cveIds, int $tenantId = 0, string $tenantName = ''): array
    {
        $cveIds = array_values(array_filter(array_map('strval', $cveIds)));
        $context = [
            'generated_at' => date('c'),
            'tenant_id'    => $tenantId,
            'tenant_name'  => $tenantName,
            'cves'         => [],
        ];
        if ($cveIds === []) {
            return $context;
        }

        foreach ($cveIds as $cveId) {
            $context['cves'][$cveId] = [
                'machine_total'    => 0,
                'exposed_machines' => 0,
                'public_exploit'   => false,
                'exploit_verified' => false,
                'products'         => [],
                'machines'         => [],
                'tenants'          => [],
            ];
        }

        $ph = implode(',', array_fill(0, count($cveIds), '?'));
        $params = $cveIds;
        $tenantSql = '';
        if ($tenantId > 0) {
            $tenantSql = ' AND v.tenant_id = ?';
            $params[] = $tenantId;
        }

        $rows = Database::fetchAll(
            "SELECT v.cve_id, v.product_vendor, v.product_name, v.product_version, v.fixing_kb_id,
                    v.public_exploit, v.exploit_verified, v.exposed_machines,
                    m.machine_id, m.computer_dns_name, m.os_platform, m.os_version,
                    m.exposure_level, m.risk_score, m.last_seen, m.last_ip_address,
                    t.name AS tenant_name
             FROM vulnerabilities v
             LEFT JOIN machines m ON m.id = v.machine_id
             LEFT JOIN tenants t ON t.id = v.tenant_id
             WHERE v.cve_id IN ($ph)$tenantSql
             ORDER BY v.cve_id, m.exposure_level DESC, m.risk_score DESC
             LIMIT 5000",
            $params
        );

        $seenMachines = [];
        $seenProducts = [];

        foreach ($rows as $row) {
            $cveId = (string)$row['cve_id'];
            if (!isset($context['cves'][$cveId])) {
                continue;
            }

            $context['cves'][$cveId]['public_exploit'] = $context['cves'][$cveId]['public_exploit'] || !empty($row['public_exploit']);
            $context['cves'][$cveId]['exploit_verified'] = $context['cves'][$cveId]['exploit_verified'] || !empty($row['exploit_verified']);
            $context['cves'][$cveId]['exposed_machines'] = max(
                (int)$context['cves'][$cveId]['exposed_machines'],
                (int)($row['exposed_machines'] ?? 0)
            );

            if (!empty($row['tenant_name'])) {
                $tenantLabel = (string)$row['tenant_name'];
                if (!in_array($tenantLabel, $context['cves'][$cveId]['tenants'], true)) {
                    $context['cves'][$cveId]['tenants'][] = $tenantLabel;
                }
            }

            $machineKey = $cveId . '|' . (string)($row['machine_id'] ?? '');
            if (!isset($seenMachines[$machineKey])) {
                $seenMachines[$machineKey] = true;
                $context['cves'][$cveId]['machine_total']++;
                if (count($context['cves'][$cveId]['machines']) < 50) {
                    $context['cves'][$cveId]['machines'][] = [
                        'name'      => (string)($row['computer_dns_name'] ?? ''),
                        'os'        => trim((string)($row['os_platform'] ?? '') . ' ' . (string)($row['os_version'] ?? '')),
                        'exposure'  => (string)($row['exposure_level'] ?? ''),
                        'risk'      => (string)($row['risk_score'] ?? ''),
                        'last_seen' => (string)($row['last_seen'] ?? ''),
                        'ip'        => (string)($row['last_ip_address'] ?? ''),
                        'tenant'    => (string)($row['tenant_name'] ?? ''),
                    ];
                }
            }

            $productLabel = trim((string)($row['product_vendor'] ?? '') . ' ' . (string)($row['product_name'] ?? ''));
            if (!empty($row['product_version'])) {
                $productLabel .= ' ' . (string)$row['product_version'];
            }
            if (!empty($row['fixing_kb_id'])) {
                $productLabel .= ' (KB ' . (string)$row['fixing_kb_id'] . ')';
            }
            if ($productLabel === '') {
                continue;
            }

            $productKey = $cveId . '|' . $productLabel;
            if (!isset($seenProducts[$productKey])) {
                $seenProducts[$productKey] = true;
                if (count($context['cves'][$cveId]['products']) < 20) {
                    $context['cves'][$cveId]['products'][] = $productLabel;
                }
            }
        }

        return $context;
    }

    /**
     * @return string[]
     */
    private function splitCommaList(string $value): array
    {
        $parts = array_map('trim', explode(',', $value));
        return array_values(array_filter($parts, static fn($item) => $item !== ''));
    }

    /**
     * Datos completos de un informe para la página y para el panel derecho.
     */
    private function aiReportPayload(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }

        $report = CveDatabase::fetchOne("SELECT * FROM cve_ai_reports WHERE id = ?", [$id]);
        if ($report === null) {
            return null;
        }

        // Los informes con exposición de Defender contienen equipos: solo admins.
        if (!empty($report['defender_json']) && !Auth::isAdmin()) {
            return null;
        }

        $items = safe_json_decode((string)($report['data_json'] ?? ''), []);
        if (!is_array($items)) {
            $items = [];
        }

        $report['tags_array'] = CveReportAi::decodeTags((string)($report['tags'] ?? ''));
        $itemTags = [];
        $itemGroups = [];
        $itemMap = [];
        $itemRows = CveDatabase::fetchAll(
            "SELECT i.*, g.name AS group_name, g.kind AS group_kind
             FROM cve_ai_report_items i
             LEFT JOIN software_groups g ON g.id = i.group_id
             WHERE i.report_id = ?
             ORDER BY i.position, i.id",
            [$id]
        );
        foreach ($itemRows as $itemRow) {
            $cveId = (string)$itemRow['cve_id'];
            $tags = CveReportAi::decodeTags((string)($itemRow['tags'] ?? ''));
            $sections = safe_json_decode((string)($itemRow['sections_json'] ?? ''), []);
            if (!is_array($sections)) {
                $sections = [];
            }
            if ($sections === []) {
                $sections = CveReportAi::parseAiSections((string)($itemRow['ai_text'] ?? ''));
            }
            $groupName = (string)($itemRow['group_name'] ?? '');
            $itemMap[$cveId] = [
                'item_id'     => (int)$itemRow['id'],
                'tags'        => $tags,
                'group_id'    => (int)($itemRow['group_id'] ?? 0),
                'group_name'  => $groupName,
                'group_kind'  => (string)($itemRow['group_kind'] ?? ''),
                'ai_status'   => (string)($itemRow['status'] ?? ''),
                'ai_text'     => (string)($itemRow['ai_text'] ?? ''),
                'ai_sections' => $sections,
                'ai_model'    => (string)($itemRow['ai_model'] ?? ''),
                'ai_error'    => (string)($itemRow['ai_error'] ?? ''),
            ];
            foreach ($tags as $tag) {
                $itemTags[$tag] = true;
            }
            if ($groupName !== '') {
                $itemGroups[$groupName] = true;
            }
        }
        foreach ($items as &$item) {
            $cveId = (string)($item['cve_id'] ?? '');
            if (isset($itemMap[$cveId])) {
                $item = array_merge($item, $itemMap[$cveId]);
            } else {
                $item['tags'] = $report['tags_array'];
                $item['ai_sections'] = [];
                $item['ai_status'] = '';
            }
        }
        unset($item);
        $report['item_tags'] = array_keys($itemTags);
        $report['item_groups'] = array_keys($itemGroups);

        $aiText = trim((string)($report['ai_text'] ?? ''));
        if ($aiText === '' && empty($report['no_ai'])) {
            // Compatibilidad: informes antiguos guardados en formato ASCII.
            $aiText = CveReportAi::extractAiTextFromContent((string)($report['content_text'] ?? ''));
        }

        $report['group_name'] = '';
        $report['group_kind'] = '';
        if (!empty($report['group_id'])) {
            $group = CveDatabase::fetchOne(
                "SELECT name, kind FROM software_groups WHERE id = ?",
                [(int)$report['group_id']]
            );
            $report['group_name'] = (string)($group['name'] ?? '');
            $report['group_kind'] = (string)($group['kind'] ?? '');
        }

        $report['ai_profile_name'] = '';
        $report['ai_profile_model'] = '';
        if (!empty($report['ai_profile_id'])) {
            $profile = llm_profile_get((int)$report['ai_profile_id']);
            if ($profile !== null) {
                $report['ai_profile_name'] = (string)($profile['name'] ?? '');
                $report['ai_profile_model'] = (string)($profile['model'] ?? '');
            } else {
                $report['ai_profile_name'] = 'Perfil #' . (int)$report['ai_profile_id'];
            }
        }

        $defender = null;
        if (!empty($report['defender_json'])) {
            $decodedDefender = safe_json_decode((string)$report['defender_json'], null);
            if (is_array($decodedDefender)) {
                $defender = $decodedDefender;
            }
        }

        return [
            'report'      => $report,
            'items'       => $items,
            'aiText'      => $aiText,
            'sections'    => CveReportAi::parseAiSections($aiText),
            'defender'    => $defender,
            'perItemMode' => $itemRows !== [],
            'reportMd'    => CveReportAi::renderMarkdown($report, $items),
            'reportWordHtml' => CveReportAi::renderWordHtml($report, $items, $defender),
        ];
    }

    /**
     * Crea el informe en estado «pending». La ejecución la lanza el navegador
     * contra reports/ai-run/{id} (sin loopback ni worker).
     */
    private function queueAiReport(
        array $cveIds,
        int $profileId,
        bool $noAi = false,
        ?string $defenderJson = null,
        array $tags = [],
        string $mode = 'extended'
    ): array {
        $token = bin2hex(random_bytes(24));
        $title = 'Informe CVE IA' . ($defenderJson !== null ? ' · Defender' : '') . ' · '
            . (count($cveIds) === 1 ? $cveIds[0] : count($cveIds) . ' CVEs')
            . ' · ' . date('d/m/Y H:i');
        $tagsJson = CveReportAi::tagsJson($tags);
        $mode = $mode === 'summary' ? 'summary' : 'extended';

        $id = CveDatabase::insert(
            "INSERT INTO cve_ai_reports
             (cve_ids, title, status, token, ai_profile_id, generated_by, no_ai, defender_json,
              mode, tags, total_items)
             VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                $this->encodeJson($cveIds),
                $title,
                $token,
                $profileId > 0 ? $profileId : null,
                Auth::id(),
                $noAi ? 1 : 0,
                $defenderJson,
                $mode,
                $tagsJson,
                count($cveIds),
            ]
        );

        return [
            'success'   => true,
            'report_id' => $id,
            'status'    => 'pending',
            'no_ai'     => $noAi,
            'defender'  => $defenderJson !== null,
            'url'       => base_url('modules/cve/report-ai/' . $id),
        ];
    }

    private function listAiReports(int $limit = 30, string $assignment = 'unassigned'): array
    {
        $limit = max(1, min(200, $limit));
        $assignment = in_array($assignment, ['unassigned', 'assigned', 'all'], true)
            ? $assignment
            : 'unassigned';

        $assignedSql = "(r.group_id IS NOT NULL OR (
            EXISTS (SELECT 1 FROM cve_ai_report_items ia WHERE ia.report_id = r.id)
            AND NOT EXISTS (
                SELECT 1 FROM cve_ai_report_items iu
                WHERE iu.report_id = r.id AND iu.group_id IS NULL
            )
        ))";
        $where = "COALESCE(r.archived, 0) = 0";
        if ($assignment === 'unassigned') {
            $where .= " AND NOT $assignedSql";
        } elseif ($assignment === 'assigned') {
            $where .= " AND $assignedSql";
        }

        return CveDatabase::fetchAll(
            "SELECT r.id, r.cve_ids, r.title, r.status, r.ai_profile_id, r.ai_model, r.ai_error, r.no_ai,
                    r.revision, r.updated_at, r.group_id, g.name AS group_name, g.kind AS group_kind,
                    r.mode, r.tags, r.processed_items, r.total_items,
                    CASE WHEN r.defender_json IS NOT NULL AND r.defender_json <> '' THEN 1 ELSE 0 END AS has_defender,
                    (SELECT GROUP_CONCAT(DISTINCT g2.name)
                     FROM cve_ai_report_items i2
                     JOIN software_groups g2 ON g2.id = i2.group_id
                     WHERE i2.report_id = r.id) AS item_groups,
                    r.created_at, r.finished_at
             FROM cve_ai_reports r
             LEFT JOIN software_groups g ON g.id = r.group_id
             WHERE $where
             ORDER BY r.created_at DESC, r.id DESC
             LIMIT ?",
            [$limit]
        );
    }

    private function createReport(array $input, ?int $generatedBy = null): array
    {
        $filters = $this->normalizeReportFilters($input);

        $scopeLabel = 'Todo el inventario';
        if ($filters['scope'] === 'group') {
            $group = $this->getGroup((int)$filters['group_id']);
            if ($group === null) {
                throw new RuntimeException('El grupo seleccionado no existe.');
            }
            $scopeLabel = 'Grupo: ' . (string)$group['name'];
        } elseif ($filters['scope'] === 'software') {
            $software = $this->getSoftware((int)$filters['software_id']);
            if ($software === null) {
                throw new RuntimeException('El software seleccionado no existe.');
            }
            $scopeLabel = trim((string)$software['name'] . ' ' . (string)($software['version'] ?? ''));
        }

        $period = $this->reportPeriod((string)$filters['period']);
        $data = $this->buildReportData($filters, $period);
        $title = 'Informe CVE · ' . $scopeLabel . ' · ' . $period['label'];

        $dataJson = $this->encodeJson($data);
        $summaryJson = $this->encodeJson($data['summary']);
        $filtersJson = $this->encodeJson($filters);

        $reportId = CveDatabase::insert(
            "INSERT INTO cve_reports
             (title, report_type, period_start, period_end, filters, summary_json, data, generated_by)
             VALUES (?, 'cve_software', ?, ?, ?, ?, ?, ?)",
            [
                $title,
                $period['start'],
                $period['end'],
                $filtersJson,
                $summaryJson,
                $dataJson,
                $generatedBy ?? Auth::id(),
            ]
        );

        return [
            'success'   => true,
            'report_id' => $reportId,
            'title'     => $title,
            'url'       => base_url('modules/cve/report/' . $reportId),
            'summary'   => $data['summary'],
        ];
    }

    private function buildReportData(array $filters, array $period): array
    {
        $where = ['1 = 1'];
        $params = [];

        if ($filters['scope'] === 'software' && (int)$filters['software_id'] > 0) {
            $where[] = 'w.id = ?';
            $params[] = (int)$filters['software_id'];
        } elseif ($filters['scope'] === 'group' && (int)$filters['group_id'] > 0) {
            $groupIds = $this->descendantGroupIds((int)$filters['group_id']);
            if (empty($groupIds)) {
                $where[] = '1 = 0';
            } else {
                $placeholders = implode(',', array_fill(0, count($groupIds), '?'));
                $where[] = "w.group_id IN ($placeholders)";
                foreach ($groupIds as $groupId) {
                    $params[] = $groupId;
                }
            }
        }

        if (!empty($filters['new_only']) && !empty($period['start'])) {
            $where[] = "(datetime(c.published_at) >= datetime(?) OR datetime(m.first_seen_at) >= datetime(?))";
            $params[] = $period['start'];
            $params[] = $period['start'];
        }
        if ((string)$filters['severity'] !== '') {
            $where[] = 'c.severity = ?';
            $params[] = (string)$filters['severity'];
        }
        if (!empty($filters['only_kev'])) {
            $where[] = 'k.cve_id IS NOT NULL';
        }
        if ($filters['epss_min'] !== null) {
            $where[] = 'e.epss >= ?';
            $params[] = (float)$filters['epss_min'];
        }

        $maxRows = defined('CVE_REPORT_MAX_ROWS') ? max(100, (int)CVE_REPORT_MAX_ROWS) : 5000;
        $whereSql = implode(' AND ', $where);
        $params[] = $maxRows + 1;

        $rows = CveDatabase::fetchAll(
            "SELECT w.id AS watchlist_id, w.name AS software_name, w.version, w.environment,
                    w.criticality, w.asset_count, g.name AS group_name,
                    c.cve_id, c.description, c.severity, c.cvss_v3_score, c.cvss_v2_score,
                    c.published_at, c.nvd_url,
                    k.cve_id AS kev_id, k.date_added AS kev_date, k.due_date AS kev_due,
                    k.known_ransomware, k.required_action,
                    e.epss, e.percentile,
                    m.version_match, m.matched_cpe, m.affected_versions, m.first_seen_at
             FROM software_watchlist w
             JOIN cve_watchlist_match m ON m.watchlist_id = w.id
             JOIN cve_catalog c ON c.cve_id = m.cve_id
             LEFT JOIN software_groups g ON g.id = w.group_id
             LEFT JOIN cve_kev k ON k.cve_id = m.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = m.cve_id
             WHERE $whereSql
             ORDER BY w.name ASC, (k.cve_id IS NOT NULL) DESC, e.epss DESC,
                      COALESCE(c.cvss_v3_score, c.cvss_v2_score) DESC, c.cve_id ASC
             LIMIT ?",
            $params
        );

        $truncated = count($rows) > $maxRows;
        if ($truncated) {
            $rows = array_slice($rows, 0, $maxRows);
        }

        $sections = [];
        $uniqueCves = [];
        $uniqueKev = [];
        $uniqueEpssHigh = [];
        $uniqueCritical = [];
        $uniqueHigh = [];

        foreach ($rows as $row) {
            $watchlistId = (int)$row['watchlist_id'];
            if (!isset($sections[$watchlistId])) {
                $sections[$watchlistId] = [
                    'id'          => $watchlistId,
                    'name'        => (string)$row['software_name'],
                    'version'     => (string)($row['version'] ?? ''),
                    'environment' => (string)($row['environment'] ?? ''),
                    'criticality' => (string)($row['criticality'] ?? ''),
                    'asset_count' => $row['asset_count'] !== null ? (int)$row['asset_count'] : null,
                    'group'       => (string)($row['group_name'] ?? ''),
                    'counts'      => ['total' => 0, 'kev' => 0, 'epss_high' => 0, 'critical' => 0, 'high' => 0],
                    'cves'        => [],
                ];
            }

            $cveId = (string)$row['cve_id'];
            $isKev = !empty($row['kev_id']);
            $epss = $row['epss'] !== null ? (float)$row['epss'] : null;
            $cvss = $row['cvss_v3_score'] !== null
                ? (float)$row['cvss_v3_score']
                : ($row['cvss_v2_score'] !== null ? (float)$row['cvss_v2_score'] : null);
            $severity = (string)($row['severity'] ?? '');
            $isEpssHigh = $epss !== null && $epss >= 0.1;
            $affectedVersions = safe_json_decode($row['affected_versions'] ?? '[]', []);
            if (!is_array($affectedVersions)) {
                $affectedVersions = [];
            }
            $affectedVersions = array_values(array_filter(
                array_map(static fn($value): string => is_scalar($value) ? (string)$value : '', $affectedVersions),
                static fn(string $value): bool => $value !== ''
            ));
            $nvdUrl = (string)($row['nvd_url'] ?? '');
            if (!preg_match('#^https?://#i', $nvdUrl)) {
                $nvdUrl = 'https://nvd.nist.gov/vuln/detail/' . rawurlencode($cveId);
            }

            $sections[$watchlistId]['cves'][] = [
                'cve_id'            => $cveId,
                'description'       => (string)($row['description'] ?? ''),
                'severity'          => $severity,
                'cvss'              => $cvss,
                'epss'              => $epss,
                'percentile'        => $row['percentile'] !== null ? (float)$row['percentile'] : null,
                'kev'               => $isKev,
                'kev_date'          => $row['kev_date'] ?? null,
                'kev_due'           => $row['kev_due'] ?? null,
                'kev_ransomware'    => (string)($row['known_ransomware'] ?? ''),
                'kev_action'        => (string)($row['required_action'] ?? ''),
                'published_at'      => $row['published_at'] ?? null,
                'first_seen_at'     => $row['first_seen_at'] ?? null,
                'version_match'     => (string)($row['version_match'] ?? ''),
                'matched_cpe'       => (string)($row['matched_cpe'] ?? ''),
                'affected_versions' => $affectedVersions,
                'nvd_url'           => $nvdUrl,
            ];

            $sections[$watchlistId]['counts']['total']++;
            if ($isKev) {
                $sections[$watchlistId]['counts']['kev']++;
                $uniqueKev[$cveId] = true;
            }
            if ($isEpssHigh) {
                $sections[$watchlistId]['counts']['epss_high']++;
                $uniqueEpssHigh[$cveId] = true;
            }
            if (strcasecmp($severity, 'Critical') === 0) {
                $sections[$watchlistId]['counts']['critical']++;
                $uniqueCritical[$cveId] = true;
            } elseif (strcasecmp($severity, 'High') === 0) {
                $sections[$watchlistId]['counts']['high']++;
                $uniqueHigh[$cveId] = true;
            }
            $uniqueCves[$cveId] = true;
        }

        $sections = array_values($sections);
        usort($sections, static function (array $a, array $b): int {
            $cmp = $b['counts']['kev'] <=> $a['counts']['kev'];
            if ($cmp !== 0) return $cmp;
            $cmp = $b['counts']['epss_high'] <=> $a['counts']['epss_high'];
            if ($cmp !== 0) return $cmp;
            $cmp = $b['counts']['total'] <=> $a['counts']['total'];
            if ($cmp !== 0) return $cmp;
            return strcasecmp($a['name'] . ' ' . $a['version'], $b['name'] . ' ' . $b['version']);
        });

        $summary = [
            'unique_cves'   => count($uniqueCves),
            'total_rows'    => count($rows),
            'software_count'=> count($sections),
            'kev'           => count($uniqueKev),
            'epss_high'     => count($uniqueEpssHigh),
            'critical'      => count($uniqueCritical),
            'high'          => count($uniqueHigh),
            'truncated'     => $truncated,
            'max_rows'      => $maxRows,
        ];

        return [
            'summary'   => $summary,
            'software'  => $sections,
            'period'    => $period,
            'filters'   => $filters,
            'truncated' => $truncated,
            'max_rows'  => $maxRows,
        ];
    }

    private function normalizeReportFilters(array $input): array
    {
        $scope = (string)($input['scope'] ?? 'all');
        if (!in_array($scope, ['all', 'group', 'software'], true)) {
            $scope = 'all';
        }

        $period = (string)($input['period'] ?? '30d');
        if (!in_array($period, ['7d', '30d', '90d', 'all'], true)) {
            $period = '30d';
        }

        $severity = trim((string)($input['severity'] ?? ''));
        if (!in_array($severity, ['', 'Critical', 'High', 'Medium', 'Low', 'None'], true)) {
            $severity = '';
        }

        $epssMin = null;
        $epssRaw = trim((string)($input['epss_min'] ?? ''));
        if ($epssRaw !== '' && is_numeric($epssRaw)) {
            $epssMin = max(0.0, min(1.0, (float)$epssRaw));
        }

        return [
            'scope'       => $scope,
            'group_id'    => $scope === 'group' ? (int)($input['group_id'] ?? 0) : 0,
            'software_id' => $scope === 'software' ? (int)($input['software_id'] ?? 0) : 0,
            'period'      => $period,
            'new_only'    => !empty($input['new_only']) && $period !== 'all',
            'severity'    => $severity,
            'only_kev'    => !empty($input['only_kev']),
            'epss_min'    => $epssMin,
        ];
    }

    private function reportPeriod(string $period): array
    {
        $days = ['7d' => 7, '30d' => 30, '90d' => 90];
        $labels = ['7d' => 'Últimos 7 días', '30d' => 'Últimos 30 días', '90d' => 'Últimos 90 días', 'all' => 'Todo el histórico'];
        $end = gmdate('Y-m-d\TH:i:s\Z');
        $start = isset($days[$period]) ? gmdate('Y-m-d\TH:i:s\Z', time() - ($days[$period] * 86400)) : null;

        return [
            'type'  => $period,
            'start' => $start,
            'end'   => $end,
            'label' => $labels[$period] ?? $labels['30d'],
        ];
    }

    private function listReports(int $limit = 30): array
    {
        $limit = max(1, min(200, $limit));
        return CveDatabase::fetchAll(
            "SELECT id, title, report_type, period_start, period_end, summary_json, generated_by, generated_at
             FROM cve_reports
             ORDER BY generated_at DESC, id DESC
             LIMIT ?",
            [$limit]
        );
    }

    private function getReport(int $id): ?array
    {
        $row = CveDatabase::fetchOne("SELECT * FROM cve_reports WHERE id = ?", [$id]);
        if ($row === null) {
            return null;
        }
        $row['summary'] = safe_json_decode($row['summary_json'] ?? '{}', []);
        $row['filters'] = safe_json_decode($row['filters'] ?? '{}', []);
        $row['data'] = safe_json_decode($row['data'] ?? '{}', []);
        return $row;
    }

    private function encodeJson(mixed $value): string
    {
        $json = json_encode(
            $value,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
        );
        if ($json === false) {
            throw new RuntimeException('No se pudo serializar el informe.');
        }
        return $json;
    }

    private function csvSafe(string $value): string
    {
        $value = str_replace(["\r\n", "\r"], "\n", $value);
        if (preg_match('/^[=+\-@\t]/', $value)) {
            return "'" . $value;
        }
        return $value;
    }

    // ============================================================
    // Consultas internas
    // ============================================================

    private function emptyStats(): array
    {
        return [
            'groups'     => 0,
            'companies'  => 0,
            'application_groups' => 0,
            'software'   => 0,
            'catalog'    => 0,
            'critical'   => 0,
            'high'       => 0,
            'products'   => 0,
            'kev'        => 0,
            'epss'       => 0,
            'epss_high'  => 0,
            'matches'    => 0,
            'matched_cves'=> 0,
            'my_kev'      => 0,
            'my_epss_high'=> 0,
            'db_size'    => 0,
            'last_sync'  => null,
        ];
    }

    private function stats(): array
    {
        $stats = $this->emptyStats();
        $stats['groups']   = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM software_groups")['c'] ?? 0);
        $stats['companies'] = (int)(CveDatabase::fetchOne(
            "SELECT COUNT(*) AS c FROM software_groups WHERE kind = 'company'"
        )['c'] ?? 0);
        $stats['application_groups'] = (int)(CveDatabase::fetchOne(
            "SELECT COUNT(*) AS c FROM software_groups WHERE kind = 'application'"
        )['c'] ?? 0);
        $stats['software'] = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM software_watchlist")['c'] ?? 0);
        $stats['catalog']  = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_catalog")['c'] ?? 0);
        $stats['critical'] = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_catalog WHERE severity = 'Critical'")['c'] ?? 0);
        $stats['high']     = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_catalog WHERE severity = 'High'")['c'] ?? 0);
        $stats['products'] = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_product")['c'] ?? 0);
        $stats['kev']      = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_kev")['c'] ?? 0);
        $stats['epss']     = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_epss")['c'] ?? 0);
        $stats['epss_high']= (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_epss e JOIN cve_catalog c ON c.cve_id = e.cve_id WHERE e.epss >= 0.1")['c'] ?? 0);
        $stats['matches']  = (int)(CveDatabase::fetchOne("SELECT COUNT(*) AS c FROM cve_watchlist_match")['c'] ?? 0);
        $stats['matched_cves'] = (int)(CveDatabase::fetchOne("SELECT COUNT(DISTINCT cve_id) AS c FROM cve_watchlist_match")['c'] ?? 0);
        $stats['my_kev'] = (int)(CveDatabase::fetchOne(
            "SELECT COUNT(DISTINCT m.cve_id) AS c FROM cve_watchlist_match m JOIN cve_kev k ON k.cve_id = m.cve_id"
        )['c'] ?? 0);
        $stats['my_epss_high'] = (int)(CveDatabase::fetchOne(
            "SELECT COUNT(DISTINCT m.cve_id) AS c FROM cve_watchlist_match m JOIN cve_epss e ON e.cve_id = m.cve_id WHERE e.epss >= 0.1"
        )['c'] ?? 0);
        $stats['db_size']  = is_file(CVE_DB_PATH) ? (int)filesize(CVE_DB_PATH) : 0;

        $state = CveDatabase::fetchOne("SELECT last_success_at, status, updated_at FROM cve_sync_state WHERE id = 1");
        $stats['last_sync'] = $state['last_success_at'] ?? null;
        $stats['sync_status'] = $state['status'] ?? 'idle';
        $stats['sync_updated'] = $state['updated_at'] ?? null;

        return $stats;
    }

    /**
     * Árbol plano de grupos con profundidad, para renderizar y para selects.
     */
    private function groupTree(): array
    {
        $rows = CveDatabase::fetchAll(
            "SELECT g.*,
                    (SELECT COUNT(*) FROM software_watchlist w WHERE w.group_id = g.id) AS software_count,
                    (SELECT COUNT(DISTINCT i.cve_id)
                     FROM cve_ai_report_items i
                     WHERE i.group_id = g.id) AS assigned_cve_count
             FROM software_groups g
             ORDER BY g.position ASC, g.name ASC"
        );
        if (empty($rows)) {
            return [];
        }

        $byParent = [];
        foreach ($rows as $row) {
            $parent = (int)($row['parent_id'] ?? 0);
            $byParent[$parent][] = $row;
        }

        $out = [];
        $walk = function (int $parent, int $depth) use (&$walk, &$out, $byParent): void {
            foreach ($byParent[$parent] ?? [] as $row) {
                $row['depth'] = $depth;
                $out[] = $row;
                $walk((int)$row['id'], $depth + 1);
            }
        };
        $walk(0, 0);

        // Grupos huérfanos (padre borrado o datos importados): mostrarlos al final.
        if (count($out) < count($rows)) {
            $seen = [];
            foreach ($out as $row) {
                $seen[(int)$row['id']] = true;
            }
            foreach ($rows as $row) {
                if (!isset($seen[(int)$row['id']])) {
                    $row['depth'] = 0;
                    $out[] = $row;
                }
            }
        }

        return $out;
    }

    private function descendantGroupIds(int $groupId): array
    {
        if ($groupId <= 0) {
            return [];
        }
        $rows = CveDatabase::fetchAll(
            "WITH RECURSIVE grp(id) AS (
                SELECT id FROM software_groups WHERE id = ?
                UNION
                SELECT g.id FROM software_groups g JOIN grp ON g.parent_id = grp.id
             )
             SELECT id FROM grp",
            [$groupId]
        );
        return array_map(static fn(array $r): int => (int)$r['id'], $rows);
    }

    /**
     * CVEs asignados directamente a una empresa/grupo desde informes.
     * No incluye los CVEs detectados por software inventariado ni los de subgrupos.
     */
    private function listAssignedCves(int $groupId): array
    {
        if ($groupId <= 0) {
            return [];
        }

        $rows = CveDatabase::fetchAll(
            "SELECT i.cve_id, i.report_id, i.tags, i.updated_at AS item_updated_at,
                    r.title AS report_title, r.created_at AS report_created_at,
                    c.severity, c.cvss_v3_score, c.cvss_v2_score, c.description, c.published_at,
                    k.cve_id AS kev_id, k.date_added AS kev_date,
                    e.epss, e.percentile AS epss_percentile
             FROM cve_ai_report_items i
             JOIN cve_ai_reports r ON r.id = i.report_id
             LEFT JOIN cve_catalog c ON c.cve_id = i.cve_id
             LEFT JOIN cve_kev k ON k.cve_id = i.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = i.cve_id
             WHERE i.group_id = ?
             ORDER BY CASE c.severity
                          WHEN 'Critical' THEN 0
                          WHEN 'High' THEN 1
                          WHEN 'Medium' THEN 2
                          WHEN 'Low' THEN 3
                          ELSE 4
                      END ASC,
                      COALESCE(c.cvss_v3_score, c.cvss_v2_score) DESC,
                      i.cve_id ASC,
                      r.created_at DESC",
            [$groupId]
        );

        $out = [];
        foreach ($rows as $row) {
            $cveId = (string)$row['cve_id'];
            if (!isset($out[$cveId])) {
                $out[$cveId] = [
                    'cve_id'       => $cveId,
                    'severity'     => (string)($row['severity'] ?? ''),
                    'cvss_v3_score'=> $row['cvss_v3_score'],
                    'cvss_v2_score'=> $row['cvss_v2_score'],
                    'description'  => (string)($row['description'] ?? ''),
                    'published_at' => $row['published_at'] ?? null,
                    'kev_id'       => $row['kev_id'] ?? null,
                    'kev_date'     => $row['kev_date'] ?? null,
                    'epss'         => $row['epss'] ?? null,
                    'epss_percentile' => $row['epss_percentile'] ?? null,
                    'assigned_at'  => (string)($row['item_updated_at'] ?? $row['report_created_at'] ?? ''),
                    'tags'         => [],
                    'reports'      => [],
                ];
            }

            $reportId = (int)$row['report_id'];
            $out[$cveId]['reports'][$reportId] = [
                'id'         => $reportId,
                'title'      => (string)($row['report_title'] ?? ''),
                'created_at' => (string)($row['report_created_at'] ?? ''),
            ];

            $assignedAt = (string)($row['item_updated_at'] ?? $row['report_created_at'] ?? '');
            if ($assignedAt > (string)$out[$cveId]['assigned_at']) {
                $out[$cveId]['assigned_at'] = $assignedAt;
            }

            foreach (CveReportAi::decodeTags((string)($row['tags'] ?? '')) as $tag) {
                $out[$cveId]['tags'][$tag] = true;
            }
        }

        $exploitCounts = CveExploit::countsByCve(array_keys($out));
        foreach ($out as $cveId => &$cve) {
            $cve['tags'] = array_keys($cve['tags']);
            $cve['reports'] = array_values($cve['reports']);
            $cve['exploit_total'] = (int)($exploitCounts[$cveId]['total'] ?? 0);
            $cve['exploit_sources'] = $exploitCounts[$cveId]['sources'] ?? [];
        }
        unset($cve);

        return array_values($out);
    }

    private function listSoftware(int $groupId, string $q): array
    {
        $where = [];
        $params = [];

        if ($groupId > 0) {
            $ids = $this->descendantGroupIds($groupId);
            if (empty($ids)) {
                return [];
            }
            $placeholders = implode(',', array_fill(0, count($ids), '?'));
            $where[] = "w.group_id IN ($placeholders)";
            foreach ($ids as $id) {
                $params[] = $id;
            }
        }

        if ($q !== '') {
            $like = '%' . $q . '%';
            $where[] = '(w.name LIKE ? OR w.vendor LIKE ? OR w.product LIKE ? OR w.version LIKE ? OR c.cpe_name LIKE ?)';
            array_push($params, $like, $like, $like, $like, $like);
        }

        $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

        return CveDatabase::fetchAll(
            "SELECT w.*, g.name AS group_name, g.kind AS group_kind, cg.name AS company_name, c.cpe_name,
                    (SELECT COUNT(*) FROM software_cpe c2 WHERE c2.watchlist_id = w.id) AS cpe_count,
                    (SELECT COUNT(*) FROM cve_watchlist_match m2 WHERE m2.watchlist_id = w.id) AS match_count,
                    (SELECT COUNT(*) FROM cve_watchlist_match m3
                     JOIN cve_kev k3 ON k3.cve_id = m3.cve_id
                     WHERE m3.watchlist_id = w.id) AS kev_count,
                    (SELECT COUNT(*) FROM cve_watchlist_match m4
                     JOIN cve_epss e4 ON e4.cve_id = m4.cve_id
                     WHERE m4.watchlist_id = w.id AND e4.epss >= 0.1) AS epss_high_count
             FROM software_watchlist w
             LEFT JOIN software_groups g ON g.id = w.group_id
             LEFT JOIN software_groups cg
                    ON cg.id = CASE WHEN g.kind = 'company' THEN g.id ELSE g.company_id END
             LEFT JOIN software_cpe c ON c.watchlist_id = w.id AND c.is_primary = 1
             $whereSql
             ORDER BY kev_count DESC, epss_high_count DESC, match_count DESC, g.name ASC, w.name ASC, w.version ASC",
            $params
        );
    }

    private function listCatalog(array $filters, int $page, int $perPage = 50): array
    {
        $where = [];
        $params = [];

        $q = trim((string)($filters['q'] ?? ''));
        if ($q !== '') {
            $like = '%' . $q . '%';
            $where[] = '(c.cve_id LIKE ? OR c.description LIKE ?)';
            array_push($params, $like, $like);
        }

        // Lista de CVEs pegada en Catálogo (máximo 200 para la vista).
        $cvesRaw = trim((string)($filters['cves'] ?? ''));
        $cvesList = $cvesRaw !== '' ? CveReportAi::normalizeCveIds($cvesRaw, 200) : [];
        if ($cvesList !== []) {
            $placeholders = implode(',', array_fill(0, count($cvesList), '?'));
            $where[] = "c.cve_id IN ($placeholders)";
            foreach ($cvesList as $cveId) {
                $params[] = $cveId;
            }
        }

        $severity = trim((string)($filters['severity'] ?? ''));
        if ($severity !== '') {
            $where[] = 'c.severity = ?';
            $params[] = $severity;
        }

        $product = trim((string)($filters['product'] ?? ''));
        if ($product !== '') {
            $like = '%' . $product . '%';
            $where[] = 'EXISTS (SELECT 1 FROM cve_product p WHERE p.cve_id = c.cve_id AND (p.vendor LIKE ? OR p.product LIKE ?))';
            array_push($params, $like, $like);
        }

        if (!empty($filters['kev'])) {
            $where[] = 'k.cve_id IS NOT NULL';
        }

        $epssMin = trim((string)($filters['epss_min'] ?? ''));
        if ($epssMin !== '' && is_numeric($epssMin)) {
            $where[] = 'e.epss >= ?';
            $params[] = (float)$epssMin;
        }

        $softwareId = (int)($filters['software_id'] ?? 0);
        if ($softwareId > 0) {
            $where[] = 'EXISTS (SELECT 1 FROM cve_watchlist_match mw WHERE mw.cve_id = c.cve_id AND mw.watchlist_id = ?)';
            $params[] = $softwareId;
        }

        if (!empty($filters['mine']) && $softwareId <= 0) {
            $where[] = 'EXISTS (SELECT 1 FROM cve_watchlist_match mw WHERE mw.cve_id = c.cve_id)';
        }

        $sort = (string)($filters['sort'] ?? 'published');
        $orderSql = match ($sort) {
            'cvss' => 'COALESCE(c.cvss_v3_score, c.cvss_v2_score) DESC, c.published_at DESC',
            'epss' => 'e.epss DESC, c.cvss_v3_score DESC, c.published_at DESC',
            'kev'  => '(k.cve_id IS NOT NULL) DESC, e.epss DESC, c.cvss_v3_score DESC, c.published_at DESC',
            default => 'c.published_at DESC, c.cve_id DESC',
        };

        $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';
        $joins = "LEFT JOIN cve_kev k ON k.cve_id = c.cve_id
                  LEFT JOIN cve_epss e ON e.cve_id = c.cve_id";
        $total = (int)(CveDatabase::fetchOne(
            "SELECT COUNT(*) AS c FROM cve_catalog c $joins $whereSql",
            $params
        )['c'] ?? 0);

        $perPage = max(10, min(100, $perPage));
        $page = max(1, $page);
        $offset = ($page - 1) * $perPage;
        $params[] = $perPage;
        $params[] = $offset;

        $rows = CveDatabase::fetchAll(
            "SELECT c.*, k.cve_id AS kev_id, k.date_added AS kev_date,
                    k.known_ransomware AS kev_ransomware,
                    e.epss AS epss, e.percentile AS epss_percentile, e.score_date AS epss_date,
                    (SELECT GROUP_CONCAT(DISTINCT sw2.name)
                     FROM cve_watchlist_match mw2
                     JOIN software_watchlist sw2 ON sw2.id = mw2.watchlist_id
                     WHERE mw2.cve_id = c.cve_id) AS matched_software,
                    (SELECT GROUP_CONCAT(DISTINCT cg3.name)
                     FROM cve_watchlist_match mw3
                     JOIN software_watchlist sw3 ON sw3.id = mw3.watchlist_id
                     JOIN software_groups ag3 ON ag3.id = sw3.group_id
                     LEFT JOIN software_groups cg3
                            ON cg3.id = CASE WHEN ag3.kind = 'company' THEN ag3.id ELSE ag3.company_id END
                     WHERE mw3.cve_id = c.cve_id AND cg3.name IS NOT NULL) AS matched_companies,
                    (SELECT GROUP_CONCAT(DISTINCT ag4.name)
                     FROM cve_watchlist_match mw4
                     JOIN software_watchlist sw4 ON sw4.id = mw4.watchlist_id
                     JOIN software_groups ag4 ON ag4.id = sw4.group_id
                     WHERE mw4.cve_id = c.cve_id AND ag4.kind = 'application') AS matched_groups
             FROM cve_catalog c
             $joins
             $whereSql
             ORDER BY $orderSql
             LIMIT ? OFFSET ?",
            $params
        );

        $missing = [];
        if ($cvesList !== []) {
            $placeholders = implode(',', array_fill(0, count($cvesList), '?'));
            $foundRows = CveDatabase::fetchAll(
                "SELECT cve_id FROM cve_catalog WHERE cve_id IN ($placeholders)",
                $cvesList
            );
            $found = array_map('strval', array_column($foundRows, 'cve_id'));
            $missing = array_values(array_diff($cvesList, $found));
        }

        return [
            'data'       => $rows,
            'total'      => $total,
            'page'       => $page,
            'perPage'    => $perPage,
            'totalPages' => (int)ceil($total / $perPage),
            'requested'  => count($cvesList),
            'missing'    => $missing,
        ];
    }

    private function getCatalogCve(string $cveId): ?array
    {
        $row = CveDatabase::fetchOne("SELECT * FROM cve_catalog WHERE cve_id = ?", [$cveId]);
        return $row ?: null;
    }

    private function getSoftware(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $row = CveDatabase::fetchOne(
            "SELECT w.*, c.cpe_name
             FROM software_watchlist w
             LEFT JOIN software_cpe c ON c.watchlist_id = w.id AND c.is_primary = 1
             WHERE w.id = ?",
            [$id]
        );
        if (!$row) {
            return null;
        }
        $cpes = CveDatabase::fetchAll(
            "SELECT cpe_name FROM software_cpe WHERE watchlist_id = ? ORDER BY is_primary DESC, id ASC",
            [$id]
        );
        $row['cpe_list'] = implode("\n", array_map(
            static fn(array $c): string => (string)$c['cpe_name'],
            $cpes
        ));
        return $row;
    }

    private function getGroup(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $row = CveDatabase::fetchOne("SELECT * FROM software_groups WHERE id = ?", [$id]);
        return $row ?: null;
    }

    /**
     * CVEs detectados automáticamente por coincidencia de CPE para una empresa
     * o grupo (incluye sus subgrupos). Es independiente de los CVEs asignados
     * manualmente desde informes.
     */
    private function listAutoMatchedCves(int $groupId): array
    {
        if ($groupId <= 0) {
            return [];
        }
        $ids = $this->descendantGroupIds($groupId);
        if ($ids === []) {
            return [];
        }

        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $params = array_map(static fn(int $id): int => $id, $ids);

        return CveDatabase::fetchAll(
            "SELECT m.cve_id,
                    MIN(m.first_seen_at) AS first_seen_at,
                    MAX(m.last_seen_at) AS last_seen_at,
                    GROUP_CONCAT(DISTINCT w.name) AS software_names,
                    c.severity, c.cvss_v3_score, c.cvss_v2_score, c.published_at,
                    k.cve_id AS kev_id, k.date_added AS kev_date,
                    e.epss, e.percentile AS epss_percentile
             FROM cve_watchlist_match m
             JOIN software_watchlist w ON w.id = m.watchlist_id
             LEFT JOIN cve_catalog c ON c.cve_id = m.cve_id
             LEFT JOIN cve_kev k ON k.cve_id = m.cve_id
             LEFT JOIN cve_epss e ON e.cve_id = m.cve_id
             WHERE w.group_id IN ($placeholders)
             GROUP BY m.cve_id
             ORDER BY CASE c.severity
                          WHEN 'Critical' THEN 0
                          WHEN 'High' THEN 1
                          WHEN 'Medium' THEN 2
                          WHEN 'Low' THEN 3
                          ELSE 4
                      END ASC,
                      COALESCE(c.cvss_v3_score, c.cvss_v2_score) DESC,
                      m.cve_id ASC
             LIMIT 300",
            $params
        );
    }

    /**
     * Convierte una línea pegada en un producto del inventario.
     * Devuelve null cuando la línea está vacía o no es válida.
     */
    private function parseSoftwareImportLine(string $line): ?array
    {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#')) {
            return null;
        }

        // Quita numeración o viñetas al principio de la línea.
        $line = preg_replace('/^\s*(?:[-*•]|\d+[.)])\s+/u', '', $line) ?? $line;

        $parts = preg_split('/\t+|\s*\|\s*|\s*;\s*/u', $line) ?: [];
        $parts = array_values(array_filter(
            array_map(static fn($value): string => trim((string)$value), $parts),
            static fn(string $value): bool => $value !== ''
        ));
        if ($parts === []) {
            return null;
        }

        $name = trim((string)array_shift($parts));
        if ($name === '' || $this->textLength($name) > 160) {
            return null;
        }

        $platforms = ['windows', 'linux', 'android', 'ios', 'other', 'macos', 'mac os', 'unix'];
        $vendor = '';
        $version = '';

        if ($parts !== []) {
            $second = (string)$parts[0];
            if (in_array(strtolower($second), $platforms, true)) {
                // Copiado de inventario: Nombre · Plataforma · Fabricante [· Versión]
                array_shift($parts);
                $vendor = (string)($parts[0] ?? '');
                if (isset($parts[1])) {
                    $version = (string)$parts[1];
                }
            } else {
                $vendor = $second;
                if (isset($parts[1])) {
                    $version = (string)$parts[1];
                }
            }
        }

        $vendor = trim($vendor);
        if ($this->textLength($vendor) > 120) {
            $vendor = '';
        }

        $version = trim($version);
        if ($this->textLength($version) > 40) {
            $version = '';
        }

        return ['name' => $name, 'vendor' => $vendor, 'version' => $version];
    }

    /**
     * Resuelve el mejor CPE para un software.
     * Devuelve ['cpe' => string, 'version' => string]; cpe vacío = pendiente.
     * $lookupBudget limita las consultas a NVD por importación (null = sin límite).
     */
    private function resolveSoftwareCpe(string $name, string $vendor, string $version, ?int &$lookupBudget = null): array
    {
        $result = ['cpe' => '', 'version' => $version];

        $normName = $this->normalizeSoftwareToken($name);
        $normVendor = $this->normalizeSoftwareToken($vendor);

        $aliases = $this->softwareCpeAliases();
        $lookupKeys = [$normName];
        if ($normVendor !== '' && str_starts_with($normName, $normVendor . '_')) {
            $lookupKeys[] = substr($normName, strlen($normVendor) + 1);
        }

        // Separa una versión final del nombre ("Office 2016", "Windows 11").
        $baseName = $name;
        $nameVersion = '';
        if (preg_match('/^(.*\S)\s+v?(\d{1,4}(?:\.\d{1,4}){0,3})$/i', $name, $m)) {
            $candidateBase = trim($m[1]);
            if (preg_match('/[a-z]/i', $candidateBase)) {
                $baseName = $candidateBase;
                $nameVersion = trim($m[2]);
                $lookupKeys[] = $this->normalizeSoftwareToken($baseName);
            }
        }

        foreach (array_unique($lookupKeys) as $key) {
            if ($key === '' || !isset($aliases[$key])) {
                continue;
            }
            [$cpe, $aliasVersion] = $aliases[$key];
            $result['cpe'] = $cpe;
            if ($result['version'] === '') {
                $result['version'] = $aliasVersion !== '' ? $aliasVersion : $nameVersion;
            }
            return $result;
        }

        if ($result['version'] === '' && $nameVersion !== '') {
            $result['version'] = $nameVersion;
        }

        $normBase = $this->normalizeSoftwareToken($baseName);
        if ($normBase === '') {
            return $result;
        }

        // Sin presupuesto no se consulta NVD: el producto queda pendiente.
        if ($lookupBudget !== null) {
            if ($lookupBudget <= 0) {
                return $result;
            }
            $lookupBudget--;
        }

        try {
            $client = CveClient::fromSettings();
        } catch (Throwable $e) {
            return $result;
        }

        $queries = [];
        if ($vendor !== '') {
            $queries[] = $vendor . ' ' . $baseName;
        }
        $queries[] = $baseName;
        $cleanName = trim(preg_replace('/\b(classic|esr|chromium[- ]based)\b/i', ' ', $baseName) ?? $baseName);
        $cleanName = trim(preg_replace('/\s+/', ' ', $cleanName) ?? $cleanName);
        if ($cleanName !== '' && $cleanName !== $baseName) {
            $queries[] = $cleanName;
        }

        $bestCpe = '';
        $bestScore = 0;
        foreach (array_unique($queries) as $query) {
            try {
                $candidates = $client->searchCpes($query, 20);
            } catch (Throwable $e) {
                continue;
            }
            foreach ($candidates as $candidate) {
                $cpe = (string)($candidate['cpe'] ?? '');
                if ($cpe === '') {
                    continue;
                }
                $score = $this->scoreSoftwareCpe(
                    $normBase,
                    $normVendor,
                    $this->normalizeSoftwareToken((string)($candidate['product'] ?? '')),
                    $this->normalizeSoftwareToken((string)($candidate['vendor'] ?? ''))
                );
                if ($score > $bestScore) {
                    $bestScore = $score;
                    $bestCpe = $cpe;
                }
            }
            // Producto y fabricante exactos: no hace falta seguir consultando.
            if ($bestScore >= 11) {
                break;
            }
        }

        if ($bestCpe !== '' && $bestScore >= 6) {
            $result['cpe'] = $bestCpe;
        }

        return $result;
    }

    private function scoreSoftwareCpe(string $name, string $vendor, string $product, string $candidateVendor): int
    {
        if ($name === '' || $product === '') {
            return 0;
        }

        $score = 0;
        if ($product === $name) {
            $score += 8;
        } elseif (str_contains($product, $name) || str_contains($name, $product)) {
            $score += 4;
        } else {
            $nameTokens = array_filter(explode('_', $name), static fn(string $t): bool => strlen($t) >= 3);
            $productTokens = array_filter(explode('_', $product), static fn(string $t): bool => strlen($t) >= 3);
            $overlap = array_intersect($nameTokens, $productTokens);
            if ($overlap !== []) {
                $score += 2 * count($overlap);
            }
        }
        if ($score === 0) {
            return 0;
        }

        if ($vendor !== '') {
            if ($candidateVendor === $vendor) {
                $score += 4;
            } elseif (str_contains($candidateVendor, $vendor) || str_contains($vendor, $candidateVendor)) {
                $score += 2;
            } else {
                $score -= 2;
            }
        }

        return $score;
    }

    /**
     * CPEs curados para productos habituales: evitan consultar NVD y fijan el
     * producto correcto cuando el nombre comercial no coincide con el de NVD.
     * Las claves se comparan con normalizeSoftwareToken().
     */
    private function softwareCpeAliases(): array
    {
        return [
            'teams_classic'             => ['cpe:2.3:a:microsoft:teams', ''],
            'teams'                     => ['cpe:2.3:a:microsoft:teams', ''],
            'microsoft_teams'           => ['cpe:2.3:a:microsoft:teams', ''],
            'chrome'                    => ['cpe:2.3:a:google:chrome', ''],
            'google_chrome'             => ['cpe:2.3:a:google:chrome', ''],
            'edge_chromium_based'       => ['cpe:2.3:a:microsoft:edge_chromium', ''],
            'edge_chromium'             => ['cpe:2.3:a:microsoft:edge_chromium', ''],
            'edge'                      => ['cpe:2.3:a:microsoft:edge', ''],
            'windows_11'                => ['cpe:2.3:o:microsoft:windows', '11'],
            'windows_10'                => ['cpe:2.3:o:microsoft:windows', '10'],
            'windows'                   => ['cpe:2.3:o:microsoft:windows', ''],
            'android'                   => ['cpe:2.3:o:google:android', ''],
            'libreoffice'               => ['cpe:2.3:a:libreoffice:libreoffice', ''],
            'office_2016'               => ['cpe:2.3:a:microsoft:office', '2016'],
            'microsoft_office_2016'     => ['cpe:2.3:a:microsoft:office', '2016'],
            'office'                    => ['cpe:2.3:a:microsoft:office', ''],
            'microsoft_office'          => ['cpe:2.3:a:microsoft:office', ''],
            'defender_for_linux'        => ['cpe:2.3:a:microsoft:defender_for_endpoint', ''],
            'iphone_os'                 => ['cpe:2.3:o:apple:iphone_os', ''],
            'ios'                       => ['cpe:2.3:o:apple:iphone_os', ''],
            'firefox_esr'               => ['cpe:2.3:a:mozilla:firefox_esr', ''],
            'firefox'                   => ['cpe:2.3:a:mozilla:firefox', ''],
            'tools'                     => ['cpe:2.3:a:vmware:tools', ''],
            'vmware_tools'              => ['cpe:2.3:a:vmware:tools', ''],
            'authenticator_for_android' => ['cpe:2.3:a:microsoft:authenticator', ''],
            'authenticator'             => ['cpe:2.3:a:microsoft:authenticator', ''],
            'activemq'                  => ['cpe:2.3:a:apache:activemq', ''],
            'acrobat_dc'                => ['cpe:2.3:a:adobe:acrobat_dc', ''],
            'acrobat'                   => ['cpe:2.3:a:adobe:acrobat', ''],
            'python'                    => ['cpe:2.3:a:python:python', ''],
            '7_zip'                     => ['cpe:2.3:a:7-zip:7-zip', ''],
            'jre'                       => ['cpe:2.3:a:oracle:jre', ''],
            'java'                      => ['cpe:2.3:a:oracle:jre', ''],
            'macos'                     => ['cpe:2.3:o:apple:mac_os', ''],
            'mac_os'                    => ['cpe:2.3:o:apple:mac_os', ''],
            'chrome_os'                 => ['cpe:2.3:o:google:chrome_os', ''],
        ];
    }

    private function normalizeSoftwareToken(string $value): string
    {
        $value = trim($value);
        $value = function_exists('mb_strtolower') ? mb_strtolower($value) : strtolower($value);
        $value = str_replace(['&', '+', '/'], ' ', $value);
        $value = preg_replace('/[^a-z0-9._\s-]+/u', ' ', $value) ?? $value;
        $value = preg_replace('/[\s-]+/', '_', $value) ?? $value;
        return trim($value, '._');
    }

    private function textLength(string $value): int
    {
        return function_exists('mb_strlen') ? mb_strlen($value) : strlen($value);
    }
}
