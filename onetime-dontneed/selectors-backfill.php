<?php
if (PHP_SAPI !== 'cli') {
    $c = require __DIR__.'/config.php';
    $token = $_GET['token'] ?? '';
    if (empty($c['cron_token']) || !is_string($token) || !hash_equals($c['cron_token'], $token)) { http_response_code(403); exit('Forbidden'); }
    header('Content-Type: text/plain; charset=UTF-8');
}
require __DIR__.'/common.php';
require __DIR__.'/selectors.php';
if (!$db->query("SELECT GET_LOCK('DMARC_import',0)")->fetchColumn()) exit("Importer busy; retry later\n");
try {
    $after = max(0, (int)($_GET['after'] ?? $argv[1] ?? 0));
    $q = $db->prepare('SELECT id, details FROM DMARC_records WHERE id > ? ORDER BY id LIMIT 500');
    $q->execute([$after]);
    $rows = $q->fetchAll();
    $count = 0;
    $db->beginTransaction();
    foreach ($rows as $row) {
        $count += saveSelectors($db, (string)$row['id'], json_decode($row['details'], true, 512, JSON_THROW_ON_ERROR));
        $after = $row['id'];
    }
    $db->commit();
    echo 'Records scanned: '.count($rows)."\nSignature entries encountered: $count\n";
    echo count($rows) === 500 ? "Continue with after=$after (CLI: php backfill.php $after)\n" : "Backfill complete.\n";
} catch (Throwable $e) {
    if ($db->inTransaction()) $db->rollBack();
    error_log($e->getMessage());
    http_response_code(500);
    echo "Backfill failed; see PHP error log. Retry the same batch.\n";
} finally { $db->query("SELECT RELEASE_LOCK('DMARC_import')"); }
