<?php
require __DIR__ . '/common.php';

// Authenticate the dashboard user.
if ($config['web']['password'] === 'CHANGE_ME') {
    http_response_code(503);
    exit('Set web password in config.php');
}
if (!hash_equals($config['web']['user'], $_SERVER['PHP_AUTH_USER'] ?? '') ||
    !hash_equals($config['web']['password'], $_SERVER['PHP_AUTH_PW'] ?? '')) {
    header('WWW-Authenticate: Basic realm="DMARC"');
    http_response_code(401);
    exit('Authentication required');
}

$back = [];
foreach (['domain', 'from', 'to'] as $field) {
    if (isset($_GET[$field]) && is_string($_GET[$field])) {
        $back[$field] = $_GET[$field];
    }
}
$backUrl = 'index.php?' . http_build_query($back);
$logs = $db->query('SELECT * FROM DMARC_logs ORDER BY id DESC LIMIT 200')->fetchAll();
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/x-icon" href="/dmarc/favicon.ico">
<title>Processing logs | DMARC Tracker</title>
    <style>
        * { box-sizing: border-box; }
        body { margin: 0; background: #f1f5f9; color: #172b42; font: 16px/1.6 system-ui, sans-serif; }
        header { background: #142b42; color: white; padding: 24px 5%; }
        header a { color: white; font-size: 21px; font-weight: 700; text-decoration: none; }
        main { max-width: 1600px; margin: auto; padding: 36px 4%; }
        a { color: #0369a1; text-underline-offset: 3px; }
        h1 { font-size: 32px; margin: 0 0 8px; overflow-wrap: anywhere; }
        h2 { font-size: 22px; margin: 0 0 8px; }
        p { margin: 0 0 16px; }
        .muted, small { color: #52657a; }
        .panel, .metric, form { background: white; border: 1px solid #dbe4ee; border-radius: 12px; padding: 26px; margin-bottom: 28px; }
        form { display: flex; flex-wrap: wrap; align-items: end; gap: 20px; }
        label { display: grid; gap: 6px; font-weight: 600; }
        input, button { font: inherit; padding: 10px 14px; border-radius: 6px; border: 1px solid #b9c9d8; }
        button { background: #0369a1; color: white; border-color: #0369a1; cursor: pointer; }
        .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 18px; margin: 28px 0 12px; }
        .metric { margin: 0; }
        .metric strong { display: block; font-size: 32px; line-height: 1.3; margin: 12px 0; font-variant-numeric: tabular-nums; }
        .good { color: #167044; } .warn { color: #946000; } .bad { color: #b42318; }
        .table-wrap { overflow-x: auto; }
        table { border-collapse: collapse; width: 100%; white-space: nowrap; font-variant-numeric: tabular-nums; }
        td, th { text-align: left; padding: 17px 18px; border-bottom: 1px solid #e2e8f0; }
        th { background: #eaf0f6; font-size: 14px; }
        tbody tr:nth-child(even) { background: #f8fafc; }
        tbody tr:hover { background: #eef6fc; }
        .num { text-align: right; }
        .bar { width: 100px; height: 7px; background: #f3c5c1; border-radius: 8px; overflow: hidden; margin-top: 6px; }
        .bar span { display: block; height: 100%; background: #218653; }
        .note { margin: 0 0 28px; font-size: 14px; }
        .log { display: grid; grid-template-columns: 190px 100px minmax(0,1fr); gap: 16px; padding: 14px 0; border-bottom: 1px solid #e2e8f0; overflow-wrap: anywhere; }
        @media(max-width: 650px) { main { padding: 22px 14px; } .panel, .metric, form { padding: 18px; } .log { grid-template-columns: 1fr; gap: 3px; } h1 { font-size: 26px; } }
    </style>
</head><body>
<header><a href="index.php">DMARC Tracker</a> / Processing logs</header>
<main><p><a href="<?= h($backUrl) ?>">&larr; Back to report</a></p>
    <section class="panel">
        <h2>Recent processing logs</h2><p class="muted">Latest 200 processing events across all domains.</p>
        <?php foreach ($logs as $l): ?>
            <div class="log"><small><?= h($l['created_at']) ?></small><strong><?= h($l['status']) ?></strong><span><?= h($l['message']) ?></span></div>
        <?php endforeach; ?>
        <?php if (!$logs): ?><p>No processing events yet.</p><?php endif; ?>
    </section>
</main></body></html>
