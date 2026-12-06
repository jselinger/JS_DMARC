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

function rows($sql, $args = []) {
    global $db;
    $q = $db->prepare($sql);
    $q->execute($args);
    return $q->fetchAll();
}
function pct($a, $b) {
    return $b ? number_format(100 * $a / $b, 1) . '%' : '—';
}
function rateClass($a, $b) {
    return !$b ? '' : ($a / $b >= .98 ? 'good' : ($a / $b >= .90 ? 'warn' : 'bad'));
}

// Validate report filters.
$domain = $_GET['domain'] ?? '';
$from = $_GET['from'] ?? gmdate('Y-m-d', strtotime('-30 days'));
$to = $_GET['to'] ?? gmdate('Y-m-d');
if (!is_string($domain)) { http_response_code(400); exit('Invalid domain'); }
$domain = trim($domain);
foreach ([$from, $to] as $d) {
    $dt = is_string($d) ? DateTimeImmutable::createFromFormat('!Y-m-d', $d) : false;
    if (!$dt || $dt->format('Y-m-d') !== $d) {
        http_response_code(400);
        exit('Invalid date');
    }
}
if ($from > $to) { http_response_code(400); exit('Invalid date range'); }

// Aggregate message counts, not the number of XML records.
$where = ' WHERE r.begin_at < DATE_ADD(?, INTERVAL 1 DAY) AND r.end_at >= ?';
$args = [$to, $from];
if ($domain !== '') {
    $where .= ' AND r.domain = ?';
    $args[] = $domain;
}
$metrics = "COALESCE(SUM(s.message_count),0) AS total,
    COALESCE(SUM(CASE WHEN s.dkim='pass' OR s.spf='pass' THEN s.message_count ELSE 0 END),0) AS passed,
    COALESCE(SUM(CASE WHEN s.spf='pass' THEN s.message_count ELSE 0 END),0) AS spf,
    COALESCE(SUM(CASE WHEN s.dkim='pass' THEN s.message_count ELSE 0 END),0) AS dkim";
$join = ' FROM DMARC_reports r JOIN DMARC_records s ON s.report_id = r.id';
$summary = rows('SELECT ' . $metrics . $join . $where, $args)[0];
$groups = rows('SELECT ' . ($domain ? 's.source_ip' : 'r.domain') . ' AS label, ' .
    $metrics . $join . $where . ' GROUP BY label ORDER BY total DESC', $args);
if ($domain) {
    $cache = rows('SELECT c.source_ip, c.org, c.status FROM DMARC_ip_cache c
        JOIN (SELECT DISTINCT s.source_ip' . $join . $where . ') ips ON ips.source_ip=c.source_ip', $args);
    $organizations = array_column($cache, null, 'source_ip');
}
$reports = $domain ? rows('SELECT r.* FROM DMARC_reports r' . $where . ' ORDER BY begin_at DESC LIMIT 200', $args) : [];
$selectors = $domain ? rows("SELECT k.selector, k.dkim_domain,
    SUM(s.message_count) AS total,
    SUM(CASE WHEN k.passed=1 THEN s.message_count ELSE 0 END) AS passed
    FROM DMARC_reports r JOIN DMARC_records s ON s.report_id=r.id
    JOIN (SELECT record_id, selector, dkim_domain, MAX(result='pass') AS passed
          FROM DMARC_dkim_selectors GROUP BY record_id, selector, dkim_domain) k ON k.record_id=s.id"
    . $where . ' GROUP BY k.selector, k.dkim_domain ORDER BY total DESC', $args) : [];
$total = $summary['total'];
$failed = $total - $summary['passed'];
$allUrl = '?' . http_build_query(['from' => $from, 'to' => $to]);
$cards = [
    ['Messages', number_format($total), 'Total reported email volume', ''],
    ['DMARC pass', pct($summary['passed'], $total), number_format($summary['passed']) . ' messages passed', rateClass($summary['passed'], $total)],
    ['DMARC fail', pct($failed, $total), number_format($failed) . ' messages failed', $failed ? 'bad' : ''],
    ['Aligned SPF', pct($summary['spf'], $total), 'SPF alignment pass rate', ''],
    ['Aligned DKIM', pct($summary['dkim'], $total), 'DKIM alignment pass rate', ''],
];
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
	<link rel="icon" type="image/x-icon" href="/dmarc/favicon.ico">
    <title>DMARC Tracker | <?= h($domain ?: 'All domains') ?></title>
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
</head>
<body>
<header><a href="<?= h($allUrl) ?>">DMARC Tracker</a> / <?= h($domain ?: 'All domains') ?> | <a href="logs.php?<?= h(http_build_query(['domain' => $domain, 'from' => $from, 'to' => $to])) ?>">Processing logs</a></header>
<main>
    <?php if ($domain): ?><p><a href="<?= h($allUrl) ?>">&larr; All domains</a></p><?php endif; ?>
    <h1><?= h($domain ?: 'Domain overview') ?></h1>
    <p class="muted">Email authentication and DMARC aggregate reporting</p>
    <form method="get">
        <input type="hidden" name="domain" value="<?= h($domain) ?>">
        <label>From <input type="date" name="from" value="<?= h($from) ?>"></label>
        <label>To <input type="date" name="to" value="<?= h($to) ?>"></label>
        <button type="submit">Apply filter</button>
    </form>
    <div class="cards">
        <?php foreach ($cards as [$label, $value, $description, $class]): ?>
            <div class="metric">
                <span><?= h($label) ?></span>
                <strong class="<?= h($class) ?>"><?php if ($label === 'DMARC fail' && $failed): ?><a class="bad" href="failed.php?<?= h(http_build_query(['domain'=>$domain,'from'=>$from,'to'=>$to])) ?>"><?= h($value) ?></a><?php else: ?><?= h($value) ?><?php endif; ?></strong>
                <small><?php if ($label === 'DMARC fail' && $failed): ?>
                    <a href="failed.php?<?= h(http_build_query(['domain'=>$domain,'from'=>$from,'to'=>$to])) ?>"><?= h($description) ?></a>
                <?php else: ?><?= h($description) ?><?php endif; ?></small>
            </div>
        <?php endforeach; ?>
    </div>
    <p class="muted note">UTC report periods overlapping the selected dates; counts include entire report periods.</p>
    <section class="panel">
        <h2><?= $domain ? 'Sending IP addresses' : 'Domains' ?></h2>
        <p class="muted"><?= count($groups) ?> <?= $domain ? 'sending IP addresses' : 'domains' ?> in this date range. <?= $domain ? '' : 'Select a domain to view its detailed report.' ?></p>
        <div class="table-wrap">
            <table>
                <thead><tr><th><?= $domain ? 'Source IP' : 'Domain' ?></th><?php if ($domain): ?><th>Organization</th><?php endif; ?><th class="num">Messages</th><th>DMARC pass</th><th class="num">Failed</th><th class="num">SPF aligned</th><th class="num">DKIM aligned</th></tr></thead>
                <tbody>
                <?php foreach ($groups as $g): ?>
                    <tr>
                        <td><?php if (!$domain): ?><a href="?<?= h(http_build_query(['domain' => $g['label'], 'from' => $from, 'to' => $to])) ?>"><?= h($g['label']) ?></a><?php else: ?><a href="ip.php?<?= h(http_build_query(['ip' => $g['label'], 'domain' => $domain, 'from' => $from, 'to' => $to])) ?>"><?= h($g['label']) ?></a><?php endif; ?></td>
                        <?php if ($domain): ?>
                            <?php $cached = $organizations[$g['label']] ?? null; ?>
                            <td><?= h(!$cached ? 'Pending lookup' : ($cached['status'] !== 'success' ? 'Unavailable' : ($cached['org'] ?: 'Not reported'))) ?></td>
                        <?php endif; ?>
                        <td class="num"><?= number_format($g['total']) ?></td>
                        <td class="<?= rateClass($g['passed'], $g['total']) ?>"><strong><?= pct($g['passed'], $g['total']) ?></strong><?php if ($g['total']): ?><div class="bar" aria-hidden="true"><span style="width:<?= (float)(100 * $g['passed'] / $g['total']) ?>%"></span></div><?php endif; ?></td>
                        <td class="num <?= $g['total'] > $g['passed'] ? 'bad' : '' ?>"><?php if ($g['total'] > $g['passed']): ?><a class="bad" href="failed.php?<?= h(http_build_query(['domain'=>$domain ?: $g['label'],'from'=>$from,'to'=>$to] + ($domain ? ['ip'=>$g['label']] : []))) ?>"><?= number_format($g['total'] - $g['passed']) ?></a><?php else: ?>0<?php endif; ?></td>
                        <td class="num"><?= pct($g['spf'], $g['total']) ?></td>
                        <td class="num"><?= pct($g['dkim'], $g['total']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php if (!$groups): ?><p>No reports in this date range.</p><?php endif; ?>
    </section>
    <?php if ($domain): ?>
        <section class="panel">
            <h2>DKIM Selectors</h2>
            <p class="muted">Signature authentication results, not DMARC alignment. Messages may appear under multiple selectors. Missing selectors are shown as Not reported.</p>
            <div class="table-wrap"><table>
                <thead><tr><th>Selector</th><th>Signing domain</th><th>Messages</th><th>DKIM pass</th><th>No passing signature</th></tr></thead>
                <tbody><?php foreach ($selectors as $k): ?>
                    <tr><td><?php if ($k['selector'] !== '' && $k['dkim_domain'] !== ''): ?><a href="dkim.php?<?= h(http_build_query(['domain' => $k['dkim_domain'], 'selector' => $k['selector'], 'report_domain' => $domain, 'from' => $from, 'to' => $to])) ?>"><strong><?= h($k['selector']) ?></strong></a><?php else: ?>Not reported<?php endif; ?></td><td><?= h($k['dkim_domain']) ?></td><td><?= number_format($k['total']) ?></td><td class="<?= rateClass($k['passed'], $k['total']) ?>"><?= pct($k['passed'], $k['total']) ?></td><td><?= number_format($k['total'] - $k['passed']) ?></td></tr>
                <?php endforeach; ?></tbody>
            </table></div>
            <?php if (!$selectors): ?><p>No DKIM signature data in this date range.</p><?php endif; ?>
        </section>
        <section class="panel">
            <h2>Received reports</h2><p class="muted">Latest 200 reports for this domain.</p>
            <div class="table-wrap"><table>
                <thead><tr><th>Reporter</th><th>Report ID</th><th>Begin UTC</th><th>End UTC</th><th>Policy</th></tr></thead>
                <tbody><?php foreach ($reports as $r): ?>
                    <tr><td><?= h($r['reporter']) ?></td><td><?= h($r['report_id']) ?></td><td><?= h($r['begin_at']) ?></td><td><?= h($r['end_at']) ?></td><td><?= h(json_decode($r['policy'], true)['p'] ?? '') ?></td></tr>
                <?php endforeach; ?></tbody>
            </table></div>
            <?php if (!$reports): ?><p>No reports in this date range.</p><?php endif; ?>
        </section>
    <?php endif; ?>
</main>
</body>
</html>
