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

// Match the dashboard's failure definition and date overlap exactly.
$ip = $_GET['ip'] ?? '';
if (!is_string($ip) || ($ip !== '' && !filter_var($ip, FILTER_VALIDATE_IP))) {
    http_response_code(400); exit('Invalid IP address');
}
$filter = ['domain'=>$domain, 'from'=>$from, 'to'=>$to];
$where = " WHERE r.begin_at < DATE_ADD(?, INTERVAL 1 DAY) AND r.end_at >= ?
    AND s.dkim <> 'pass' AND s.spf <> 'pass'";
$args = [$to, $from];
if ($domain !== '') { $where .= ' AND r.domain = ?'; $args[] = $domain; }
if ($ip !== '') { $where .= ' AND s.source_ip = ?'; $args[] = $ip; }
$join = ' FROM DMARC_records s JOIN DMARC_reports r ON r.id=s.report_id';
$summary = rows('SELECT COUNT(*) AS records, COALESCE(SUM(s.message_count),0) AS total'.$join.$where,$args)[0];
$size = 100;
$pages = max(1,(int)ceil($summary['records']/$size));
$page = min($pages,max(1,(int)(is_string($_GET['page'] ?? '') ? ($_GET['page'] ?? 1) : 1)));
$offset = ($page-1)*$size;
$data = rows('SELECT s.*, r.domain, r.reporter, r.begin_at, r.end_at, r.report_id AS external_id, r.policy, c.org, c.status AS cache_status'.$join.
    ' LEFT JOIN DMARC_ip_cache c ON c.source_ip=s.source_ip'.$where.
    " ORDER BY r.begin_at DESC, s.id DESC LIMIT $size OFFSET $offset",$args);
$signatures = [];
if ($data) {
    $ids = array_column($data,'id');
    foreach (rows('SELECT record_id, dkim_domain, selector, result FROM DMARC_dkim_selectors WHERE record_id IN ('.implode(',',array_fill(0,count($ids),'?')).') ORDER BY dkim_domain, selector',$ids) as $sig) {
        $signatures[$sig['record_id']][] = $sig;
    }
}
function pretty($value) { return json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE); }
function fieldText($value) { return is_scalar($value) && $value !== '' ? (string)$value : 'Not reported'; }
function pageUrl($n) { global $filter,$ip; return 'failed.php?'.http_build_query($filter+['ip'=>$ip,'page'=>$n]); }
$back = 'index.php?'.http_build_query($filter);
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Failed messages | DMARC Tracker</title><link rel="icon" href="favicon.ico">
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
<style>pre { white-space:pre-wrap; overflow-wrap:anywhere; background:#f1f5f9; padding:16px; border-radius:8px; } details { min-width:200px; max-width:520px; white-space:normal; } summary { cursor:pointer; color:#0369a1; } td { vertical-align:top; } .nav { display:flex; gap:20px; flex-wrap:wrap; }</style>
</head><body>
<header><a href="<?= h($back) ?>">DMARC Tracker</a> / Failed messages</header>
<main>
<p><a href="<?= h($back) ?>">&larr; Back to report</a></p>
<h1>Failed messages — <?= h($domain ?: 'All domains') ?></h1>
<p><?= h($from) ?> to <?= h($to) ?> UTC <?= $ip !== '' ? ' | Source IP: '.h($ip) : '' ?></p>
<?php if ($ip !== ''): ?><p><a href="failed.php?<?= h(http_build_query($filter)) ?>">Show failures from all sending IPs</a></p><?php endif; ?>
<div class="cards"><div class="metric">Failed messages<strong class="bad"><?= number_format($summary['total']) ?></strong></div><div class="metric">Aggregate records<strong><?= number_format($summary['records']) ?></strong></div></div>
<p class="muted">Both aligned SPF and aligned DKIM failed. Counts represent aggregate messages, not individual email contents. Report periods overlap the selected dates.</p>
<section class="panel"><h2>Failure details</h2>
<p>Page <?= $page ?> of <?= $pages ?> · up to <?= $size ?> records per page</p>
<div class="table-wrap"><table><thead><tr><th>Domain / Reporter</th><th>Source IP / Organization</th><th>Messages</th><th>Aligned SPF</th><th>Aligned DKIM</th><th>Disposition</th><th>DKIM signatures</th><th>Report period (UTC)</th><th>Related data</th></tr></thead><tbody>
<?php foreach ($data as $r):
    $raw = json_decode($r['details'],true) ?: [];
    $identifiers = $raw['identifiers'] ?? [];
    $reasons = $raw['row']['policy_evaluated']['reason'] ?? null;
    $context = ['domain'=>$r['domain'],'from'=>$from,'to'=>$to];
?>
<tr><td><?= h($r['domain']) ?><br><small><?= h($r['reporter']) ?></small></td>
<td><a href="ip.php?<?= h(http_build_query(['ip'=>$r['source_ip']]+$context)) ?>"><?= h($r['source_ip']) ?></a><br><small><?= h($r['cache_status'] === 'success' ? ($r['org'] ?: 'Not reported') : ($r['cache_status'] === null ? 'Pending lookup' : 'Unavailable')) ?></small></td>
<td class="bad"><?= number_format($r['message_count']) ?></td><td class="bad"><?= h($r['spf']) ?></td><td class="bad"><?= h($r['dkim']) ?></td><td><?= h($r['disposition']) ?></td>
<td><?php foreach ($signatures[$r['id']] ?? [] as $sig): ?>
<?php if ($sig['selector'] !== '' && $sig['dkim_domain'] !== ''): ?><a href="dkim.php?<?= h(http_build_query(['domain'=>$sig['dkim_domain'],'selector'=>$sig['selector'],'report_domain'=>$r['domain'],'from'=>$from,'to'=>$to])) ?>"><?= h($sig['selector']) ?></a><?php else: ?>Not reported<?php endif; ?>
<br><small><?= h($sig['dkim_domain']) ?> · <?= h($sig['result']) ?></small><br>
<?php endforeach; ?><?php if (empty($signatures[$r['id']])): ?>Not reported<?php endif; ?></td>
<td><?= h($r['begin_at']) ?><br><?= h($r['end_at']) ?></td>
<td><details><summary>View record #<?= h($r['id']) ?></summary>
<p>Report ID: <?= h($r['external_id']) ?><br>Header From: <?= h($r['header_from']) ?><br>Envelope From: <?= h(fieldText($identifiers['envelope_from'] ?? null)) ?><br>Envelope To: <?= h(fieldText($identifiers['envelope_to'] ?? null)) ?></p>
<strong>Policy override reasons</strong><pre><?= h($reasons === null ? 'Not reported' : pretty($reasons)) ?></pre>
<strong>Authentication results</strong><pre><?= h(pretty($raw['auth_results'] ?? [])) ?></pre>
<strong>Published policy</strong><pre><?= h(pretty(json_decode($r['policy'],true))) ?></pre>
<strong>Complete stored record</strong><pre><?= h(pretty($raw)) ?></pre></details></td></tr>
<?php endforeach; ?></tbody></table></div>
<?php if (!$data): ?><p>No failed records match these filters.</p><?php endif; ?>
<nav class="nav"><?php if ($page>1): ?><a href="<?= h(pageUrl($page-1)) ?>">&larr; Previous</a><?php endif; ?><?php if ($page<$pages): ?><a href="<?= h(pageUrl($page+1)) ?>">Next &rarr;</a><?php endif; ?></nav>
</section></main></body></html>
