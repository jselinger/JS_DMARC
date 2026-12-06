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
$ip = $_GET['ip'] ?? '';
if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
    http_response_code(400);
    exit('Invalid IP address');
}
$stmt = $db->prepare('SELECT * FROM DMARC_ip_cache WHERE source_ip = ?');
$stmt->execute([$ip]);
$cached = $stmt->fetch();
$data = $cached ? json_decode($cached['response_json'], true) : null;
$fields = [
    'org' => 'Organization', 'isp' => 'ISP', 'as' => 'ASN',
    'asname' => 'AS name', 'country' => 'Country', 'countryCode' => 'Country code',
    'region' => 'Region code', 'regionName' => 'Region', 'city' => 'City',
    'zip' => 'Postal code', 'lat' => 'Latitude', 'lon' => 'Longitude',
    'timezone' => 'Time zone', 'query' => 'IP address', 'status' => 'API status',
    'message' => 'API message',
];
function displayValue($value) {
    if ($value === null || $value === '') return 'Not reported';
    if (is_bool($value)) return $value ? 'Yes' : 'No';
    return is_scalar($value) ? (string)$value : json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/x-icon" href="/dmarc/favicon.ico">
<title>IP details | DMARC Tracker</title>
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
<header><a href="index.php">DMARC Tracker</a> / IP details</header>
<main><p><a href="<?= h($backUrl) ?>">&larr; Back to report</a></p>
<h1><?= h($ip) ?></h1>
<p class="muted">Cached IP-API information. Network attribution and approximate location do not establish the identity of an email sender.</p>
<?php if (!$cached): ?>
<section class="panel"><h2>Pending lookup</h2><p>No cached information is available yet. Run the existing IP cache job to populate this address.</p></section>
<?php else: ?>
<div class="cards">
<?php foreach (['Organization' => $cached['org'], 'Lookup status' => $cached['status'], 'Last lookup' => $cached['fetched_at'], 'Refresh after' => $cached['refresh_after']] as $label => $value): ?>
<div class="metric"><small><?= h($label) ?></small><p style="font-size:20px;overflow-wrap:anywhere;margin-top:10px"><?= h(displayValue($value)) ?></p></div>
<?php endforeach; ?>
</div>
<section class="panel"><h2>Cached record fields</h2>
<?php if (is_array($data)): ?>
<div class="table-wrap"><table style="white-space:normal"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>
<?php foreach ($fields as $key => $label): ?>
<tr><td><?= h($label) ?> (<?= h($key) ?>)</td><td><?= h(displayValue($data[$key] ?? null)) ?></td></tr>
<?php endforeach; ?>
<?php foreach (array_diff_key($data, $fields) as $key => $value): ?>
<tr><td><?= h((string)$key) ?></td><td><?= h(displayValue($value)) ?></td></tr>
<?php endforeach; ?>
</tbody></table></div>
<?php else: ?><p>Cached JSON could not be decoded.</p><?php endif; ?>
</section>
<section class="panel"><h2>Complete cached JSON</h2><pre style="white-space:pre-wrap;overflow-wrap:anywhere"><?= h(is_array($data) ? json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : $cached['response_json']) ?></pre></section>
<?php endif; ?>
</main></body></html>
