<?php
require __DIR__ . '/common.php';
if ($config['web']['password'] === 'CHANGE_ME') { http_response_code(503); exit('Set web password in config.php'); }
if (!hash_equals($config['web']['user'], $_SERVER['PHP_AUTH_USER'] ?? '') || !hash_equals($config['web']['password'], $_SERVER['PHP_AUTH_PW'] ?? '')) {
    header('WWW-Authenticate: Basic realm="DMARC"'); http_response_code(401); exit('Authentication required');
}
function param($name) { return is_string($_GET[$name] ?? null) ? trim($_GET[$name]) : ''; }
function dnsName($name) {
    if ($name === '' || strlen($name) > 253) return false;
    foreach (explode('.', $name) as $label) if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iD', $label)) return false;
    return true;
}
$domain = strtolower(rtrim(param('domain'), '.'));
$selector = param('selector');
$host = $selector . '._domainkey.' . $domain;
if (!dnsName($domain) || !dnsName($selector) || strlen($host) > 253) { http_response_code(400); exit('Invalid signing domain or selector'); }
$back = 'index.php?' . http_build_query(['domain'=>param('report_domain') ?: $domain, 'from'=>param('from') ?: gmdate('Y-m-d', strtotime('-30 days')), 'to'=>param('to') ?: gmdate('Y-m-d')]);
$errors = []; $warnings = []; $aliases = []; $records = []; $seen = []; $target = $host;
for ($i=0; $i<10; $i++) {
    if (isset($seen[strtolower($target)])) { $errors[]='CNAME loop detected.'; break; }
    $seen[strtolower($target)] = true;
    $answer = @dns_get_record($target . '.', DNS_TXT | DNS_CNAME);
    if ($answer === false) { $errors[]='DNS lookup failed.'; break; }
    $next = null;
    foreach ($answer as $rr) {
        if (strcasecmp(rtrim($rr['host'] ?? '', '.'), $target) !== 0) continue;
        if ($rr['type'] === 'TXT') $records[] = $rr;
        if ($rr['type'] === 'CNAME') $next = rtrim($rr['target'], '.');
    }
    if ($records || !$next) break;
    $aliases[] = [$target, $next]; $target = $next;
    if ($i === 9) $errors[]='CNAME chain exceeds lookup limit.';
}
$tags=[]; $bits=null; $type=null; $raw=''; $revoked=false;
if (count($records) !== 1) $errors[] = count($records) ? 'Multiple TXT records returned; DKIM requires a unique key record.' : 'No TXT key record found.';
if (count($records) === 1) {
    $raw = isset($records[0]['entries']) ? implode('', $records[0]['entries']) : ($records[0]['txt'] ?? '');
    foreach (explode(';', $raw) as $part) {
        if (trim($part)==='') continue;
        if (!preg_match('/^\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/sD', $part, $m)) { $errors[]='Malformed tag: '.$part; continue; }
        if (array_key_exists($m[1], $tags)) $errors[]='Duplicate tag: '.$m[1];
        $tags[$m[1]]=$m[2];
    }
    if (isset($tags['v']) && ($tags['v'] !== 'DKIM1' || array_key_first($tags)!=='v')) $errors[]='Version must be DKIM1 and appear first when present.';
    $type=$tags['k'] ?? 'rsa';
    if (!in_array($type,['rsa','ed25519'],true)) $errors[]='Unsupported key type: '.$type;
    if (!array_key_exists('p',$tags)) $errors[]='Required p tag is missing.';
    elseif (preg_replace('/\s+/','',$tags['p'])==='') { $revoked=true; $errors[]='Public key is revoked (empty p tag).'; }
    else {
        $encoded=preg_replace('/\s+/','',$tags['p']); $key=base64_decode($encoded,true);
        if ($key===false || $key==='') $errors[]='Invalid base64 public key.';
        elseif ($type==='ed25519') { if (strlen($key)!==32) $errors[]='Ed25519 public key must be 32 bytes.'; else $bits=256; }
        elseif ($type==='rsa') {
            if (!function_exists('openssl_pkey_get_public')) $errors[]='OpenSSL extension unavailable; RSA key cannot be validated.';
            else {
                $pem="-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($key),64,"\n")."-----END PUBLIC KEY-----\n";
                $pub=@openssl_pkey_get_public($pem); $info=$pub ? openssl_pkey_get_details($pub) : false;
                if (!$info || $info['type']!==OPENSSL_KEYTYPE_RSA) $errors[]='Invalid RSA public key structure.';
                else { $bits=$info['bits']; if ($bits<1024) $errors[]='RSA key is below the 1024-bit DKIM minimum.'; elseif ($bits<2048) $warnings[]='RSA key is below the recommended 2048 bits.'; }
            }
        }
    }
    $hashes=array_map('trim',explode(':',$tags['h'] ?? 'sha256'));
    if (!in_array('sha256',$hashes,true)) $errors[]='SHA-256 is not permitted by the h tag.';
    if (in_array('sha1',$hashes,true)) $warnings[]='SHA-1 is obsolete for DKIM.';
    $services=array_map('trim',explode(':',$tags['s'] ?? '*'));
    if (!in_array('*',$services,true) && !in_array('email',$services,true)) $errors[]='Key is not enabled for email service.';
    $flags=array_map('trim',explode(':',$tags['t'] ?? ''));
    if (in_array('y',$flags,true)) $warnings[]='Testing mode flag (y) is set.';
    if (in_array('s',$flags,true)) $warnings[]='Strict identity flag (s): i= domain must equal d= domain. Learn more: https://mailtester.com/blog/why-dkim-identity-doesnt-match-domain';
}
$descriptions=['v'=>'DKIM version','h'=>'Allowed hash algorithms','k'=>'Public key algorithm','n'=>'Administrator notes','p'=>'Base64 public key; empty means revoked','s'=>'Allowed service types','t'=>'Flags: y = testing, s = strict identity','g'=>'Legacy granularity tag (obsolete)'];
$status=$revoked?'Revoked':($errors?'Invalid or not verifiable':($warnings?'Valid with warnings':'Valid key record'));
?>
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>DKIM Selector Lookup</title><style>
*{box-sizing:border-box}body{margin:0;background:#f1f5f9;color:#203247;font:16px/1.65 system-ui,sans-serif}header{background:#142b42;color:white;padding:20px 5%;font-weight:bold}main{max-width:1200px;margin:auto;padding:30px 20px}section{background:white;border:1px solid #dbe4ee;border-radius:12px;padding:25px;margin:24px 0}h1,h2{line-height:1.25}a{color:#0369a1}header a{color:white}.good{color:#167044}.bad{color:#b42318}.warn{color:#946000}code,pre,td{overflow-wrap:anywhere;word-break:break-word}pre{white-space:pre-wrap;background:#f1f5f9;padding:18px;border-radius:8px}table{border-collapse:collapse;width:100%;table-layout:fixed}td,th{padding:14px;text-align:left;vertical-align:top;border-bottom:1px solid #dbe4ee}th{background:#eaf0f6}th:first-child{width:12%}th:last-child{width:36%}.metrics{display:flex;flex-wrap:wrap;gap:30px}.metrics div{min-width:150px}small{color:#52677c}button{padding:10px 16px;font:inherit;cursor:pointer} </style>
<link rel="icon" type="image/x-icon" href="/dmarc/favicon.ico">
</head><body>
<header><a href="index.php">DMARC Tracker</a> / DKIM Selector Lookup</header><main>
<p><a href="<?= h($back) ?>">&larr; Back to domain report</a></p><h1>DKIM Selector: <?= h($selector) ?></h1><p>Signing domain: <strong><?= h($domain) ?></strong></p>
<section><h2>DNS lookup and validation</h2><p><code><?= h($host) ?></code></p><div class="metrics"><div>Status<br><strong class="<?= $errors?'bad':($warnings?'warn':'good') ?>"><?= h($status) ?></strong></div><div>Key type<br><strong><?= h($type ?? 'Unknown') ?></strong></div><div>Key length<br><strong><?= $bits===null?'Unknown':$bits.' bits' ?></strong></div><div>TTL<br><strong><?= isset($records[0]['ttl']) ? (int)$records[0]['ttl'].' seconds':'Unknown' ?></strong></div></div>
<?php foreach ($errors as $e): ?><p class="bad"><?= h($e) ?></p><?php endforeach; ?><?php foreach ($warnings as $w): ?><p class="warn"><?= h($w) ?></p><?php endforeach; ?>
<p><small>Live lookup: <?= h(gmdate('Y-m-d H:i:s')) ?> UTC. Checks key record syntax and supported key properties, not DNSSEC or an actual email signature. Ed25519 length checks do not prove cryptographic key validity.</small></p><button onclick="location.reload()">Refresh DNS lookup</button></section>
<?php if ($aliases): ?><section><h2>CNAME chain</h2><?php foreach ($aliases as [$a,$b]): ?><p><code><?= h($a) ?> &rarr; <?= h($b) ?></code></p><?php endforeach; ?></section><?php endif; ?>
<section><h2>Raw DNS TXT record</h2><?php foreach ($records as $rr): ?><pre><?= h(isset($rr['entries'])?implode('',$rr['entries']):($rr['txt']??'')) ?></pre><?php endforeach; ?><?php if (!$records): ?><p>No record returned.</p><?php endif; ?></section>
<section><h2>DKIM tags and flags</h2><table><thead><tr><th>Tag</th><th>Value</th><th>Description</th></tr></thead><tbody><?php foreach ($tags as $tag=>$value): ?><tr><td><strong><?= h($tag) ?></strong></td><td><code><?= h($value===''?'(empty)':$value) ?></code></td><td><?= h($descriptions[$tag]??'Unknown extension tag; ignored by standard DKIM processing') ?></td></tr><?php endforeach; ?><?php if ($tags): foreach (['v'=>'DKIM1','k'=>'rsa','h'=>'All supported algorithms','s'=>'*','t'=>'No flags'] as $tag=>$default): if (!array_key_exists($tag,$tags)): ?><tr><td><?= h($tag) ?></td><td><?= h($default) ?> <small>(default)</small></td><td><?= h($descriptions[$tag]) ?></td></tr><?php endif; endforeach; endif; ?></tbody></table></section></main></body></html>
