<?php
declare(strict_types=1);
// Separate enrichment job: never blocks IMAP imports or dashboard requests.
if (PHP_SAPI !== 'cli') {
    $cfg = require __DIR__.'/config.php';
    $token = $_GET['token'] ?? '';
    if (empty($cfg['cron_token']) || !is_string($token) || !hash_equals($cfg['cron_token'], $token)) {
        http_response_code(403); exit('Forbidden');
    }
    header('Content-Type: text/plain; charset=UTF-8');
}
require __DIR__.'/common.php';
if (!extension_loaded('curl')) exit("PHP cURL extension required\n");
$settings = $config['ip_api'] ?? [];
if (empty($settings['enabled'])) exit("IP enrichment disabled in config.php\n");
$key = (string)($settings['key'] ?? '');
$limit = max(1, min(40, (int)($settings['max_per_run'] ?? 20)));
$days = max(1, min(365, (int)($settings['refresh_days'] ?? 30)));
if (!$db->query("SELECT GET_LOCK('DMARC_ip_cache',0)")->fetchColumn()) exit("Already running\n");
try {
    $db->exec("INSERT IGNORE INTO DMARC_ip_api_state VALUES (1, UTC_TIMESTAMP())");
    $pending = $db->query("SELECT DISTINCT s.source_ip FROM DMARC_records s LEFT JOIN DMARC_ip_cache c ON c.source_ip=s.source_ip WHERE c.source_ip IS NULL OR c.refresh_after <= UTC_TIMESTAMP() ORDER BY s.source_ip LIMIT $limit")->fetchAll(PDO::FETCH_COLUMN);
    $save = $db->prepare('INSERT INTO DMARC_ip_cache (source_ip,org,response_json,status,fetched_at,refresh_after) VALUES (?,?,?,?,UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL ? DAY)) ON DUPLICATE KEY UPDATE org=VALUES(org),response_json=VALUES(response_json),status=VALUES(status),fetched_at=VALUES(fetched_at),refresh_after=VALUES(refresh_after)');
    $delay = $db->prepare('UPDATE DMARC_ip_api_state SET next_request_at=DATE_ADD(UTC_TIMESTAMP(),INTERVAL ? SECOND) WHERE id=1');
    foreach ($pending as $ip) {
        if (!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)) {
            $save->execute([$ip,null,json_encode(['status'=>'fail','message'=>'Non-public or invalid IP; skipped','query'=>$ip]),'skipped',$days]);
            continue;
        }
        $wait = (int)$db->query('SELECT GREATEST(0,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(),next_request_at)) FROM DMARC_ip_api_state WHERE id=1')->fetchColumn();
        if ($wait > 3) { echo "Rate limit cooldown: $wait seconds\n"; break; }
        if ($wait > 0) sleep($wait+1);
        $delay->execute([2]); // conservative pacing, persisted across runs
        $url = ($key === '' ? 'http://ip-api.com/json/' : 'https://pro.ip-api.com/json/').rawurlencode($ip);
        if ($key !== '') $url .= '?key='.rawurlencode($key);
        $headers = [];
        $ch = curl_init($url);
        curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>10,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_HEADERFUNCTION=>function($ch,$line) use (&$headers){$p=explode(':',$line,2);if(count($p)===2)$headers[strtolower(trim($p[0]))]=trim($p[1]);return strlen($line);}]);
        $raw = curl_exec($ch); $code = curl_getinfo($ch,CURLINFO_HTTP_CODE); curl_close($ch);
        $blocked = $code === 429 || (isset($headers['x-rl']) && (int)$headers['x-rl'] === 0);
        if ($blocked) $delay->execute([max(2,(int)($headers['x-ttl'] ?? 60)+1)]);
        if ($code !== 200 || !is_string($raw)) { echo "Lookup unavailable for $ip (HTTP $code); retry later\n"; break; }
        $data = json_decode($raw,true);
        if (!is_array($data) || !in_array($data['status'] ?? '', ['success','fail'],true)) { echo "Invalid API response; retry later\n"; break; }
        if ($data['status']==='success' && (!isset($data['query']) || !is_string($data['query']) || inet_pton($ip)!==@inet_pton($data['query']))) { echo "API IP mismatch; retry later\n"; break; }
        $org = is_string($data['org'] ?? null) ? $data['org'] : null;
        $save->execute([$ip,$org,$raw,$data['status'],$data['status']==='success'?$days:1]);
        echo "$ip: ".($org ?: $data['status'])."\n";
        if ($blocked) break;
    }
    echo "IP cache run complete\n";
} finally { $db->query("SELECT RELEASE_LOCK('DMARC_ip_cache')"); }
