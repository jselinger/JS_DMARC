<?php
function saveSelectors(PDO $db, string $id, array $details): int {
    $entries = $details['auth_results']['dkim'] ?? [];
    if (!is_array($entries)) return 0;
    if (isset($entries['domain'])) $entries = [$entries];
    $q = $db->prepare('INSERT INTO DMARC_dkim_selectors (record_id, dkim_domain, selector, result) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE id=id');
    $count = 0;
    foreach ($entries as $entry) {
        if (!is_array($entry)) continue;
        $domain = $entry['domain'] ?? '';
        $selector = $entry['selector'] ?? '';
        $result = $entry['result'] ?? '';
        if (!is_string($domain) || !is_string($selector) || !is_string($result)) continue;
        $domain = strtolower(trim($domain));
        $selector = strtolower(trim($selector));
        $result = strtolower(trim($result));
        if ($domain === '' || $result === '') continue;
        $q->execute([$id, $domain, $selector, $result]);
        $count++;
    }
    return $count;
}
