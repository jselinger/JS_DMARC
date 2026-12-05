<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') {
    $webConfig = require __DIR__.'/config.php';
    $expected = (string)($webConfig['cron_token'] ?? '');
    $provided = $_GET['token'] ?? '';
    if ($expected === '' || !is_string($provided) || !hash_equals($expected, $provided)) {
        http_response_code(403); exit('Forbidden');
    }
    header('Content-Type: text/plain; charset=UTF-8');
    unset($webConfig, $expected, $provided);
}
require __DIR__.'/common.php';
require __DIR__.'/selectors.php';
function attachments($mail,int $uid,$part,string $number=''):Generator {
 if(!empty($part->parts)){foreach($part->parts as $i=>$child)yield from attachments($mail,$uid,$child,$number===''?(string)($i+1):$number.'.'.($i+1));return;}
 $name = '';
 foreach ([$part->parameters ?? [], $part->dparameters ?? []] as $parameters) {
     if (is_object($parameters) && isset($parameters->attribute)) {
         $parameters = [$parameters];
     }
     foreach ((array)$parameters as $parameter) {
         $parameter = (array)$parameter;
         if (in_array(strtolower((string)($parameter['attribute'] ?? '')), ['name', 'filename'], true)) {
             $name = (string)($parameter['value'] ?? '');
         }
     }
 }
 if(!preg_match('/\.(zip|gz|gzip|xml)$/i',$name))return;
 global $config; if(($part->bytes??0)>$config['max_bytes']*2)throw new RuntimeException('Attachment too large');
 $raw=imap_fetchbody($mail,$uid,$number?:'1',FT_UID|FT_PEEK);if($raw===false)throw new RuntimeException('Attachment fetch failed');
 $raw=match((int)($part->encoding??0)){3=>base64_decode($raw,true),4=>quoted_printable_decode($raw),default=>$raw};
 if($raw===false||strlen($raw)>$config['max_bytes'])throw new RuntimeException('Invalid or oversized attachment');
 yield [$name,$raw];
}
function xmlFiles(string $name,string $raw,int $limit):Generator {
 if(preg_match('/\.zip$/i',$name)){
  $tmp=tempnam(sys_get_temp_dir(),'dmarc');if($tmp===false)throw new RuntimeException('Temporary file failed');$zip=new ZipArchive();$opened=false;
  try{if(file_put_contents($tmp,$raw)!==strlen($raw))throw new RuntimeException('Temporary write failed');if($zip->open($tmp)!==true)throw new RuntimeException('Invalid ZIP');$opened=true;$total=0;
   if($zip->numFiles>100)throw new RuntimeException('Too many ZIP entries');
   for($i=0;$i<$zip->numFiles;$i++){ $s=$zip->statIndex($i);if(!$s||!preg_match('/\.xml$/i',$s['name']))continue;$total+=$s['size'];if($total>$limit)throw new RuntimeException('ZIP expansion limit');$x=$zip->getFromIndex($i,$limit+1);if($x===false||strlen($x)>$limit)throw new RuntimeException('ZIP read failed');yield $x; }
  }finally{if($opened)$zip->close();unlink($tmp);}return;
 }
 if(preg_match('/\.(gz|gzip)$/i',$name)){$raw=gzdecode($raw,$limit+1);if($raw===false||strlen($raw)>$limit)throw new RuntimeException('Invalid or oversized GZIP');}
 yield $raw;
}
function importReport(string $raw):void {
 global $db;
 if(str_contains(strtoupper($raw),'<!DOCTYPE')||str_contains($raw,"\0"))throw new RuntimeException('Unsupported XML encoding or DTD');
 $x=simplexml_load_string($raw,SimpleXMLElement::class,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING);if(!$x||$x->getName()!=='feedback')throw new RuntimeException('Invalid DMARC XML');
 $m=$x->report_metadata;$p=$x->policy_published;$domain=strtolower(trim((string)$p->domain));$org=trim((string)$m->org_name);$rid=trim((string)$m->report_id);$begin=(string)$m->date_range->begin;$end=(string)$m->date_range->end;
 if(!$domain||!$org||!$rid||!ctype_digit($begin)||!ctype_digit($end)||(int)$end<(int)$begin||!isset($x->record))throw new RuntimeException('Missing report fields');
 $key=hash('sha256',json_encode([$domain,strtolower($org),$rid,$begin,$end],JSON_THROW_ON_ERROR));
 $q=$db->prepare('SELECT id FROM DMARC_reports WHERE fingerprint=?');$q->execute([$key]);if($q->fetch())return;
 $db->prepare('INSERT INTO DMARC_reports(domain,reporter,report_id,fingerprint,begin_at,end_at,policy,metadata) VALUES (?,?,?,?,?,?,?,?)')->execute([$domain,$org,$rid,$key,gmdate('Y-m-d H:i:s',(int)$begin),gmdate('Y-m-d H:i:s',(int)$end),json_encode($p,JSON_THROW_ON_ERROR),json_encode($m,JSON_THROW_ON_ERROR)]);
 $id=$db->lastInsertId();$q=$db->prepare('INSERT INTO DMARC_records(report_id,source_ip,message_count,disposition,dkim,spf,header_from,details) VALUES (?,?,?,?,?,?,?,?)');
 foreach($x->record as $r){$ip=(string)$r->row->source_ip;$count=(string)$r->row->count;$e=$r->row->policy_evaluated;if(!filter_var($ip,FILTER_VALIDATE_IP)||!ctype_digit($count)||!in_array((string)$e->dkim,['pass','fail'],true)||!in_array((string)$e->spf,['pass','fail'],true))throw new RuntimeException('Invalid record');$q->execute([$id,$ip,$count,(string)$e->disposition,(string)$e->dkim,(string)$e->spf,(string)$r->identifiers->header_from,json_encode($r,JSON_THROW_ON_ERROR)]);
 saveSelectors($db, $db->lastInsertId(), json_decode(json_encode($r, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR));
 }
}
$lock=$db->query("SELECT GET_LOCK('DMARC_import',0)")->fetchColumn();if(!$lock)exit("Already running\n");
$mail=null;
try{
 $c=$config['imap'];$mail=imap_open($c['server'].$c['mailbox'],$c['user'],$c['password']);if(!$mail)throw new RuntimeException('IMAP connection failed');
 $folders=imap_list($mail,$c['server'],'*');if($folders===false)throw new RuntimeException('Cannot list folders');if(!in_array($c['server'].$c['processed'],$folders,true)&&!imap_createmailbox($mail,$c['server'].$c['processed']))throw new RuntimeException('Cannot create processed folder');
 $limit = max(0, (int)($config['max_emails_per_run'] ?? 50));
 $total = imap_num_msg($mail);
 $target = $limit === 0 ? $total : min($total, $limit);
 $processed = 0;
 for ($i = 0; $i < $target; $i++) {
     if (imap_num_msg($mail) === 0) break;
     $uid = imap_uid($mail, 1);
     if (!$uid) throw new RuntimeException('Cannot read message UID');
     $structure = imap_fetchstructure($mail, $uid, FT_UID);
     if (!$structure) throw new RuntimeException('Cannot read message');
     $db->beginTransaction();
     $count = 0;
     foreach (attachments($mail, $uid, $structure) as [$name, $raw]) {
         foreach (xmlFiles($name, $raw, $config['max_bytes']) as $xml) {
             importReport($xml);
             $count++;
         }
     }
     if (!$count) throw new RuntimeException('No DMARC reports found');
     $db->commit();
     if (!imap_mail_move($mail, (string)$uid, $c['processed'], CP_UID) || !imap_expunge($mail)) {
         throw new RuntimeException('Saved report but IMAP move failed');
     }
     $processed++;
     logEvent('success', "UID $uid: $count report(s) processed");
     echo "Processed UID $uid\n";
 }
 echo "Finished: $processed email(s) processed\n";
}catch(Throwable $e){if($db->inTransaction())$db->rollBack();logEvent('error',$e->getMessage());error_log($e->getMessage()); if (defined('STDERR')) { fwrite(STDERR, $e->getMessage().PHP_EOL); } else { echo "Processing failed; see processing log.\n"; } $exitCode=1;}finally{if($mail)imap_close($mail);$db->query("SELECT RELEASE_LOCK('DMARC_import')");}

exit($exitCode ?? 0);
