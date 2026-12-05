<?php
declare(strict_types=1);
$config=require __DIR__.'/config.php';
date_default_timezone_set('UTC');
$db=new PDO('mysql:host='.$config['db']['host'].';dbname='.$config['db']['name'].';charset=utf8mb4',$config['db']['user'],$config['db']['password'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
function logEvent(string $status,string $message):void { global $db; $db->prepare('INSERT INTO DMARC_logs(status,message) VALUES (?,?)')->execute([$status,$message]); }
function h($v):string {return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
