<?php
return [
 'db'=>['host'=>'localhost','name'=>'dmarc','user'=>'dmarc','password'=>'CHANGE_ME'],
 'imap'=>['server'=>'{mail.example.com:993/imap/ssl}','mailbox'=>'INBOX','user'=>'dmarc@example.com','password'=>'CHANGE_ME','processed'=>'INBOX.Processed'],
 'web'=>['user'=>'admin','password'=>'CHANGE_ME'],
 'max_bytes'=> 20*1024*1024,
 'max_emails_per_run' => 50,
 'cron_token' => 'CHANGE_ME',
 'ip_api' => [
       'enabled' => true,
       'key' => '', // paid API key required for commercial use / HTTPS
       'max_per_run' => 20,
       'refresh_days' => 30,
   ],
];
