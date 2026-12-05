# JS_DMARC
Simple DMARC Parser  PHP / Mysql

DMARC TRACKER — Installation and Operations


1. OVERVIEW
===========

PHP/MySQL application for collecting aggregate DMARC (RUA) reports from
one IMAP mailbox and displaying reports for multiple domains. Domains are
automatically discovered from the published policy domain in each XML report.
All domains share one dashboard login; this is not a multi-tenant application.

3. REQUIREMENTS
===============

PHP 8.1+ with PDO MySQL, IMAP (PECL on PHP 8.4+), SimpleXML, ZIP and zlib.
MySQL 5.7+ or compatible MariaDB. HTTPS for web access, valid TLS certificate
for IMAP, and a writable PHP temporary directory for ZIP processing.

5. FILES
========

config.php  - Database, IMAP, web login and cron settings
common.php  - Shared database connection and logging
index.php   - Dashboard and individual domain reports
cron.php    - IMAP batch processor
schema.sql  - Initial database schema
.htaccess   - Apache access restrictions
README.txt  - This guide

For existing installations, use index-clean.php as index.php and
cron-fixed.php as cron.php. Keep your existing config.php and database.
No schema migration is required for these updates.

4. INSTALLATION
===============

Create a MySQL database and user, then import schema.sql for a new installation.
Tables: DMARC_reports, DMARC_records, DMARC_logs.
Do not reinitialize an existing database just to update the PHP files.
Deploy the PHP files and configure config.php as shown below.

Protect config.php, common.php, schema.sql and README.txt from HTTP access.
The included .htaccess provides Apache restrictions when overrides are enabled.
Configure equivalent restrictions on other web servers. Remove SQL and README
files from the public directory after installation. Do not leave backup PHP
source files, .php.txt files or project ZIP archives in the public directory.

5. CONFIG.PHP EXAMPLE
=====================

<?php
return [
    'db' => [
        'host' => 'localhost',
        'name' => 'dmarc',
        'user' => 'dmarc',
        'password' => 'CHANGE_ME',
    ],
    'imap' => [
        'server' => '{mail.example.com:993/imap/ssl}',
        'mailbox' => 'INBOX',
        'user' => 'dmarc@example.com',
        'password' => 'CHANGE_ME',
        'processed' => 'INBOX.Processed',
    ],
    'web' => [
        'user' => 'admin',
        'password' => 'CHANGE_ME',
    ],
    'max_bytes' => 20 * 1024 * 1024,
    'max_emails_per_run' => 50,
    'cron_token' => 'REPLACE_WITH_LONG_RANDOM_SECRET',
];

Replace all placeholders. Use a dedicated DMARC mailbox. The processed folder
may need to be INBOX/Processed or another server-specific folder name.
The processor creates the configured folder if it does not exist.
Generate a random token, for example: php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'
The cron token is a top-level setting, not inside the imap or web arrays.

6. RUNNING CRON
===============

Command line (no token required):
    php /path/to/dmarc/cron.php

Every minute:
    * * * * * /usr/bin/php /path/to/dmarc/cron.php

Every five minutes:
    */5 * * * * /usr/bin/php /path/to/dmarc/cron.php

Web-based cron (HTTPS and token required):
   dmarc/cron.php?token=YOUR_SECRET

Use token=, not $token=. Missing or incorrect tokens return HTTP 403.
Keep the URL private: query-string tokens may appear in access logs and browser
history. Prefer CLI cron when available. Do not leave the example token in use.

Batch size: 1 = one email; 5 = up to five; 50 = up to fifty (default);
0 = up to the number of messages counted at the start of the run.
Start with five to test. Increase once stable. Web PHP execution limits may
interrupt large batches; CLI cron is preferable for large backlogs.

7. PROCESSING BEHAVIOR
======================

The processor obtains a MySQL lock to prevent overlapping runs, opens IMAP,
reads messages sequentially, extracts ZIP/GZIP/XML attachments and imports
all reports in each message in a database transaction. After committing, it
moves the message to the processed folder and expunges deleted messages.
Duplicate reports are identified by domain, reporter, report ID and period.
A report saved before an IMAP move failure can be retried without duplication.
A failed message stops the batch and stays in the inbox; manually investigate
or move it before retrying. There is no automatic Failed folder in this version.
IMAP expunge can also remove other messages already marked Deleted.

8. MULTIPLE DOMAINS AND DNS
==========================

Send aggregate reports for all monitored domains to the same mailbox.
Example TXT record at _dmarc.company1.com:
    v=DMARC1; p=none; rua=mailto:dmarc@example.com
This is a monitoring-only policy example; preserve any existing enforcement
policy when adding the reporting address.
For an external reporting destination, authorize it with a TXT record at:
    company1.com._report._dmarc.example.com
Value: v=DMARC1
Repeat for each external source domain as needed. Reports depend on sending
receivers generating them; adding DNS records does not produce instant data.

9. DASHBOARD
============

Open /dmarc/index.php and use the configured web login.
The default date range is the last 30 days through today (UTC). Select a domain
for sending IP statistics and report details. Date filters include whole report
periods overlapping the selected dates. Counts represent reported messages,
not XML row counts. DMARC passes if aligned SPF or aligned DKIM passes.
The dashboard shows recent processing logs and uses 98% and 90% compliance
thresholds for display colors only, not for enforcement.




