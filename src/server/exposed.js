/* eslint-disable no-control-regex -- file signatures legitimately contain control bytes */
// Curated list of well-known sensitive paths. Only these fixed paths are ever requested (never user-supplied paths), the
// request asks for at most the first 512 bytes, and the content is NEVER returned or logged: only whether a recognizable
// signature matched. This is a passive check of public URLs, in the spirit of a security.txt or robots.txt lookup.

export const EXPOSED_PATHS = [
  { path: '/.env', title: 'Environment file (.env)', severity: 'critical', sig: /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m, fix: 'Remove the file from the web root and rotate every secret it contained. Configure the server to deny dotfiles.' },
  { path: '/.git/config', title: 'Git repository config (.git/config)', severity: 'critical', sig: /\[(core|remote "[^"]+")\]/, fix: 'Do not deploy the .git directory. Block /.git/ in the web server and rotate any credentials stored in the repository history.' },
  { path: '/.git/HEAD', title: 'Git HEAD (.git/HEAD)', severity: 'high', sig: /^ref:\s*refs\//, fix: 'Do not deploy the .git directory; block /.git/ at the web server.' },
  { path: '/.svn/entries', title: 'Subversion metadata (.svn/entries)', severity: 'high', sig: /^\d+\s*\n|dir\n/, fix: 'Do not deploy .svn directories; block them at the web server.' },
  { path: '/.DS_Store', title: 'macOS directory index (.DS_Store)', severity: 'low', sig: /^\x00\x00\x00\x01Bud1/, fix: 'Delete .DS_Store files from the deployment; they list file names in the directory.' },
  { path: '/.htpasswd', title: 'Apache password file (.htpasswd)', severity: 'critical', sig: /^[^\s:]+:(\$|\{SHA\}|[A-Za-z0-9./]{13})/m, fix: 'Move credential files outside the web root and change the passwords.' },
  { path: '/.htaccess', title: 'Apache configuration (.htaccess)', severity: 'medium', sig: /RewriteEngine|<IfModule|AuthType|Require |Options /i, fix: 'Configure the server to deny access to .ht* files (this is the default in Apache).' },
  { path: '/.npmrc', title: 'npm configuration (.npmrc)', severity: 'critical', sig: /_authToken|registry\s*=|_password/i, fix: 'Remove it from the web root and revoke any auth token it contained.' },
  { path: '/.aws/credentials', title: 'AWS credentials', severity: 'critical', sig: /aws_access_key_id|aws_secret_access_key|\[default\]/i, fix: 'Remove it and rotate the AWS keys immediately.' },
  { path: '/id_rsa', title: 'SSH private key (id_rsa)', severity: 'critical', sig: /-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----/, fix: 'Remove the key from the web root and replace it everywhere it was authorized.' },
  { path: '/wp-config.php.bak', title: 'WordPress config backup', severity: 'critical', sig: /DB_NAME|DB_PASSWORD|AUTH_KEY/, fix: 'Delete backup copies of configuration files and rotate the database password and salts.' },
  { path: '/wp-config.php~', title: 'WordPress config editor backup', severity: 'critical', sig: /DB_NAME|DB_PASSWORD|AUTH_KEY/, fix: 'Delete editor backup files and rotate the database password and salts.' },
  { path: '/config.php.bak', title: 'Configuration backup (config.php.bak)', severity: 'high', sig: /<\?php|password|passwd|secret|db_/i, fix: 'Delete backup copies of configuration files and rotate the credentials.' },
  { path: '/backup.sql', title: 'Database dump (backup.sql)', severity: 'critical', sig: /CREATE TABLE|INSERT INTO|-- (MySQL|MariaDB|PostgreSQL) dump|DROP TABLE/i, fix: 'Remove database dumps from the web root; store backups in private storage.' },
  { path: '/dump.sql', title: 'Database dump (dump.sql)', severity: 'critical', sig: /CREATE TABLE|INSERT INTO|-- (MySQL|MariaDB|PostgreSQL) dump|DROP TABLE/i, fix: 'Remove database dumps from the web root; store backups in private storage.' },
  { path: '/database.sql', title: 'Database dump (database.sql)', severity: 'critical', sig: /CREATE TABLE|INSERT INTO|-- (MySQL|MariaDB|PostgreSQL) dump|DROP TABLE/i, fix: 'Remove database dumps from the web root; store backups in private storage.' },
  { path: '/backup.zip', title: 'Backup archive (backup.zip)', severity: 'high', sig: /^PK\x03\x04/, fix: 'Remove archives from the web root; store backups in private storage.' },
  { path: '/backup.tar.gz', title: 'Backup archive (backup.tar.gz)', severity: 'high', sig: /^\x1f\x8b/, fix: 'Remove archives from the web root; store backups in private storage.' },
  { path: '/phpinfo.php', title: 'PHP configuration page (phpinfo.php)', severity: 'medium', sig: /phpinfo\(\)|PHP Version|<title>phpinfo/i, fix: 'Delete phpinfo pages; they reveal versions, paths and environment values.' },
  { path: '/server-status', title: 'Apache server-status', severity: 'medium', sig: /Apache Server Status|Server Version:/i, fix: 'Restrict mod_status to localhost or administrators.' },
  { path: '/docker-compose.yml', title: 'Docker Compose file', severity: 'medium', sig: /^\s*(services|version)\s*:/m, fix: 'Keep deployment files out of the web root; they often contain secrets.' },
  { path: '/web.config', title: 'IIS configuration (web.config)', severity: 'medium', sig: /<configuration/i, fix: 'IIS blocks web.config by default; check that the handler mapping was not removed.' },
  { path: '/composer.lock', title: 'Composer lock file', severity: 'low', sig: /"packages"\s*:|"content-hash"/, fix: 'Exposes exact dependency versions; remove it from the web root.' },
  { path: '/package-lock.json', title: 'npm lock file', severity: 'low', sig: /"lockfileVersion"/, fix: 'Exposes exact dependency versions; remove it from the web root.' },
];

/** Returns { matched, status } for a response to one of the paths above. The body is inspected locally and discarded. */
export function matchSignature(entry, bytes) {
  const text = new TextDecoder('latin1').decode(bytes.subarray(0, 512));
  return entry.sig.test(text);
}
