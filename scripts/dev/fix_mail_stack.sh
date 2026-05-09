#!/usr/bin/env bash
# Fix mail stack: Postfix + Dovecot + MySQL/Roundcube mailboxes for all LDAP users
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run as root:  sudo bash /home/sulav/Desktop/ldap_project/fix_mail_stack.sh"
  exit 1
fi

MAIL_DOMAIN="local"
MAIL_ROOT="/var/mail/vhosts"
DOVECOT_USERS_FILE="/etc/dovecot/users"
MAIL_SERVICE_PASSWORD="changeme123"
ROUNDCUBE_CONFIG="/var/www/html/roundcube/config/config.inc.php"
ROUNDCUBE_DB="roundcubemail"
ROUNDCUBE_DB_USER="roundcube"
ROUNDCUBE_DB_PASS="roundcubedb123"

# All real LDAP users + service accounts
LDAP_USERS=(bikash anuj deepika niraj sabina nabin arjun sanjay maya sushma
            prakash rekha roshan sunil smriti puja dinesh priya nita kabita)
SERVICE_USERS=(appmailer testuser admin)
ALL_USERS=("${LDAP_USERS[@]}" "${SERVICE_USERS[@]}")

declare -A LDAP_PASSWORDS=(
  [bikash]="Bikash@Np24"
  [anuj]="Anuj@Np24"
  [deepika]="Deepika@Np24"
  [niraj]="Niraj@Np24"
  [sabina]="Sabina@Np24"
  [nabin]="Nabin@Np24"
  [arjun]="Arjun@Np24"
  [sanjay]="Sanjay@Np24"
  [maya]="Maya@Np24"
  [sushma]="Sushma@Np24"
  [prakash]="Prakash@Np24"
  [rekha]="Rekha@Np24"
  [roshan]="Roshan@Np24"
  [sunil]="Sunil@Np24"
  [smriti]="Smriti@Np24"
  [puja]="Puja@Np24"
  [dinesh]="Dinesh@Np24"
  [priya]="Priya@Np24"
  [nita]="Nita@Np24"
  [kabita]="Kabita@Np24"
)

echo "================================================================"
echo " LDAP Mail Stack Full Fix"
echo "================================================================"

# ── Step 1: Fix Postfix configuration ────────────────────────────────
echo ""
echo "[1/7] Fixing Postfix main.cf..."

cat > /etc/postfix/main.cf << 'POSTFIX_CONF'
# Postfix - local mail delivery for LDAP-MFA project
compatibility_level = 3.9

myhostname = mail.local
mydomain   = local
myorigin   = $mydomain

# Only listen on loopback - we don't want external mail
inet_interfaces = loopback-only
inet_protocols  = all

smtpd_banner      = $myhostname ESMTP
biff              = no
recipient_delimiter = +
append_dot_mydomain = no

mydestination = $myhostname, localhost.$mydomain, localhost, $mydomain, local
mynetworks    = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128
relayhost     =

mailbox_size_limit = 0
alias_maps     = hash:/etc/aliases
alias_database = hash:/etc/aliases

# Deliver all mail via Dovecot LMTP
mailbox_transport = lmtp:unix:private/dovecot-lmtp
virtual_transport = lmtp:unix:private/dovecot-lmtp
local_recipient_maps =

# TLS (optional)
smtpd_tls_cert_file = /etc/ssl/certs/ssl-cert-snakeoil.pem
smtpd_tls_key_file  = /etc/ssl/private/ssl-cert-snakeoil.key
smtpd_tls_security_level = may
smtp_tls_security_level  = may
smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt
smtp_tls_session_cache_database = btree:${data_directory}/smtp_scache
POSTFIX_CONF

echo "   ✓ Postfix main.cf rewritten (no duplicate entries)"

# ── Step 2: Ensure vmail user ─────────────────────────────────────────
echo ""
echo "[2/7] Ensuring vmail user and mail root..."

if ! id vmail &>/dev/null; then
  useradd -r -u 5000 -g mail -d "${MAIL_ROOT}" -s /usr/sbin/nologin vmail
  echo "   ✓ Created vmail user (uid=5000)"
else
  echo "   ✓ vmail user exists"
fi

mkdir -p "${MAIL_ROOT}"

# ── Step 3: Configure Dovecot ─────────────────────────────────────────
echo ""
echo "[3/7] Writing Dovecot config overlays..."

mkdir -p /etc/dovecot/conf.d

cat > /etc/dovecot/conf.d/99-mail-local.conf << 'DOVECOT_MAIL'
mail_driver     = maildir
mail_home       = /var/mail/vhosts/%{user}
mail_path       = %{home}/Maildir
mail_inbox_path = %{home}/Maildir/.INBOX
DOVECOT_MAIL

cat > /etc/dovecot/conf.d/99-auth-local.conf << 'DOVECOT_AUTH'
auth_mechanisms = plain login
ssl = no

passdb passwd-file {
  default_password_scheme = SHA512-CRYPT
  auth_username_format    = %{user}
  passwd_file_path        = /etc/dovecot/users
}

userdb static {
  fields {
    uid  = 5000
    gid  = 8
    home = /var/mail/vhosts/%{user}
  }
  allow_all_users = yes
}

service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode  = 0660
    user  = postfix
    group = postfix
  }
}

service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode  = 0660
    user  = postfix
    group = postfix
  }
}
DOVECOT_AUTH

# Remove conflicting local overrides
rm -f /etc/dovecot/local.conf /etc/dovecot/local.conf.bad 2>/dev/null || true

echo "   ✓ conf.d/99-mail-local.conf"
echo "   ✓ conf.d/99-auth-local.conf"

# ── Step 4: Create mailbox users and directories ──────────────────────
echo ""
echo "[4/7] Creating Dovecot users and Maildir directories..."

if ! command -v doveadm &>/dev/null; then
  echo "ERROR: doveadm not found. Is Dovecot installed?"; exit 1
fi

> "${DOVECOT_USERS_FILE}"

for user in "${LDAP_USERS[@]}"; do
  plain_pw="${LDAP_PASSWORDS[$user]}"
  user_hash="$(doveadm pw -s SHA512-CRYPT -p "${plain_pw}")"
  full="${user}@${MAIL_DOMAIN}"
  echo "${full}:${user_hash}::::::" >> "${DOVECOT_USERS_FILE}"
  maildir="${MAIL_ROOT}/${full}/Maildir"
  mkdir -p "${maildir}"/{cur,new,tmp}
  mkdir -p "${maildir}/.INBOX"/{cur,new,tmp}
  echo "   ✓ ${full} (LDAP password synced)"
done

for user in "${SERVICE_USERS[@]}"; do
  user_hash="$(doveadm pw -s SHA512-CRYPT -p "${MAIL_SERVICE_PASSWORD}")"
  full="${user}@${MAIL_DOMAIN}"
  echo "${full}:${user_hash}::::::" >> "${DOVECOT_USERS_FILE}"
  maildir="${MAIL_ROOT}/${full}/Maildir"
  mkdir -p "${maildir}"/{cur,new,tmp}
  mkdir -p "${maildir}/.INBOX"/{cur,new,tmp}
  echo "   ✓ ${full} (service password: ${MAIL_SERVICE_PASSWORD})"
done

chown root:dovecot "${DOVECOT_USERS_FILE}"
chmod 640 "${DOVECOT_USERS_FILE}"
chown -R vmail:mail "${MAIL_ROOT}"
echo "   ✓ Ownership set to vmail:mail"

# ── Step 5: Fix MySQL / Roundcube database ────────────────────────────
echo ""
echo "[5/7] Fixing MySQL Roundcube database..."

# Reset roundcube DB user password via root socket (no password needed on many distros)
mysql -u root << MYSQL_SETUP 2>/dev/null || mysql -u root --skip-password << MYSQL_SETUP2 2>/dev/null || true
CREATE DATABASE IF NOT EXISTS ${ROUNDCUBE_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${ROUNDCUBE_DB_USER}'@'localhost' IDENTIFIED BY '${ROUNDCUBE_DB_PASS}';
GRANT ALL PRIVILEGES ON ${ROUNDCUBE_DB}.* TO '${ROUNDCUBE_DB_USER}'@'localhost';
ALTER USER '${ROUNDCUBE_DB_USER}'@'localhost' IDENTIFIED BY '${ROUNDCUBE_DB_PASS}';
FLUSH PRIVILEGES;
MYSQL_SETUP

mysql -u root << MYSQL_SETUP2 2>/dev/null || true
CREATE DATABASE IF NOT EXISTS ${ROUNDCUBE_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${ROUNDCUBE_DB_USER}'@'localhost' IDENTIFIED BY '${ROUNDCUBE_DB_PASS}';
GRANT ALL PRIVILEGES ON ${ROUNDCUBE_DB}.* TO '${ROUNDCUBE_DB_USER}'@'localhost';
ALTER USER '${ROUNDCUBE_DB_USER}'@'localhost' IDENTIFIED BY '${ROUNDCUBE_DB_PASS}';
FLUSH PRIVILEGES;
MYSQL_SETUP2

# Import schema if tables don't exist
TABLE_COUNT=$(mysql -u "${ROUNDCUBE_DB_USER}" -p"${ROUNDCUBE_DB_PASS}" "${ROUNDCUBE_DB}" \
  -e "SHOW TABLES;" 2>/dev/null | wc -l || echo "0")

if [[ "${TABLE_COUNT}" -lt 5 ]]; then
  echo "   Importing Roundcube SQL schema..."
  SCHEMA=""
  for f in /var/www/html/roundcube/SQL/mysql.initial.sql \
            /usr/share/roundcube/SQL/mysql.initial.sql \
            /usr/share/dbconfig-common/data/roundcube/install/mysql; do
    [[ -f "$f" ]] && SCHEMA="$f" && break
  done
  if [[ -n "${SCHEMA}" ]]; then
    mysql -u "${ROUNDCUBE_DB_USER}" -p"${ROUNDCUBE_DB_PASS}" "${ROUNDCUBE_DB}" < "${SCHEMA}"
    echo "   ✓ Schema imported from ${SCHEMA}"
  else
    echo "   ⚠ Schema file not found - Roundcube may show DB errors on first login"
    echo "     (email reading still works once Roundcube is configured)"
  fi
else
  echo "   ✓ Roundcube database tables already exist (${TABLE_COUNT} tables)"
fi

# ── Step 6: Fix Roundcube config ──────────────────────────────────────
echo ""
echo "[6/7] Fixing Roundcube config..."

if [[ -f "${ROUNDCUBE_CONFIG}" ]]; then
  # Patch the DSN line with correct password
  if grep -q "db_dsnw" "${ROUNDCUBE_CONFIG}"; then
    sed -i "s|db_dsnw.*|db_dsnw'] = 'mysql://${ROUNDCUBE_DB_USER}:${ROUNDCUBE_DB_PASS}@localhost/${ROUNDCUBE_DB}';|" \
      "${ROUNDCUBE_CONFIG}"
    echo "   ✓ Patched db_dsnw in config.inc.php"
  fi

  # Ensure default_host points to localhost IMAP
  if grep -q "default_host" "${ROUNDCUBE_CONFIG}"; then
    sed -i "s|default_host.*|default_host'] = 'localhost';|" "${ROUNDCUBE_CONFIG}"
  else
    echo "\$config['default_host'] = 'localhost';" >> "${ROUNDCUBE_CONFIG}"
  fi
  echo "   ✓ Roundcube IMAP host set to localhost"

  # Set SMTP host (local Postfix)
  if grep -q "smtp_server" "${ROUNDCUBE_CONFIG}"; then
    sed -i "s|smtp_server.*|smtp_server'] = 'localhost';|" "${ROUNDCUBE_CONFIG}"
    sed -i "s|smtp_port.*|smtp_port'] = 25;|" "${ROUNDCUBE_CONFIG}"
  else
    echo "\$config['smtp_server'] = 'localhost';" >> "${ROUNDCUBE_CONFIG}"
    echo "\$config['smtp_port']   = 25;" >> "${ROUNDCUBE_CONFIG}"
  fi
  echo "   ✓ Roundcube SMTP set to localhost:25"
else
  echo "   ⚠ Roundcube config not found at ${ROUNDCUBE_CONFIG}"
fi

# ── Step 7: Validate and restart all services ─────────────────────────
echo ""
echo "[7/7] Validating and restarting services..."

doveconf -n > /dev/null && echo "   ✓ Dovecot config valid"
postfix check 2>&1        && echo "   ✓ Postfix config valid"

systemctl restart dovecot  && echo "   ✓ Dovecot restarted"
systemctl restart postfix  && echo "   ✓ Postfix restarted"
systemctl restart apache2  2>/dev/null && echo "   ✓ Apache2 restarted" || true

sleep 2

echo ""
echo "── Service status ──────────────────────────────────────────────"
for svc in postfix dovecot apache2; do
  if systemctl is-active --quiet "$svc"; then
    echo "   ✓ $svc is RUNNING"
  else
    echo "   ✗ $svc is NOT running - check: journalctl -xe -u $svc"
  fi
done

echo ""
echo "── Port check ──────────────────────────────────────────────────"
for port in 25 143 8080; do
  if ss -tlnp 2>/dev/null | grep -q ":${port} "; then
    echo "   ✓ Port ${port} is open"
  else
    echo "   ✗ Port ${port} is NOT open"
  fi
done

echo ""
echo "── Quick delivery test ─────────────────────────────────────────"
echo "Sending test email to bikash@local via sendmail..."
echo "Subject: Test OTP\nFrom: appmailer@local\nTo: bikash@local\n\nTest delivery $(date)" \
  | sendmail -f appmailer@local bikash@local 2>&1 || echo "   ⚠ sendmail returned error (may still work)"
sleep 3
if ls "${MAIL_ROOT}/bikash@local/Maildir/new/" 2>/dev/null | grep -q .; then
  echo "   ✓ Test email delivered to bikash@local mailbox!"
else
  echo "   ⚠ No new mail in bikash@local/Maildir/new yet"
  echo "     Check: journalctl -xe -u postfix  and  journalctl -xe -u dovecot"
fi

echo ""
echo "================================================================"
echo " Fix complete!"
echo "================================================================"
echo ""
echo " Roundcube:  http://localhost:8080"
echo " Login with LDAP users: <username>@local  /  same LDAP password (e.g., Nabin@Np24)"
echo " Service mailboxes: appmailer@local, testuser@local, admin@local  /  ${MAIL_SERVICE_PASSWORD}"
echo ""
echo " LDAP users with mailboxes:"
for u in "${LDAP_USERS[@]}"; do
  echo "   ${u}@local"
done
echo ""
echo " After a user logs into the LDAP portal (port 8000), their OTP"
echo " email will arrive in their @local mailbox in Roundcube."
echo "================================================================"
