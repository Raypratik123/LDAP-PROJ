#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash LDAP-CLIENT/fix_roundcube_login.sh"
  exit 1
fi

if ! command -v doveadm >/dev/null 2>&1; then
  echo "doveadm not found. Install dovecot first."
  exit 1
fi

echo "[1/5] Ensuring mail storage user and directories..."
mkdir -p /var/mail/vhosts/local
if ! id vmail >/dev/null 2>&1; then
  useradd -r -u 5000 -g mail -d /var/mail/vhosts -s /usr/sbin/nologin vmail || true
fi
chown -R vmail:mail /var/mail/vhosts

echo "[2/5] Restoring baseline Dovecot config and applying conf.d overrides..."
if [[ -f /etc/dovecot/dovecot.conf.backup2 ]]; then
  cp /etc/dovecot/dovecot.conf.backup2 /etc/dovecot/dovecot.conf
else
  cp /usr/share/dovecot/dovecot.conf /etc/dovecot/dovecot.conf
fi

rm -f /etc/dovecot/local.conf /etc/dovecot/local.conf.bad

cat > /etc/dovecot/conf.d/99-mail-local.conf <<'EOF'
mail_driver = maildir
mail_home = /var/mail/vhosts/%{user}
mail_path = %{home}/Maildir
mail_inbox_path = %{home}/Maildir/.INBOX
EOF

cat > /etc/dovecot/conf.d/99-auth-local.conf <<'EOF'
auth_mechanisms = plain login
ssl = no

passdb passwd-file {
  default_password_scheme = SHA512-CRYPT
  auth_username_format = %{user}
  passwd_file_path = /etc/dovecot/users
}

userdb static {
  fields {
    uid = 5000
    gid = 8
    home = /var/mail/vhosts/%{user}
  }
  allow_all_users = yes
}

service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0660
    user = postfix
    group = postfix
  }
}

service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
EOF

echo "[3/5] Regenerating mailbox users with password: changeme123"
HASH="$(doveadm pw -s SHA512-CRYPT -p changeme123)"
cat > /etc/dovecot/users <<EOF
appmailer@local:${HASH}::::::
testuser@local:${HASH}::::::
admin@local:${HASH}::::::
EOF
chown root:dovecot /etc/dovecot/users
chmod 640 /etc/dovecot/users

mkdir -p \
  /var/mail/vhosts/appmailer@local/Maildir \
  /var/mail/vhosts/testuser@local/Maildir \
  /var/mail/vhosts/admin@local/Maildir
chown -R vmail:mail /var/mail/vhosts

echo "[4/5] Validating and restarting services..."
doveconf -n >/dev/null
systemctl restart dovecot
systemctl restart postfix || true
systemctl restart apache2 || true

echo "[5/5] Verifying Dovecot auth backend..."
doveconf -n | sed -n '1,120p'

echo
echo "Roundcube login accounts now:"
echo "  testuser@local / changeme123"
echo "  admin@local / changeme123"
echo "  appmailer@local / changeme123"
echo
echo "Important: ram@local is an LDAP contact email, not a Roundcube mailbox account."
