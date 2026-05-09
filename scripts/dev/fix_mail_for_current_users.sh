#!/usr/bin/env bash
# Fix Postfix + Dovecot + Roundcube for the *current* LDAP user set.
#
# Differs from fix_mail_stack.sh: that script targets the demo bikash/anuj/...
# user list and Np24 passwords. This one matches the users actually in slapd
# (USER_CREDENTIALS.txt — mohan.tamang etc., password Pass@123).
#
# Run inside WSL as root:   sudo bash /mnt/c/Users/ASUS/Desktop/LDAP-PROJ/scripts/dev/fix_mail_for_current_users.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run as root  (sudo bash $0)"
  exit 1
fi

MAIL_DOMAIN="local"
MAIL_ROOT="/var/mail/vhosts"
DOVECOT_USERS_FILE="/etc/dovecot/users"
LDAP_PASSWORD="Pass@123"
SERVICE_PASSWORD="changeme123"

LDAP_USERS=(
  aasha.koirala aayush.shrestha amisha.niraula anju.karki anup.bhattarai
  dinesh.adhikari hriday.khand kavya.shah mibig.khatiwada mina.shah
  mohan.tamang moksh.chettri priya.bhatta rohan.lamsal sabina.thing
  saksham.pokharel samyam.thapa saphal.bhetwal spandhan.regmi sulav.poudel
)
SERVICE_USERS=(appmailer testuser admin)

echo "==[1/6] Postfix main.cf — accept 'local' as a local domain, deliver via Dovecot LMTP"
cat > /etc/postfix/main.cf <<'POSTFIX_CONF'
compatibility_level = 3.9
myhostname = mail.local
mydomain   = local
myorigin   = $mydomain
inet_interfaces = loopback-only
inet_protocols  = all
smtpd_banner = $myhostname ESMTP
biff = no
recipient_delimiter = +
append_dot_mydomain = no
mydestination = $myhostname, localhost.$mydomain, localhost, $mydomain, local
mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128
relayhost  =
mailbox_size_limit = 0
alias_maps     = hash:/etc/aliases
alias_database = hash:/etc/aliases
mailbox_transport = lmtp:unix:private/dovecot-lmtp
virtual_transport = lmtp:unix:private/dovecot-lmtp
local_recipient_maps =
smtpd_tls_cert_file = /etc/ssl/certs/ssl-cert-snakeoil.pem
smtpd_tls_key_file  = /etc/ssl/private/ssl-cert-snakeoil.key
smtpd_tls_security_level = may
smtp_tls_security_level  = may
POSTFIX_CONF

echo "==[2/6] vmail user (uid=5000) and mail root"
if ! id vmail &>/dev/null; then
  useradd -r -u 5000 -g mail -d "${MAIL_ROOT}" -s /usr/sbin/nologin vmail
fi
mkdir -p "${MAIL_ROOT}"

echo "==[3/6] Dovecot conf overrides — userdb static (uid=5000), LMTP/auth sockets for postfix"
mkdir -p /etc/dovecot/conf.d
cat > /etc/dovecot/conf.d/99-mail-local.conf <<'DOVECOT_MAIL'
mail_location = maildir:/var/mail/vhosts/%u/Maildir
DOVECOT_MAIL

cat > /etc/dovecot/conf.d/99-auth-local.conf <<'DOVECOT_AUTH'
auth_mechanisms = plain login
disable_plaintext_auth = no
ssl = no

passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT username_format=%u /etc/dovecot/users
}

userdb {
  driver = static
  args = uid=5000 gid=8 home=/var/mail/vhosts/%u allow_all_users=yes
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

protocols = imap lmtp
DOVECOT_AUTH

rm -f /etc/dovecot/local.conf /etc/dovecot/local.conf.bad 2>/dev/null || true

# 10-auth.conf includes auth-passwdfile.conf.ext by default, which declares its
# own userdb passwd-file (no UID). Dovecot iterates userdbs in order and stops
# on the first match, so the default one would mask our static block and IMAP
# would fail with "User is missing UID". Disable that include.
if grep -q '^!include auth-passwdfile.conf.ext' /etc/dovecot/conf.d/10-auth.conf; then
  sed -i 's|^!include auth-passwdfile.conf.ext|#!include auth-passwdfile.conf.ext|' \
    /etc/dovecot/conf.d/10-auth.conf
fi

# LMTP is required for Postfix → Dovecot delivery; install if missing.
if [ ! -x /usr/lib/dovecot/lmtp ]; then
  apt-get install -y dovecot-lmtpd
fi

echo "==[4/6] Rewriting /etc/dovecot/users with current LDAP users (Pass@123) + service accounts"
LDAP_HASH="$(doveadm pw -s SHA512-CRYPT -p "${LDAP_PASSWORD}")"
SVC_HASH="$(doveadm pw -s SHA512-CRYPT -p "${SERVICE_PASSWORD}")"
: > "${DOVECOT_USERS_FILE}"
for u in "${LDAP_USERS[@]}"; do
  full="${u}@${MAIL_DOMAIN}"
  echo "${full}:${LDAP_HASH}::::::" >> "${DOVECOT_USERS_FILE}"
  mkdir -p "${MAIL_ROOT}/${full}/Maildir"/{cur,new,tmp}
  mkdir -p "${MAIL_ROOT}/${full}/Maildir/.INBOX"/{cur,new,tmp}
done
for u in "${SERVICE_USERS[@]}"; do
  full="${u}@${MAIL_DOMAIN}"
  echo "${full}:${SVC_HASH}::::::" >> "${DOVECOT_USERS_FILE}"
  mkdir -p "${MAIL_ROOT}/${full}/Maildir"/{cur,new,tmp}
  mkdir -p "${MAIL_ROOT}/${full}/Maildir/.INBOX"/{cur,new,tmp}
done
chown root:dovecot "${DOVECOT_USERS_FILE}"
chmod 640 "${DOVECOT_USERS_FILE}"
chown -R vmail:mail "${MAIL_ROOT}"

echo "==[5/6] Validate config and restart services"
doveconf -n >/dev/null && echo "   dovecot conf OK"
postfix check               && echo "   postfix conf OK"
systemctl restart dovecot   && echo "   dovecot restarted"
systemctl restart postfix   && echo "   postfix restarted"
systemctl restart apache2 2>/dev/null && echo "   apache2 restarted" || true
sleep 2

echo "==[6/6] Test delivery to mohan.tamang@local"
printf 'Subject: Mail-stack test\nFrom: appmailer@local\nTo: mohan.tamang@local\n\nDelivery test %s\n' "$(date)" \
  | sendmail -f appmailer@local mohan.tamang@local
sleep 2
if ls "${MAIL_ROOT}/mohan.tamang@local/Maildir/new/" 2>/dev/null | grep -q .; then
  echo "   ✓ test mail delivered to mohan.tamang@local"
else
  echo "   ⚠ no new mail yet — check: journalctl -u postfix -n 50 ; journalctl -u dovecot -n 50"
fi

echo
echo "── done ──────────────────────────────────────────────────────"
echo "Roundcube:  http://localhost:8080"
echo "Login as <user>@local with password ${LDAP_PASSWORD}  (e.g. mohan.tamang@local / ${LDAP_PASSWORD})"
echo "Service mailboxes (appmailer/testuser/admin@local) use password: ${SERVICE_PASSWORD}"
