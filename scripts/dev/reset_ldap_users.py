#!/usr/bin/env python3
"""Reset LDAP users and sync Dovecot mailboxes for Roundcube.

Run with sudo for automatic mailbox provisioning.
"""

from ldap3 import Server, Connection, ALL, SUBTREE
import sys
import os
import shutil
import subprocess
import pwd
import grp

HOST = os.getenv('LDAP_HOST', '127.0.0.1')
PORT = int(os.getenv('LDAP_PORT', '389'))
BASE_DN = os.getenv('LDAP_BASE_DN', 'dc=local')
ADMIN_DN = os.getenv('LDAP_ADMIN_DN', f'cn=admin,{BASE_DN}')
ADMIN_PASSWORD = os.getenv('LDAP_ADMIN_PASSWORD', 'admin123')

USERS = [
    # IT (6)
    {"username": "bikash",  "given_name": "Bikash",  "sn": "Thapa",     "department": "IT",             "password": "Bikash@Np24"},
    {"username": "anuj",    "given_name": "Anuj",    "sn": "Maharjan",  "department": "IT",             "password": "Anuj@Np24"},
    {"username": "deepika", "given_name": "Deepika", "sn": "Rai",       "department": "IT",             "password": "Deepika@Np24"},
    {"username": "niraj",   "given_name": "Niraj",   "sn": "Basnet",    "department": "IT",             "password": "Niraj@Np24"},
    {"username": "sabina",  "given_name": "Sabina",  "sn": "Lama",      "department": "IT",             "password": "Sabina@Np24"},
    {"username": "nabin",   "given_name": "Nabin",   "sn": "Regmi",     "department": "IT",             "password": "Nabin@Np24"},
    # Logistics (4)
    {"username": "arjun",   "given_name": "Arjun",   "sn": "Pandey",    "department": "Logistics",      "password": "Arjun@Np24"},
    {"username": "sanjay",  "given_name": "Sanjay",  "sn": "Poudel",    "department": "Logistics",      "password": "Sanjay@Np24"},
    {"username": "maya",    "given_name": "Maya",    "sn": "KC",        "department": "Logistics",      "password": "Maya@Np24"},
    {"username": "sushma",  "given_name": "Sushma",  "sn": "Upreti",    "department": "Logistics",      "password": "Sushma@Np24"},
    # Support (2)
    {"username": "prakash", "given_name": "Prakash", "sn": "Adhikari",  "department": "Support",        "password": "Prakash@Np24"},
    {"username": "rekha",   "given_name": "Rekha",   "sn": "Chaudhary", "department": "Support",        "password": "Rekha@Np24"},
    # Sales (2)
    {"username": "roshan",  "given_name": "Roshan",  "sn": "Tamang",    "department": "Sales",          "password": "Roshan@Np24"},
    {"username": "sunil",   "given_name": "Sunil",   "sn": "Bhandari",  "department": "Sales",          "password": "Sunil@Np24"},
    # Marketing (2)
    {"username": "smriti",  "given_name": "Smriti",  "sn": "Magar",     "department": "Marketing",      "password": "Smriti@Np24"},
    {"username": "puja",    "given_name": "Puja",    "sn": "Dahal",     "department": "Marketing",      "password": "Puja@Np24"},
    # Accounting (1)
    {"username": "dinesh",  "given_name": "Dinesh",  "sn": "Bhattarai", "department": "Accounting",     "password": "Dinesh@Np24"},
    # HR (1)
    {"username": "priya",   "given_name": "Priya",   "sn": "Shrestha",  "department": "HR",             "password": "Priya@Np24"},
    # Security (1)
    {"username": "nita",    "given_name": "Nita",    "sn": "Gurung",    "department": "Security",       "password": "Nita@Np24"},
    # Administration (1)
    {"username": "kabita",  "given_name": "Kabita",  "sn": "Karki",     "department": "Administration", "password": "Kabita@Np24"},
]


def provision_roundcube_mailboxes(created_users):
    """Create/update Dovecot passwd-file users to mirror LDAP test users.

    This keeps Roundcube credentials aligned with LDAP credentials.
    Requires root permissions and a working Dovecot/passwd-file setup.
    """
    users_file = '/etc/dovecot/users'
    vhosts_root = '/var/mail/vhosts'

    if os.geteuid() != 0:
        print("[!] Mailbox provisioning skipped: run this script with sudo/root")
        return False

    if not shutil.which('doveadm'):
        print("[!] Mailbox provisioning skipped: doveadm not found")
        return False

    existing = []
    if os.path.exists(users_file):
        with open(users_file, 'r', encoding='utf-8') as f:
            existing = [line.rstrip('\n') for line in f if line.strip()]

    entries = {}
    order = []
    for line in existing:
        mailbox = line.split(':', 1)[0]
        entries[mailbox] = line
        order.append(mailbox)

    for user in created_users:
        username = user['username']
        password = user['password']
        mailbox = f'{username}@local'
        pw_hash = subprocess.check_output(
            ['doveadm', 'pw', '-s', 'SHA512-CRYPT', '-p', password],
            text=True,
        ).strip()
        entries[mailbox] = f'{mailbox}:{pw_hash}::::::'
        if mailbox not in order:
            order.append(mailbox)

    with open(users_file, 'w', encoding='utf-8') as f:
        for mailbox in order:
            f.write(entries[mailbox] + '\n')

    try:
        gid_dovecot = grp.getgrnam('dovecot').gr_gid
        os.chown(users_file, 0, gid_dovecot)
    except KeyError:
        os.chown(users_file, 0, 0)
    os.chmod(users_file, 0o640)

    os.makedirs(vhosts_root, exist_ok=True)
    uid_vmail = pwd.getpwnam('vmail').pw_uid
    gid_mail = grp.getgrnam('mail').gr_gid

    for user in created_users:
        username = user['username']
        # Keep mail storage path aligned with Dovecot userdb home mapping.
        mailbox_dir = username
        maildir = os.path.join(vhosts_root, mailbox_dir, 'Maildir')
        os.makedirs(maildir, exist_ok=True)
        os.chown(os.path.join(vhosts_root, mailbox_dir), uid_vmail, gid_mail)
        os.chown(maildir, uid_vmail, gid_mail)

    subprocess.run(['systemctl', 'restart', 'dovecot'], check=False)
    print(f"[+] Mailbox provisioning complete for {len(created_users)} LDAP users")
    return True

def connect_ldap(password):
    """Try to connect to LDAP with given password."""
    try:
        server = Server(HOST, port=PORT, get_info=ALL, connect_timeout=5)
        conn = Connection(server, user=ADMIN_DN, password=password, auto_bind=True)
        return conn
    except Exception:
        return None

def reset_users():
    """Reset LDAP users."""
    print("[*] Connecting to LDAP...")
    conn = connect_ldap(ADMIN_PASSWORD)

    if not conn:
        print("[!] Failed to authenticate to LDAP.")
        print(f"[!] DN: {ADMIN_DN}")
        print("[!] Tip: set LDAP_ADMIN_PASSWORD env var if needed")
        sys.exit(1)

    print("[+] Connected successfully\n")
    
    # Search for all person entries (excluding admin)
    print(f"[*] Searching for person entries in {BASE_DN}...")
    conn.search(BASE_DN, '(&(objectClass=person))', search_scope=SUBTREE, attributes=['cn'])
    user_dns = []
    for entry in conn.entries:
        dn = str(entry.entry_dn)
        if dn.lower() != ADMIN_DN.lower():
            user_dns.append(dn)
    
    print(f"[+] Found {len(user_dns)} non-admin person entries\n")
    
    # Delete all user entries
    deleted_count = 0
    failed_deletes = []
    for dn in sorted(user_dns, key=lambda x: x.count(','), reverse=True):
        try:
            if conn.delete(dn):
                deleted_count += 1
                print(f"[+] Deleted: {dn}")
            else:
                failed_deletes.append((dn, conn.result.get('description')))
        except Exception as e:
            failed_deletes.append((dn, str(e)))
    
    print(f"\n[+] Successfully deleted {deleted_count} users")
    if failed_deletes:
        print(f"[!] Failed to delete {len(failed_deletes)} entries:")
        for dn, reason in failed_deletes:
            print(f"    - {dn}: {reason}")
    
    # Create 10 new users
    print(f"\n[*] Creating {len(USERS)} department-based users...\n")
    created_users = []
    failed_creates = []

    for user in USERS:
        username = user['username']
        password = user['password']
        full_name = f"{user['given_name']} {user['sn']}"
        dn = f'cn={username},{BASE_DN}'

        attrs = {
            'objectClass': ['top', 'person', 'organizationalPerson', 'inetOrgPerson'],
            'cn': username,
            'sn': user['sn'],
            'givenName': user['given_name'],
            'displayName': full_name,
            'uid': username,
            'userPassword': password,
            'mail': f'{username}@local',
            'title': f"{user['department']} Department",
        }

        try:
            if conn.add(dn, attributes=attrs):
                created_users.append({
                    'username': username,
                    'password': password,
                    'dn': dn,
                    'full_name': full_name,
                    'department': user['department'],
                    'email': f'{username}@local',
                })
                print(f"[+] Created: {username}")
            else:
                failed_creates.append((dn, conn.result.get('description')))
        except Exception as e:
            failed_creates.append((dn, str(e)))
    
    print(f"\n[+] Successfully created {len(created_users)} users")
    if failed_creates:
        print(f"[!] Failed to create {len(failed_creates)} users:")
        for dn, reason in failed_creates:
            print(f"    - {dn}: {reason}")
    
    # Save credentials to file
    creds_file = os.path.join(os.path.dirname(__file__), 'ldap_users_credentials.txt')
    with open(creds_file, 'w', encoding='utf-8') as f:
        f.write('=' * 60 + '\n')
        f.write('LDAP TEST USERS CREDENTIALS\n')
        f.write('=' * 60 + '\n\n')
        f.write(f'LDAP Server: {HOST}:{PORT}\n')
        f.write(f'Base DN: {BASE_DN}\n')
        f.write(f'Admin DN: {ADMIN_DN}\n\n')
        f.write('-' * 60 + '\n\n')
        
        for user in created_users:
            f.write(f"Name: {user['full_name']}\n")
            f.write(f"Username: {user['username']}\n")
            f.write(f"Password: {user['password']}\n")
            f.write(f"Department: {user['department']}\n")
            f.write(f"DN: {user['dn']}\n")
            f.write(f"Email: {user['email']}\n")
            f.write('\n')
    
    print(f"\n[+] Credentials saved to: {creds_file}")

    print("\n[*] Syncing Roundcube/Dovecot mailbox users with LDAP users...")
    provision_roundcube_mailboxes(created_users)

    print(f"\n[*] Summary:")
    print(f"    - Deleted users: {deleted_count}")
    print(f"    - Created users: {len(created_users)}")
    print(f"    - Credentials file: {creds_file}")
    
    conn.unbind()
    return len(created_users) == len(USERS)

if __name__ == '__main__':
    success = reset_users()
    sys.exit(0 if success else 1)
