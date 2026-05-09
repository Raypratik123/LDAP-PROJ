# LDAP-PROJ
## Professional Project Report and User Manual

**Document ID:** `LDAP-PROJ-HO-001`  
**Version:** `2.0`  
**Status:** `Final Draft`  
**Last Updated:** `27 April 2026`  
**Deployment Profile Covered:** `Reference Implementation - Windows Host + WSL Infrastructure`

---

## 1. Document Control

### 1.1 Purpose
This document is the primary project, operations, and support reference for `LDAP-PROJ`. It is written for operators, administrators, and maintainers who need to install, run, support, and extend the solution.

### 1.2 Audience
- Platform / system operators
- Application administrators
- Security reviewers
- Support engineers
- Future maintainers

### 1.3 Scope of This Document
This document covers:
- solution overview
- supported reference environment model
- runtime architecture
- installation and configuration
- startup and operational procedures
- role-based usage guidance
- validation checks
- support, recovery, and troubleshooting guidance

### 1.4 Revision History

| Version | Date | Summary |
| --- | --- | --- |
| `1.0` | 27 Apr 2026 | Initial report and project summary |
| `2.0` | 27 Apr 2026 | Reworked into a professional operations-focused report format |

### 1.5 Ownership

| Area | Ownership |
| --- | --- |
| Application code | `LDAP-PROJ` maintainers |
| LDAP directory operations | Infrastructure / directory operator |
| Mail stack operations | Infrastructure / mail operator |
| Application administration | Proxy administrator |

---

## 2. Executive Summary

`LDAP-PROJ` is a layered authentication platform that places a policy-enforcing proxy between client applications and a backend LDAP directory. Instead of allowing all clients to authenticate directly against the directory, the solution introduces `LDAP-Proxy` to evaluate security policy before access is granted.

The platform delivers:
- LDAP-backed identity validation
- multi-factor authentication
- trusted IP checks
- known/trusted browser logic
- session tracking and revocation
- admin-led user and department management
- webmail-assisted OTP delivery through Roundcube

The implemented reference environment consists of:
- `OpenLDAP` as the identity source of truth
- `LDAP-Proxy` as the policy engine, LDAP broker, admin API, and dashboard
- `LDAP-CLIENT` as the end-user login and self-service portal
- `Roundcube`, `Postfix`, `Dovecot`, and `MariaDB` as the OTP mail channel and mailbox stack

This document is intended to support:
1. environment replication
2. operations continuity
3. admin onboarding
4. maintenance and troubleshooting

---

## 3. Business Objective and Service Goals

### 3.1 Business Objective
Provide a controlled authentication mediation layer for LDAP-based systems so that authentication policy can be enforced without exposing the backend directory directly to all consuming applications.

### 3.2 Functional Goals
The solution is designed to:
1. receive authentication requests from browser users and LDAP-aware clients
2. validate identities against a live LDAP backend
3. enforce MFA when required
4. track trusted IP and browser/device state
5. manage sessions and revoke them after sensitive actions
6. provide admin-led user and department operations
7. provide a user-facing self-service portal
8. support OTP retrieval through Roundcube

### 3.3 Security Goals
The solution is designed to:
1. reduce direct exposure of the backend LDAP directory
2. enforce second-factor authentication
3. rate-limit or lock excessive failed attempts
4. retain authentication and admin audit trails
5. protect stored MFA secrets

---

## 4. Scope and Constraints

### 4.1 In Scope
- LDAP-backed authentication
- browser-based login workflow
- admin dashboard and admin API
- MFA enrollment and verification
- trusted IP logic
- known/trusted browser logic
- directory user and department management
- Roundcube-backed OTP retrieval
- reference environment and operations guidance

### 4.2 Out of Scope
- enterprise SSO federation (`SAML`, `OIDC`)
- high-availability clustering
- external SIEM forwarding
- centralized secrets vault integration
- containerized Roundcube support in the current repository

### 4.3 Deployment Constraint
This document describes the **reference implementation** used for the project. Other environment models are possible, but the procedures here assume:
- Windows host for Python application services
- WSL for LDAP and mail infrastructure
 
---

## 5. Solution Overview

### 5.1 Core Components

| Component | Purpose |
| --- | --- |
| `OpenLDAP` | Source of truth for users, passwords, and departments |
| `LDAP-Proxy` | Policy engine, LDAP broker, admin API, dashboard |
| `LDAP-CLIENT` | Browser-based login portal and self-service UI |
| `Roundcube` | Webmail interface for OTP retrieval |
| `Postfix` | Mail transport for OTP delivery |
| `Dovecot` | Mailbox auth and IMAP access |
| `MariaDB` | Roundcube database |

### 5.2 Responsibility Model

| Service | Responsibility |
| --- | --- |
| LDAP server | Stores identities and department structure |
| LDAP proxy | Applies policy before access is allowed |
| LDAP client | Manages browser-based login, OTP, and self-service |
| Roundcube/mail stack | Delivers and exposes OTP email |

---

## 6. Architecture

### 6.1 High-Level Architecture

```mermaid
flowchart LR
    EU[End User] --> LC[LDAP-CLIENT]
    AD[Administrator] --> AP[LDAP-Proxy Dashboard / API]
    LC --> AP
    AP --> LDAP[OpenLDAP]
    LC --> RC[Roundcube]
    RC --> DV[Dovecot]
    RC --> DB[(MariaDB)]
    PF[Postfix] --> RC
```

### 6.2 Request and Data Flow

| Flow | Description |
| --- | --- |
| End User -> `LDAP-CLIENT` | User submits credentials through browser portal |
| Administrator -> `LDAP-Proxy` | Admin performs user/security operations |
| `LDAP-CLIENT` -> `LDAP-Proxy` | Client requests MFA and policy state |
| `LDAP-Proxy` -> `OpenLDAP` | Proxy evaluates or writes directory state |
| `LDAP-CLIENT` -> `Roundcube` | User retrieves OTP email |
| `Roundcube` -> `Dovecot` / `MariaDB` | Roundcube reads mailbox content and state |

### 6.3 Authentication Control Flow
Every request that passes through `LDAP-Proxy` is subject to these controls:
1. rate-limit / lockout evaluation
2. risk engine evaluation
3. known/trusted browser evaluation
4. trusted IP evaluation
5. session evaluation
6. MFA / TOTP enforcement
7. backend LDAP decision

### 6.4 Administrative Architecture

| Dashboard Module | Backend Action |
| --- | --- |
| User Management | Reads/writes LDAP; can trigger mailbox provisioning |
| Department Management | Reads/writes LDAP OUs |
| Users & Lockouts | Reads and clears lockout state |
| Active Sessions | Lists and revokes sessions |
| Known Browsers | Lists and revokes browser trust |
| Auth Logs | Displays auth and admin audit events |

### 6.5 End-User Authentication Flow

#### First-Time Login (`MFA` not enrolled)
1. User submits username and password to `LDAP-CLIENT`
2. In the reference environment, `LDAP-CLIENT` validates credentials directly against backend `OpenLDAP`
3. `LDAP-CLIENT` asks `LDAP-Proxy` for MFA status
4. If MFA is not enrolled, email OTP is delivered through `Postfix` and retrieved through `Roundcube`
5. User submits the OTP
6. User is redirected to MFA enrollment
7. User scans the QR code in an authenticator app
8. User submits the first authenticator TOTP
9. `LDAP-Proxy` stores the MFA enrollment and access is granted

#### Returning Login (`MFA` already enrolled)
1. User submits username and password
2. Credentials are validated against backend `OpenLDAP`
3. `LDAP-Proxy` confirms MFA enrollment
4. User is prompted for authenticator TOTP
5. `LDAP-Proxy` verifies the TOTP and access is granted

> **Screenshot placement:** Add end-user flow screenshots after this section:
> - LDAP client login page
> - Two-Factor Authentication page
> - Authenticator Verification page
> - MFA enrollment QR page

---

## 7. Reference Deployment Topology

### 7.1 Environment Model
For this project, the reference implementation used a mixed Windows + WSL environment model.

- `LDAP-Proxy` and `LDAP-CLIENT` run on the Windows host
- `OpenLDAP`, `Roundcube`, `Postfix`, `Dovecot`, `MariaDB`, and `Apache` run inside WSL

This model was chosen for practical compatibility with the Linux-native mail and LDAP stack. Other environment models are possible, but are outside the scope of this document.

### 7.2 Runtime Endpoints

| Service | URL / Port | Purpose |
| --- | --- | --- |
| `LDAP-CLIENT` | `http://127.0.0.1:8000` | End-user portal |
| `LDAP-Proxy` admin | `http://127.0.0.1:4000` | Admin dashboard / API |
| `LDAP-Proxy` LDAP | `ldap://127.0.0.1:3890` | LDAP broker listener |
| `OpenLDAP` | `ldap://127.0.0.1:389` | Backend directory |
| `Roundcube` | `http://<wsl-ip>/roundcube/` | OTP mailbox |

> To identify the WSL IP, run `hostname -I` inside WSL.

### 7.3 Runtime Data Locations

| Service | Path |
| --- | --- |
| `LDAP-Proxy` | `LDAP-Proxy/.runtime/` |
| `LDAP-CLIENT` | `LDAP-CLIENT/.runtime/` |

---

## 8. Installation and Setup Procedure

This section documents the setup used in the reference environment. Equivalent commands may differ for other environments.

### 8.1 Prerequisites

#### Windows Host
- Python 3.x
- PowerShell
- cloned `LDAP-PROJ` repository

#### WSL
- `slapd`
- `apache2`
- `mariadb-server`
- `postfix`
- `dovecot-imapd`
- `roundcube`
- `roundcube-mysql`
- PHP extensions required by Roundcube

### 8.2 Python Environment Setup
From repository root on Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -r LDAP-Proxy\requirements.txt -r LDAP-CLIENT\requirements.txt
```

### 8.3 WSL Mail Stack Setup
Inside WSL:

```bash
sudo apt update
sudo apt install -y apache2 mariadb-server postfix dovecot-imapd roundcube roundcube-mysql php php-mysql php-intl php-xml php-mbstring php-zip
sudo service mariadb start
sudo service postfix start
sudo service dovecot start
sudo service apache2 start
```

### 8.4 LDAP Data Preparation
Create or import department OUs first, then import user entries from the LDIF files used for the implementation dataset.

Example verification:

```bash
ldapadd -x -D "cn=admin,dc=local" -W -f users.ldif
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(objectClass=organizationalUnit)" ou
```

### 8.5 Environment Configuration
Configure:
- root `.env`
- `LDAP-Proxy/.env`
- `LDAP-CLIENT/.env`

#### Critical Proxy Keys

| Key | Purpose |
| --- | --- |
| `LDAP_BACKEND_HOST` | LDAP backend hostname |
| `LDAP_BACKEND_PORT` | LDAP backend port |
| `LDAP_BACKEND_BASE_DN` | Search base DN |
| `LDAP_BACKEND_ADMIN_DN` | LDAP admin bind DN |
| `LDAP_BACKEND_ADMIN_PASSWORD` | LDAP admin bind password |
| `ADMIN_SECRET` | Proxy admin dashboard secret |
| `MFA_SECRET_ENCRYPTION_KEY` | MFA secret encryption key |
| `PROXY_LISTEN_PORT` | LDAP proxy listen port |
| `ADMIN_PORT` | Admin dashboard / API port |

#### Critical Client Keys

| Key | Purpose |
| --- | --- |
| `APP_SECRET_KEY` | Client session signing key |
| `PROXY_ADMIN_SECRET` | Must match proxy admin secret |
| `LDAP_HOST` | Backend LDAP host |
| `LDAP_PORT` | Backend LDAP port |
| `ROUNDCUBE_URL` | Roundcube base URL |

> `MFA_SECRET_ENCRYPTION_KEY` must remain stable across restarts and environment changes. If it changes, previously stored TOTP secrets may become unreadable.

### 8.6 Starting the Services
These commands reflect the reference Windows-hosted execution model:

```powershell
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-proxy.ps1
```

```powershell
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-client.ps1
```

> Do not start these services with `python -m app.main` directly.

---

## 9. Key Engineering Decisions

### 9.1 LDAP as Source of Truth
Directory users and departments are treated as LDAP-owned data. Admin actions write back into LDAP rather than relying on local-only records.

### 9.2 Roundcube Provisioning Through WSL
Because the mail stack runs in WSL while the proxy runs on Windows, mailbox provisioning was adapted to provision into the WSL Dovecot environment.

### 9.3 MFA Flow Hardening
- email OTP is only used for first-time MFA bootstrap
- already-enrolled users must use authenticator TOTP
- unreadable historical MFA state triggers recovery/re-enrollment instead of permanent failure
- TOTP secrets use a persistent encryption key

### 9.4 Known vs Trusted Browsers
- **Known** = browser observed by the system
- **Trusted** = browser passed MFA and remains within trust window

Trust expires and is revoked after sensitive admin actions.

### 9.5 Session Revocation on Security Events
The following actions revoke active sessions:
- password reset
- user disable
- MFA reset

### 9.6 Unified Audit Logging
The system logs both:
- end-user authentication events
- administrative security operations

### 9.7 Unified Lockout Visibility
The lockout view combines lockouts originating from both proxy and client paths.

---

## 10. Functional Capabilities Delivered

The delivered system supports:
1. LDAP credential validation
2. browser-based login and self-service
3. MFA enrollment and enforcement
4. trusted IP evaluation
5. known/trusted browser tracking
6. session tracking and revocation
7. live department and user synchronization with LDAP
8. Roundcube mailbox provisioning
9. audit logging and monitoring
10. administrative identity operations

---

## 11. Role-Based Operating Manual

### 11.1 Administrator Manual
Administrators primarily operate through `LDAP-Proxy` at `http://127.0.0.1:4000`.

#### Key Tasks
- create departments
- create LDAP users
- optionally create Roundcube mailboxes
- reset passwords
- disable / enable users
- reset MFA
- revoke browser trust
- unlock users
- review sessions, lockouts, browsers, trusted IPs, and auth logs

#### Standard Create User Procedure
1. Open `Directory Admin`
2. Provide `UID`, name, email, department, title, and password
3. Keep `LDAP` enabled
4. Enable `Roundcube` if a mailbox is required
5. Submit `Create User`

#### Standard Reset Password Procedure
1. Open `Reset Password`
2. Provide `UID`
3. Provide new password
4. Choose target: `LDAP`, `Roundcube`, or `Both`
5. Submit `Reset Password`

#### Standard Reset MFA Procedure
1. Open `Directory User Actions`
2. Provide `UID`
3. Submit `Reset MFA`

> **Screenshot placement:** Add admin UI screenshots here:
> - dashboard landing page
> - Directory Admin
> - Users & Lockouts
> - Known Browsers
> - Active Sessions
> - Auth Logs

### 11.2 End-User Manual
End users primarily operate through `LDAP-CLIENT` at `http://127.0.0.1:8000`.

#### First-Time Login
1. Open the client portal
2. Enter LDAP username and password
3. On the **Two-Factor Authentication** page, retrieve the email OTP from Roundcube
4. Submit the OTP
5. Enroll MFA with an authenticator app
6. Submit the first TOTP
7. Access is granted

#### Returning Login
1. Enter username and password
2. On the **Authenticator Verification** page, enter authenticator TOTP
3. Access is granted

#### Self-Service Functions
- account overview
- MFA status review
- known browser review
- trusted IP management
- MFA change request
- logout

> **Screenshot placement:** Add end-user screenshots here:
> - client overview
> - trusted IP page
> - known browsers page

### 11.3 Developer / Operator Manual
This guidance applies to the reference Windows + WSL environment.

#### Core Responsibilities
- maintain `.env` configuration
- run proxy/client using PowerShell runners
- maintain WSL services
- monitor logs and ports
- verify LDAP and mailbox state
- protect and rotate secrets

#### Core Operator Checks

```powershell
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-proxy.ps1
```

```powershell
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-client.ps1
```

```bash
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(objectClass=organizationalUnit)" ou
```

```bash
sudo grep 'user@local' /etc/dovecot/users
sudo ls -la /var/mail/vhosts/user@local
```

---

## 12. Operations Command Reference

The commands below were used in the reference environment and may require adaptation in other environments.

### 12.1 Start and Check Services

```bash
sudo service slapd start
sudo service slapd status
sudo service mariadb start
sudo service postfix start
sudo service dovecot start
sudo service apache2 start
sudo service mariadb status
sudo service postfix status
sudo service dovecot status
sudo service apache2 status
```

```powershell
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-proxy.ps1
```

```powershell
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-client.ps1
```

### 12.2 Manual Roundcube / Dovecot User Add (Fallback)

```bash
USER_NAME="username"
USER_PASS="Pass@123"
MAILBOX="${USER_NAME}@local"
HASH="$(sudo doveadm pw -s SHA512-CRYPT -p "$USER_PASS")"

sudo touch /etc/dovecot/users
sudo cp /etc/dovecot/users /etc/dovecot/users.bak.$(date +%F-%H%M%S)

if sudo grep -q "^${MAILBOX}:" /etc/dovecot/users; then
    sudo sed -i "s|^${MAILBOX}:.*|${MAILBOX}:${HASH}::::::|" /etc/dovecot/users
else
    echo "${MAILBOX}:${HASH}::::::" | sudo tee -a /etc/dovecot/users >/dev/null
fi

sudo chown root:dovecot /etc/dovecot/users
sudo chmod 640 /etc/dovecot/users
sudo mkdir -p "/var/mail/vhosts/${MAILBOX}/Maildir"
sudo chown -R root:mail "/var/mail/vhosts/${MAILBOX}"
sudo service dovecot restart
sudo doveadm auth test "$MAILBOX" "$USER_PASS"
```

### 12.3 Manual LDAP Department Add

```ldif
dn: ou=IT Department,dc=local
objectClass: top
objectClass: organizationalUnit
ou: IT Department
```

```bash
ldapadd -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -f /path/to/department.ldif
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(ou=Finance Department)" ou
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(objectClass=organizationalUnit)" ou
```

### 12.4 Manual LDAP User Add

```ldif
dn: cn=Sulav Neupane,ou=Management,dc=local
objectClass: inetOrgPerson
cn: Sulav Neupane
givenName: Sulav
sn: Neupane
uid: sulav.neupane
userPassword: Pass@123
mail: sulav.neupane@local
title: Network Engineer
```

```bash
ldapadd -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -f /path/to/add-user.ldif
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(uid=sulav.neupane)" cn uid mail
```

### 12.5 Manual LDAP User Delete

```bash
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(uid=sulav.neupane)"
ldapdelete -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" "cn=Sulav Neupane,ou=Management,dc=local"
ldapsearch -x -H ldap://127.0.0.1:389 -D "cn=admin,dc=local" -w "admin123" -b "dc=local" "(uid=sulav.neupane)"
```

### 12.6 Roundcube Mailbox Hard Reset

```bash
sudo service dovecot stop
sudo service postfix stop
sudo service apache2 stop
sudo find /var/mail/vhosts -type f -path '*/Maildir/*' -delete
sudo service dovecot start
sudo service postfix start
sudo service apache2 start
find /var/mail/vhosts -type f -path '*/Maildir/*' 2>/dev/null | wc -l
```

### 12.7 Troubleshooting

```bash
cd /mnt/c/Users/ASUS/Desktop/LDAP-PROJ/LDAP-Proxy
rm -rf .venv
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

```bash
cd /mnt/c/Users/ASUS/Desktop/LDAP-PROJ/LDAP-CLIENT
rm -rf .venv
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

```powershell
netstat -ano | findstr :4000
Stop-Process -Id <PID> -Force
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-proxy.ps1
netstat -ano | findstr :8000
Stop-Process -Id <PID> -Force
cd C:\Users\ASUS\Desktop\LDAP-PROJ
.\scripts\dev\run-client.ps1
```

```bash
sudo fuser -k 4000/tcp 3890/tcp 8000/tcp
```

---

## 13. Security and Compliance Notes

### 13.1 Secrets to Protect

| Secret | Risk if Compromised |
| --- | --- |
| `ADMIN_SECRET` | Full proxy admin access |
| `PROXY_ADMIN_SECRET` | Client-to-proxy privileged API access |
| `APP_SECRET_KEY` | Client session forgery risk |
| `MFA_SECRET_ENCRYPTION_KEY` | Loss or exposure of MFA secret protection |
| LDAP admin password | Full directory control |

### 13.2 Security Behaviors
- MFA secrets are encrypted at rest using `MFA_SECRET_ENCRYPTION_KEY`
- browser trust expires and can be revoked
- sessions are revoked after critical admin actions
- auth and admin events are retained in a unified audit log
- lockouts help contain brute-force attempts

### 13.3 Operational Requirement
Back up `MFA_SECRET_ENCRYPTION_KEY` securely before production-style operation. If it is lost or rotated without migration, existing MFA enrollments may become unreadable.

---

## 14. Testing and Validation Summary

| Area Validated | Outcome |
| --- | --- |
| LDAP department lookup and synchronization | Departments load correctly from LDAP OUs |
| LDAP user creation and profile retrieval | Users are created and read correctly |
| Roundcube account provisioning | Mailboxes are provisioned through WSL mail stack |
| Browser trust lifecycle | Trust assignment, expiry, and revoke behavior operate correctly |
| MFA enforcement and recovery | First-time and returning flows work as designed |
| Session revocation | Revocation triggers correctly on reset/disable events |
| Unified lockout visibility | Proxy and client lockouts are visible together |
| Audit log coverage | User and admin events are both captured |
| Dashboard consistency | Views were corrected against runtime data |

> **Screenshot placement:** Add validation screenshots here:
> - LDAP search showing departments
> - LDAP search showing user creation
> - Roundcube OTP email
> - lockout example
> - MFA enrollment success

---

## 15. Risks, Limitations, and Recommendations

### 15.1 Current Limitations

| Limitation | Impact |
| --- | --- |
| Roundcube not containerized in repo | Manual WSL mail stack setup required |
| Mixed Windows + WSL runtime | Not fully portable |
| No HA / clustering | Single-node runtime limitation |
| No vault integration | Secrets remain `.env` managed |
| No external SIEM | Logs remain local |

### 15.2 Recommendations
1. add containerized Roundcube support
2. integrate a production-grade secrets vault
3. design HA / multi-node topology
4. add self-service browser/session revocation
5. integrate external SIEM forwarding

---

## 16. Conclusion

`LDAP-PROJ` delivers a functional and security-focused LDAP proxy platform that extends traditional LDAP authentication with policy enforcement, MFA, trusted IP controls, browser trust, session handling, Roundcube-based OTP delivery, and unified administration.

In its current form, the solution provides:
- a reproducible reference environment
- live LDAP-backed admin operations
- a practical operational command set
- role-based operating guidance
- security-aware recovery and audit behavior

It is suitable as a strong implementation baseline for further production hardening and extension.

---

## 17. References

1. `README.md`
2. `docs/OPERATIONS.md`
3. `docs/SAMPLE_USERS.md`
4. `LDAP-Proxy/app/config.py`
5. `LDAP-Proxy/app/modules/ldap_backend.py`
6. `LDAP-Proxy/app/modules/mfa.py`
7. `LDAP-Proxy/app/modules/session.py`
8. `LDAP-CLIENT/app/main.py`
9. `LDAP-CLIENT/app/ldap_client.py`
10. `scripts/dev/run-proxy.ps1`
11. `scripts/dev/run-client.ps1`
