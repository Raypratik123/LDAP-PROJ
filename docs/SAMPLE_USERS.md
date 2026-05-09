# Sample Directory Users (development seed data)

These users are loaded by `users.ldif` and `sulav.ldif` for local development
and tests. They are **not** intended to exist in any production directory.

> Every seed account uses the same throw-away password `Pass@123`.
> Rotate or delete them before exposing the broker to a real network.

## Loading the seed data

```bash
ldapadd -x -D "cn=admin,dc=local" -W -f users.ldif
ldapadd -x -D "cn=admin,dc=local" -W -f sulav.ldif
```

## Roster

Sorted by reporting hierarchy. Department names are taken straight from the
LDIF `ou=` attribute and titles from the `title` attribute.

| # | Login (uid)        | Display name        | Department      | Title                    |
|---|--------------------|---------------------|-----------------|--------------------------|
| 1 | aasha.koirala      | Aasha Koirala       | Management      | Chief Executive Officer  |
| 2 | mohan.tamang       | Mohan Tamang        | Management      | Operations Manager       |
| 3 | rohan.lamsal       | Rohan Lamsal        | Management      | Project Manager          |
| 4 | dinesh.adhikari    | Dinesh Adhikari     | Engineering     | Engineering Lead         |
| 5 | hriday.khand       | Hriday Khand        | IT Department   | Senior Software Engineer |
| 6 | moksh.chettri      | Moksh Chettri       | IT Department   | Backend Developer        |
| 7 | sulav.neupane      | Sulav Neupane       | Management      | Network Engineer         |

Run `ldapsearch -x -b "dc=local" "(objectClass=inetOrgPerson)" uid cn ou title`
against your local slapd to confirm what was actually loaded.

## Test accounts that bypass real email

The mailer ships with three reserved usernames (`testuser`, `demo`, `admin`)
that emit OTPs to the application log instead of attempting SMTP delivery.
This shortcut **only fires when `APP_ENV` is not `production`** and is gated
on `OTP_DEBUG_LOG=true` to avoid leaking secrets even in dev.
