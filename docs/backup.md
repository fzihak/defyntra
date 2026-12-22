# Backups on another machine

Snapshots on the web server disappear with the web server. A second machine keeps copies that even an attacker with root on the web server cannot delete.

**Use a really separate machine:** another provider or account, other passwords, other SSH keys. If the same login opens both, the attacker gets both.

## 1. The backup machine

Install [rest-server](https://github.com/restic/rest-server) and check its checksum. Run it as its own user, with HTTPS and a password:

```sh
htpasswd -B -c /srv/backups/.htpasswd shop
rest-server --path /srv/backups --private-repos --append-only --max-size 100000000000 \
  --tls --tls-cert cert.pem --tls-key key.pem
```

`--append-only` is what protects you. Defyntra tests it before every backup and refuses to continue without it. `--max-size` (in bytes) stops an attacker from filling the disk.

## 2. The web server

```sh
sudo apt install restic
sudo sh -c 'umask 077; cat > /etc/defyntra/backup-repository'
# type:  rest:https://shop:PASSWORD@backup.example.com:8000/shop/   then Ctrl-D

sudo defyntra backup-setup --repository-file /etc/defyntra/backup-repository --database shop
```

Add `--ca-cert FILE` for a self-signed certificate, and one `--database` for each MySQL or MariaDB database. root must be able to run `mysqldump` without typing a password.

Setup prints a password. **Save it, together with the address, outside this server.** Nobody can open the backups without them. Then:

```sh
sudo defyntra backup-confirm CODE
sudo defyntra backup
sudo systemctl enable --now defyntra-backup.timer   # every 6 hours
sudo systemctl restart defyntra
```

## 3. After an attacker had root

Do not repair the old server. Set up a new one, install defyntra and restic, and write the saved address and password into two files with mode 600 in `/root`.

```sh
sudo defyntra restore --repository-file /root/repo --password-file /root/key      # lists the backups
sudo defyntra restore --repository-file /root/repo --password-file /root/key \
  --backup ID --into /srv/restored
```

You get a clean site in `/srv/restored/site`, built from the last clean snapshot plus uploads that cannot run code. Everything else from the old server, including the database dump, is in `/srv/restored/old-server`. Nothing outside the new folder is touched. The command ends with a list of things to check.

Changes after the chosen backup are lost, up to 6 hours of orders in normal operation. The dump is exactly as it was: choose one from before the attack, and look for changes by the attacker.

**Practise this once before you need it.**

## Removing old backups

Only on the backup machine, or another trusted one, never from the web server:

```sh
restic -r /srv/backups/shop snapshots                       # look first
restic -r /srv/backups/shop forget --tag defyntra --keep-within 90d --prune
```

Use `--keep-within`, never `--keep-last` or similar: an attacker can add many fake backups, and those rules would then delete the real ones. Stop and investigate if a backup is dated in the future or if you do not recognise the newest one.

## Limits

- An attacker with root can **read** old backups, because the web server holds the password. They contain customer data.
- They can also add false backups. Choose one from before the attack.
- If the whole server is down, Defyntra cannot warn you. Look at the backup machine now and then.
- Tables that do not use InnoDB may be inconsistent in a dump. PostgreSQL is not supported.
- The dump is on the web server's disk, readable by root, while a backup runs.
