# How Defyntra is tested

- A process is killed at each step of a rewind and of an undo. The site must be exactly in the old or the new state.
- Random damage, random kills and rewinds, repeated. 1,000 rounds were run without losing a file.
- The owner of a home directory keeps replacing the site with a link to another folder while root rewinds it. Nothing outside the site may change.
- A full disk, damaged snapshots, and files that arrive during the swap.
- CI runs a complete incident on a real systemd machine: web shell, freeze, rewind, release, uninstall.
- CI also runs a web shell that starts a program and deletes itself within one request, and checks that deploys, mail, image tools and restarts raise no alarm.
- CI also runs a site in `/home/alice/public_html` with PHP running as `alice`, and an attack that replaces the site folder with a link to `/etc`.
- CI also plays an attacker who leaves ways back into the server: an SSH key, a second root user, a `sudo` rule, a cron job, a service, an open port and more. Each must be reported once. Restarts, logins and a short edit by certbot must raise no alarm. A user also replaces their key file with a pipe and a folder with a link to a device, which must not stop the watcher.
- CI also lets an attacker with root try to delete and overwrite every backup file, destroys the site and database, and restores both from the backup.
- CI cuts the power of a virtual machine during snapshots, rewinds and undos, about 1,100 times on ext4 and 1,100 times on XFS. Unfinished disk writes are lost, partly lost or torn. Afterwards the site must be exactly in the old or the new state, and nothing that was reported as done may be missing.

Other file systems, such as Btrfs and ZFS, have not been tested with power cuts. No software can help if a disk claims to have saved data that it has not.

The reasoning is in [design.md](design.md). The database experiments, including the failures, are in [lab/](../lab/).
