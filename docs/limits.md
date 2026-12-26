# What Defyntra does not do

Read this before you trust it with anything.

- **Rewind does not touch the database.** If the attacker changed prices or added an admin user, that stays. A backup holds the whole database as it was at one moment; keeping only the good changes since then is [research](../lab/), not a feature.
- **It protects one site, and only watches the rest of the server.** `defyntra server` (after version 0.1.0) reports new users, SSH keys, `sudo` rules, cron jobs, services, startup files, web server settings and open TCP ports. It does not undo them. Version 0.1.0 does not notice them at all.
- The server check runs every 30 seconds, so something that is added and removed in between is missed. Changed programs in `/usr`, UDP ports, kernel modules, containers and users from LDAP are not checked. An attacker with root can hide from it, or approve their own changes.
- Installing or updating software changes some of these places too. Look at the list with `defyntra server` and accept it.
- **It does not close the hole.** Update the site and change passwords before you release it.
- **It cannot help once an attacker is root.** They can disable Defyntra and delete its snapshots. Restore a backup on a new server.
- Snapshots are on the same server. Without the separate backup, losing the server loses everything.
- Instant watching can miss things, and the regular check only sees what is still there. An attacker who works entirely inside PHP, without starting a program or writing a file, is not noticed.
- Detecting started programs does not work in most containers, including OpenVZ and LXC servers. `defyntra status` tells you.
- On a very busy server, a program that ends within moments is still reported, but often without its name.
- Updating plugins from the WordPress dashboard looks like an attack on the code. Take a new snapshot afterwards, once you have checked the list.
- A freeze does not survive a reboot. Data can still leave through DNS or connections that were already open and belong to other services.
- **In a home directory it protects only the site folder.** With `/home/user/public_html`, an attacker can also change `.ssh/authorized_keys`, `.bashrc` and the user's cron jobs. Check those yourself after a hack.
- If an attacker deletes or moves the whole site folder, a rewind brings back the snapshot, but not the uploads made after it. Those are only in your backup, or in the moved folder.
- One installation protects one site. A freeze stops PHP for every site that uses the same service.
- It refuses sites that contain mount points or attributes it cannot restore. That includes SELinux labels, so AlmaLinux, Rocky Linux and Fedora are not supported with SELinux enabled. It also refuses paths that contain links, and folders that everyone can write to.
