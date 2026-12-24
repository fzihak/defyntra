# Defyntra

[![CI](https://github.com/fzihak/defyntra/actions/workflows/ci.yml/badge.svg)](https://github.com/fzihak/defyntra/actions/workflows/ci.yml)

Defyntra helps a website on a Linux server recover from a hack. It notices changed files, freezes the attack, and returns the site to a clean state while keeping the files your visitors uploaded.

> [!WARNING]
> **Experimental. Do not rely on it yet.** It has been tested in a lab and in CI, never on a production site, and nobody outside the project has reviewed its security. Keep your own backup on another machine.

## What it does today

| Step | What happens |
|---|---|
| **Watch** | Notices changed files at once and keeps a copy of web shells, even if they delete themselves. Reports shells and tools started by PHP. Every 30 seconds it also compares the whole site with a clean snapshot. Alerts go to the log and Telegram |
| **Freeze** | Records running processes and connections, stops PHP, and blocks new outgoing connections of the web user. nginx and SSH keep running |
| **Rewind** | Builds a clean copy on the same disk, verifies every file, then swaps the two in one atomic step |
| **Undo** | The previous state is always kept, so a rewind can be reversed |
| **Backup** | Every 6 hours, copies files, snapshots and MySQL databases to another machine that refuses deletion. [How to set it up](docs/backup.md) |
| **Restore** | Builds a clean site on a new server from such a backup |

Only you can start a freeze or a rewind. Nothing happens automatically, there is no cloud service, and no AI makes decisions.

## What it does not do

- **Rewind does not touch the database.** If the attacker changed prices or added an admin user, that stays. A backup holds the whole database as it was at one moment; keeping only the good changes since then is [research](lab/), not a feature.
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

## Try it

Use a test server. You need Linux on amd64 or arm64, systemd, nftables, and Go 1.25 or newer to build.

```sh
git clone https://github.com/fzihak/defyntra && cd defyntra
CGO_ENABLED=0 go build -trimpath -o defyntra ./cmd/defyntra
sudo packaging/install.sh ./defyntra

sudo defyntra init --site /var/www/your-site   # detects WordPress and Laravel
sudo defyntra snapshot                         # only when you are sure the site is clean
sudo systemctl enable --now defyntra
```

Deploy through Defyntra, so that your own changes do not look like an attack:

```sh
sudo defyntra deploy -- ./your-deploy-script.sh
```

During an incident:

```sh
sudo defyntra incidents
sudo defyntra freeze
sudo defyntra rewind                # shows the plan, changes nothing
sudo defyntra rewind --apply PLAN   # PLAN is printed by the command above
sudo defyntra release
```

**Normal programs:** mail and image tools started by the site are ignored. If your site starts others, add their names to `allowed_programs` in `/etc/defyntra/config.json` and restart the service. An allowed program is never reported, whatever it is used for.

**Telegram alerts:** put the bot token in `/etc/defyntra/telegram` with mode 600, set `telegram.token_file` and `telegram.chat_id` in `/etc/defyntra/config.json`, and run `sudo defyntra test-alert`.

## How it is tested

- A process is killed at each step of a rewind and of an undo. The site must be exactly in the old or the new state.
- Random damage, random kills and rewinds, repeated. 1,000 rounds were run without losing a file.
- The owner of a home directory keeps replacing the site with a link to another folder while root rewinds it. Nothing outside the site may change.
- A full disk, damaged snapshots, and files that arrive during the swap.
- CI runs a complete incident on a real systemd machine: web shell, freeze, rewind, release, uninstall.
- CI also runs a web shell that starts a program and deletes itself within one request, and checks that deploys, mail, image tools and restarts raise no alarm.
- CI also runs a site in `/home/alice/public_html` with PHP running as `alice`, and an attack that replaces the site folder with a link to `/etc`.
- CI also lets an attacker with root try to delete and overwrite every backup file, destroys the site and database, and restores both from the backup.

- CI cuts the power of a virtual machine during snapshots, rewinds and undos, about 1,100 times on ext4 and 1,100 times on XFS. Unfinished disk writes are lost, partly lost or torn. Afterwards the site must be exactly in the old or the new state, and nothing that was reported as done may be missing.

Other file systems, such as Btrfs and ZFS, have not been tested with power cuts. No software can help if a disk claims to have saved data that it has not. See [docs/design.md](docs/design.md) for the reasoning, and [lab/](lab/) for the database experiments, including the failures.

## বাংলায়

Defyntra hack হওয়া website-কে পরিষ্কার অবস্থায় ফেরায়, visitor-দের upload করা file রেখে। এটা এখনো পরীক্ষামূলক: আসল site-এ ভরসা করবে না, আর আলাদা computer-এ নিজের backup রাখবে। Rewind database ছোঁয় না, তবে আলাদা server-এর backup-এ database-ও থাকে।

## Security and licence

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md). Licensed under [AGPL-3.0](LICENSE).
