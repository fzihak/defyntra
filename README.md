<p align="center">
  <img src="docs/images/hero.svg" width="100%" alt="Defyntra. Get hacked. Your server heals. A letter D made of dots, one for each file. Purple dots spread and some dots vanish, then a line sweeps back and every dot returns. The white dots, uploaded by customers, stay.">
</p>

<p align="center">
  <b>Self-healing security for Linux servers. Free and open source, for people who run their own VPS.</b><br>
  <a href="#try-it">Try it</a> &nbsp;&nbsp; <a href="#how-a-server-heals">How it works</a> &nbsp;&nbsp; <a href="#commands">Commands</a> &nbsp;&nbsp; <a href="#what-it-cannot-do">Limits</a> &nbsp;&nbsp; <a href="#questions">Questions</a> &nbsp;&nbsp; <a href="#how-we-try-to-break-it">Tests</a>
</p>

<p align="center">
  <a href="https://github.com/fzihak/defyntra/actions/workflows/ci.yml"><img src="https://github.com/fzihak/defyntra/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

> [!WARNING]
> **Experimental.** Never used on a production site, and not reviewed by anyone outside the project. Try it on a test server, and keep your own backup on another machine.

You run your own server, and there is no security team to call. One morning something on it is not yours: a changed page, a script you never uploaded, a program that calls out to a strange address. You do not know what else was touched.

Defyntra watches your Linux server, freezes an attack, keeps the evidence, and brings back what was clean. Firewalls and scanners try to keep attackers out. Defyntra is for the day one gets in.

## How a server heals

<img src="docs/images/steps.svg" width="100%" alt="Watch spots changed files and strange programs and tells you at once. Freeze stops the attacker's code and cuts its connections. Black Box saves the evidence before anything is repaired. Rewind brings the clean files back in one step, and can be undone.">

| Part | What it does | |
|---|---|---|
| **Watch** | Notices changed files and programs that should not run | Works today |
| **Freeze** | Stops the attacker's code and its outgoing connections | Works today |
| **Black Box** | Saves the evidence before anything is repaired | Works today |
| **Rewind** | Brings the clean state back, and can be undone | Files today, database planned |
| **Safe Face** | Shows visitors a read-only copy during the repair | Planned |
| **Prove-it Heal** | Repeats the same attack on a copy, to show that this way in is closed | Planned |
| **Badge** | Proof that your recovery was tested | Planned |

Nothing is frozen or rewound behind your back. Defyntra watches and reports. You decide.

## What it protects today

This is an early version. It watches your site and the usual ways back into the server. A rewind only restores the site.

| On your server | |
|---|---|
| The files of one PHP site, and the programs it starts | Protected |
| That site and its MySQL or MariaDB database, copied to a second machine | [Backup](docs/backup.md) and restore on a new server |
| SSH keys, users, `sudo` rules, cron jobs, services and open ports | Watched, not restored |
| Several sites on one server | Planned |
| Apps in Node.js or Python | Planned |

## Why not just restore a backup?

<img src="docs/images/compare.svg" width="100%" alt="A hacked site with changed files, missing files and five new uploads. After restoring last night\'s backup it is clean, but the uploads are lost. After a rewind with Defyntra it is clean and the uploads are kept.">

## A real run

A test server with a fresh WordPress as the site, 4,128 files, attacked and rewound [by a script](ci/demo.sh). It was noticed one second after the attack. The other times are how long each command took.

<img src="docs/images/run.svg" width="100%" alt="The web shell was noticed after 1 second. The freeze took 0.1 seconds, the plan 0.8 seconds, and the rewind 3.3 seconds. You run the last three commands.">

This is the plan it showed before touching anything:

```console
$ sudo defyntra rewind

Restore from the snapshot: 2
  "index.php" (modified since the snapshot)
  "wp-login.php" (deleted since the snapshot)

Remove from the site (kept as evidence): 1
  "wp-content/uploads/2026/12/logo.php" (contains PHP code)

Keep: 3
  "wp-content/uploads/2026/12/receipt.jpg" (new passive file in a content folder)
  ...

Nothing has been changed yet.
```

## What it notices

- **Files that can run code.** New, changed or deleted PHP and other active files. They are noticed as they are written, and a full comparison runs every 30 seconds.
- **Web shells that delete themselves.** A copy is saved at once, so there is evidence even if the file is gone a moment later.
- **Programs started by your site.** PHP that suddenly starts a shell or `curl` is reported, with its arguments.
- **PHP hiding in images.** The content counts, not only the name. `photo.jpg` with PHP code inside is not a photo.
- **Ways back in.** New SSH keys, users, `sudo` rules, cron jobs, services, startup files, web server settings and open ports. You approve a list once, and changes to it are reported.

You see incidents with `defyntra incidents`, and in Telegram if you want.

## What a rewind does with each file

| File | What happens |
|---|---|
| Changed or deleted since the clean snapshot | The clean version comes back |
| New photo or document in an uploads folder | It stays |
| New file with PHP code, or one that could run | Removed from the site, kept as evidence |
| New file anywhere else | Removed from the site, kept as evidence |
| The database | Not touched |

## How a rewind works

<img src="docs/images/swap.svg" width="100%" alt="Build: a clean copy is made beside the site, with the new uploads. Check: every file is read again and compared before going live. Swap: both folders change places in one step of the kernel, and the hacked one is kept as evidence.">

There is no moment without a site. If the server loses power halfway, you have either the old site or the new one, never a mixture. The attacker may keep changing files while this happens, so Defyntra never follows a link inside the site and never trusts a file name. The [design](docs/design.md) explains why.

## Try it

You need:

- A VPS or your own server with root access. Shared hosting does not work
- Linux on x86-64 or ARM64, with systemd and nftables. CI runs on Ubuntu 24.04
- A site in PHP, running as a systemd service such as `php8.3-fpm`. The framework does not matter
- Free disk space for a second copy of the site and its snapshots
- No SELinux, which is not supported yet

Download it on a test server. On ARM64, change `amd64` to `arm64` in the first line:

```sh
F=defyntra-v0.2.0-linux-amd64
U=https://github.com/fzihak/defyntra/releases/download/v0.2.0
curl -fLO "$U/$F.tar.gz" -fLO "$U/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS   # must say OK
tar -xzf "$F.tar.gz" && cd "$F"
sudo packaging/install.sh ./defyntra
```

Set it up:

```sh
sudo defyntra init --site /var/www/your-site
sudo defyntra snapshot                  # only when you are sure the site is clean
sudo systemctl enable --now defyntra    # start watching
sudo defyntra server                    # read the list, then approve it with the ID it shows
```

When you are hacked:

```sh
sudo defyntra incidents
sudo defyntra freeze
sudo defyntra rewind                    # shows the plan, changes nothing
sudo defyntra rewind --apply PLAN
sudo defyntra server                    # did the attacker leave a way back in?
sudo defyntra release                   # after you closed the hole
```

<details>
<summary><b>Check who built the download, or build it yourself</b></summary>
<br>

GitHub builds the files from the public code and signs a record of it. Check it with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify defyntra-v0.2.0-linux-amd64.tar.gz --repo fzihak/defyntra
```

To build it yourself, you need Go 1.25 or newer:

```sh
git clone https://github.com/fzihak/defyntra && cd defyntra
CGO_ENABLED=0 go build -trimpath -o defyntra ./cmd/defyntra
sudo packaging/install.sh ./defyntra
```

</details>

<details>
<summary><b>Your own updates, Telegram alerts and other settings</b></summary>
<br>

**Updates:** run them with `sudo defyntra deploy -- ./your-deploy-script.sh`, so that they do not look like an attack.

**Telegram:** put the bot token in `/etc/defyntra/telegram` with mode 600, set `telegram.token_file` and `telegram.chat_id` in `/etc/defyntra/config.json`, and run `sudo defyntra test-alert`.

**Normal programs:** mail and image tools started by the site are ignored. If your site starts others, add their names to `allowed_programs` in `/etc/defyntra/config.json` and restart the service. An allowed program is never reported, whatever it is used for.

**Remove it:** `sudo packaging/uninstall.sh`. Snapshots and evidence stay, because they may be your only copy.

</details>

## Commands

| Command | What it does |
|---|---|
| `status` | Is everything working? |
| `snapshot` | Saves the present state as clean |
| `deploy -- COMMAND` | Runs your update, then takes a snapshot |
| `check` | Looks for changes now |
| `server` | Lists users, SSH keys, cron jobs, services and ports, or what changed |
| `incidents` | Lists what was noticed, or shows one in detail |
| `freeze` | Records the evidence, stops PHP, blocks its outgoing connections |
| `rewind` | Shows the plan. With `--apply PLAN` it carries it out |
| `undo --yes` | Goes back to the state before the last rewind |
| `release` | Ends the freeze |
| `backup` | Copies everything to another machine |
| `restore` | Rebuilds the site from that machine on a new server |

`defyntra help` shows them all with their options.

## If the attacker became root

Then nothing on that server can be trusted, including Defyntra. That is what the backup on a second machine is for. The web server can add backups there but cannot delete or change old ones, not even as root. Defyntra tests this before every backup and refuses to continue if it is not true.

It uses [restic](https://restic.net) and can include your MySQL or MariaDB database. [Set it up in a few minutes](docs/backup.md), and practise a restore once.

## What it cannot do

- **Repair the database.** An admin user or a price that the attacker changed stays changed.
- **Remove ways back in.** A new SSH key, user or cron job is reported, but you must remove it yourself.
- **Close the hole.** Update the site and change passwords before you release it.
- **Stop an attacker who is already root.** Then you need the separate backup and a new server.
- **See everything.** An attack that stays inside PHP, without writing a file or starting a program, is missed.

Please read the [full list](docs/limits.md) before you rely on it.

## How we try to break it

A tool that runs as root during an attack has to be tested like one.

<img src="docs/images/torture.svg" width="100%" alt="About 2,200 power cuts on every change, in a virtual machine. 1,000 rounds of damage with kills at random moments, no file lost. 4,796 folder swaps by an attacker during 12 seconds of rewinds. An attacker with root tries to delete every backup, and fails.">

These tests found real bugs, such as a rewind that was reported as finished after a power cut when it was not. [Read how we test](docs/testing.md).

## Rules it never breaks

1. If Defyntra fails, your site keeps running.
2. No rewind without keeping the present state.
3. It never writes into the live site.
4. Only a person starts a freeze or a rewind.
5. It opens no port and takes no commands from outside.

It is written in Go with no dependencies outside the standard library. It sends nothing to us: there is no account and no telemetry.

## Questions

<details>
<summary><b>Is this an antivirus or a firewall?</b></summary>
<br>

No. It does not block attacks and has no list of known malware. It knows how things looked when they were clean, notices what changed, and brings that state back. Keep your firewall and your updates.

</details>

<details>
<summary><b>What if my snapshot was already infected?</b></summary>
<br>

Then a rewind brings the infection back. Take the first snapshot of a fresh installation, or after you have checked the site. You can keep several and choose an older one with `rewind --to SNAPSHOT`.

</details>

<details>
<summary><b>Will I lose orders?</b></summary>
<br>

A rewind changes only files. Orders in the database stay, and so does anything the attacker wrote there. Check admin users and prices yourself. Bringing back only the good changes of a database is something we [experiment with](lab/README.md), not a feature.

</details>

<details>
<summary><b>What happens when I update my site?</b></summary>
<br>

Run the update with `defyntra deploy -- COMMAND`, and a new snapshot is taken for you. An update made another way, such as from the WordPress dashboard, changes code and is reported like an attack. Check the list and take a new snapshot.

</details>

<details>
<summary><b>Can it protect several sites on one server?</b></summary>
<br>

Not yet, but it is planned. One installation protects one site. A freeze also stops PHP for other sites that use the same service.

</details>

<details>
<summary><b>Does it work with Node.js, Python or Ruby?</b></summary>
<br>

Not yet. Today it is made for PHP and tested only with PHP. Node.js and Python are planned.

</details>

## What comes next

- Several sites on one server, then apps that are not PHP
- Safe Face, Prove-it Heal and Badge
- The same tests on two real servers, and with network failures
- An alert from outside when the whole server goes down
- Research: a rewind for the database that keeps the good orders. In the [lab](lab/README.md), 98 to 100 of 100 orders came back from a hacked test shop. The others were set aside for a person to check, and none were lost

## Free, and how we plan to pay for it

Defyntra will always be open source. Everything it does today stays free, and protection and rewind will never move behind a paywall.

Later we plan to offer paid services around it, such as a hosted dashboard and managed backups. You will never need them to protect or recover your server.

## Help

The most useful thing you can do is try it on a test server and [tell us how it went](https://github.com/fzihak/defyntra/issues/new/choose). If you got past it, please [report it privately](SECURITY.md).

Code, tests and better explanations are welcome too. [CONTRIBUTING.md](CONTRIBUTING.md) shows how to start.

A star helps the next person with a hacked server find this.

<sub>Licensed under <a href="LICENSE">AGPL-3.0</a>.</sub>
