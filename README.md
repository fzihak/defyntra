# Defyntra

**Your website got hacked. Rewind it, and keep what your customers uploaded.**

[![CI](https://github.com/fzihak/defyntra/actions/workflows/ci.yml/badge.svg)](https://github.com/fzihak/defyntra/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

Defyntra is a small, free program for Linux servers that run PHP sites such as WordPress. It notices a hack, freezes it, and puts clean files back.

![A WordPress shop shows HACKED. Defyntra lists a web shell and two changed files, freezes PHP, shows its plan and restores the site in 3.3 seconds. A photo uploaded by a customer is kept.](docs/images/demo.svg)

This is a real run on a fresh WordPress with 4,128 files. The shell was noticed one second after the attack, the changed files within 20 seconds. [ci/demo.sh](ci/demo.sh) recorded it on a GitHub Actions machine.

> [!WARNING]
> **Experimental.** Tested in a lab and in CI, never on a production site, and not reviewed by anyone outside the project. Use a test server, and keep your own backup on another machine.

## Why not just restore a backup?

Because last night's backup does not have today's uploads, and restoring it often overwrites the hacked site, along with every trace of how they got in.

| | Restore last night's backup | `defyntra rewind` |
|---|---|---|
| Hacked and deleted code | Restored | Restored |
| Photos and documents uploaded today | Lost | **Kept**, if they contain no code |
| Web shells hidden among the uploads | Gone | Gone from the site, **kept as evidence** |
| You see what will change first | Depends on the tool | **Always** |
| You can go back if it was a mistake | Depends on the tool | **`defyntra undo`** |
| Orders and users in the database | Go back to last night | Not touched, neither the good nor the bad changes |

You still need backups. Defyntra can [make them too](docs/backup.md), on a machine that refuses to delete them.

## How it works

1. **Watch.** It compares the site with a clean snapshot, and notices changed files and shells started by PHP at once. A web shell that deletes itself still leaves a copy. Alerts go to the log and to Telegram.
2. **Freeze.** You run one command. It records what is running, stops PHP, and blocks new outgoing connections of the web user. SSH keeps working.
3. **Rewind.** It shows a plan. When you approve it, a clean copy is built and checked file by file, then swapped in with a single atomic step. There is no half-restored site.
4. **Undo.** The hacked state is kept and locked away. You can study it, or go back to it.

Nothing is restored without your approval. There is no account, no cloud and no telemetry. It is one program, written with the Go standard library only.

## Try it on a test server

You need Linux on amd64 or arm64 with systemd and nftables, and Go 1.25 or newer to build it.

```sh
git clone https://github.com/fzihak/defyntra && cd defyntra
CGO_ENABLED=0 go build -trimpath -o defyntra ./cmd/defyntra
sudo packaging/install.sh ./defyntra

sudo defyntra init --site /var/www/your-site   # detects WordPress and Laravel
sudo defyntra snapshot                         # only when you are sure the site is clean
sudo systemctl enable --now defyntra
```

When something happens:

```sh
sudo defyntra incidents
sudo defyntra freeze
sudo defyntra rewind                # shows the plan, changes nothing
sudo defyntra rewind --apply PLAN   # PLAN is printed by the command above
sudo defyntra release               # after you closed the hole
```

Put your own updates through `sudo defyntra deploy -- ./your-deploy-script.sh`, so that they do not look like an attack.

<details>
<summary>Telegram alerts, and programs your site starts</summary>

**Telegram:** put the bot token in `/etc/defyntra/telegram` with mode 600, set `telegram.token_file` and `telegram.chat_id` in `/etc/defyntra/config.json`, and run `sudo defyntra test-alert`.

**Normal programs:** mail and image tools started by the site are ignored. If your site starts others, add their names to `allowed_programs` in `/etc/defyntra/config.json` and restart the service. An allowed program is never reported, whatever it is used for.

</details>

## What it cannot do

- **It does not repair the database.** An admin user or a price that the attacker changed stays changed.
- **It does not close the hole.** Update the site and change passwords before you release it.
- **It cannot help once an attacker is root.** Then you need the [separate backup](docs/backup.md) and a new server.
- **It misses attacks** that only happen inside PHP, without writing a file or starting a program.

The [full list](docs/limits.md) is longer. Please read it before you rely on anything here.

## We try hard to break it

- **Power cuts.** Every change is tested by cutting the power of a virtual machine about 2,200 times. The site must be entirely old or entirely new. This found two serious bugs, both fixed.
- **Killed at any moment.** 1,000 rounds of random damage, kills and rewinds without losing a file.
- **Attackers who fight back.** One keeps swapping the site for a link to another folder while it is being restored. Another has root and tries to delete the backups.

More in [how it is tested](docs/testing.md) and [why it is built this way](docs/design.md).

## Help

The most useful thing you can do is try it on a test server and [tell us what broke](https://github.com/fzihak/defyntra/issues). If you can get past it, even better: please [report that privately](SECURITY.md).

If this is something you wish you had during your last hack, a star helps others find it.

## বাংলায়

তোমার website hack হলে Defyntra পরিষ্কার file ফিরিয়ে আনে, আর customer-দের upload করা ছবি রেখে দেয়। Hacker-এর file site থেকে সরে যায়, কিন্তু প্রমাণ হিসেবে থাকে। এটা free আর open source। এখনো পরীক্ষামূলক, তাই আগে test server-এ চালাও, আর আলাদা computer-এ নিজের backup রাখো। Rewind database ঠিক করে না।

## License

[AGPL-3.0](LICENSE)
