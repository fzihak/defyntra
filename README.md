<p align="center">
  <img src="docs/images/hero.svg" width="100%" alt="Defyntra. Your site got hacked. Rewind it. A small online shop shows the word HACKED and has a web shell among its photos. The picture rewinds like a tape: the shop is back, the shell is gone, and all customer photos are still there.">
</p>

<p align="center">
  <b>Free and open source, for Linux servers that run WordPress, Laravel or plain PHP.</b><br>
  <a href="#try-it">Try it</a> &nbsp;&nbsp; <a href="#what-it-cannot-do">Limits</a> &nbsp;&nbsp; <a href="docs/testing.md">Tests</a> &nbsp;&nbsp; <a href="docs/design.md">Design</a> &nbsp;&nbsp; <a href="#বাংলায়">বাংলা</a>
</p>

<p align="center">
  <a href="https://github.com/fzihak/defyntra/actions/workflows/ci.yml"><img src="https://github.com/fzihak/defyntra/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

> [!WARNING]
> **Experimental.** Never used on a production site, and not reviewed by anyone outside the project. Try it on a test server, and keep your own backup on another machine.

## Why not just restore a backup?

<img src="docs/images/compare.svg" width="100%" alt="Restoring last night's backup loses the photos customers uploaded today, and often the evidence. Rewinding with Defyntra keeps both.">

## Four buttons

<img src="docs/images/steps.svg" width="100%" alt="Watch spots changed files and web shells and tells you at once. Freeze stops PHP and records what the attacker was running. Rewind swaps clean files in, all in one step, after you say yes. Undo: the hacked copy is locked away, and you can go back to it.">

This is a real rewind of a WordPress site with 4,128 files, [recorded on a test machine](ci/demo.sh). It took 3.3 seconds.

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

## Try it

On a test server with systemd, nftables and Go 1.25 or newer:

```sh
git clone https://github.com/fzihak/defyntra && cd defyntra
CGO_ENABLED=0 go build -trimpath -o defyntra ./cmd/defyntra
sudo packaging/install.sh ./defyntra

sudo defyntra init --site /var/www/your-site
sudo defyntra snapshot                  # only when you are sure the site is clean
sudo systemctl enable --now defyntra    # start watching
```

When you are hacked:

```sh
sudo defyntra incidents
sudo defyntra freeze
sudo defyntra rewind                    # shows the plan, changes nothing
sudo defyntra rewind --apply PLAN
sudo defyntra release                   # after you closed the hole
```

<details>
<summary><b>Your own updates, Telegram alerts and other settings</b></summary>
<br>

**Updates:** run them with `sudo defyntra deploy -- ./your-deploy-script.sh`, so that they do not look like an attack.

**Telegram:** put the bot token in `/etc/defyntra/telegram` with mode 600, set `telegram.token_file` and `telegram.chat_id` in `/etc/defyntra/config.json`, and run `sudo defyntra test-alert`.

**Normal programs:** mail and image tools started by the site are ignored. If your site starts others, add their names to `allowed_programs` in `/etc/defyntra/config.json` and restart the service. An allowed program is never reported, whatever it is used for.

**Backups on another machine:** see [docs/backup.md](docs/backup.md).

</details>

## What it cannot do

- **Repair the database.** An admin user or a price that the attacker changed stays changed.
- **Close the hole.** Update the site and change passwords before you release it.
- **Stop an attacker who is already root.** Then you need the [separate backup](docs/backup.md) and a new server.
- **See everything.** An attack that stays inside PHP, without writing a file or starting a program, is missed.

Please read the [full list](docs/limits.md) before you rely on it.

## Help us break it

We cut the power of a virtual machine about 2,200 times for every change, kill Defyntra halfway through, and let attackers fight back while it works. That found real bugs, and [here is how we test](docs/testing.md).

You will find others. [Open an issue](https://github.com/fzihak/defyntra/issues) if something breaks, or [report it privately](SECURITY.md) if you got past it. A star helps the next person with a hacked site find this.

## বাংলায়

তোমার website hack হলে Defyntra পরিষ্কার file ফিরিয়ে আনে, আর customer-দের upload করা ছবি রেখে দেয়। Hacker-এর file site থেকে সরে যায়, কিন্তু প্রমাণ হিসেবে থাকে। এটা free আর open source। এখনো পরীক্ষামূলক, তাই আগে test server-এ চালাও, আর আলাদা computer-এ নিজের backup রাখো। Rewind database ঠিক করে না।

<sub>Licensed under <a href="LICENSE">AGPL-3.0</a>.</sub>
