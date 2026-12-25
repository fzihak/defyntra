# Contributing

Thank you for helping. You do not need to write code: trying Defyntra on a test server and telling us what went wrong is just as useful.

Defyntra runs as root on servers that are under attack. A small mistake can destroy someone's site, so we are slow and careful with changes. Please do not take many questions as a no.

**Found a way past it?** Do not open an issue or a pull request. [Report it privately](SECURITY.md).

## Ways to help

| You have | You can |
|---|---|
| 10 minutes | Read the README and tell us what was unclear |
| A test server | Install it, break your site on purpose, rewind it, and [report what happened](https://github.com/fzihak/defyntra/issues/new/choose) |
| Another Linux distribution | Tell us if it works there. CI only covers Ubuntu 24.04 |
| Knowledge of attacks | Find something it does not notice, or a way to make a rewind go wrong |
| Go experience | Fix a bug, or take an issue marked [help wanted](https://github.com/fzihak/defyntra/labels/help%20wanted) |

Never test on a system that is not yours, and never on a site you cannot afford to lose.

## Before you write code

A bug fix, a test or a better sentence: just send it.

Anything else: open an issue first and describe the problem. That saves you from work we cannot accept. These need an especially good reason:

- A new dependency. There are none outside the Go standard library, and we want to keep it so
- A new setting. A good default is better
- Anything that acts on its own. Only a person starts a freeze or a rewind
- Anything that opens a port or accepts commands from outside

The [design](docs/design.md) lists the rules that must never break, and [limits](docs/limits.md) says what is missing on purpose or for now.

## Set up

You need Linux and Go 1.25 or newer. On Windows, use WSL 2.

```sh
git clone https://github.com/fzihak/defyntra && cd defyntra
go build ./...
go test ./...
```

Many tests need root, because file ownership and crash recovery are what they check. Without root they are skipped. Run them in a virtual machine that you can throw away:

```sh
sudo env "PATH=$PATH" DEFYNTRA_REQUIRE_ROOT=1 go test ./...
```

With `DEFYNTRA_REQUIRE_ROOT=1` a test fails instead of being skipped. In WSL 2 and most containers the kernel does not report new programs, so leave it out there. CI will run that test.

**Do not run the scripts in `ci/` on your own machine.** They install packages, attack a site and stop services. They refuse to start unless `CI=true` is set. Your pull request runs them for you.

## Where things are

| Folder | What it does |
|---|---|
| `cmd/defyntra` | The commands |
| `internal/config` | Reads and checks the settings |
| `internal/fsx` | Opens files safely, without following links |
| `internal/tree` | Lists a site and decides what could run code |
| `internal/store` | Snapshots |
| `internal/watch`, `internal/instant` | Notice changes and started programs |
| `internal/freeze` | Stops PHP and records evidence |
| `internal/rewind` | Plan, swap, undo and crash recovery |
| `internal/offsite` | Backup and restore |
| `internal/notify` | Telegram |
| `ci` | Whole incidents and power cuts, on machines that are thrown away |
| `lab` | Database experiments, not part of the product |

## Send a pull request

1. Fork the repository and make a branch.
2. Change one thing. Two small pull requests are better than one big one.
3. Add a test that fails without your change. For a bug, that is the proof that it is fixed.
4. Run `gofmt -l .`, `go vet ./...` and `go test ./...`.
5. Update the documentation if the behaviour changes.
6. Sign your commits off with `git commit -s`, and open the pull request.

If this is your first contribution, a maintainer has to approve the CI run. It then runs every test, including about 2,200 power cuts.

Changes in `internal/fsx`, `internal/rewind` and `internal/offsite` get the strictest review. Say in the pull request what happens if the process is killed halfway, and what an attacker could do who changes files at the same moment.

This is a small project without a guaranteed response time. If two weeks pass in silence, please leave a comment to remind us.

### Attack code in tests

Keep it harmless and as small as possible, written by yourself, and limited to the machine it runs on. Do not add real malware or working exploits for other software.

### AI tools

You may use them. You are responsible for the result: understand every line, test it, and answer questions about it yourself. We close reports and pull requests that nobody has checked.

## Licence and sign-off

Defyntra is licensed under [AGPL-3.0](LICENSE), and so is everything you contribute. You keep the copyright to your work. There is no contract to sign.

`git commit -s` adds a line with your name and email address. With it you confirm the [Developer Certificate of Origin](https://developercertificate.org): you wrote the change, or have the right to submit it. The line is public, so use an address you are happy to show. The [noreply address from GitHub](https://github.com/settings/emails) is fine.

## Be kind

Criticise code, not people. Harassment, insults and publishing private information are not accepted, and a maintainer may delete such comments or block the person. If something happens, use the [private report](https://github.com/fzihak/defyntra/security/advisories/new) and say that it is about conduct.
