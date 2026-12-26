# Design

## Who we defend against

An attacker who can run code as the web user (`www-data`, or the owner of a home directory) and change the site at any moment, including while Defyntra works. An attacker with root is out of scope: nothing on that machine can be trusted any more.

## Rules that must never break

1. If Defyntra fails, the site keeps running.
2. No rewind without keeping the present state.
3. Never write into the live site.
4. Only a person starts a freeze or a rewind.
5. No remote commands. Defyntra opens no port.
6. File names, logs and site content are untrusted input.

## Reading a hostile directory

All access goes through Go's `os.Root`, so a symbolic link swapped in at the wrong moment cannot lead outside the site. Files are opened without blocking and compared with what was seen before, so a pipe or a device cannot take their place.

The folder above the site may belong to the attacker, as in `/home/user/public_html`. The path is therefore opened one folder at a time, and a link at any level is refused.

Changes are found by change time (`ctime`), inode, size and modification time, then confirmed by SHA-256. An attacker without root can reset the modification time but not `ctime`.

## Watching at once

The full comparison every 30 seconds is the base. Two faster sources add to it, and neither is trusted to be complete.

**Files.** inotify watches every folder. A file that could run code is copied as soon as it is written. If it is gone at the next check, the copy becomes an incident of its own. Folders are watched through an open descriptor, so a swapped link cannot redirect the watch. When events are lost, or a rewind replaces the site folder, the watch is built again.

**Programs.** The kernel reports each new process. One belongs to the site if it is in the control group of a unit from `freeze_units` and does not run as root, or if it descends from such a process. The arguments stay on the server and are not sent to Telegram, because they may hold passwords.

The watcher does not hold `CAP_SYS_PTRACE`, so it knows the name and arguments of a program but not its exact file. Someone who starts a program directly from PHP under a false name such as `sendmail` can hide it. Starting it through a shell does not hide it.

It does hold `CAP_NET_ADMIN`, which Linux requires for these events.

To prevent floods, checks caused by events use at most about a tenth of the time, programs are grouped for 30 seconds, and repeated ones are listed once an hour.

## Watching the rest of the server

An attacker who got in often leaves a way back that is not in the site. `defyntra server` lists the usual places. A person reads the list and approves it with its ID, so what was shown is what is saved. The watcher then compares the server with that list at every regular check.

It only reads and reports. Undoing a change to users or `sudo` rules automatically could lock the owner out.

Home directories may belong to the attacker. A file is opened with `O_PATH` first, so its type is known before anything is read: a pipe cannot block the check, and a device is never opened. There are limits for the size of a file, the number of files and the whole check. Whatever cannot be read becomes an entry that says so, and is therefore reported. The system's own folders are read first, so a home directory full of data cannot hide them.

A line of `authorized_keys` that Defyntra does not understand is reported as well, because `sshd` may understand it. Password hashes are not stored, only a short digest that shows whether one changed.

Two things must be seen in two checks before they are reported, because harmless programs cause them for a moment: open ports, and web server settings, which certbot edits during a renewal. Something different in three checks in a row is reported too, so changing it all the time does not hide it. Units that snapd replaces with every automatic update are recognised by their exact form.

## Rewind

1. Compare the site with a snapshot and show the plan. The plan has an ID that covers every restore and removal. Applying needs that ID, so what you approved is what happens.
2. Write a journal.
3. Build a full copy in a private folder. It is placed in the deepest folder above the site that only root can change, for example `/home`. It must be on the same file system. Every file is checked against its SHA-256.
4. Read the copy again and compare it with the target.
5. Swap the two folders with one `renameat2(RENAME_EXCHANGE)` call. There is no moment without a site.
6. Compare the old state with the plan, and report files that arrived in between.
7. Close the old state to everyone but root. It may hold a web shell.

After a crash, the journal and the inode of the private folder show whether the swap happened. The site folder is not used for this decision, because its owner can move it at any time. If it did, the remaining steps are completed. If not, the unfinished copy is removed. Either way the site is not changed by recovery.

The owner of the parent folder can replace the site in the instant before the swap. Then the swap stores the replacement instead of the previous state. Defyntra compares the inode, leaves the unexpected object alone, and prints a warning. A freeze first makes this unlikely, but does not stop cron jobs or SSH sessions of that user.

If the site folder is missing, or is a link or a file, everything comes from the snapshot.

ACLs and `user.*` attributes are saved and restored. A snapshot is refused if a file has any other attribute, because finding that out during an attack is too late.

New files in content folders are kept only if they are passive: no PHP code inside, no active file type anywhere in the name, no execute permission, no link. Changed files are always restored, and the changed version stays in the old state.

## Power cuts

Losing power is harder than a killed process: writes that the disk has not confirmed can be missing, in any combination. `ci/powercut` runs snapshots, rewinds and undos in a virtual machine and logs every write and flush of its disk. It then rebuilds the disk as it could have looked at many moments, mounts it, and checks these promises:

- The site is exactly in the old or the new state.
- What a command reported as done is still done.
- Snapshots, incidents and their evidence are complete.
- The next rewind and undo work.

Large writes may also stop halfway, but only between blocks of 4 KB. ext4 and XFS need that themselves: with half a metadata block, neither could be mounted.

Some more machines are simply killed while they work. Removing the sync of the journal, of the copied files or of the snapshot makes the test fail.

The first run found two bugs that killing processes had never shown. The journal compared device numbers, which can change with a reboot, so an unfinished rewind was reported as finished. And an incident could reach the disk before the copy of the web shell it named.

## Freeze

Evidence is recorded before anything is stopped. Each step runs even if another one fails, and failures are reported. Stopping the PHP unit also ends every process it started, because systemd tracks them in a control group.

## Backup

The web server holds the backup password, so an attacker with root can use it. Safety comes from the other machine refusing deletion. Defyntra checks this before every backup by asking to delete an object that does not exist: an append-only rest-server answers 403, any other server does not.

A backup lists the snapshots first and copies the stored objects afterwards, so every snapshot in it is complete. Nothing in a backup is trusted when it is restored: paths are checked, the site is rebuilt by the rewind code in a new private folder, and files lose setuid.

## Dependencies

None outside the Go standard library. That keeps the supply chain small. Freeze uses `nft` and `systemctl`, backups use `restic` and `mysqldump`, all from the distribution.
