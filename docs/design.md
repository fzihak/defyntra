# Design

## Who we defend against

An attacker who can run code as the web user (`www-data`) and change the site at any moment, including while Defyntra works. An attacker with root is out of scope: nothing on that machine can be trusted any more.

## Rules that must never break

1. If Defyntra fails, the site keeps running.
2. No rewind without keeping the present state.
3. Never write into the live site.
4. Only a person starts a freeze or a rewind.
5. No remote commands. Defyntra opens no port.
6. File names, logs and site content are untrusted input.

## Reading a hostile directory

All access goes through Go's `os.Root`, so a symbolic link swapped in at the wrong moment cannot lead outside the site. Files are opened without blocking and compared with what was seen before, so a pipe or a device cannot take their place. Defyntra refuses to work if anyone but root can rename a folder above the site.

Changes are found by change time (`ctime`), inode, size and modification time, then confirmed by SHA-256. An attacker without root can reset the modification time but not `ctime`.

## Rewind

1. Compare the site with a snapshot and show the plan. The plan has an ID that covers every restore and removal. Applying needs that ID, so what you approved is what happens.
2. Write a journal.
3. Build a full copy in a private folder next to the site. Every file is checked against its SHA-256.
4. Read the copy again and compare it with the target.
5. Swap the two folders with one `renameat2(RENAME_EXCHANGE)` call. There is no moment without a site.
6. Compare the old state with the plan, and report files that arrived in between.
7. Close the old state to everyone but root. It may hold a web shell.

After a crash, the journal and the inode of the site folder show whether the swap happened. If it did, the remaining steps are completed. If not, the unfinished copy is removed. Either way the site is not changed by recovery.

New files in content folders are kept only if they are passive: no PHP code inside, no active file type anywhere in the name, no execute permission, no link. Changed files are always restored, and the changed version stays in the old state.

## Freeze

Evidence is recorded before anything is stopped. Each step runs even if another one fails, and failures are reported. Stopping the PHP unit also ends every process it started, because systemd tracks them in a control group.

## Backup

The web server holds the backup password, so an attacker with root can use it. Safety comes from the other machine refusing deletion. Defyntra checks this before every backup by asking to delete an object that does not exist: an append-only rest-server answers 403, any other server does not.

A backup lists the snapshots first and copies the stored objects afterwards, so every snapshot in it is complete. Nothing in a backup is trusted when it is restored: paths are checked, the site is rebuilt by the rewind code in a new private folder, and files lose setuid.

## Dependencies

None outside the Go standard library. That keeps the supply chain small. Freeze uses `nft` and `systemctl`, backups use `restic` and `mysqldump`, all from the distribution.
