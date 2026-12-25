# M0 experiment: is a smart rewind possible?

`shop/` is weak on purpose, and `attack/shell.php` is a harmless simulation. **Never put them on a real server.**

It runs inside the `defyntra-lab` WSL machine, without network: `unshare -n bash /opt/lab/m0.sh <seed> [race]`

## Results (22 December 2026; MySQL 8.0, PHP 8.3, nginx)

| Experiment | Runs | Legitimate orders | Changes by the attacker |
|---|---|---|---|
| Ordinary hack with forged request IDs | seeds 1, 2, 4, 6 | 100 of 100 correct | 9 of 9 dropped |
| Attacker steals the ID of a live order (race) | seeds 3, 5, 7 | 99 correct, 1 for human review | 9 dropped, 1 for human review |

- Controls: the hacked site and the old backup alone both FAIL the verifier (seeds 4 to 7). Seed 1 had no control, and the backup control of seeds 2 and 3 had a bug.
- The original database was unchanged in every run.
- The request ID survives in the binlog of both MySQL 8.0 and MariaDB 10.11.

## Not proven

- Laravel and WordPress: this is a plain PHP shop with its own SQL.
- A full rewind on MariaDB: only the comment was tested. The script depends on the commit time of MySQL 8.
- Large databases, SQL with `RAND()` or `UUID()`, triggers, ALTER TABLE, more than one binlog file.
- If the attacker changes `index.php`, every later request runs their code. The ID then proves nothing, and everything after it needs human review.
- An attacker who orders like a normal customer cannot be told apart.
- The attacker was recognised by the rule `/uploads/*.php`, not by general detection.
- Too many warnings for orders placed while prices were changed (for example 21 where 7 had a wrong price).
