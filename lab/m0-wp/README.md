# M0 experiment: smart rewind on WordPress and WooCommerce

WordPress 7.2, WooCommerce 11.4.1 (with HPOS), MySQL 8.0, PHP 8.3, nginx. Real HTTP checkouts, cash on delivery.
`shell.php` and `lab-vulnerable-plugin.php` are for the lab only. **Never put them on a real site.**

`setup.sh` once, then `unshare -n capture.sh SEED [race]`, then `unshare -n replay.sh RUN`

## Results (22 December 2026)

| Run | Attacker | Returned correctly | For review | Lost | Verdict |
|---|---|---|---|---|---|
| 1 | Ordinary | 100 | 0 | 0 | PASS, but the code was fixed using this recording |
| 3 | Ordinary | 100 | 0 | 0 | PASS, new recording |
| 4 | Race: steals the ID of a live order | 99 | 1 | 0 | PASS, new recording |
| 2 | Race, but caught the wrong ID | 98 | 2 | 0 | **FAIL**: 2 legitimate orders sent to review without need |
| 2 | The same, with more data to learn from | 100 | 0 | 0 | PASS |

In every run nothing written by the attacker remained, prices and stock were right, a new order in the recovered shop used the real price, and the old backup alone FAILED (control).
A comparison row by row left 4 to 7 unexplained differences: cache (transients), scheduler jobs, and recalculated lookup tables.

## What we learned

1. One order is about 70 separate writes. The decision must be made **per request**.
2. The request's own **MySQL connection number** is the best way to spot a forgery.
3. WP-Cron writes after the response was sent. Looking only at time dropped 291 legitimate writes.
4. **Contagious data:** even legitimate requests copy the attacker's prices into other tables. The lookup tables must be recalculated with WooCommerce's own code, so popular applications need their own **adapter**.
5. Learning from more days means fewer needless reviews.
6. The binlog cannot be read as text. It has to be read as binary.

## Not proven

- Other plugins. The data of a plugin that keeps its own copies can be contagious too, and we would not know.
- Online payments, email, customer accounts, refunds, and the admin's own work.
- Large shops, persistent database connections, ProxySQL, MariaDB.
- If the attacker changes the code of a plugin or theme, no later request can be trusted.
- Detecting the attack: here the rule `/uploads/*.php` was given.
- Still too many price warnings: 32 to 46 for 9 to 17 orders with a wrong price. None was missed.
- In run 4, the order for review is mixed with one forged write. People need a way to see the two apart.
