# Lab: getting orders back after a hack

Experiments for a future database rewind: restore a clean backup, then replay only the legitimate changes made since. Not part of the product.

| Experiment | Result |
|---|---|
| [m0](m0/README.md): small PHP shop, MySQL 8.0 | 100 of 100 orders returned, or 99 and one for review when the attacker steals a live request ID |
| [m0-wp](m0-wp/README.md): WordPress and WooCommerce | 98 to 100 of 100 returned, none lost. One run failed our limit for needless reviews |

The simulated attacks only change the lab's own database. `m0-wp/lab-vulnerable-plugin.php` and the `shell.php` files are intentionally insecure: **never put them on a real server.** Run them without network access.

The detailed notes are in Bangla.
