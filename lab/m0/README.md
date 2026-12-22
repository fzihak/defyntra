# M0 পরীক্ষা: Smart Rewind সম্ভব কিনা

`shop/` ইচ্ছা করে দুর্বল, `attack/shell.php` নিরীহ simulation। **কোনো আসল server-এ বসাবে না।**

চালানো হয় `defyntra-lab` WSL-এর ভেতরে, network ছাড়া: `unshare -n bash /opt/lab/m0.sh <seed> [race]`

## ফল (২২ ডিসেম্বর ২০২৬; MySQL 8.0, PHP 8.3, nginx)

| পরীক্ষা | Run | বৈধ order | Hacker-এর পরিবর্তন |
|---|---|---|---|
| সাধারণ hack + নকল request ID | seed 1, 2, 4, 6 | 100/100 ঠিকঠাক | 9টার 9টা বাদ |
| চলমান order-এর ID চুরি (race) | seed 3, 5, 7 | 99 ঠিকঠাক, 1টা মানুষের বাছাইয়ে | 9টা বাদ, 1টা মানুষের বাছাইয়ে |

- Control: hacked site আর শুধু পুরনো backup, দুটোই যাচাইকারীতে FAIL (seed 4–7)। Seed 1-এ control ছিল না, আর 2–3-এ backup control-এ bug ছিল।
- প্রতিটা run-এ আসল database অপরিবর্তিত ছিল।
- Binlog-এ request ID: MySQL 8.0 ও MariaDB 10.11 দুটোতেই থাকে।

## যা প্রমাণ হয়নি
- Laravel/WordPress: এটা plain PHP দোকান, SQL নিজেরাই লেখা।
- MariaDB-তে পুরো Rewind: শুধু comment পরীক্ষা হয়েছে। Script MySQL 8-এর commit time-এর উপর নির্ভর করে।
- বড় database, `RAND()`/`UUID()` থাকা SQL, trigger, ALTER TABLE, একাধিক binlog file।
- Hacker `index.php` বদলে দিলে তারপরের সব request তার code দিয়ে চলে। তখন ID দিয়ে বৈধতা বোঝা যাবে না, পরের সব কিছু মানুষের বাছাইয়ে যেতে হবে।
- Hacker সাধারণ customer সেজে order দিলে সেটা আলাদা করা যাবে না।
- Hacker-কে চেনা হয়েছে `/uploads/*.php` নিয়মে, সাধারণ detection না।
- দাম বদলের সময়কার order-এ সতর্কতা দরকারের চেয়ে বেশি আসে (যেমন 7টা ভুল দামের জায়গায় 21টা)।
