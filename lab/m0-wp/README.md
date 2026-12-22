# M0 পরীক্ষা: WordPress + WooCommerce-এ Smart Rewind

WordPress 7.2, WooCommerce 11.4.1 (HPOS চালু), MySQL 8.0, PHP 8.3, nginx। আসল HTTP checkout, cash on delivery।
`shell.php` আর `lab-vulnerable-plugin.php` শুধু lab-এর জন্য, **কোনো আসল site-এ বসাবে না।**

`setup.sh` একবার → `unshare -n capture.sh SEED [race]` → `unshare -n replay.sh RUN`

## ফল (২২ ডিসেম্বর ২০২৬)

| Run | Hacker | ঠিকঠাক ফেরত | বাছাইয়ে | হারানো | রায় |
|---|---|---|---|---|---|
| 1 | সাধারণ | 100 | 0 | 0 | PASS, তবে এই record দেখেই code ঠিক করা |
| 3 | সাধারণ | 100 | 0 | 0 | PASS, নতুন record |
| 4 | Race: চলমান order-এর ID চুরি | 99 | 1 | 0 | PASS, নতুন record |
| 2 | Race, কিন্তু ভুল ID ধরেছিল | 98 | 2 | 0 | **FAIL**: 2টা বৈধ order অকারণে বাছাইয়ে |
| 2 | একই, শেখার data বাড়িয়ে | 100 | 0 | 0 | PASS |

প্রতিটায়: hacker-এর লেখা কিছু থাকেনি, দাম ও stock ঠিক, সেরে ওঠা দোকানে নতুন order আসল দামে হয়েছে, শুধু পুরনো backup দিলে FAIL (control)।
Row ধরে মিলিয়ে ব্যাখ্যাহীন পার্থক্য 4–7টা: cache (transient), scheduler-এর কাজ, আর নতুন করে হিসাব করা lookup table।

## যা শিখলাম
1. এক order মানে প্রায় 70টা আলাদা লেখা। সিদ্ধান্ত **পুরো request ধরে** নিতে হয়।
2. Request-এর নিজের **MySQL connection নম্বর** জাল ধরার সবচেয়ে ভালো উপায়।
3. WP-Cron উত্তর পাঠানোর পরে লেখে। শুধু সময় দেখলে 291টা বৈধ লেখা বাদ যাচ্ছিল।
4. **ছোঁয়াচে data:** বৈধ request-ও hacker-এর দাম অন্য table-এ copy করে। WooCommerce-এর নিজের code দিয়ে lookup table নতুন করে হিসাব করতে হয়। অর্থাৎ জনপ্রিয় app-এর জন্য আলাদা **adapter** লাগবে।
5. বেশি দিন শিখলে অকারণ বাছাই কমে।
6. Binlog text হিসেবে পড়া যাবে না, binary পড়তে হবে।

## যা প্রমাণ হয়নি
- অন্য plugin। যে plugin নিজের copy রাখে তার data-ও ছোঁয়াচে হতে পারে, আর আমরা জানবো না।
- Online payment, email, customer account, refund, admin-এর নিজের কাজ।
- বড় দোকান, persistent DB connection, ProxySQL, MariaDB।
- Hacker plugin বা theme-এর code বদলালে তারপরের সব request অবিশ্বস্ত।
- Attack নিজে থেকে ধরা: এখানে `/uploads/*.php` নিয়ম বলে দেওয়া ছিল।
- দামের সতর্কতা এখনো বেশি: 9–17টা ভুল দামের order-এর জন্য 32–46টা দেখায়। কোনোটা বাদ পড়েনি।
- Run 4-এ বাছাইয়ে থাকা order-এর সাথে hacker-এর একটা জাল লেখা মিশে আছে। মানুষকে সেটা আলাদা করে দেখানোর উপায় বানাতে হবে।
