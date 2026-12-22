<?php
// Demo shop. DELIBERATELY VULNERABLE (/upload accepts .php). Lab use only, never deploy.
$rid = $_SERVER['RID'];
$db = new PDO('mysql:unix_socket=' . $_SERVER['DBSOCK'] . ';dbname=shop;charset=utf8mb4', 'shop', 'shop-lab', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
function q($sql, $args = []) { global $db, $rid; $s = $db->prepare("$sql /*rid=$rid*/"); $s->execute($args); return $s; }
header("X-Request-Id: $rid"); // leaked on purpose so the attacker can steal real IDs
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/order') {
    $db->beginTransaction();
    $price = q('SELECT price FROM products WHERE id=? FOR UPDATE', [$_POST['product']])->fetchColumn();
    q('UPDATE products SET stock=stock-? WHERE id=?', [$_POST['qty'], $_POST['product']]);
    q('INSERT INTO orders (uuid,product_id,qty,total,address,created_at) VALUES (?,?,?,?,?,NOW())',
        [$_POST['uuid'], $_POST['product'], $_POST['qty'], $price * $_POST['qty'], $_POST['address']]);
    $id = $db->lastInsertId();
    $db->commit();
    echo json_encode(['id' => (int)$id, 'total' => $price * $_POST['qty']]);
} elseif ($path === '/address') {
    q('UPDATE orders SET address=? WHERE uuid=?', [$_POST['address'], $_POST['uuid']]);
    echo '{}';
} elseif ($path === '/signup') {
    q('INSERT INTO users (email,is_admin) VALUES (?,0)', [$_POST['email']]);
    echo '{}';
} elseif ($path === '/upload') {
    move_uploaded_file($_FILES['f']['tmp_name'], __DIR__ . '/uploads/' . basename($_FILES['f']['name']));
    echo '{}';
} else { readfile(__DIR__ . '/home.html'); }
