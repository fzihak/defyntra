<?php
// Does the request-ID comment survive into the binlog? Tests comment position x prepare mode.
[$_, $sock] = $argv;
foreach ([true, false] as $emulate) {
    $db = new PDO("mysql:unix_socket=$sock", 'root', '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => $emulate]);
    $db->exec('CREATE DATABASE IF NOT EXISTS t; CREATE TABLE IF NOT EXISTS t.a (id INT AUTO_INCREMENT PRIMARY KEY, v VARCHAR(50)) ENGINE=InnoDB');
    $m = $emulate ? 'emulated' : 'native';
    $db->prepare("INSERT INTO t.a (v) VALUES (?) /*rid='$m-trailing'*/")->execute(['x']);
    $db->prepare("/*rid='$m-leading'*/ INSERT INTO t.a (v) VALUES (?)")->execute(['x']);
    $db->prepare("INSERT /*rid='$m-inside'*/ INTO t.a (v) VALUES (?)")->execute(['x']);
}
