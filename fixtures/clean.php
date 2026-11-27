<?php
// CLEAN fixture -- safe PHP. The scanner should report ZERO findings here.
$name = $_GET['name'] ?? '';
echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');

$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
$stmt->execute(['id' => $_GET['id']]);
$row = $stmt->fetch();

$hash = password_hash($_POST['pw'] ?? '', PASSWORD_ARGON2ID);
?>
