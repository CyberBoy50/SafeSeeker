<?php
// VULNERABLE fixture -- intentionally unsafe PHP. Test data only.
$name = $_GET['name'];
echo $_GET['name'];                           // X-08
print $_GET['msg'];                           // X-09
$id = $_GET['id'];
$result = mysql_query("SELECT * FROM users WHERE id = " . $id);  // Q-03
$db->query($sql);                             // Q-04 (variable query)
shell_exec($_GET['cmd']);                     // C-03
exec($_GET['cmd']);                           // C-04
$data = unserialize($_POST['data']);          // D-03
include $_GET['page'];                        // T-09
require $file;                                // T-10
header("Location: " . $_GET['next']);         // T-04
$hash = md5($name);                           // K-01
$out = `ls $name`;                            // C-05
?>
