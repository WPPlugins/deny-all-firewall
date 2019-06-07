<?php

if (isset($_SERVER['HTTP_CF_CONNECTING_IP'])) {

    die($_SERVER['HTTP_CF_CONNECTING_IP']);

} elseif (isset($_SERVER['REMOTE_ADDR'])) {

    die($_SERVER['REMOTE_ADDR']);

}

die();

?>
