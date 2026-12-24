<?php

/*****************************
 *
 * IPS MikroTik Suricata
 *
 * This script is the daemon to clean DB
 * 
 * Author: Maximiliano Dobladez info@mkesolutions.net
 *
 * http://maxid.com.ar | http://www.mkesolutions.net  
 *
 * for API MIKROTIK:
 * http://www.mikrotik.com
 * http://wiki.mikrotik.com/wiki/API_PHP_class
 *
 * Inspired on: http://forum.mikrotik.com/viewtopic.php?t=111727
 *
 * LICENSE: GPLv2 GNU GENERAL PUBLIC LICENSE
 *
 * v1.2 - 3 March 17 - This script mikrotik-ips-daemon_db.php is depreceated because now we use trigger on DB
 * v1.1 - 10 Feb 17 - add support telegram, multiple whitelist,
 * v1.0 - 2 Feb 17 - initial version
 ******************************/


require __DIR__ . '/functions.php';
require __DIR__ . '/config.php';
$db_ = db_connect( $server, $user_name, $password, $database );
touch( $PID_app_file );
while ( file_exists( $PID_app_file ) ) {
    // Borra los bloqueos procesados que tenga como fecha la hora de agregado mas el timeout para eliminarlo y que se vuelva a agregar luego 
    $SQL = "DELETE FROM block_queue WHERE  que_processed<>0 AND (que_added + INTERVAL que_timeout HOUR_SECOND) <= NOW()  ;";
    if ( !$db_->query( $SQL ) )
        fail( 'There was an error running the query [' . $db_->error . ']' );
    sleep( 10 );
    /* Sleep 10 seconds then do again */
    clearstatcache();
} //file_exists( $PID_app_file )
echo "Shutdown services Clean DB\n";
$db_->close();
?>
