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


require __DIR__ . '/share/routeros_api.php';
require __DIR__ . '/functions.php';
require __DIR__ . '/config.php';

parse_whitelist( $cfg[ 'whitelist' ] );
echo "Whitelist OK\n";

mysqli_report( MYSQLI_REPORT_OFF );
$db_ = @new mysqli( $server, $user_name, $password, $database );
if ( $db_->connect_errno )
    fail( 'Unable to connect to database [' . $db_->connect_error . ']' );
echo "Connect OK - DB MySQL\n";
foreach ( array( 'block_queue', 'sigs_to_block' ) as $table ) {
    if ( !$db_->query( "SELECT 1 FROM $table LIMIT 1" ) )
        fail( "Table $table not found, load schema.sql first [" . $db_->error . ']' );
}
$result = $db_->query( "SHOW TRIGGERS LIKE 'iphdr'" );
$found = false;
while ( $result && $row = $result->fetch_assoc() )
    $found = $found || $row[ 'Trigger' ] == 'after_iphdr_insert';
if ( !$found )
    fail( 'Trigger after_iphdr_insert not found, load schema.sql first' );
echo "Schema OK\n";
$db_->close();

$API = new RouterosAPI();
if ( !router_connect( $API, $router ) )
    fail( 'Unable to connect to RouterOS: ' . $API->error_str );
echo "Connect OK - API MikroTik RouterOS\n";
$API->disconnect();
?>
