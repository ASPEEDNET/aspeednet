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
$API = new RouterosAPI();

$whitelist = parse_whitelist( array_merge( $cfg[ 'whitelist' ], array( gethostbyname( $router[ 'ip' ] ) ) ) );
if ( empty( $router[ 'ssl' ] ) )
    log_msg( 'WARNING: API without TLS, the router password travels in clear text' );

$db_ = db_connect( $server, $user_name, $password, $database );
touch( $PID_app_file );

/* que_processed: 0 = pendiente, 1 = procesado, 2 = rechazado por el RouterOS */
while ( file_exists( $PID_app_file ) ) {
    $SQL = "SELECT *,inet_ntoa(que_ip_adr) as ip FROM block_queue WHERE que_processed = 0 ORDER BY que_id LIMIT 10;";
    if ( !$result = $db_->query( $SQL ) )
        fail( 'There was an error running the query [' . $db_->error . ']' );
    $rows = $result->fetch_all( MYSQLI_ASSOC );
    $result->free();
    foreach ( $rows as $row ) {
        $processed = 1;
        if ( !ip_in_whitelist( $whitelist, $row[ 'ip' ] ) ) {
            /* Si el router no responde el bloqueo queda pendiente y se reintenta */
            if ( !$API->connected && !router_connect( $API, $router ) ) {
                log_msg( 'Unable to connect to RouterOS: ' . $API->error_str );
                sleep( 10 );
                break;
            }
            $comment = "From suricata, " . $row[ 'que_sig_name' ] . " => " . $row[ 'que_sig_gid' ] . ":" . $row[ 'que_sig_sid' ] . " => event timestamp: " . $row[ 'que_event_timestamp' ];
            try {
                $ret = block_ip( $API, $row[ 'ip' ], $row[ 'que_timeout' ], $comment );
            }
            catch ( Exception $e ) {
                log_msg( 'RouterOS: ' . $e->getMessage() );
                $API->disconnect();
                break;
            }
            if ( $ret !== true ) {
                log_msg( "RouterOS refused to block $row[ip]: $ret" );
                $processed = 2;
            }
        }
        else {
            log_msg( "Whitelisted, not blocked: $row[ip] ($row[que_sig_name])" );
            $comment = null;
        }
        // Se marca antes de notificar: un fallo del aviso no debe repetir el bloqueo
        if ( !$db_->query( "UPDATE block_queue set que_processed = $processed WHERE que_id = " . (int) $row[ 'que_id' ] ) )
            fail( 'There was an error running the query [' . $db_->error . ']' );
        if ( $processed == 1 && $comment !== null ) {
            $text = $comment . " => IP: " . $row[ 'ip' ] . " => Timeout: " . $row[ 'que_timeout' ];
            if ( $active_api_telegram )
                send_to_telegram( $text );
            if ( !empty( $active_mail_report ) && !empty( $mail_to ) ) {
                $headers = empty( $mail_from ) ? '' : 'From: ' . $mail_from;
                if ( !mail( $mail_to, 'Suricata IPS: blocked ' . $row[ 'ip' ], $text, $headers ) )
                    log_msg( 'Mail notification failed' );
            }
        }
    } //$rows as $row
    $API->disconnect();
    sleep( 2 );
    /* Sleep 2 seconds then do again */
    clearstatcache();
} //file_exists( $PID_app_file )
echo "Shutdown services cron\n";
$db_->close();

?>
