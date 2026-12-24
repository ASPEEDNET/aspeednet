<?php


/**
 * [get_signature obtiene las firmas que se utilizaran para IPS]
 * @return [type] [description]
 */
function get_signature( ) {
    global $db;
    $SQL = "SELECT  sig_name,src_or_dst,timeout  FROM sigs_to_block LIMIT 100;"; //limit to 100 
    if ( !$result = $db->query( $SQL ) ) {
        die( 'There was an error running the query [' . $db->error . ']' );
    } //!$result = $db->query( $SQL )
    $i = 0;
    while ( $row = $result->fetch_assoc() ) {
        // echo var_dump($row);
        $ret[ $i ][ 'sig_name' ]   = $row[ 'sig_name' ];
        $ret[ $i ][ 'src_or_dst' ] = $row[ 'src_or_dst' ];
        $ret[ $i ][ 'timeout' ]    = $row[ 'timeout' ];
        $i++;
    } //$row = $result->fetch_assoc()
    mysqli_free_result( $result );
    return $ret;
}
/**
 * [save_to_db_block guarda en la DB el bloqueo si no existe el IP en la lista. El mantenimiento de la misma la realiza otro agente]
 * @param  [array] $array_to_db [array con los datos a guardar en DB]
 * @return [type]              [description]
 */
function save_to_db_block( $array_to_db = NULL ) {
    global $db;
    if ( !$array_to_db )
        return false;
    $sql = "INSERT INTO block_queue (que_ip_adr, que_sig_name, que_sig_sid,que_timeout,que_event_timestamp)
              SELECT * FROM (SELECT '$array_to_db[que_ip_adr]', '$array_to_db[que_sig_name]', '$array_to_db[que_sig_sid]','$array_to_db[que_timeout]','$array_to_db[que_event_timestamp]') AS tmp
        WHERE NOT EXISTS ( SELECT que_ip_adr FROM block_queue WHERE que_ip_adr = '$array_to_db[que_ip_adr]'  ) LIMIT 1;";
    // $sql="INSERT INTO block_queue (que_ip_adr, que_sig_name, que_sig_sid,que_timeout)
    //             SELECT * FROM (SELECT '$array_to_db[que_ip_adr]', '$array_to_db[que_sig_name]', '$array_to_db[que_sig_sid]','$array_to_db[que_timeout]') AS tmp 
    //      WHERE   (SELECT que_processed FROM block_queue WHERE que_ip_adr = '$array_to_db[que_ip_adr]' ) != 0";
    //  echo $sql;
    if ( !$result = $db->query( $sql ) ) {
        die( 'There was an error running the query [' . $db->error . ']' );
    } //!$result = $db->query( $sql )
    //    while($row = $result->fetch_assoc())  echo $row;
    //  mysqli_free_result($result);
}
/**
 * [get_text_to_report hace el formato de la linea de texto a agregar como comentario en el address list]
 * @param  [type] $row                [description]
 * @param  [type] $ARRAY_sig_to_block [description]
 * @return [type]                     [description]
 */
function get_text_to_report( $row, $ARRAY_sig_to_block ) {
    $msg_TXT = "From Suricata:  $row[sig_name] -> $row[sid]:$row[signature] -> event Timestamp: $row[timestamp] ->IP " . $ARRAY_sig_to_block[ 'src_or_dst' ] . " ntoa : " . $row[ 'ip_' . $ARRAY_sig_to_block[ 'src_or_dst' ] ] . " " . $row[ $ARRAY_sig_to_block[ 'src_or_dst' ] ] . " -> Timeout: " . $ARRAY_sig_to_block[ 'timeout' ];
    return $msg_TXT;
}
/**
 * [log_msg escribe en stderr (systemd lo guarda en el journal)]
 */
function log_msg( $text ) {
    fwrite( STDERR, date( 'Y-m-d H:i:s ' ) . $text . "\n" );
}
/**
 * [fail registra el error y sale con codigo 1, para que el supervisor reinicie el proceso]
 */
function fail( $text ) {
    log_msg( $text );
    exit( 1 );
}
/**
 * [db_connect espera a que la base de datos este disponible]
 */
function db_connect( $server, $user_name, $password, $database ) {
    mysqli_report( MYSQLI_REPORT_OFF ); // PHP 8.1+ lanza excepciones por defecto
    for ( $i = 0; $i < 10; $i++ ) {
        $db = @new mysqli( $server, $user_name, $password, $database );
        if ( !$db->connect_errno )
            return $db;
        log_msg( 'Unable to connect to database [' . $db->connect_error . ']' );
        sleep( 10 );
    }
    fail( 'Database not available, giving up' );
}
/**
 * [parse_whitelist convierte la whitelist en pares red/mascara]
 * Acepta CIDR ("10.0.0.0/8"), IP ("8.8.8.8") y el formato anterior por prefijo ("10.10.").
 * Un valor invalido detiene el programa: ignorarlo podria bloquear una IP propia.
 */
function parse_whitelist( $list ) {
    $nets = array();
    foreach ( $list as $entry ) {
        $parts = explode( '/', trim( $entry ) );
        $octets = explode( '.', rtrim( $parts[ 0 ], '.' ) );
        $bits = count( $octets ) * 8;
        if ( count( $parts ) == 2 && $bits == 32 && ctype_digit( $parts[ 1 ] ) && $parts[ 1 ] <= 32 )
            $bits = (int) $parts[ 1 ];
        elseif ( count( $parts ) != 1 )
            fail( "Invalid whitelist entry: '$entry'" );
        $ip = ip2long( implode( '.', array_pad( $octets, 4, '0' ) ) );
        if ( $ip === false )
            fail( "Invalid whitelist entry: '$entry'" );
        $mask = $bits == 0 ? 0 : ( 0xFFFFFFFF << ( 32 - $bits ) ) & 0xFFFFFFFF;
        $nets[] = array( $ip & $mask, $mask );
    }
    return $nets;
}
/**
 * [ip_in_whitelist indica si la IP pertenece a alguna red de la whitelist]
 */
function ip_in_whitelist( $nets, $ip ) {
    $ip = ip2long( $ip );
    foreach ( $nets as $net ) {
        if ( ( $ip & $net[ 1 ] ) === $net[ 0 ] )
            return true;
    }
    return false;
}
/**
 * [router_connect conecta con la API del MikroTik segun config.php]
 * @return [bool]
 */
function router_connect( $API, $router ) {
    $API->ssl = !empty( $router[ 'ssl' ] );
    $API->port = !empty( $router[ 'port' ] ) ? $router[ 'port' ] : ( $API->ssl ? 8729 : 8728 );
    if ( !empty( $router[ 'ssl_fingerprint' ] ) ) {
        // Certificado autofirmado: se acepta solo el que tenga esta huella
        $API->ssl_options = array(
            'verify_peer' => false,
            'verify_peer_name' => false,
            'peer_fingerprint' => array( 'sha256' => strtolower( str_replace( ':', '', $router[ 'ssl_fingerprint' ] ) ) )
        );
    }
    elseif ( !empty( $router[ 'ssl_cafile' ] ) )
        $API->ssl_options = array( 'cafile' => $router[ 'ssl_cafile' ] );
    return $API->connect( $router[ 'ip' ], $router[ 'user' ], $router[ 'pass' ] );
}
/**
 * [block_ip agrega la IP al address-list "Blocked"; si ya estaba bloqueada renueva el timeout]
 * Una entrada estatica (cargada a mano) no se modifica.
 * @return [string|true] true, o el mensaje de error del RouterOS
 */
function block_ip( $API, $ip, $timeout, $comment ) {
    $entries = $API->comm( '/ip/firewall/address-list/print', array( '?list' => 'Blocked', '?address' => $ip ) );
    if ( isset( $entries[ '!trap' ] ) )
        return $entries[ '!trap' ][ 0 ][ 'message' ];
    foreach ( is_array( $entries ) ? $entries : array() as $entry ) {
        if ( !isset( $entry[ 'dynamic' ] ) || $entry[ 'dynamic' ] != 'true' )
            return true;
        $API->comm( '/ip/firewall/address-list/remove', array( '.id' => $entry[ '.id' ] ) );
    }
    $ret = $API->comm( '/ip/firewall/address-list/add', array(
        'list' => 'Blocked',
        'address' => $ip,
        'timeout' => $timeout,
        'comment' => preg_replace( '/[\x00-\x1F]+/', ' ', $comment )
    ) );
    return isset( $ret[ '!trap' ] ) ? $ret[ '!trap' ][ 0 ][ 'message' ] : true;
}
/**
 * [get_last_event ontiene el ultimo valor del evento para empezar a buscar por nuevas incidencias]
 * @return [type] [description]
 */
function get_last_event( ) {
    global $db;
    $SQL = "SELECT  id  FROM events_with_join order by id desc LIMIT 1;"; // get the last event
    if ( !$result = $db->query( $SQL ) ) {
        die( 'There was an error running the query [' . $db->error . ']' );
    } //!$result = $db->query( $SQL )
    $i   = 0;
    $row = $result->fetch_assoc();
    mysqli_free_result( $result );
    return $row[ 'id' ];
}


/**
 * [send_to_telegram Envia el Alerta por Telegram]
 * @param  [type] $text [description]
 * @return [type]       [description]
 */
function send_to_telegram( $text ) {
    global $url_api_telegram;
    $context = stream_context_create( array( 'http' => array( 'timeout' => 5 ) ) );
    $ret_fetch = json_decode( (string) @file_get_contents( $url_api_telegram . urlencode( $text ), false, $context ), true );
    if ( !empty( $ret_fetch[ 'ok' ] ) )
        return true;
    log_msg( 'Telegram notification failed' );
    return false;
}

?>
