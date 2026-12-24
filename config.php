<?php
// header( 'Content-Type: text/plain' );
/* Database username */
$user_name    = "xxxxxxx";
/* Database password */
$password     = "xxxxxxxxxx";
$database     = "snorby";
$server       = "localhost";
$PID_app_file = '/tmp/ips_mikrotik.pid';



// TELEGRAM API
$url_api_telegram="https://api.telegram.org/botXXXXXXXX:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX/sendMessage?chat_id=XXXXXXXXXXX&text=";
$active_api_telegram=false; //true para funcionar

//mail report
$active_mail_report=false;
$mail_to="";
$mail_from="";

// Nunca se bloquean estas redes. Acepta CIDR o IP.
// IMPORTANTE: agregar los prefijos publicos propios, DNS, upstreams y peers BGP.
// Varias firmas son UDP y el atacante puede falsificar la IP de origen.
$cfg[ 'whitelist' ] = array(
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '100.64.0.0/10', // CGNAT
    '127.0.0.0/8',
    '1.1.1.1', '1.0.0.1', // Cloudflare DNS
    '8.8.8.8', '8.8.4.4' // Google DNS
);

$router['ip']="10.200.200.1"; //IP Router
$router['user']="xxxx"; // user login
$router['pass']="xxxxxx";  //pass
$router['ssl']=true; // api-ssl (8729). Con false la clave viaja sin cifrar (8728)
// Certificado autofirmado: huella SHA-256 del certificado de api-ssl
$router['ssl_fingerprint']="";
// o el archivo de la CA que lo firmo
$router['ssl_cafile']="";
?>
