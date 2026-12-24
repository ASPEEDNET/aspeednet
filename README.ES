IPS-MikroTik-Suricata es una implementación de un módulo que se conecta a la base de datos MySQL del Suricata (utilizando Unified2 y Barnyard2) y busca por alertas predefinidas, en caso de encontrarla toma acción IPS conectándose al MikroTik RouterOS via API para bloquear el IP atacante.

Inspirado en un post de Tom Fisk del foro de MikroTik: http://forum.mikrotik.com/viewtopic.php?t=111727

Mirar la wiki para ver documentación: https://github.com/elmaxid/ips-mikrotik-suricata/wiki/Instalaci%C3%B3n-y-Uso

Lista de Cambios:

3 Marzo 17: v1.3

* Se hizo el schema de la DB con trigger, ahora no es necesario el Demonio mikrotik-ips-daemon_db.php
* Se actualizo la instalación

Requerimientos:

* Suricata funcionando
* Baynyard2 para guardar las alertas en MySql
* IP y datos de acceso de un MikroTik RouterOS
* GIT

** Funcionalidades

* Detecta alertas de Suricata y se conecta al RouterOS para bloquear el ataque
* Notificación de acción:
		* Correo electrónico
		* Telegram (API Bot)


Instalación:

Una vez que se tiene el Suricata instalado y funcionando en nuestra red, podemos proceder a la instalación de IPS-MikroTik-Suricata:

Disponemos de 5 archivos:

config.php:

Archivo de configuración con los datos de acceso a la DB y accesos a MikroTik

mikrotik-ips-daemon_db.php: 

Demonio que se conecta a la DB MySQL y detecta por patrones de Alertas y guarda en DB los datos para bloquear esa alerta.

mikrotik-ips-cron.php:

Demonio que toma las alertas de bloqueos y se conecta al MikroTik via API para agregar a una lista (firewall address-list) la dirección IP para luego bloquearla.

mikrotik-ips-clean.php: 

Demonio de limpieza y mantenimiento de la DB.

mikrotik-ips-install.php

Archivo de instalación y configuración. Crea las tablas con la estructura correspondiente. Chequea conexión API con MikroTik.


--
Para instalar hay que descargar el archivo y copiarlo al directorio /opt/ips-mikrotik-suricata

cd /opt

git clone https://github.com/elmaxid/ips-mikrotik-suricata.git

cd ips-mikrotik-suricata

-- para instalar y configurar

* Configurar archivo config.php  con los datos de la MySQL DB y MikroTik RouterOS API Access

* Instalar (o actualizar) el schema de la DB. Se puede volver a ejecutar sobre una instalacion existente

mysql -u username -p snorby < schema.sql

* En el router: habilitar api-ssl con un certificado y crear un usuario de API limitado a la IP del servidor. Poner la huella SHA-256 del certificado en config.php ($router['ssl_fingerprint']):

openssl s_client -connect IP_ROUTER:8729 </dev/null | openssl x509 -noout -fingerprint -sha256

* Crear el usuario del servicio y proteger las claves

useradd --system --shell /usr/sbin/nologin ips-mikrotik

chown root:ips-mikrotik config.php && chmod 640 config.php

* Chequear la configuracion, la DB y el acceso a la API:

php -f mikrotik-ips-install.php

* Ejecutar con systemd

cp systemd/*.service /etc/systemd/system/

systemctl daemon-reload

systemctl enable --now ips-mikrotik-cron ips-mikrotik-clean

Logs: journalctl -u ips-mikrotik-cron -f

Sin systemd: ./ips_start.sh


----

Funcionamiento:

Para que el Suricata reciba el tráfico del MikroTik RouterOS hay que redirecionar el mismo, esto se puede realizar con Packet Sniffer o con Mangle Send To TZSP Action.
