# Rendimiento de red y cuentas de subida compartidas

## Medir una transferencia antes de tocar TCP

1. Compara los bytes confirmados que acumula Reborn en intervalos de varios
   minutos. Incluye los intervalos entre trabajos y el envío de PAR2. Separa
   la medida del tiempo activo si quieres comparar sólo la transferencia.
   `usage.json`, dentro de `REBORN_HOME/data`, se actualiza aproximadamente
   cada 15 s durante un trabajo. Divide el incremento de bytes por el tiempo
   entre escrituras para evitar que una muestra corta dependa de la fase.
2. Toma varias lecturas de `ss -tinp state established '( dport = :563 )'`
   durante los mismos intervalos. Filtra por PID del worker y registra el
   número de sockets, RTT, retransmisiones y `Send-Q`. Una cola de salida
   persistente indica que hay datos en espera en el tramo de subida. Si las
   colas se vacían con frecuencia, mide también el origen HTTP, la CPU y los
   huecos entre trabajos antes de atribuir la caída a NNTP.
3. Usa el RTT en reposo como referencia y compáralo con el RTT bajo carga.
   Una subida sostenida de ese valor puede indicar colas llenas incluso con
   pocas retransmisiones. El producto ancho de banda × RTT estima cuántos
   bytes necesitan estar en vuelo. Por ejemplo, 250 Mb/s a 40 ms son
   1,25 MB para ese flujo. Calcula el presupuesto por flujo y el total de
   conexiones antes de ampliar buffers.

[RFC 6349, método para medir el rendimiento TCP](https://www.rfc-editor.org/rfc/rfc6349#section-3)

## Repartir el cupo de Viper News u otra cuenta de subida

Configura los workers para usar AllDebrid como origen, un solo perfil de
subida y credenciales separadas para cualquier comprobador. En todas las
máquinas introduce en `max_connections` el mismo **cupo total que quieres
dedicar a Reborn**. Deja margen dentro del plan del proveedor si hay otros
clientes o equipos que quedan fuera del grupo. `usage_percent` limita la
parte que puede usar cada máquina individualmente.

Genera un identificador aleatorio con `openssl rand -hex 16` y ejecuta
`reborn coordinator shared-upload <identificador>` en cada worker de la misma
cuenta. Usa el mismo identificador exacto. Reinicia los workers para que lean
la configuración. El comando sin argumentos muestra si está activada y
`--clear` la desactiva tras reiniciar. Cada máquina conserva su propio token
de colaborador. El coordinador recibe el identificador aleatorio y los
límites, nunca el host, el usuario ni la contraseña de NNTP.

El coordinador distribuye el cupo a partes iguales entre los workers activos
hasta el tope individual de cada uno y reparte la capacidad sobrante entre
los demás. Si entra otro, la reducción se aplica entre trabajos. El
coordinador reasigna conexiones después de que su dueño cierre el pool o
caduque su reserva. Ante la pérdida de renovación, el worker cancela su
transferencia antes del plazo del coordinador. La renovación mantiene la
reserva durante un trabajo y permite conservar el pool caliente entre
trabajos si el cupo sigue siendo el mismo. Un coordinador antiguo carece de
este endpoint, por lo que un worker configurado para compartir esperará un
cupo válido antes de pedir trabajo.

La reserva sólo coordina los workers del mismo grupo. Da de alta todos los
clientes de Reborn que vayan a compartir ese cupo antes de activarlo. Las
conexiones que el proveedor aún cuente después de una desconexión dependen
de su propio tiempo de expiración.

El reparto actual usa los cupos y la disponibilidad de los workers. La
comparación con el reparto fijo y el ajuste por rendimiento medido están
pendientes.

## Comparar ajustes de Linux

- Usa el estado actual como referencia. Anota `net.ipv4.tcp_congestion_control`,
  `net.ipv4.tcp_slow_start_after_idle`, `net.ipv4.tcp_wmem`,
  `net.ipv4.tcp_rmem` y `net.core.default_qdisc` con `sysctl`. Comprueba la
  disciplina real de la interfaz con `tc qdisc show dev <interfaz>` y el
  control de congestión por conexión con `ss -tin`.
- Compara CUBIC y BBR con los mismos destinos, horarios y números de
  conexiones. Registra bytes por hora, RTT bajo carga y retransmisiones.
  `fq` admite el espaciado de paquetes que solicita TCP. Los cambios
  del control de congestión se observan en conexiones nuevas. Verifica
  también el comportamiento con otros usos del enlace al mismo tiempo.
- Deja que Linux ajuste el tamaño de los buffers. Antes de ampliar sus
  máximos, demuestra con las métricas que el buffer o la ventana efectiva
  limitan el flujo. Cambia una variable por vez y conserva un modo de volver
  al estado inicial. `tcp_slow_start_after_idle` afecta a conexiones que
  quedan ociosas; mide primero la mejora del pool persistente. Reserva
  `tcp_mtu_probing` para diagnosticar problemas concretos de PMTU.

[ESnet Fasterdata, ajuste de Linux](https://fasterdata.es.net/host-tuning/linux/) ·
[Linux, referencia de `ip-sysctl`](https://docs.kernel.org/networking/ip-sysctl.html) ·
[`tc-fq(8)`, espaciado de paquetes](https://man7.org/linux/man-pages/man8/tc-fq.8.html)
