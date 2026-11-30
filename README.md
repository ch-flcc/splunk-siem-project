<div align="center">

# 🔐 Splunk SIEM — Detección y Monitoreo en Linux

**Laboratorio Blue Team: ingesta de logs, detecciones SPL mapeadas a MITRE ATT&CK, dashboard en tiempo real y alertas por correo.**

![Splunk](https://img.shields.io/badge/Splunk-Enterprise-000000?style=flat-square&logo=splunk&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Debian%2FUbuntu-FCC624?style=flat-square&logo=linux&logoColor=black)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E?style=flat-square)
![Blue Team](https://img.shields.io/badge/Blue%20Team-SOC-1F6FEB?style=flat-square)

</div>

---

## 📌 Resumen

Se desplegó un **SIEM con Splunk Enterprise** sobre dos servidores Linux para:

- Detectar **fuerza bruta SSH** y **logins web fallidos**, y alertar por correo con la IP atacante.
- Vigilar la **disponibilidad** del servidor (SNMP) y de los servicios críticos **Apache, PHP-FPM y MariaDB**.
- Centralizar todo en un **dashboard** de monitoreo en tiempo real.

| | |
|---|---|
| **Rol** | Diseño del laboratorio, ingesta, detecciones SPL, dashboard y alertas |
| **Entorno** | 2 VMs Linux en red local (laboratorio controlado) |
| **Resultado** | Ataque de fuerza bruta SSH simulado → alerta recibida por correo en ~3 min |

---

## 🧱 Arquitectura

![Arquitectura del sistema](docs/arquitectura.png)

| Componente | Función |
|---|---|
| **Servidor A** | Servidor monitoreado: Apache, PHP-FPM 8.3, MariaDB, OpenSSH. Envía logs con Universal Forwarder |
| **Servidor B** | Splunk Enterprise: indexación, correlación, dashboards y alertas (UI `:8000`, mgmt `:8089`) |
| **SNMP Monitor** | Script que comprueba la disponibilidad del Servidor A y escribe en `snmp_monitor.log` |

### Fuentes de datos

| Fuente | Log | Index | Sourcetype |
|---|---|---|---|
| OpenSSH | `/var/log/auth.log` | `security` | `linux_secure` |
| SNMP Monitor | `/var/log/snmp_monitor.log` | `security` | `snmp_alert` |
| Apache | `/var/log/apache2/access.log` · `error.log` | `web` | `access_combined` |
| PHP-FPM | `/var/log/php_error.log` · `fpm.log` | `web` | `php_error` |
| MariaDB | `/var/log/mysql/error.log` · `slow_query.log` | `database` | `mysql_error` |

La configuración del forwarder está en [`config/inputs.conf`](config/inputs.conf).

---

## 🎯 Detecciones

Cada detección vive en su propio archivo `.spl` dentro de [`queries/`](queries/), con un encabezado que indica la fuente, el mapeo MITRE y dónde se usa.

| # | Detección | Táctica / Técnica MITRE ATT&CK | Tipo | Archivo |
|---|---|---|---|---|
| 1 | Intentos SSH fallidos | Credential Access · [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Panel | [`01_ssh_intentos_fallidos.spl`](queries/01_ssh_intentos_fallidos.spl) |
| 2 | Servidor A no responde (SNMP) | Impact · [T1499](https://attack.mitre.org/techniques/T1499/) | Panel | [`02_estado_servidor_snmp.spl`](queries/02_estado_servidor_snmp.spl) |
| 3 | Logins web fallidos (Apache) | Credential Access · [T1110](https://attack.mitre.org/techniques/T1110/) | Panel | [`03_apache_logins_fallidos.spl`](queries/03_apache_logins_fallidos.spl) |
| 4 | MariaDB detenida / caída | Impact · [T1489](https://attack.mitre.org/techniques/T1489/) | Panel | [`04_estado_mariadb.spl`](queries/04_estado_mariadb.spl) |
| 5 | PHP-FPM detenido | Impact · [T1489](https://attack.mitre.org/techniques/T1489/) | Panel | [`05_estado_php_fpm.spl`](queries/05_estado_php_fpm.spl) |
| 6 | **Fuerza bruta SSH por IP (≥3 en 15 min)** | Credential Access · [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | **Alerta** | [`06_alert_ssh_bruteforce_por_ip.spl`](queries/06_alert_ssh_bruteforce_por_ip.spl) |

<details>
<summary><b>Ver las queries SPL</b></summary>

#### 1 · Intentos SSH fallidos

```spl
index=security sourcetype=linux_secure
    ("Failed password" OR "authentication failure")
| timechart span=5m count AS "Intentos SSH Fallidos"
```

#### 2 · Estado del Servidor A (SNMP)

```spl
index=security sourcetype=snmp_alert
| eval estado = case(
    like(_raw, "%ACTIVO%"),      "✅ SERVIDOR ACTIVO",
    like(_raw, "%NO RESPONDE%"), "🔴 SERVIDOR CAÍDO",
    1=1,                         "⚠️ ESTADO DESCONOCIDO"
  )
| sort - _time
| head 1
| table estado
```

#### 3 · Logins web fallidos (Apache)

```spl
index=web sourcetype=access_combined
    "POST /acceso.php?accion=login" "302"
    "mensaje=" "error"
| timechart span=5m count AS "Logins Web Fallidos"
```

#### 4 · Estado de MariaDB

```spl
index=database sourcetype=mysql_error
| eval estado = case(
    like(_raw, "%ready for connections%"), "✅ ACTIVO",
    like(_raw, "%Shutdown complete%"),     "🔴 APAGADO",
    like(_raw, "%Aborting%"),              "🔴 CAÍDO",
    1=1,                                   "DESCONOCIDO"
  )
| sort - _time
| head 1
| table estado
```

#### 5 · Estado de PHP-FPM

```spl
index=web sourcetype=php_error
| eval estado = case(
    like(_raw, "%ready to handle connections%"), "✅ PHP-FPM ACTIVO",
    like(_raw, "%fpm is running%"),              "✅ PHP-FPM ACTIVO",
    like(_raw, "%exiting, bye-bye%"),            "🔴 PHP-FPM DETENIDO",
    like(_raw, "%Terminating%"),                 "🟡 PHP-FPM DETENIÉNDOSE",
    1=1,                                         "DESCONOCIDO"
  )
| sort - _time
| head 1
| table estado
```

</details>

### 6 · Alerta: fuerza bruta SSH por IP

```spl
index=security sourcetype=linux_secure "sshd" "Failed password"
| rex field=_raw "(?i)from\s+(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| eval ip = coalesce(src, src_ip)
| rex field=_raw "message repeated\s+(?<rep>\d+)\s+times"
| eval attempts = coalesce(rep, 0) + 1
| stats sum(attempts) AS attempts BY ip
| where attempts >= 3
| sort - attempts
```

**Cómo funciona:** extrae la IP de origen de cada `Failed password` y suma los eventos agrupados por syslog (`message repeated N times`), que de otro modo se contarían como uno solo. Si una IP acumula 3 o más fallos en 15 minutos, devuelve una fila y la alerta se dispara.

| Parámetro | Valor |
|---|---|
| Programación | Cron `* * * * *` (cada minuto) |
| Ventana | Últimos 15 minutos |
| Condición | Número de resultados > 0 |
| Expiración | 24 h |
| Acción | Correo SMTP (Gmail) con IP, intentos y enlace a los resultados |

La definición equivalente en archivo está en [`config/savedsearches.conf`](config/savedsearches.conf). Ahí se añade además *throttling* por IP (15 min) para no recibir un correo por minuto durante un mismo ataque.

<table>
<tr>
<td width="45%"><img src="images/query_alert_gmail.png" alt="Configuración de la alerta en Splunk"></td>
<td width="55%"><img src="images/alert-email.png" alt="Correo de alerta recibido"></td>
</tr>
<tr>
<td align="center"><sub>Configuración de la alerta en Splunk</sub></td>
<td align="center"><sub>Correo recibido: 192.168.18.9 con 3 intentos fallidos (laboratorio)</sub></td>
</tr>
</table>

---

## 📊 Dashboard

Dashboard **PRE-DASHBOARD**: estado SNMP, intentos SSH, logins web fallidos, estado de MariaDB y estado de PHP-FPM.

![Dashboard Splunk](images/dashboard.png)

<details>
<summary><b>Versión con mejoras visuales</b></summary>

<img width="1871" alt="Dashboard v2 - vista 1" src="https://github.com/user-attachments/assets/8ab1d87e-14e7-4436-b2d6-15133a3c8659" />
<img width="1881" alt="Dashboard v2 - vista 2" src="https://github.com/user-attachments/assets/f4ded58f-6ad4-42af-bb7d-11fc8ca76949" />

</details>

---

## 🧯 Respuesta ante la alerta SSH (mini playbook)

1. **Validar:** revisar en Splunk los eventos de la IP (`index=security src_ip=<IP>`) para ver usuarios probados, frecuencia y si hubo algún `Accepted password`.
2. **Contener:** bloquear la IP en el firewall del host o perimetral (`ufw deny from <IP>` / regla en el NGFW) o con Fail2ban.
3. **Investigar:** si hubo un login exitoso, revisar `last`, `~/.ssh/authorized_keys`, crontabs y procesos de ese usuario.
4. **Endurecer:** deshabilitar `PasswordAuthentication`, usar solo llaves, `PermitRootLogin no` y limitar SSH por IP de origen.
5. **Documentar:** cerrar el caso con la línea de tiempo y los IOC (IP, usuarios, horario).

---

## 📁 Estructura

```
splunk-siem-project/
├── config/
│   ├── inputs.conf              # Universal Forwarder: logs → index/sourcetype
│   └── savedsearches.conf       # Alerta SSH como archivo de configuración
├── docs/
│   └── arquitectura.png         # Diagrama de arquitectura
├── images/
│   ├── dashboard.png            # Dashboard principal
│   ├── query_alert_gmail.png    # Configuración de la alerta
│   └── alert-email.png          # Correo de alerta recibido
├── queries/                     # Una detección por archivo, comentada
│   ├── 01_ssh_intentos_fallidos.spl
│   ├── 02_estado_servidor_snmp.spl
│   ├── 03_apache_logins_fallidos.spl
│   ├── 04_estado_mariadb.spl
│   ├── 05_estado_php_fpm.spl
│   └── 06_alert_ssh_bruteforce_por_ip.spl
└── README.md
```

---

## 🚀 Próximos pasos

- [ ] Alertas para servicios caídos (MariaDB / PHP-FPM / SNMP), no solo paneles.
- [ ] Detectar un login exitoso después de varios fallos (*brute force success*).
- [ ] Respuesta automática: bloquear la IP con un script de alerta o Fail2ban.
- [ ] Normalizar los datos con el Common Information Model (CIM) de Splunk.
- [ ] Ampliar las detecciones a escalada de privilegios (`sudo`) y creación de usuarios.

---

<sub>Proyecto desarrollado en un laboratorio controlado con fines de formación en operaciones de seguridad (SOC / Blue Team).</sub>
