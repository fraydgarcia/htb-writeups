# HTB Writeups

Writeups de máquinas de [Hack The Box](https://www.hackthebox.com), escritos con el mismo formato que usaría en un informe: superficie descubierta → acceso → escalada → evidencia, con el razonamiento entre paso y paso.

No son colecciones de comandos. Cada writeup explica **qué señal de enumeración justificó el siguiente movimiento**, que es la parte que no se aprende copiando.

---

## Starting Point — Tier 2

| Máquina | SO | Cadena de ataque |
|---|---|---|
| [Archetype](starting-point/archetype.md) | Windows Server 2019 | SMB anónimo → credenciales en `prod.dtsConfig` → `xp_cmdshell` en MSSQL → credenciales de Administrator en historial de PowerShell → WinRM |
| [Oopsie](starting-point/oopsie.md) | Linux | IDOR en cookies (`role`/`user`) → subida de archivos sin restricción → RCE como `www-data` → credenciales reutilizadas en `db.php` → SUID con PATH hijacking |
| [Vaccine](starting-point/vaccine.md) | Linux | FTP anónimo → backup ZIP crackeado → hash MD5 del código fuente → SQLi en `dashboard.php` → RCE → credenciales reutilizadas + `sudo vi` (GTFOBins) a root |
| [Unified](starting-point/unified.md) | Linux | Log4Shell (CVE-2021-44228) en UniFi → RCE → MongoDB sin autenticación → sobrescritura de `x_shadow` → credenciales SSH en claro |

## Máquinas

| Máquina | SO | Cadena de ataque |
|---|---|---|
| [DevArea](machines/devarea.md) | Linux | LFI en Hoverfly → credencial filtrada → RCE vía middleware del proxy → escalada por script con `sudo` (`syswatch.sh`) |

---

## Técnicas cubiertas

**Acceso inicial** — servicios anónimos (SMB, FTP), IDOR en cookies de sesión, subida de archivos sin restricción, inyección SQL, explotación de CVE conocida (Log4Shell), inclusión local de archivos (LFI), abuso de middleware en proxies de API.

**Post-explotación** — credenciales en archivos de configuración, credenciales en historial de shell, reutilización entre servicios, bases de datos locales sin autenticación.

**Escalada de privilegios** — binarios SUID con secuestro de `PATH`, `sudo` mal configurado (GTFOBins), sustitución de scripts invocados con privilegio, manipulación directa de hashes en base de datos.

---

## Nota sobre qué se publica aquí

Solo hay writeups de **máquinas retiradas o permanentes**.

Las máquinas de **HTB Season activa no se publican** mientras siguen en juego: va contra las reglas de la plataforma y arruina el reto para el resto. Se irán añadiendo conforme se retiren.

Tampoco se republican walkthroughs oficiales de HTB Academy: no son trabajo mío.

---

**Frainel Tomás de León García** · [@fraydgarcia](https://github.com/fraydgarcia)
