# SecureVault

SecureVault gestiona órdenes financieras con firma digital. El operador registra la orden y su documento de respaldo, el autorizador emite una decisión firmada y el auditor puede consultar las órdenes y verificar su integridad y la de la bitácora.

**Integrantes:** Nicole Stella Armas Mendoza e Isa Gabriela Torres García

**Universidad Veracruzana — Licenciatura en Ingeniería de Software**

**Experiencia educativa:** Aspectos de Seguridad para el Desarrollo de Software

## Arquitectura

`Client → Proxy → Server → MySQL`. Client se conecta al Proxy por TCP/TLS. Proxy autentica sus mensajes hacia Server. Solo Server accede a MySQL.

| Módulo | Responsabilidad |
| --- | --- |
| `securevault-client` | Interfaz JavaFX, autenticación y vistas por rol. Firma los trámites con la clave del usuario. |
| `securevault-proxy` | Recibe conexiones de clientes, limita el tráfico y reenvía las solicitudes a Server. |
| `securevault-server` | Aplica autenticación, autorización, reglas de órdenes y verificación de auditoría. |
| `securevault-dataaccess` | Conexiones JDBC, transacciones y repositorios de MySQL. |
| `securevault-security` | Criptografía, TLS, MFA, DPAPI y archivos de log cifrados. |
| `securevault-contracts` | Protocolo de comunicación, tramas y límites compartidos. |
| `securevault-domain` | Entidades, valores y reglas del dominio. |

## Requisitos

- Windows para DPAPI, **Liberica Full JDK 8** con JavaFX y Maven Wrapper incluido en el repositorio. La versión de JDK probada es 8u514.
- MySQL **9.4** con Connector/J y TLS. Server usa `localhost:3306` y requiere `max_allowed_packet` de al menos 8 MiB.
- IntelliJ IDEA es opcional. Para ejecutar desde el IDE, importa el `pom.xml` raíz y selecciona el JDK anterior.

## Base de datos

En una **instancia nueva**, aprovisiona por separado `securevault_app@localhost` con una contraseña gestionada fuera del repositorio, `REQUIRE SSL` y sin privilegios globales adicionales. Como administrador, ejecuta [`database/install_securevault.sql`](database/install_securevault.sql) con un cliente que se detenga ante el primer error. El script crea el esquema `securevault`, concede los permisos de aplicación e inicializa la bitácora y las cuentas `operator`, `authorizer` y `auditor` **inactivas**. El instalador es para una base nueva.

MySQL debe escuchar en loopback, también en el puerto `33060` si está habilitado X Protocol. JDBC usa `VERIFY_CA`, que verifica la CA del certificado de MySQL sin comprobar el nombre del servidor.

## Aprovisionamiento externo

Guarda los certificados, almacenes y archivos de aprovisionamiento fuera del repositorio. Los nombres de la tabla son ejemplos.

| Equipo o componente | Material necesario |
| --- | --- |
| Server | `server-tls.p12` con identidad TLS para `localhost`. `mysql-trust.p12` con la CA de MySQL. Un PKCS12 con tres claves simétricas distintas y los alias `mfa-key` (16 bytes), `jwt-key` (32 bytes) y `orders-key` (16 bytes). |
| Proxy | `proxy-tls.p12` con identidad TLS cuyo SAN cubra el nombre que usa Client. `proxy-trust.p12` con la confianza TLS de Server. `proxy-hybrid.p12` con la identidad RSA del cifrado híbrido bajo el alias `proxy-hybrid`. |
| Client | `client-trust.p12` con la confianza TLS de Proxy y `client-hybrid-trust.p12` con su certificado público de cifrado híbrido bajo el alias `proxy-hybrid`. |
| Usuarios | El operador y el autorizador necesitan cada uno su propio PKCS12 de firma y el correspondiente certificado público RSA de 2048 bits para el alta. El auditor usa contraseña y MFA. |

Configura `SECUREVAULT_PROXY_PSK` en el entorno de **Server y Proxy** con el mismo secreto de 32 bytes en Base64. Client no usa esa variable. Ejecuta `mx.uv.securevault.security.configuration.StartupCredentialSetupApplication` (módulo `securevault-security`) con el argumento `SERVER`, `PROXY` o `CLIENT` que corresponda. La utilidad solicita las credenciales y las protege con DPAPI. Ejecútala una sola vez por perfil, cuenta de Windows y equipo.

Para activar a cada usuario base, ejecuta `mx.uv.securevault.server.provisioning.UserProvisioningApplication` desde una terminal con consola interactiva y el classpath de `securevault-server` y sus dependencias. Los argumentos son el usuario (`operator`, `authorizer` o `auditor`), la ruta del PKCS12 que contiene `mfa-key`, el certificado público de firma (`-` para `auditor`) y una ruta nueva para el SQL de alta. Completa el enrolamiento TOTP, aplica ese SQL con una cuenta administrativa y comprueba que devuelva `provisioned_rows = 1`. Mantén los SQL generados fuera del repositorio.

## Ejecución

En IntelliJ crea una configuración **Application** por componente. Usa el JDK del proyecto, el módulo indicado y la raíz del proyecto como directorio de trabajo. Sustituye las rutas de ejemplo por las de cada equipo y pon entre comillas las rutas que contengan espacios.

| Módulo y clase principal | Argumentos en orden |
| --- | --- |
| `securevault-server` · `mx.uv.securevault.server.ServerApplication` | `C:\SecureVault-local\server-tls.p12 localhost 5505 C:\SecureVault-local\mysql-trust.p12 C:\SecureVault-local\application-keys.p12` |
| `securevault-proxy` · `mx.uv.securevault.proxy.ProxyApplication` | `C:\SecureVault-local\proxy-tls.p12 C:\SecureVault-local\proxy-trust.p12 C:\SecureVault-local\proxy-hybrid.p12 IP_LAN_DEL_PROXY 5506 localhost 5505` |
| `securevault-client` · `mx.uv.securevault.client.ClientApplication` | `C:\SecureVault-local\client-trust.p12 C:\SecureVault-local\client-hybrid-trust.p12 NOMBRE_TLS_DEL_PROXY 5506` |

En LAN, resuelve `NOMBRE_TLS_DEL_PROXY` a la IP del equipo que aloja Proxy mediante DNS local o el archivo `hosts`. Usa un nombre cubierto por el SAN y limita el acceso entrante al puerto `5506` para los clientes autorizados. Para pruebas locales, Proxy puede escuchar en `localhost` y Client usar ese nombre si figura en el certificado.

Arranca **MySQL → Server → Proxy → Client**. Server y Proxy piden su contraseña de logs al iniciar. Client abre el login. El operador y el autorizador usan la contraseña de su almacén de firma al firmar.

## Pruebas

Desde PowerShell, con Liberica Full JDK 8 seleccionado y en la raíz del repositorio:

```powershell
.\mvnw.cmd -B -ntp test
```

Agrega `-o` si las dependencias ya están disponibles en caché.

## Seguridad implementada

- TLS con verificación de identidad en los enlaces Java. Cifrado híbrido RSA-OAEP y AES-GCM para las solicitudes de Client. HMAC-SHA256 con PSK e identificador autenticado `securevault-proxy` entre Proxy y Server, con protección contra repetición.
- Contraseñas con hash y sal, MFA TOTP, sesiones JWT con revocación y control de acceso por rol. Separación entre el operador y el autorizador.
- Firmas RSA con SHA-256, hash del documento y cifrado en reposo de los datos y documentos de la orden. Bitácora encadenada con SHA-256 y verificación desde la vista del auditor.
- Credenciales de arranque protegidas por DPAPI, permisos JDBC de menor privilegio y archivos de log cifrados para Server y Proxy.
