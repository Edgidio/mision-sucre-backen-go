# Backend · Misión Sucre El Espinal

Base independiente en **Go + Fiber v3 + PostgreSQL**. Todo el código y la configuración del backend viven en `server/`; el frontend permanece en la raíz. Go 1.26 o superior. Las versiones exactas están fijadas en `go.mod` y `go.sum`.

## Iniciar en desarrollo

Ejecuta los comandos desde la raíz de este repositorio. En este equipo ya se generó un `.env` local con secretos aleatorios; se excluye de Git. Para una instalación nueva:

```bash
cp .env.example .env
chmod 600 .env
openssl rand -base64 32
```

Coloca el resultado en `JWT_SECRET_BASE64` y establece una contraseña independiente en `DB_PASSWORD`. Antes del primer inicio, completa los cinco campos `SUPER_ADMIN_BOOTSTRAP_*`: usuario, correo, contraseña y nombres del superadministrador. Genera la contraseña exclusiva del seed con `openssl rand -base64 48`. El backend requiere que tenga de 15 a 72 bytes y combine mayúsculas, minúsculas, números y símbolos. Las variables del proceso tienen prioridad sobre el archivo; nunca se reemplazan silenciosamente.

```bash
docker compose up -d postgres
go run ./cmd/api
```

En este equipo Docker utiliza Podman. Si Compose no encuentra su servicio, ejecuta `systemctl --user start podman.socket` antes de iniciarlo. No hace falta instalar un segundo motor.

Por defecto: API en `http://127.0.0.1:8080`, PostgreSQL en `127.0.0.1:5433`, frontend permitido en `http://localhost:4322` y `http://127.0.0.1:4322`. Todos se cambian en `.env`. Al primer inicio, la API aplica las migraciones y crea el superadministrador dentro de una sola transacción; PostgreSQL registra que el seed ya se consumió. Las credenciales quedan en el `.env` local con permisos restringidos para que puedas consultarlas; el proceso retira los valores de su memoria después del seed. La base solo conserva el hash de contraseña. Si ya existe un superadministrador, el seed queda consumido sin crear otra cuenta. Si faltan las variables del seed antes de crear la cuenta, la API falla cerrada y no abre el puerto.

La marca del seed se conserva en la base de datos; la API no expone una ruta para ejecutarlo de nuevo. En producción, protege las credenciales del gestor de secretos y retíralas después del primer inicio exitoso. Así, si se recrea una base vacía, no se reutilizan credenciales de seed que aún vivían en la configuración del despliegue.

El servicio Compose es exclusivamente para desarrollo local. Conserva la base en un volumen. `docker compose stop` detiene PostgreSQL sin borrar datos. Cambiar `DB_PASSWORD`, `DB_USER` o `DB_NAME` después de inicializar el volumen no modifica los usuarios o bases existentes: requiere una modificación explícita en PostgreSQL. No borres el volumen para cambiar una contraseña.

## Estructura

```text
backend-go-mision-sucre-espinal/
├── cmd/api/                 Migraciones, seed único y API
├── internal/
│   ├── config/              Lectura y validación del entorno
│   ├── database/            Pool y migraciones SQL embebidas
│   ├── auth/                Contraseñas, tokens y permisos
│   └── httpapi/             Rutas, middleware y errores JSON
├── .env                     Configuración privada local
├── .env.example             Plantilla compartida sin secretos
├── compose.yaml             PostgreSQL local con volumen
├── go.mod
└── go.sum
```

Las migraciones versionadas en `internal/database/migrations/` se incluyen en el ejecutable y se aplican al iniciar. Un bloqueo de PostgreSQL serializa inicializaciones simultáneas. Las consultas usan parámetros de pgx. El archivo antiguo `../frontend-mision-sucre-espinal/database-schema.sql` es una referencia, **no se ejecuta**: contiene `DROP TABLE` y todavía requiere adaptar el modelo de solicitudes de nuevo ingreso.

## Base implementada

- [Fiber v3](https://docs.gofiber.io/) con Helmet, Recover, identificadores de solicitud, CORS con orígenes exactos, límite del cuerpo y tiempos de espera.
- [pgx](https://github.com/jackc/pgx) para PostgreSQL con pool y verificación de disponibilidad.
- [go-playground/validator](https://github.com/go-playground/validator) integrado en `c.Bind().JSON(&dto)`; usa etiquetas `validate` y nombres JSON en los errores de campo.
- `godotenv` y `caarlos0/env` para configuración tipada y validada antes de arrancar. No hay credenciales predeterminadas en código.
- [golang-jwt/jwt v5](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) con algoritmo fijo HS256, firma, emisor, audiencia, vencimiento obligatorio y rol. Contraseñas con bcrypt, costo configurable y rechazo de entradas de más de 72 bytes.
- Respuestas de error consistentes, sin detalles de SQL, secretos o trazas; logs JSON con identificador para errores del servidor.

| Método | Ruta | Comportamiento |
| --- | --- | --- |
| GET | `/api/v1/health/live` | 200 mientras la API responde |
| GET | `/api/v1/health/ready` | 200 con PostgreSQL disponible; 503 si falla |
| POST | `/api/v1/auth/login` | Valida usuario/correo, contraseña y reCAPTCHA; abre sesión y devuelve rol y ruta del panel |
| GET | `/api/v1/auth/session` | Consulta la sesión y el rol vigentes en PostgreSQL |
| POST | `/api/v1/auth/logout` | Revoca la sesión y elimina la cookie HttpOnly |
| GET | `/api/v1/admin/session` | Requiere sesión y rol `admin` o `super_admin` |
| GET | `/api/v1/me/login-attempts` | Historial de accesos de la cuenta autenticada |
| GET | `/api/v1/super-admin/login-attempts` | Historial global, incluidos identificadores sin cuenta; solo superadministrador |
| POST | `/api/v1/admissions` | Valida y guarda la solicitud y la cuenta pendiente de correo; cédula numérica única |
| GET | `/api/v1/admin/admissions` | Lista paginada de solicitudes; requiere rol administrativo |

El seed crea una única cuenta `super_admin`; los roles `admin`, `professor` y `student` ya están disponibles para futuras cuentas. El código no fija credenciales: el usuario, correo, nombres y contraseña iniciales salen del `.env`; la contraseña se cifra con bcrypt. La base marca el seed como consumido en la misma transacción y no permite una segunda cuenta con ese rol. El formulario usa ese login: el rol se vuelve a leer desde PostgreSQL y determina `/admin/dashboard`, `/profesor/dashboard` o `/alumno/dashboard`. Los layouts también comprueban sesión y rol en el servidor.

La sesión del navegador usa una cookie HttpOnly, SameSite Strict, Secure en producción y JWT de corta duración con identificador de sesión revocable en PostgreSQL. En cada ruta protegida se vuelve a comprobar que la sesión no esté revocada, que la cuenta siga activa y que conserve el rol consultado desde la base. El CORS acepta solo los orígenes configurados y las solicitudes mutantes comprueban el encabezado Origin cuando el navegador lo envía. No se guardan tokens en localStorage.

El límite general es por IP; el login además mantiene límites persistentes por IP e identificador en PostgreSQL. No se confía en `X-Forwarded-For`: al desplegar detrás de un proxy hay que configurar sus direcciones explícitamente en `TRUSTED_PROXIES`. Los intentos se auditan sin almacenar contraseñas ni tokens. La IP se guarda localmente; el enriquecimiento opcional de IPinfo solo se activa al configurar `IPINFO_TOKEN` y aporta país y red/ASN, no una dirección física. En desarrollo reCAPTCHA usa las claves de prueba públicas de Google; producción requiere su secreto real en `RECAPTCHA_SECRET`. En producción se requieren orígenes HTTPS y PostgreSQL con `DB_SSLMODE=verify-full`; el certificado raíz puede configurarse con `DB_SSLROOTCERT`.

El formulario de nuevo ingreso crea dentro de una transacción una solicitud y una cuenta `student` inactiva. El número de cédula se normaliza a dígitos y tiene una restricción única en PostgreSQL, incluso si vuelve a escribirse con puntos, espacios o prefijo distinto. La persona podrá iniciar sesión cuando se integre el envío y la verificación del correo; Resend aún no está conectado y la API no activa las cuentas pendientes.

## Verificar

```bash
go test ./...
go test -race ./...
go vet ./...
go build -o bin/api ./cmd/api
curl http://127.0.0.1:8080/api/v1/health/ready
```

Las pruebas cubren tokens vencidos, firmas y algoritmos incorrectos, emisor/audiencia, permisos, contraseñas, configuración, validación JSON, límites, CORS, errores y recuperación de panics. Usan dependencias de prueba; no escriben en una base de datos real.

## Próxima entrega

1. Envío de confirmaciones de correo con Resend y activación segura de cuentas pendientes.
2. Acciones administrativas para revisar, aceptar o rechazar solicitudes.
3. Fotografías y contenido de instalaciones: carga autorizada, validación y almacenamiento.

El registro de nuevo ingreso ya guarda solicitudes y cuentas estudiantiles pendientes; todavía no envía confirmación de correo ni permite su acceso hasta verificarlo. Las demás áreas de gestión académica conservan sus datos ficticios y aún no registran profesores ni imágenes en PostgreSQL.

### Confirmación de correo con Resend

Configura `RESEND_API_KEY`, `MAIL_FROM` (dominio verificado), `PUBLIC_APP_URL`,
`EMAIL_VERIFICATION_TTL=20m` y `EMAIL_VERIFICATION_COOLDOWN=1m` en `server/.env`.
La clave nunca se publica al frontend. Para uso externo cambia `PUBLIC_APP_URL`
por el origen HTTPS público; localhost solo funciona en la computadora de desarrollo.

El registro guarda la solicitud antes de enviar; una falla del proveedor devuelve
201 con `email_sent: false` y permite reenvío sin duplicar la cuenta.
`POST /api/v1/auth/resend-verification` recibe `{ "email": "..." }` y aplica límites
persistentes por IP/correo, además de un minuto entre envíos por usuario.
`POST /api/v1/auth/verify-email` recibe `{ "token": "..." }`.
Los enlaces usan 32 bytes aleatorios; solo su SHA-256 se almacena en PostgreSQL.
La confirmación consume el enlace, activa al alumno y cambia la solicitud a
`submitted` en una transacción. No aprueba el ingreso académico ni inicia sesión.
Un reenvío exitoso reemplaza el enlace anterior; un envío fallido conserva el anterior.
La pantalla `/verificar-correo` confirma automáticamente mediante POST al abrir el
enlace y muestra el acceso al login. Un GET al servidor por sí solo no activa la cuenta. El token viaja en el fragmento
URL y se retira de la barra al abrir la página, sin guardarlo en almacenamiento local.

Pruebas: `go test ./...`. Para comprobar vencimiento, reenvío, fallos del proveedor,
activación y reutilización contra PostgreSQL local ya migrado:
`VERIFICATION_INTEGRATION_TEST=1 go test ./internal/httpapi -run Verification -count=1`.
Esta prueba simula Resend, crea sus propios registros temporales y los elimina al terminar.

### Cédula y perfiles de una cuenta

`auth_users.national_id_number` identifica de forma única a la persona. La migración 6
copia las cédulas de solicitudes existentes sin crear usuarios adicionales. El login
recibe `identifier` (solo el número), `password` y `recaptcha_token`. El correo se usa
para comunicación/verificación, nunca como identificador de acceso.

Todas las cuentas acceden exclusivamente con cédula y contraseña. Las cuentas sin
cédula deben completarla antes de iniciar sesión; el acceso por usuario fue retirado
y el antiguo indicador `legacy_access` no habilita ninguna alternativa. Nunca se
inventan cédulas ni se fusionan cuentas automáticamente. Un seed nuevo puede recibir
`SUPER_ADMIN_BOOTSTRAP_NATIONAL_ID`; un seed ya consumido no modifica cuentas.

`auth_user_roles` contiene los roles asignados. `auth_sessions.selected_role` define
el perfil de esa sesión y se contrasta con los roles en cada petición. Con varios
roles, el login retorna `choose_profile` y redirige a `/elegir-perfil`. El endpoint
`POST /api/v1/auth/profile` solo acepta un rol asignado a la propia cuenta, sin
ampliar la duración de la sesión. Retirar un rol limpia ese perfil de sus sesiones.

Solo el superadministrador puede usar:
- `GET /api/v1/super-admin/accounts?q=...&offset=...`
- `PUT /api/v1/super-admin/accounts/:id/roles` con los roles académicos deseados.
- `PUT /api/v1/super-admin/accounts/:id/national-id` para completar una cédula ausente.

Los roles administrativos no se conceden ni retiran por esta interfaz. Toda asignación
académica se registra en `auth_role_changes` con actor, fecha y roles anteriores/nuevos.
Asignar un perfil no matricula estudiantes, asigna materias ni activa cuentas pendientes.

`POST /api/v1/admissions/availability` comprueba cédula/correo al salir del campo sin
exponer nombres, perfiles ni otros datos. Sus límites persistentes se configuran con
`AVAILABILITY_RATE_LIMIT_MAX` y `AVAILABILITY_RATE_LIMIT_WINDOW`. Esta consulta no
reserva el valor: las restricciones únicas y la validación final siguen siendo obligatorias.

Pruebas de login, selección, revocación, autorización, duplicados y auditoría:
`ACCOUNT_PROFILES_INTEGRATION_TEST=1 go test ./internal/httpapi -run AccountProfiles -count=1`.
Requieren PostgreSQL local migrado, simulan CAPTCHA y eliminan sus propios datos temporales.
# Recuperación de contraseña

El login enlaza a `/recuperar-contrasena`, que solicita la cédula. `POST
/api/v1/auth/forgot-password` recibe `national_id` (5–9 dígitos) y envía mediante
Resend un enlace a la dirección registrada de la cuenta activa. Devuelve solo
`masked_email`, con hasta cuatro caracteres iniciales y el resto oculto; nunca
la dirección completa ni el token. Mostrar esta pista permite distinguir cuentas
activas; los límites persistentes por IP/cédula reducen consultas automatizadas.
Una cédula desconocida recibe un mensaje genérico, sin pistas de correo.

`/restablecer-contrasena#token=…` elimina el secreto de la barra del navegador y
lo conserva solo en memoria. `POST /api/v1/auth/reset-password` recibe `token`,
`password` y `confirm_password`. Exige un mínimo de 8 caracteres Unicode,
sin reglas de composición, con el límite técnico de bcrypt de 72 bytes (sin truncar).
Registro y recuperación comparten esta validación. No se alteran ni bloquean símbolos:
las consultas usan parámetros y reciben el hash, nunca concatenan la contraseña.
Guarda bcrypt, consume el token y revoca todas las
sesiones en una transacción; no activa cuentas deshabilitadas ni modifica roles.
El inicio de sesión se serializa con este cambio para impedir que una contraseña
antigua cree una sesión después de la recuperación.

Configurar en `.env`: `PASSWORD_RESET_TTL=20m`, `PASSWORD_RESET_COOLDOWN=1m`,
`PASSWORD_RESET_RATE_LIMIT_MAX=5`, `PASSWORD_RESET_RATE_LIMIT_WINDOW=15m` y
`PASSWORD_RESET_RESPONSE_DELAY=4s`. Usa `MAIL_FROM`, `RESEND_API_KEY` y
`PUBLIC_APP_URL` existentes. Los enlaces se generan desde ese origen configurado,
no desde cabeceras del cliente. Las solicitudes tienen una espera uniforme y un
plazo de entrega menor; si Resend falla, se conserva el enlace anterior y se
informa del fallo sin registrar tokens, correos o contraseñas.

Pruebas locales con PostgreSQL y Resend simulado:
`PASSWORD_RESET_INTEGRATION_TEST=1 go test ./internal/httpapi`.
Cubren envío, máscara, reenvío, fallo del proveedor, vencimiento, reutilización,
validación de contraseña, bloqueo de cuentas inactivas y revocación de sesiones.
Referencia: [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
