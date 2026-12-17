# Guía Completa de Arquitectura, Flujos y Base de Datos
## Dashboard de Auditoría y Reportes de Ciberseguridad (Spring Boot + Java 21 + MySQL)

Este documento reúne la explicación detallada de todo el funcionamiento interno del proyecto: arquitectura Modelo-Vista-Controlador (MVC) por capas, conexión entre el frontend y el backend, seguridad con Spring Security + JWT de corta vida útil, consultas SQL nativas con Spring Data JPA, modelo relacional en MySQL, referencia polimórfica en auditoría y guía de estudio para la defensa oral.

---

## 1. Objetivo del Proyecto y Requisitos Cumplidos

El sistema es una **API REST con interfaz web de administración (Dashboard SOC)** orientada a administradores de sistemas y auditores de ciberseguridad para:
- Registrar activos de red (servidores, hostnames, direcciones IP, sistemas operativos, versiones y estado de exposición).
- Centralizar resultados de escaneos de vulnerabilidades (Nessus, OpenVAS, etc.).
- Mantener un catálogo de vulnerabilidades conocidas (**CVEs**) con puntajes **CVSS** y guías de remediación.
- Auditar de forma trazable cada acción de seguridad en **MySQL**.

### Cumplimiento de los 3 ejes técnicos principales

| Eje Técnico | Implementación en el Proyecto | Archivos Clave |
| :--- | :--- | :--- |
| **Spring Security + JWT** | Autenticación forzada en todos los endpoints `/api/**` (stateless, sin cookies). Tokens firmados con HMAC-SHA256 y **vida útil muy corta de 5 minutos (`300000 ms`)** por la alta sensibilidad del acceso administrativo. Control de roles (`ROLE_ADMIN`, `ROLE_AUDITOR`, `ROLE_OPERATOR`). | `SecurityConfig.java`, `JwtTokenProvider.java`, `JwtAuthenticationFilter.java`, `JwtAuthenticationEntryPoint.java` |
| **Spring Data JPA (`@Query` nativas)** | Repositorios con consultas SQL nativas (`nativeQuery = true`) optimizadas con índices para filtrar rápidamente servidores expuestos a internet, sistemas operativos desactualizados, riesgo crítico combinado y agregaciones. | `ServerAssetRepository.java`, `VulnerabilityFindingRepository.java`, `SecurityAuditLogRepository.java` |
| **MySQL (Tablas de Auditoría)** | Auditoría en **dos niveles**: (1) Campos de trazabilidad directa en `vulnerability_findings` (quién reportó, cuándo, IP origen, quién mitigó, cuándo y desde qué IP) y (2) Bitácora central forense en `security_audit_logs` con referencia polimórfica. | `VulnerabilityFinding.java`, `SecurityAuditLog.java`, `ClientIpUtil.java`, `SecurityAuditLogService.java` |

---

## 2. Arquitectura Modelo-Vista-Controlador (MVC) por Capas

En aplicaciones web tradicionales, la "Vista" era un HTML generado en el servidor. En una **API REST moderna con Spring Boot**, el patrón MVC se organiza como una **arquitectura por capas desacoplada**, donde la respuesta del backend es JSON y el frontend web (`static/`) actúa como consumidor visual.

```mermaid
flowchart LR
    subgraph Cliente["1. VISTA / CLIENTE"]
        Web["Dashboard Web (index.html + app.js)"]
        Swagger["Swagger UI (/swagger-ui.html)"]
    end

    subgraph Seguridad["2. CAPA DE SEGURIDAD"]
        Filter["JwtAuthenticationFilter"]
    end

    subgraph Controlador["3. CONTROLADOR (Controller)"]
        Ctrl["AuthController, ServerAssetController, VulnerabilityFindingController, etc."]
    end

    subgraph Servicio["4. SERVICIO (Logica de Negocio)"]
        Svc["AuthService, ServerAssetService, VulnerabilityFindingService, SecurityAuditLogService"]
    end

    subgraph Modelo["5. MODELO (JPA + DTOs)"]
        Repo["Repositorios JPA (@Query nativas)"]
        Ent["Entidades (@Entity) + DTOs"]
    end

    subgraph BD["6. PERSISTENCIA"]
        MySQL[("MySQL: cybersec_dashboard_db")]
    end

    Cliente -->|"HTTP + Authorization: Bearer JWT"| Filter
    Filter -->|"Usuario autenticado"| Ctrl
    Ctrl -->|"DTO Request validado"| Svc
    Svc -->|"Reglas de negocio + Auditoria"| Repo
    Repo <-->|"SQL / SQL Nativo"| MySQL
    Repo --> Ent
    Ent -->|"DTO Response"| Svc
    Svc --> Ctrl
    Ctrl -->|"HTTP 200/201 + JSON"| Cliente
```

### Estructura de paquetes y responsabilidad de cada capa

```text
src/main/
├── java/com/iesmb/cybersec/
│   ├── CybersecurityDashboardApplication.java   # Punto de entrada (@SpringBootApplication)
│   ├── config/                                  # Configuraciones globales
│   │   ├── SecurityConfig.java                  # Reglas HTTP, CORS, Stateless, BCrypt, filtro JWT
│   │   ├── OpenApiConfig.java                   # Configuración de Swagger UI con Bearer Auth
│   │   └── DataInitializer.java                 # Sembrado inicial automático (usuarios, CVEs, servidores)
│   ├── security/                                # Infraestructura de autenticación
│   │   ├── jwt/
│   │   │   ├── JwtTokenProvider.java            # Crea, firma y valida tokens JWT (expiración 5 min)
│   │   │   ├── JwtAuthenticationFilter.java     # Intercepta cada request y lee el header Bearer
│   │   │   └── JwtAuthenticationEntryPoint.java # Responde 401 Unauthorized en JSON si no hay token válido
│   │   └── user/
│   │       ├── CustomUserDetails.java           # Adapta la entidad User al contrato de Spring Security
│   │       └── CustomUserDetailsService.java    # Carga el usuario desde MySQL por username
│   ├── model/
│   │   ├── entity/                              # Entidades JPA mapeadas 1 a 1 con tablas MySQL
│   │   └── enums/                               # Valores fijos (Role, Severity, Environment, etc.)
│   ├── dto/
│   │   ├── request/                             # Objetos de entrada validados con @Valid
│   │   ├── response/                            # Objetos de salida JSON (ocultan detalles internos)
│   │   └── projection/                          # Interfaz OsCountProjection para agregaciones SQL
│   ├── repository/                              # Interfaces JpaRepository + consultas @Query nativas
│   ├── service/                                 # Lógica de negocio, transacciones y auditoría
│   ├── controller/                              # Endpoints REST (@RestController) y @PreAuthorize
│   ├── exception/                               # Excepciones personalizadas y GlobalExceptionHandler
│   └── util/
│       └── ClientIpUtil.java                    # Extrae y normaliza la IP real del cliente
└── resources/
    ├── application.properties                   # Puerto, MySQL, Hibernate, secreto y tiempo JWT
    └── static/                                  # Frontend liviano servido por Spring Boot
        ├── index.html                           # Interfaz visual (Login, Dashboard, Pestañas, Modales)
        ├── css/styles.css                       # Tema oscuro estilo SOC sin dependencias externas
        └── js/app.js                            # Lógica del cliente con fetch(), JWT y temporizador
```

### ¿Por qué se usan DTOs (`request` y `response`) en lugar de devolver las Entidades directamente?
1. **Seguridad:** Evita exponer campos sensibles como `password` (aunque lleve `@JsonIgnore`) o estructuras internas de la base de datos.
2. **Prevención de bucles infinitos:** Las entidades con relaciones bidireccionales (`ServerAsset` ↔ `VulnerabilityFinding`) pueden causar recursión infinita al serializar a JSON si no se controla con DTOs.
3. **Validación limpia:** Las anotaciones `@NotBlank`, `@Pattern`, `@Min`, `@Max` viven en los DTOs de entrada (`*Request`), separando las reglas de la API de las reglas de persistencia.
4. **Respuestas a medida:** Por ejemplo, `VulnerabilityFindingResponse` aplana datos del servidor (`serverHostname`, `serverIp`) y del CVE (`cveCode`, `severity`, `cvssScore`) en un objeto cómodo para el frontend.

---

## 3. Conexión entre el Frontend y el Backend

El frontend vive dentro de `src/main/resources/static/` y es servido por el **mismo servidor Tomcat embebido** de Spring Boot en `http://localhost:8080/`. No requiere Node.js ni servidores adicionales, y elimina problemas de CORS en desarrollo local.

```mermaid
flowchart LR
    Browser["Navegador Web"]
    Static["Spring Boot (/static)"]
    Filter["JwtAuthenticationFilter"]
    Ctrl["Controllers (/api/**)"]

    Browser -->|"1. GET / (sin token)"| Static
    Static -->|"index.html + styles.css + app.js"| Browser
    Browser -->|"2. POST /api/auth/login {username, password}"| Ctrl
    Ctrl -->|"200 OK {token, expiresInSeconds: 300, role}"| Browser
    Browser -->|"3. fetch('/api/...') + Authorization: Bearer TOKEN"| Filter
    Filter -->|"Valido -> pasa al Controller"| Ctrl
    Filter -.->|"Invalido o expirado -> 401"| Browser
    Ctrl -->|"JSON de respuesta"| Browser
```

### Cómo funciona `app.js` internamente
1. **Carga inicial sin sesión:**
   - Al entrar a `http://localhost:8080/`, `SecurityConfig.java` permite la carga pública de `/`, `/index.html`, `/css/**` y `/js/**`.
   - `app.js` ejecuta `restoreSession()` buscando la clave `cybersec_session` en `sessionStorage`.
   - Si no existe o ya venció (`expiresAt <= Date.now()`), muestra únicamente la vista `#login-view`.
2. **Función puente centralizada `apiFetch(url, options)`:**
   - **Todas** las peticiones a la API pasan por esta función.
   - Adjunta automáticamente `Content-Type: application/json` y, si hay sesión activa, la cabecera `Authorization: Bearer <token>`.
   - Si el backend responde **`401 Unauthorized`** en cualquier petición (por ejemplo, si el token expiró tras 5 minutos), `apiFetch` cierra sesión automáticamente (`logout(...)`), limpia `sessionStorage` y devuelve al usuario al login con el aviso de expiración.
3. **Temporizador regresivo del JWT (`startJwtCountdown()`):**
   - Al iniciar sesión, calcula `expiresAt = Date.now() + (expiresInSeconds * 1000)`.
   - Un `setInterval` cada 1 segundo actualiza el reloj `05:00` en la barra superior.
   - Cuando falta menos de 1 minuto (`<= 60s`), el indicador cambia a rojo (`.expiring`).
   - Al llegar a `00:00`, fuerza el cierre de sesión en pantalla.
4. **Adaptación visual por Rol:**
   - El frontend lee `state.role` devuelto por el login para adaptar la interfaz (por ejemplo, oculta el botón *+ Registrar Servidor* o *Mitigar* si el usuario es `ROLE_AUDITOR`, y avisa si un `ROLE_OPERATOR` intenta ver la pestaña de *Auditoría Forense*).
   - **Importante:** Ocultar botones en el frontend es solo por experiencia de usuario; la **seguridad real** siempre la aplica el backend mediante `@PreAuthorize` (si alguien intenta llamar al endpoint por Postman/Swagger sin permiso, Spring Security responde `403 Forbidden`).

---

## 4. Seguridad en Profundidad: Spring Security 6 + JWT

### ¿Por qué Stateless + JWT de vida útil corta?
- **Stateless (`SessionCreationPolicy.STATELESS`):** El servidor no guarda sesiones en memoria RAM (`JSESSIONID`). Cada petición HTTP debe demostrar su identidad trayendo su propio token JWT firmado.
- **Vida útil corta (`security.jwt.expiration-ms=300000`, 5 minutos):** Dado que esta API administra inventario de servidores críticos, IPs internas y vulnerabilidades explotables, un token robado de larga duración sería un riesgo grave. Con 5 minutos de expiración se reduce drásticamente la ventana de ataque.

### Ciclo de vida de un Token JWT en tu proyecto
1. **Generación (`JwtTokenProvider.generateToken`):**
   - **Header:** Algoritmo HMAC-SHA256 (`HS256`).
   - **Payload (Claims):** `sub` (username), `roles` (lista de roles), `iat` (fecha de emisión) y `exp` (emisión + 300 segundos).
   - **Signature:** Firma criptográfica generada con la clave `security.jwt.secret` de `application.properties`.
2. **Validación en cada request (`JwtAuthenticationFilter`):**
   - Hereda de `OncePerRequestFilter` (se ejecuta exactamente una vez por cada petición HTTP).
   - Extrae el texto posterior a `"Bearer "` del header `Authorization`.
   - Llama a `tokenProvider.validateToken(jwt)`: verifica firma criptográfica, formato y que `exp` no haya vencido.
   - Si es válido, carga los datos del usuario desde `CustomUserDetailsService` y guarda un `UsernamePasswordAuthenticationToken` en `SecurityContextHolder`.
3. **Rechazo ante falta o expiración (`JwtAuthenticationEntryPoint`):**
   - Si un endpoint protegido se invoca sin token o con token expirado/adulterado, intercepta el error y construye un JSON uniforme con código HTTP `401 Unauthorized`.

### Matriz de Roles y Permisos (RBAC con `@PreAuthorize`)

| Funcionalidad / Endpoint | `ROLE_ADMIN` | `ROLE_AUDITOR` | `ROLE_OPERATOR` |
| :--- | :---: | :---: | :---: |
| Ver servidores y filtros nativos (`GET /api/servers/**`) | ✅ | ✅ | ✅ |
| Registrar / Actualizar servidor (`POST/PUT /api/servers`) | ✅ | ❌ (403) | ✅ |
| Eliminar servidor (`DELETE /api/servers/{id}`) | ✅ | ❌ (403) | ❌ (403) |
| Ver catálogo de CVEs (`GET /api/cves/**`) | ✅ | ✅ | ✅ |
| Registrar nuevo CVE (`POST /api/cves`) | ✅ | ✅ | ❌ (403) |
| Registrar y ver escaneos (`POST/GET /api/scans`) | ✅ | ✅ | ✅ |
| Ver y reportar vulnerabilidades (`GET/POST /api/findings`) | ✅ | ✅ | ✅ |
| Mitigar vulnerabilidad (`PUT /api/findings/{id}/mitigate`) | ✅ | ❌ (403) | ✅ |
| Ver logs de auditoría forense (`GET /api/audit-logs/**`) | ✅ | ✅ | ❌ (403) |
| Ver métricas del dashboard (`GET /api/dashboard/metrics`) | ✅ | ✅ | ✅ |

---

## 5. Flujos Completos del Programa (Paso a Paso)

### Flujo A: Arranque del Sistema y Sembrado (`DataInitializer`)
1. `CybersecurityDashboardApplication.main()` arranca el contexto de Spring Boot.
2. Spring Data JPA conecta a `jdbc:mysql://localhost:3306/cybersec_dashboard_db` y Hibernate sincroniza las 6 tablas.
3. Al finalizar el arranque, Spring ejecuta `DataInitializer.run()` (implementa `CommandLineRunner`):
   - Si `userRepository.count() > 0`, no hace nada (evita duplicar datos en reinicios).
   - Si está vacía, crea:
     - **3 usuarios** con contraseñas encriptadas en BCrypt: `admin` (`Admin123!`), `auditor` (`Auditor123!`), `operator` (`Operator123!`).
     - **5 CVEs reales:** `CVE-2021-44228` (Log4Shell), `CVE-2017-0144` (EternalBlue), `CVE-2024-3094` (XZ Utils), `CVE-2023-44487` (HTTP/2 Rapid Reset), `CVE-2023-22515` (Confluence).
     - **5 servidores:** combinaciones de públicos/internos y SO actualizados/obsoletos (`Ubuntu 22.04`, `CentOS 7.9`, `Windows Server 2008 R2`, `Debian 12`, `Ubuntu 20.04`).
     - **2 escaneos** (Nessus y OpenVAS), **4 hallazgos** (3 activos y 1 ya mitigado) y **3 logs forenses** iniciales.

### Flujo B: Login y Emisión del JWT
```mermaid
sequenceDiagram
    autonumber
    actor Usuario
    participant Front as Frontend (app.js)
    participant AuthCtrl as AuthController
    participant AuthSvc as AuthService
    participant AuthMgr as AuthenticationManager
    participant Jwt as JwtTokenProvider
    participant Audit as SecurityAuditLogService
    participant DB as MySQL

    Usuario->>Front: Ingresa usuario y password
    Front->>AuthCtrl: POST /api/auth/login (JSON)
    AuthCtrl->>AuthSvc: login(loginRequest, httpRequest)
    AuthSvc->>AuthMgr: authenticate(username, password)
    AuthMgr->>DB: SELECT * FROM users WHERE username = ?
    Note over AuthMgr: Compara hash BCrypt
    AuthMgr-->>AuthSvc: Authentication OK
    AuthSvc->>Jwt: generateToken(authentication)
    Jwt-->>AuthSvc: Token JWT (expira en 300s)
    AuthSvc->>Audit: logEvent(USER_LOGIN_SUCCESS, username, clientIp)
    Audit->>DB: INSERT INTO security_audit_logs
    AuthSvc-->>AuthCtrl: AuthResponse (token, 300s, role)
    AuthCtrl-->>Front: HTTP 200 OK + JSON
    Front->>Front: Guarda en sessionStorage + inicia reloj 05:00
```

### Flujo C: Reporte y Mitigación de una Vulnerabilidad (Auditoría Completa)
```mermaid
sequenceDiagram
    autonumber
    actor Usuario as Admin / Auditor / Operador
    participant Filter as JwtAuthenticationFilter
    participant Ctrl as VulnerabilityFindingController
    participant Svc as VulnerabilityFindingService
    participant IpUtil as ClientIpUtil
    participant Audit as SecurityAuditLogService
    participant DB as MySQL

    Usuario->>Filter: POST /api/findings (Bearer JWT + serverId, cveCode, port)
    Filter->>Filter: Valida firma y vigencia del JWT (5 min)
    Filter->>Ctrl: Peticion autorizada (username en SecurityContext)
    Ctrl->>Svc: reportVulnerability(request, username, httpRequest)
    Svc->>IpUtil: getClientIp(httpRequest)
    IpUtil-->>Svc: IP de origen normalizada (ej: 127.0.0.1)
    Svc->>DB: Verifica Server, CVE y duplicado activo (SQL nativo)
    Svc->>DB: INSERT INTO vulnerability_findings (reported_by, reported_at, reporter_ip)
    Svc->>Audit: logEvent(VULNERABILITY_REPORTED, ...)
    Audit->>DB: INSERT INTO security_audit_logs
    Svc-->>Ctrl: VulnerabilityFindingResponse
    Ctrl-->>Usuario: HTTP 201 Created + JSON
```

Cuando luego un `ROLE_ADMIN` o `ROLE_OPERATOR` presiona **Mitigar**:
1. El frontend envía `PUT /api/findings/{id}/mitigate` con `{ "mitigationNotes": "..." }`.
2. `VulnerabilityFindingService.mitigateVulnerability()` verifica que el hallazgo exista y no esté ya en estado `MITIGATED`.
3. Actualiza el registro en `vulnerability_findings` cambiando `status = MITIGATED` y grabando `mitigated_by`, `mitigated_at`, `mitigator_ip` y `mitigation_notes`.
4. Registra el evento `VULNERABILITY_MITIGATED` en `security_audit_logs`.
5. El frontend recarga métricas, servidores, hallazgos y auditoría para reflejar el cambio en tiempo real.

### Flujo D: Detección de IP de Origen (`ClientIpUtil`)
Cada operación crítica llama a `ClientIpUtil.getClientIp(HttpServletRequest)`:
1. Revisa en orden cabeceras de proxy (`X-Forwarded-For`, `Proxy-Client-IP`, `WL-Proxy-Client-IP`, etc.). Si `X-Forwarded-For` contiene varias IPs separadas por coma, toma la primera.
2. Si no hay cabeceras de proxy, usa `request.getRemoteAddr()`.
3. Si llega la dirección de loopback IPv6 (`0:0:0:0:0:0:0:1` o `::1`), la normaliza a `127.0.0.1` para mayor claridad en los reportes.

### Flujo E: Manejo Centralizado de Errores (`GlobalExceptionHandler`)
Cualquier excepción lanzada en controladores o servicios es capturada por `@RestControllerAdvice` en `GlobalExceptionHandler.java`, garantizando respuestas JSON consistentes con `timestamp`, `status`, `error`, `message` y `path`:
- `ResourceNotFoundException` ➔ `404 Not Found`
- `BadRequestException` ➔ `400 Bad Request`
- `MethodArgumentNotValidException` (fallos de `@Valid`) ➔ `400 Bad Request` + mapa `fieldErrors` con el error de cada campo
- `BadCredentialsException` ➔ `401 Unauthorized`
- `AccessDeniedException` (fallo de `@PreAuthorize`) ➔ `403 Forbidden`
- `Exception` genérica ➔ `500 Internal Server Error`

---

## 6. Base de Datos MySQL: Esquema, Tablas y Relaciones

La base de datos `cybersec_dashboard_db` cuenta con **6 tablas**. La tabla central de negocio es `vulnerability_findings`.

```mermaid
erDiagram
    servers {
        BIGINT id PK
        VARCHAR hostname UK
        VARCHAR ip_address
        VARCHAR mac_address
        VARCHAR operating_system
        VARCHAR os_version
        VARCHAR environment
        BOOLEAN is_exposed
        BOOLEAN is_outdated_os
        VARCHAR status
        VARCHAR location
        TEXT description
        DATETIME created_at
        DATETIME updated_at
    }

    cves {
        BIGINT id PK
        VARCHAR cve_code UK
        VARCHAR title
        TEXT description
        DOUBLE cvss_score
        VARCHAR severity
        DATE published_date
        TEXT remediation_guide
        DATETIME created_at
    }

    vulnerability_scans {
        BIGINT id PK
        VARCHAR scan_code UK
        VARCHAR scanner_tool
        VARCHAR status
        VARCHAR target_range
        VARCHAR scanned_by
        VARCHAR source_ip
        DATETIME started_at
        DATETIME finished_at
        TEXT summary
        DATETIME created_at
    }

    vulnerability_findings {
        BIGINT id PK
        BIGINT server_id FK
        BIGINT cve_id FK
        BIGINT scan_id FK
        INT port
        VARCHAR protocol
        VARCHAR status
        VARCHAR reported_by
        DATETIME reported_at
        VARCHAR reporter_ip
        VARCHAR mitigated_by
        DATETIME mitigated_at
        VARCHAR mitigator_ip
        TEXT mitigation_notes
        DATETIME created_at
        DATETIME updated_at
    }

    users {
        BIGINT id PK
        VARCHAR username UK
        VARCHAR password
        VARCHAR email UK
        VARCHAR full_name
        VARCHAR role
        BOOLEAN enabled
        DATETIME created_at
    }

    security_audit_logs {
        BIGINT id PK
        VARCHAR event_type
        VARCHAR action
        VARCHAR performed_by
        VARCHAR source_ip
        VARCHAR target_entity
        VARCHAR target_id
        TEXT details
        DATETIME timestamp
    }

    servers ||--o{ vulnerability_findings : "posee (1 a N)"
    cves ||--o{ vulnerability_findings : "aparece en (1 a N)"
    vulnerability_scans |o--o{ vulnerability_findings : "detecta (0..1 a N)"
```

### Explicación de cada tabla y relación

1. **`servers` (Activos de red):**
   - Registra cada servidor de la infraestructura.
   - Posee índices en `hostname`, `ip_address`, `is_exposed` e `is_outdated_os` para acelerar las consultas nativas de filtrado.
   - **Relación `1:N` con `vulnerability_findings`:** Un servidor puede tener muchos hallazgos; si se elimina el servidor, `cascade = CascadeType.ALL, orphanRemoval = true` elimina sus hallazgos.

2. **`cves` (Catálogo de vulnerabilidades conocidas):**
   - Almacena cada CVE único (`cve_code` como `CVE-2021-44228`), puntaje `cvss_score` (0.0 a 10.0), severidad (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) y guía de remediación.
   - **Relación `1:N` con `vulnerability_findings`:** Un mismo CVE puede afectar a múltiples servidores.

3. **`vulnerability_scans` (Sesiones de escaneo):**
   - Centraliza ejecuciones de herramientas como Nessus u OpenVAS (`scan_code`, `scanner_tool`, `target_range`, `scanned_by`, `source_ip`).
   - **Relación `0..1:N` con `vulnerability_findings`:** Un hallazgo puede provenir de un escaneo (`scan_id` con valor) o haberse reportado manualmente (`scan_id = NULL`).

4. **`vulnerability_findings` (Tabla pivote enriquecida con auditoría):**
   - Une un **servidor** (`server_id`), un **CVE** (`cve_id`) y opcionalmente un **escaneo** (`scan_id`), indicando puerto, protocolo y estado (`DETECTED`, `IN_REVIEW`, `MITIGATED`, `FALSE_POSITIVE`).
   - Incorpora el **Nivel 1 de Auditoría:** quién reportó, cuándo y desde qué IP (`reported_by`, `reported_at`, `reporter_ip`), y al remediarse, quién mitigó, cuándo, desde qué IP y qué hizo (`mitigated_by`, `mitigated_at`, `mitigator_ip`, `mitigation_notes`).

5. **`users` (Cuentas y Roles de acceso):**
   - Almacena usuarios con contraseña hasheada con **BCrypt** y rol (`ROLE_ADMIN`, `ROLE_AUDITOR`, `ROLE_OPERATOR`).
   - **¿Por qué NO tiene FK hacia las tablas de auditoría?** Por diseño de seguridad forense: se guarda el `username` como texto plano en los logs para que, si una cuenta de usuario es dada de baja en el futuro, el registro histórico de auditoría **no se pierda ni falle por integridad referencial**.

6. **`security_audit_logs` (Bitácora Forense Central - Nivel 2 de Auditoría):**
   - Registra todo evento transversal del sistema (`USER_LOGIN_SUCCESS`, `USER_LOGIN_FAILED`, `SERVER_REGISTERED`, `SERVER_UPDATED`, `SERVER_DELETED`, `CVE_REGISTERED`, `SCAN_COMPLETED`, `VULNERABILITY_REPORTED`, `VULNERABILITY_MITIGATED`).

### ¿Qué es la Referencia Polimórfica en `security_audit_logs`?
En lugar de crear 5 columnas de clave foránea distintas (`server_id`, `finding_id`, `cve_id`, `scan_id`, `user_id`) donde 4 siempre quedarían en `NULL`, la tabla utiliza solo **2 columnas**:
- **`target_entity`**: indica qué tipo de entidad fue afectada (`"SERVER"`, `"FINDING"`, `"CVE"`, `"SCAN"`, `"AUTH"`, `"USER"`).
- **`target_id`**: guarda el identificador exacto de ese registro (`"2"`, `"1"`, `"CVE-2021-44228"`, `"admin"`).

Ejemplo de filas reales en `security_audit_logs`:

| `event_type` | `performed_by` | `source_ip` | `target_entity` | `target_id` | Interpretación |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SERVER_REGISTERED` | `admin` | `127.0.0.1` | `SERVER` | `2` | El usuario `admin` registró el servidor #2 |
| `VULNERABILITY_REPORTED` | `auditor` | `192.168.10.55` | `FINDING` | `1` | El usuario `auditor` reportó el hallazgo #1 |
| `CVE_REGISTERED` | `admin` | `127.0.0.1` | `CVE` | `CVE-2021-44228` | Se dio de alta el CVE Log4Shell |
| `USER_LOGIN_SUCCESS` | `admin` | `127.0.0.1` | `AUTH` | `admin` | Inicio de sesión exitoso de `admin` |

**Ventajas clave:**
1. Una sola tabla audita cualquier entidad actual o futura sin alterar su estructura.
2. Si se elimina un servidor de la tabla `servers`, su rastro en `security_audit_logs` permanece intacto (inmutabilidad forense).

---

## 7. Consultas SQL Nativas (`@Query(nativeQuery = true)`) Explicadas

Se usaron consultas SQL nativas para explotar directamente los índices de MySQL y ejecutar filtros y `JOIN` críticos con máxima eficiencia:

### En `ServerAssetRepository`
1. **Activos expuestos a internet (`findExposedServersNative`):**
   ```sql
   SELECT s.* FROM servers s WHERE s.is_exposed = 1 ORDER BY s.hostname ASC
   ```
2. **Sistemas operativos desactualizados (`findOutdatedOsServersNative`):**
   ```sql
   SELECT s.* FROM servers s WHERE s.is_outdated_os = 1 ORDER BY s.operating_system ASC, s.os_version ASC
   ```
3. **Riesgo combinado: expuestos + SO obsoleto (`findExposedAndOutdatedServersNative`):**
   ```sql
   SELECT s.* FROM servers s WHERE s.is_exposed = 1 AND s.is_outdated_os = 1 ORDER BY s.hostname ASC
   ```
4. **Riesgo crítico: expuestos con vulnerabilidades CRITICAL activas (`findExposedServersWithCriticalVulnerabilitiesNative`):**
   ```sql
   SELECT DISTINCT s.* FROM servers s
   INNER JOIN vulnerability_findings vf ON s.id = vf.server_id
   INNER JOIN cves c ON vf.cve_id = c.id
   WHERE s.is_exposed = 1 AND c.severity = 'CRITICAL' AND vf.status = 'DETECTED'
   ORDER BY s.hostname ASC
   ```
5. **Distribución de sistemas operativos (`countServersByOsNative`):**
   ```sql
   SELECT operating_system AS osName, COUNT(*) AS count FROM servers GROUP BY operating_system ORDER BY count DESC
   ```
   *(Mapeada automáticamente a la interfaz de proyección `OsCountProjection` sin instanciar entidades completas).*
6. **Búsqueda por prefijo de subred (`findByIpSubnetNative`):**
   ```sql
   SELECT s.* FROM servers s WHERE s.ip_address LIKE CONCAT(:ipPrefix, '%') ORDER BY s.ip_address ASC
   ```

### En `VulnerabilityFindingRepository`
- `findActiveByServerIdNative`: Vulnerabilidades activas (`DETECTED`) de un servidor ordenadas por fecha.
- `findUnmitigatedBySeverityNative`: `INNER JOIN` con `cves` para traer hallazgos sin mitigar de una severidad puntual (`CRITICAL`, `HIGH`, etc.).
- `findMitigatedFindingsNative`: Historial completo de vulnerabilidades ya mitigadas ordenadas por `mitigated_at DESC`.
- `findByReporterIpNative`: Rastreo forense de todos los hallazgos cargados desde una IP específica.
- `countActiveDuplicateFindingsNative`: Evita registrar dos veces la misma vulnerabilidad activa en el mismo servidor y puerto.

### En `SecurityAuditLogRepository`
- `findRecentEventsNative(limit)`: Últimos `N` eventos ordenados cronológicamente (`ORDER BY timestamp DESC LIMIT :limit`).
- `findByEventTypeNative(eventType)`: Filtra por tipo de evento.
- `findBySourceIpNative(sourceIp)`: Rastrea toda la actividad realizada desde una dirección IP.
- `findByPerformedByNative(performedBy)`: Rastrea todas las acciones de un usuario específico.

---

## 8. Catálogo Completo de Endpoints REST

| Módulo | Método | Endpoint | Seguridad | Descripción |
| :--- | :---: | :--- | :--- | :--- |
| **Auth** | `POST` | `/api/auth/login` | Público | Autentica credenciales y devuelve JWT (300s) |
| **Auth** | `POST` | `/api/auth/register` | Público | Registra un nuevo usuario |
| **Auth** | `GET` | `/api/auth/me` | Autenticado | Devuelve usuario y roles actuales |
| **Servidores** | `GET` | `/api/servers` | JWT | Lista todos los servidores |
| **Servidores** | `GET` | `/api/servers/{id}` | JWT | Obtiene un servidor por ID |
| **Servidores** | `POST` | `/api/servers` | `ADMIN`, `OPERATOR` | Registra un nuevo servidor y audita |
| **Servidores** | `PUT` | `/api/servers/{id}` | `ADMIN`, `OPERATOR` | Actualiza un servidor y audita |
| **Servidores** | `DELETE` | `/api/servers/{id}` | `ADMIN` | Elimina un servidor y audita |
| **Servidores** | `GET` | `/api/servers/exposed` | JWT | Filtro SQL nativo: activos expuestos |
| **Servidores** | `GET` | `/api/servers/outdated-os` | JWT | Filtro SQL nativo: SO desactualizado |
| **Servidores** | `GET` | `/api/servers/exposed-and-outdated` | JWT | Filtro SQL nativo: riesgo combinado |
| **Servidores** | `GET` | `/api/servers/critical-risk` | JWT | Filtro SQL nativo JOIN: expuestos con CVE crítico |
| **Servidores** | `GET` | `/api/servers/subnet/{prefix}` | JWT | Filtro SQL nativo por prefijo de IP |
| **CVEs** | `GET` | `/api/cves` | JWT | Lista catálogo completo de CVEs |
| **CVEs** | `GET` | `/api/cves/{cveCode}` | JWT | Busca un CVE por código |
| **CVEs** | `GET` | `/api/cves/severity/{severity}` | JWT | Filtra CVEs por severidad (SQL nativo) |
| **CVEs** | `POST` | `/api/cves` | `ADMIN`, `AUDITOR` | Agrega un nuevo CVE y audita |
| **Escaneos** | `GET` | `/api/scans` | JWT | Lista historial de escaneos |
| **Escaneos** | `GET` | `/api/scans/{id}` | JWT | Detalle de un escaneo |
| **Escaneos** | `POST` | `/api/scans` | `ADMIN`, `AUDITOR`, `OPERATOR` | Registra un escaneo y audita |
| **Hallazgos** | `GET` | `/api/findings` | JWT | Lista todos los hallazgos |
| **Hallazgos** | `GET` | `/api/findings/{id}` | JWT | Detalle de un hallazgo |
| **Hallazgos** | `POST` | `/api/findings` | `ADMIN`, `AUDITOR`, `OPERATOR` | Reporta vulnerabilidad (audita usuario + IP) |
| **Hallazgos** | `PUT` | `/api/findings/{id}/mitigate` | `ADMIN`, `OPERATOR` | Mitiga vulnerabilidad (audita usuario + fecha + IP + notas) |
| **Hallazgos** | `GET` | `/api/findings/server/{serverId}/active` | JWT | Hallazgos activos de un servidor (SQL nativo) |
| **Hallazgos** | `GET` | `/api/findings/severity/{severity}/unmitigated` | JWT | Hallazgos activos por severidad (SQL nativo) |
| **Hallazgos** | `GET` | `/api/findings/mitigated` | JWT | Historial de mitigaciones (SQL nativo) |
| **Hallazgos** | `GET` | `/api/findings/reporter-ip/{ip}` | JWT | Hallazgos reportados desde una IP (SQL nativo) |
| **Auditoría** | `GET` | `/api/audit-logs/recent?limit=50` | `ADMIN`, `AUDITOR` | Últimos `N` eventos forenses |
| **Auditoría** | `GET` | `/api/audit-logs/event-type/{eventType}` | `ADMIN`, `AUDITOR` | Filtra auditoría por tipo de evento |
| **Auditoría** | `GET` | `/api/audit-logs/source-ip/{sourceIp}` | `ADMIN`, `AUDITOR` | Filtra auditoría por IP de origen |
| **Auditoría** | `GET` | `/api/audit-logs/user/{username}` | `ADMIN`, `AUDITOR` | Filtra auditoría por usuario |
| **Dashboard** | `GET` | `/api/dashboard/metrics` | JWT | Resumen consolidado de métricas de seguridad |

---

## 9. Guía de Ejecución y Solución de Problemas Comunes

### Puesta en marcha
1. En **XAMPP Control Panel**, encender **únicamente MySQL** (puerto `3306`). No encender Tomcat de XAMPP.
2. En **IntelliJ IDEA**, ejecutar `CybersecurityDashboardApplication.java` (botón Play ▶️) o por terminal:
   ```powershell
   .\mvnw.cmd spring-boot:run
   ```
3. Interfaces disponibles:
   - **Dashboard Web (Frontend):** `http://localhost:8080/`
   - **Documentación Swagger UI:** `http://localhost:8080/swagger-ui.html`

### Si aparece `Port 8080 was already in use`
Ocurre cuando un proceso Java anterior quedó abierto en segundo plano. Se libera con:
```powershell
Stop-Process -Id (Get-NetTCPConnection -LocalPort 8080).OwningProcess -Force
```

### Ejecutar las pruebas automatizadas
```powershell
.\mvnw.cmd test
```
Valida `AuthControllerIntegrationTest` (rechazo 401 sin token, login con JWT de 300s, rechazo de credenciales inválidas) y `NativeQueryRepositoriesTest` (consultas nativas de servidores, campos de auditoría y logs forenses).

---

## 10. Preguntas Frecuentes para la Defensa Oral

1. **¿Por qué usaron JWT en lugar de sesiones tradicionales con cookies?**
   Porque una API REST debe ser *stateless* (sin estado en el servidor). El token firmado permite escalar el backend, consumir la API desde múltiples clientes (navegador, Swagger, scripts de escaneo) y verificar la identidad y roles en cada petición sin almacenar sesiones en RAM.

2. **¿Por qué el token expira en solo 5 minutos?**
   Por el principio de mínimo privilegio y reducción de superficie de ataque: el sistema gestiona activos críticos e información sensible sobre vulnerabilidades explotables (CVEs). Si un token es interceptado, su ventana de uso malicioso es mínima.

3. **¿Cómo sabe el backend quién hizo una acción y desde qué IP?**
   El usuario se extrae directamente del token JWT validado por Spring Security (`Authentication.getName()`), nunca se confía en un campo enviado en el JSON del body. La dirección IP se obtiene del `HttpServletRequest` a través de `ClientIpUtil`.

4. **¿Por qué se usaron consultas `@Query(nativeQuery = true)` en lugar de solo métodos derivados de JPA?**
   Porque las consultas nativas permiten controlar exactamente el SQL enviado a MySQL, aprovechar índices en `is_exposed` e `is_outdated_os`, realizar `JOIN` multitable con `DISTINCT` para detectar riesgo crítico y ejecutar agregaciones `GROUP BY` sin cargar entidades innecesarias.

5. **¿Qué diferencia hay entre la auditoría en `vulnerability_findings` y la tabla `security_audit_logs`?**
   `vulnerability_findings` guarda el ciclo de vida puntual de cada vulnerabilidad (quién la detectó y quién la mitigó con su evidencia). `security_audit_logs` es la bitácora forense transversal que registra **todo** lo que ocurre en la plataforma (logins, altas/bajas de servidores, CVEs, reportes y mitigaciones) usando referencia polimórfica (`target_entity` + `target_id`).

6. **¿Cómo se protege el proyecto si el frontend oculta un botón pero alguien igual envía la petición por Postman?**
   La seguridad real está en el backend: `SecurityConfig` exige un JWT válido en todo `/api/**` y cada controlador valida los roles mediante `@PreAuthorize`. Sin el rol adecuado, Spring Security rechaza la petición con `403 Forbidden` antes de ejecutar el método.
