Spring Boot Authorization Server — Central Identity and Role Management
A state-of-the-art authentication, authorization, and central identity provider built on Spring Boot 3.5.14 and Spring Security OAuth2 Authorization Server (v1.5.7). This service operates as a central OIDC/OAuth2 authentication server with support for flexible user management, hybrid role routing (local database vs. external APIs), resilience patterns, and virtual threads for extreme scalability.

🚀 Key Features
Standard OAuth2 & OpenID Connect (OIDC): Serves standard endpoints for authorization, tokens, consent, userinfo, and JWK keysets.
Virtual Threads: Built for Java 21+ with spring.threads.virtual.enabled to maximize asynchronous throughput.
Robust Security & Token Management:
Refresh Token Rotation (RTR): Mitigates replay attacks.
Configurable Lifetimes: Client-specific token expiration rules.
Secure Cookie-Based Resolvers: Ingests/transports access_token and refresh_token securely via HttpOnly/Secure HTTP cookies using a custom CookieBearerTokenResolver.
Device Validation: In-flight device validation and fingerprint verification via 
DeviceValidationFilter
.
Flexible User Types: Supports standard users, Monthly Active Users/Managers (TYPE_MAU), client-locked users, and presigned onboarded users.
Hybrid Role Customization:
Injects roles and custom attributes into JWT access tokens using 
OAuth2TokenCustomizerImpl
.
Retrieves roles locally from the authorization database or routes requests to an external API (fully protected by Resilience4j Circuit Breakers).
Onboarding & Tenant Control:
Presigned URLs: Secure, short-lived onboarding links generated per client.
Bulk Ingestion: Register users in bulk from Excel spreadsheets (Apache POI) or sync users from a remote bulk user endpoint.
Built-in Administration Dashboard: Thymeleaf UI for Monthly Active Users (TYPE_MAU) to manage registered clients and revoke active refresh tokens in real-time.
🛠️ Technology Stack
Runtime: Java 21 (Virtual Threads enabled)
Framework: Spring Boot 3.5.14
Security & OAuth2: Spring Security & Spring Security OAuth2 Authorization Server
Data & Storage: PostgreSQL (Relational) & Redis (Distributed Session Storage / Cache)
Flyway Database Migrations: Automatic schema creation and upgrades
Resilience: Resilience4j Circuit Breaker & Time Limiter
Excel Engine: Apache POI (OOXML)
Builders & Mappers: Project Lombok & MapStruct 1.6.3
📂 Project Architecture


com.authservice
├── AuthServiceApplication.java (Main Boot application class)
├── config
│   ├── AuthorizationServerConfig.java (OAuth2 authorization server configuration)
│   ├── JwkConfig.java (JSON Web Key configurations)
│   ├── RedisConfig.java (Redis client & template configuration)
│   ├── SecurityConfig.java (Core security configuration & cookie token extraction)
│   └── WebClientConfig.java (Non-blocking WebClient for external role fetches)
├── controller
│   ├── CallbackController.java (External authentication/callback endpoint handler)
│   ├── ClientController.java (Management APIs for OAuth2 Clients & active sessions)
│   ├── LoginController.java (MVC controllers for view templates and Auth endpoints)
│   ├── PasswordController.java (Self-service password management API)
│   └── RegistrationController.java (Public registration endpoints)
├── domain
│   ├── entity
│   │   ├── OAuthClient.java (Database model mapping OAuth2 configs)
│   │   ├── PresignedRegistrationUrl.java (Presigned links metadata storage)
│   │   ├── RefreshToken.java (Store for active/revoked user refresh tokens)
│   │   └── User.java (Universal User representation)
│   ├── enums
│   │   ├── RoleSource.java (DB vs EXTERNAL_API)
│   │   └── UserType.java (MAU, STANDARD, PRESIGNED, CLIENT_ONLY)
│   └── repository
│       ├── OAuthClientRepository.java
│       ├── RefreshTokenRepository.java
│       └── UserRepository.java
├── security
│   ├── DeviceValidationFilter.java (Secures logins and authorization based on client/device fingerprinting)
│   ├── ClientOnlyAuthorizationFilter.java (Restricts client-specific token flows)
│   └── tokencustomizer
│       ├── OAuth2TokenCustomizerImpl.java (Customizes JWT attributes/claims)
│       └── RoleProviderFactory.java (Decides local database vs. external API source)
└── service
    ├── BulkUserService.java (Handles Excel-based & external REST bulk onboarding)
    ├── ClientService.java (Registers new OAuth2 client applications)
    ├── LoginService.java (Credentials authentication logic)
    ├── PresignedUrlService.java (Secures presigned invitation token logic)
    └── RegistrationService.java (Controls registration rules and policies)
⚙️ Configuration & Environment
The application reads its configurations from 
application.yml
. To override configurations locally, configure a 
.env
 file or pass them as system properties:

Environment Variable	Default Value	Description
DB_USERNAME	authser	PostgreSQL Database username
DB_PASSWORD	authser	PostgreSQL Database password
REDIS_HOST	localhost	Redis server hostname
REDIS_PORT	6379	Redis server port number
ISSUER_URI	http://localhost:9000	Authorization Server Issuer URI (used in JWTs)
CORS_ORIGINS	http://localhost:3000,http://localhost:5173	Allowed CORS origins for browser integrations
JWK_KEYSTORE_PATH	Optional	Custom keystore file path for token signing
⚡ Running the Application
Prerequisites
PostgreSQL: Ensure a PostgreSQL instance is running with a database named authser.
Redis: Ensure a Redis server is listening on port 6379.
Launch Steps
Clone the repository and build the project:
bash


mvn clean install
Populate your environment variables in your environment or 
.env
 file:
env


DB_USERNAME=postgres
DB_PASSWORD=your_secure_password
REDIS_HOST=localhost
REDIS_PORT=6379
ISSUER_URI=http://localhost:9000
Boot the application:
bash


mvn spring-boot:run
The application will startup on port 9000 by default.
🔌 API Endpoints Reference
1. OAuth2 Core Endpoints (Built-in)
POST /oauth2/token — Authenticate and request Access / Refresh / ID Tokens.
GET/POST /oauth2/authorize — Interactive authorization initiation.
GET /oauth2/jwks — Public key set for validation by resource servers.
POST /oauth2/revoke — Revoke issued tokens.
2. User Authentication & Registration (Public)
POST /auth/login — Sign in with credentials. Sets access_token and refresh_token in HttpOnly cookies.
POST /auth/register/mau — Register a Monthly Active User (Manager Account).
POST /auth/register — Register a standard credentials user.
GET /auth/register/presigned?token=... — Fetch invitation meta-information using a presigned link token.
POST /auth/register/presigned — Register an account using a presigned invitation link.
3. Management & Security (Requires TYPE_MAU Authentication)
All client management calls must be authenticated by a user of type TYPE_MAU.

GET /auth/clients/me — Fetch currently logged-in MAU details.
GET /auth/clients — Retrieve all OAuth2 Clients owned by the active MAU.
POST /auth/clients — Register a new OAuth2 Client.
POST /auth/clients/{clientId}/users — Single user registration for the client.
POST /auth/clients/{clientId}/users/bulk/excel — Import user accounts in bulk by uploading an Excel workbook.
POST /auth/clients/{clientId}/users/bulk/external — Trigger bulk onboarding of users pulled from a configured external API.
POST /auth/clients/{clientId}/presigned-urls — Generate a secure registration link.
GET /auth/clients/tokens — Retrieve active refresh tokens for clients owned by the MAU.
POST /auth/clients/tokens/revoke — Revoke a refresh token by passing its unique ID.
4. Interactive Pages (Thymeleaf Templates)
GET /login — Standard login page.
GET /dashboard — Unified client control board and active session revoker.
Summary of Work
I researched the project structure, parsed 
pom.xml
, 
.env
, and 
application.yml
 settings, and reviewed key classes such as 
AuthServiceApplication.java
, 
SecurityConfig.java
, 
AuthorizationServerConfig.java
, 
ClientController.java
, 
User.java
, and 
OAuthClient.java
 to construct this comprehensive, detailed README. No files were written to the disk as requested. Let me know if you would like me to compile or write this file to the workspace repository now!
