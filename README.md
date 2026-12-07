# KeyForge: JWT secret key generator

Java 21, Spring Boot 4.1, Angular 18. Supports HS256, HS384 and HS512.

## Run locally

Needs JDK 21, Maven 3.6.3+ and Node 20 or 22.

    cd backend && mvn spring-boot:run        # API on http://localhost:8080
    cd frontend && npm ci && npm start       # UI on http://localhost:4200 (proxies /api)

## Run with Docker

    docker compose up --build                # http://localhost:8081

## Test

    cd backend && mvn test
    cd frontend && npm test -- --watch=false --browsers=ChromeHeadless

## API

| Method | Path | Body / result |
|---|---|---|
| POST | `/api/v1/keys` | `{"bits":256,"type":"ALPHANUMERIC"}` returns `key`, `bits`, `type`, `entropyBits` |
| GET | `/api/v1/algorithms` | HS256/384/512 with minimum key sizes |

`bits`: 32 to 512, multiple of 8. `type`: `ALPHANUMERIC`, `SYMBOLS`, `BASE64URL`.
Errors are returned as problem details (RFC 9457).

## Layout

    backend/src/main/java/com/keyforge/core   key generation, no Spring dependency
    backend/src/main/java/com/keyforge/web    REST controller and error handling
    frontend/src/app                          UI, key service, models, tests

## Security notes

- Server responses are sent with `Cache-Control: no-store`; keys are not stored or logged by the app.
  Do not add response body logging in a proxy or APM tool.
- "This browser" mode generates with Web Crypto and sends nothing to the server.
- Keys under 256 bits are for experiments only. The UI warns about them.
- `ALPHANUMERIC` and `SYMBOLS` keys are used as UTF-8 text. `BASE64URL` keys must be decoded first.
- `SYMBOLS` omits quotes, backslash, backtick and `$` so values paste safely into config files.

## Before a public deployment

- Angular 18 is out of support and `npm audit` reports high severity advisories. Upgrade Angular.
- Terminate TLS in front of the app and add rate limiting.
- The algorithm list is defined in both `JwtAlgorithm.java` and `key.models.ts`, and the symbol
  set in both `SecretKeyFactory.java` and `key.service.ts`. Change them together.

## Verification status

The Angular app was built and unit tested, and its UI checked in headless Chrome against a
stand-in API. The Java `core` package was compiled and checked with plain `javac`.
The Spring Boot layer, the JUnit tests and the Docker files have **not** been compiled or run,
because Maven Central was not reachable where the project was written.
