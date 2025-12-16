# JWT Authentication Standardization Implementation Plan

## Executive Summary

This document outlines a comprehensive plan to standardize JWT authentication across Fox's 100+ SDKs. The standardization effort addresses the critical problem of inconsistent user logout behavior across different applications by establishing a unified authentication architecture based on the reference implementation in `DevinAI-workshop/Fox--okta-jwt-verifier-golang`.

## Reference Architecture Overview

The reference implementation provides a well-structured, modular architecture for JWT verification that serves as the blueprint for all SDK implementations. The architecture consists of four core components:

**JwtVerifier** (`jwtverifier.go:40-50`) serves as the main entry point, containing the issuer URL, claims to validate, and references to the Discovery and Adaptor interfaces. **Discovery** (`discovery/discovery.go:19-22`) handles OIDC metadata retrieval from the issuer's well-known endpoint. **Adaptor** (`adaptors/adaptor.go:19-23`) manages JWK set retrieval and JWT signature verification. **Jwt** (`jwtverifier.go:52-54`) represents the verified token with its claims.

---

## Phase 1: Documentation and Standards Definition

### 1.1 Standard Interface Contract

All SDKs must implement the following interface contract based on the JwtVerifier interface from `jwtverifier.go:40-50`:

```
JwtVerifier Interface:
  Properties:
    - Issuer: string (required) - The OIDC issuer URL
    - ClaimsToValidate: map[string]string - Claims that must be validated
    - Discovery: Discovery interface - Handles metadata retrieval
    - Adaptor: Adaptor interface - Handles signature verification
    - leeway: int64 (internal) - Time tolerance for exp/iat validation

  Methods:
    - New() -> JwtVerifier - Factory method with default configuration
    - SetLeeway(seconds: int64) - Configure time validation tolerance
    - VerifyAccessToken(jwt: string) -> (Jwt, error)
    - VerifyIdToken(jwt: string) -> (Jwt, error)
    - GetDiscovery() -> Discovery
    - GetAdaptor() -> Adaptor
```

The Discovery interface (`discovery/discovery.go:19-22`) must implement:

```
Discovery Interface:
  Methods:
    - New() -> Discovery - Factory method
    - GetWellKnownUrl() -> string - Returns the well-known endpoint path
```

The Adaptor interface (`adaptors/adaptor.go:19-23`) must implement:

```
Adaptor Interface:
  Methods:
    - New() -> Adaptor - Factory method
    - GetKey(jwkUri: string) - Retrieve JWK set
    - Decode(jwt: string, jwkUri: string) -> (claims, error) - Verify and decode JWT
```

### 1.2 Validation Rules

**Access Token Validation** (reference: `jwtverifier.go:79-122`)

All SDKs must validate access tokens in the following order:

1. **JWT Structure Validation** (`jwtverifier.go:261-313`): Verify the token is not empty, contains at least one period, has a base64-encoded header that decodes to valid JSON, contains exactly two properties (`alg` and `kid`), and uses the RS256 algorithm.

2. **Signature Verification**: Decode the JWT using the JWK set from the issuer's JWKS endpoint.

3. **Issuer Validation** (`jwtverifier.go:96-99`): The `iss` claim must exactly match the configured issuer.

4. **Audience Validation** (`jwtverifier.go:101-104`): The `aud` claim must match the configured audience (typically `api://default` for access tokens).

5. **Client ID Validation** (`jwtverifier.go:106-109`): The `cid` claim must match the configured client ID.

6. **Expiration Validation** (`jwtverifier.go:111-114`): The `exp` claim must be greater than `current_time - leeway`.

7. **Issued At Validation** (`jwtverifier.go:116-119`): The `iat` claim must be less than `current_time + leeway`.

**ID Token Validation** (reference: `jwtverifier.go:139-182`)

All SDKs must validate ID tokens in the following order:

1. **JWT Structure Validation**: Same as access token validation.

2. **Signature Verification**: Same as access token validation.

3. **Issuer Validation** (`jwtverifier.go:156-159`): The `iss` claim must exactly match the configured issuer.

4. **Audience Validation** (`jwtverifier.go:161-164`): The `aud` claim must match the configured audience (the Client ID for ID tokens).

5. **Expiration Validation** (`jwtverifier.go:166-169`): The `exp` claim must be greater than `current_time - leeway`.

6. **Issued At Validation** (`jwtverifier.go:171-174`): The `iat` claim must be less than `current_time + leeway`.

7. **Nonce Validation** (`jwtverifier.go:176-179`): If a nonce was provided in the configuration, the `nonce` claim must match.

### 1.3 Configuration Requirements

**Required Configuration Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| Issuer | string | Yes | The OIDC issuer URL (e.g., `https://example.okta.com/oauth2/default`) |
| ClaimsToValidate.aud | string | Yes | Expected audience claim value |
| ClaimsToValidate.cid | string | For Access Tokens | Expected client ID claim value |
| ClaimsToValidate.nonce | string | Optional for ID Tokens | Expected nonce claim value |

**Default Configuration Values** (reference: `jwtverifier.go:56-73`):

| Setting | Default Value | Reference |
|---------|---------------|-----------|
| Leeway | 120 seconds (2 minutes) | `jwtverifier.go:69-70` |
| Discovery | OIDC Discovery | `jwtverifier.go:57-61` |
| Adaptor | LestrratGoJwx (or language equivalent) | `jwtverifier.go:63-67` |
| Well-Known URL | `/.well-known/openid-configuration` | `discovery/oidc/oidc.go:26` |

### 1.4 Error Handling Standards

All SDKs must implement structured error types following the pattern in `errors/JwtEmptyString.go:19-31`:

```
Standard Error Types:
  - JwtEmptyStringError: "you must provide a jwt to verify"
  - JwtInvalidFormatError: "token must contain at least 1 period ('.') and only characters 'a-Z 0-9 _'"
  - JwtHeaderNotBase64Error: "the tokens header does not appear to be a base64 encoded string"
  - JwtHeaderNotJsonError: "the tokens header is not a json object"
  - JwtHeaderMissingPropertiesError: "the tokens header does not contain enough properties. Should contain `alg` and `kid`"
  - JwtHeaderTooManyPropertiesError: "the tokens header contains too many properties. Should only contain `alg` and `kid`"
  - JwtHeaderMissingAlgError: "the tokens header must contain an 'alg'"
  - JwtHeaderMissingKidError: "the tokens header must contain a 'kid'"
  - JwtUnsupportedAlgError: "the only supported alg is RS256"
  - IssuerValidationError: "iss: {actual} does not match {expected}"
  - AudienceValidationError: "aud: {actual} does not match {expected}"
  - ClientIdValidationError: "clientId: {actual} does not match {expected}"
  - TokenExpiredError: "the token is expired"
  - TokenIssuedInFutureError: "the token was issued in the future"
  - NonceValidationError: "nonce: {actual} does not match {expected}"
  - MetadataFetchError: "request for metadata was not successful: {details}"
  - TokenDecodeError: "could not decode token: {details}"
```

Each error type must implement the language's standard error interface and provide a consistent error message format.

### 1.5 Caching Strategy

**Metadata Cache** (reference: `jwtverifier.go:37-38`):

All SDKs must implement caching for OIDC metadata with the following specifications:

| Setting | Value | Reference |
|---------|-------|-----------|
| Default Expiration | 5 minutes | `jwtverifier.go:37` |
| Cleanup Interval | 10 minutes | `jwtverifier.go:37` |
| Thread Safety | Required (mutex/lock) | `jwtverifier.go:38` |

**JWK Set Cache** (reference: `adaptors/lestrratGoJwx/lestrratGoJwx.go:29-30`):

| Setting | Value | Reference |
|---------|-------|-----------|
| Default Expiration | 5 minutes | `lestrratGoJwx.go:29` |
| Cleanup Interval | 10 minutes | `lestrratGoJwx.go:29` |
| Thread Safety | Required (mutex/lock) | `lestrratGoJwx.go:30` |

---

## Phase 2: Compliance Tooling

### 2.1 SDK Scanner Design

Create an automated compliance scanner that analyzes existing SDKs for adherence to the standard. The scanner should check the following categories:

**Interface Compliance Checks:**

The scanner must verify that each SDK implements the required methods. For `VerifyAccessToken`, it should check for method signature compatibility, return type (Jwt object with Claims map and error), and parameter type (string JWT). For `VerifyIdToken`, the same checks apply. For `SetLeeway`, it should verify the method accepts an integer/long parameter. For factory methods (`New`), it should confirm they return a properly initialized verifier instance.

**Validation Rule Consistency Checks:**

The scanner must verify validation order by checking that access tokens validate claims in the order: iss, aud, cid, exp, iat. For ID tokens, the order should be: iss, aud, exp, iat, nonce. The scanner should also verify that all required claims are checked and that the validation logic matches the reference implementation.

**Error Handling Consistency Checks:**

The scanner must verify that all standard error types are implemented, error messages match the standard format, and errors are returned at the correct validation step.

**Configuration Compliance Checks:**

The scanner must verify that default leeway is 120 seconds, default discovery is OIDC, caching is implemented with 5-minute expiration, and thread safety mechanisms are in place.

### 2.2 Scanner Implementation

```
scanner/
  core/
    interface_checker.py      # Checks interface compliance
    validation_checker.py     # Checks validation rule consistency
    error_checker.py          # Checks error handling patterns
    config_checker.py         # Checks configuration defaults
    cache_checker.py          # Checks caching implementation
  parsers/
    golang_parser.py          # Go-specific AST parsing
    python_parser.py          # Python-specific AST parsing
    javascript_parser.py      # JavaScript/TypeScript parsing
    java_parser.py            # Java-specific parsing
    csharp_parser.py          # C#-specific parsing
    ruby_parser.py            # Ruby-specific parsing
    php_parser.py             # PHP-specific parsing
    swift_parser.py           # Swift-specific parsing
    kotlin_parser.py          # Kotlin-specific parsing
  reporters/
    json_reporter.py          # JSON output format
    html_reporter.py          # HTML dashboard format
    markdown_reporter.py      # Markdown report format
  cli.py                      # Command-line interface
  config.yaml                 # Scanner configuration
```

### 2.3 Compliance Reporting System

**Report Structure:**

```json
{
  "sdk_name": "fox-jwt-verifier-python",
  "language": "python",
  "version": "1.2.3",
  "scan_date": "2024-01-15T10:30:00Z",
  "compliance_score": 85,
  "interface_compliance": {
    "score": 100,
    "checks": [
      {"name": "VerifyAccessToken", "status": "pass"},
      {"name": "VerifyIdToken", "status": "pass"},
      {"name": "SetLeeway", "status": "pass"}
    ]
  },
  "validation_compliance": {
    "score": 80,
    "checks": [
      {"name": "access_token_validation_order", "status": "pass"},
      {"name": "id_token_validation_order", "status": "fail", "details": "nonce validation missing"},
      {"name": "required_claims_checked", "status": "pass"}
    ]
  },
  "error_handling_compliance": {
    "score": 75,
    "checks": [
      {"name": "JwtEmptyStringError", "status": "pass"},
      {"name": "TokenExpiredError", "status": "pass"},
      {"name": "error_message_format", "status": "fail", "details": "Non-standard error messages"}
    ]
  },
  "caching_compliance": {
    "score": 90,
    "checks": [
      {"name": "metadata_cache_implemented", "status": "pass"},
      {"name": "jwk_cache_implemented", "status": "pass"},
      {"name": "cache_expiration_5min", "status": "pass"},
      {"name": "thread_safety", "status": "fail", "details": "No mutex/lock found"}
    ]
  },
  "recommendations": [
    "Add nonce validation to ID token verification",
    "Update error messages to match standard format",
    "Implement thread-safe caching with mutex/lock"
  ]
}
```

**Dashboard Features:**

The compliance dashboard should display an overview showing total SDKs scanned, average compliance score, SDKs requiring attention (score below 80), and recently updated SDKs. It should provide drill-down views for per-SDK detailed compliance reports, per-check cross-SDK comparison, and historical compliance trends. The dashboard should also include action items such as auto-generated tickets for non-compliant SDKs, priority ranking based on SDK usage, and estimated effort for remediation.

---

## Phase 3: SDK Implementation Strategy

### 3.1 Language-Specific Implementation Guidelines

**Go (Reference Implementation)**

The existing implementation in `DevinAI-workshop/Fox--okta-jwt-verifier-golang` serves as the reference. Key patterns to maintain include struct-based configuration (`jwtverifier.go:40-50`), interface-based extensibility (`discovery/discovery.go:19-22`, `adaptors/adaptor.go:19-23`), go-cache for caching (`jwtverifier.go:37`), and sync.Mutex for thread safety (`jwtverifier.go:38`).

**Python**

```python
# fox_jwt_verifier/verifier.py
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
from dataclasses import dataclass
from cachetools import TTLCache
import threading

@dataclass
class Jwt:
    claims: Dict[str, Any]

class Discovery(ABC):
    @abstractmethod
    def new(self) -> 'Discovery':
        pass
    
    @abstractmethod
    def get_well_known_url(self) -> str:
        pass

class Adaptor(ABC):
    @abstractmethod
    def new(self) -> 'Adaptor':
        pass
    
    @abstractmethod
    def get_key(self, jwk_uri: str) -> None:
        pass
    
    @abstractmethod
    def decode(self, jwt: str, jwk_uri: str) -> Dict[str, Any]:
        pass

class JwtVerifier:
    DEFAULT_LEEWAY = 120  # 2 minutes
    CACHE_TTL = 300  # 5 minutes
    
    def __init__(
        self,
        issuer: str,
        claims_to_validate: Optional[Dict[str, str]] = None,
        discovery: Optional[Discovery] = None,
        adaptor: Optional[Adaptor] = None
    ):
        self.issuer = issuer
        self.claims_to_validate = claims_to_validate or {}
        self.discovery = discovery or OidcDiscovery().new()
        self.adaptor = adaptor or DefaultAdaptor().new()
        self._leeway = self.DEFAULT_LEEWAY
        self._metadata_cache = TTLCache(maxsize=100, ttl=self.CACHE_TTL)
        self._cache_lock = threading.Lock()
    
    def set_leeway(self, seconds: int) -> None:
        self._leeway = seconds
    
    def verify_access_token(self, jwt: str) -> Jwt:
        # Implementation following jwtverifier.go:79-122
        pass
    
    def verify_id_token(self, jwt: str) -> Jwt:
        # Implementation following jwtverifier.go:139-182
        pass
```

**JavaScript/TypeScript**

```typescript
// fox-jwt-verifier/src/verifier.ts
import NodeCache from 'node-cache';

interface Claims {
  [key: string]: any;
}

interface Jwt {
  claims: Claims;
}

interface Discovery {
  new(): Discovery;
  getWellKnownUrl(): string;
}

interface Adaptor {
  new(): Adaptor;
  getKey(jwkUri: string): void;
  decode(jwt: string, jwkUri: string): Promise<Claims>;
}

interface JwtVerifierConfig {
  issuer: string;
  claimsToValidate?: Record<string, string>;
  discovery?: Discovery;
  adaptor?: Adaptor;
}

class JwtVerifier {
  private static readonly DEFAULT_LEEWAY = 120;
  private static readonly CACHE_TTL = 300;
  
  private issuer: string;
  private claimsToValidate: Record<string, string>;
  private discovery: Discovery;
  private adaptor: Adaptor;
  private leeway: number;
  private metadataCache: NodeCache;
  
  constructor(config: JwtVerifierConfig) {
    this.issuer = config.issuer;
    this.claimsToValidate = config.claimsToValidate || {};
    this.discovery = config.discovery || new OidcDiscovery().new();
    this.adaptor = config.adaptor || new DefaultAdaptor().new();
    this.leeway = JwtVerifier.DEFAULT_LEEWAY;
    this.metadataCache = new NodeCache({ stdTTL: JwtVerifier.CACHE_TTL });
  }
  
  setLeeway(seconds: number): void {
    this.leeway = seconds;
  }
  
  async verifyAccessToken(jwt: string): Promise<Jwt> {
    // Implementation following jwtverifier.go:79-122
  }
  
  async verifyIdToken(jwt: string): Promise<Jwt> {
    // Implementation following jwtverifier.go:139-182
  }
}
```

**Java**

```java
// fox-jwt-verifier/src/main/java/com/fox/jwt/JwtVerifier.java
package com.fox.jwt;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

public class JwtVerifier {
    private static final long DEFAULT_LEEWAY = 120;
    private static final long CACHE_TTL_MINUTES = 5;
    
    private final String issuer;
    private final Map<String, String> claimsToValidate;
    private final Discovery discovery;
    private final Adaptor adaptor;
    private long leeway;
    private final Cache<String, Map<String, Object>> metadataCache;
    private final ReentrantLock cacheLock;
    
    public JwtVerifier(String issuer, Map<String, String> claimsToValidate) {
        this(issuer, claimsToValidate, null, null);
    }
    
    public JwtVerifier(String issuer, Map<String, String> claimsToValidate, 
                       Discovery discovery, Adaptor adaptor) {
        this.issuer = issuer;
        this.claimsToValidate = claimsToValidate;
        this.discovery = discovery != null ? discovery : new OidcDiscovery().newInstance();
        this.adaptor = adaptor != null ? adaptor : new DefaultAdaptor().newInstance();
        this.leeway = DEFAULT_LEEWAY;
        this.metadataCache = CacheBuilder.newBuilder()
            .expireAfterWrite(CACHE_TTL_MINUTES, TimeUnit.MINUTES)
            .build();
        this.cacheLock = new ReentrantLock();
    }
    
    public void setLeeway(long seconds) {
        this.leeway = seconds;
    }
    
    public Jwt verifyAccessToken(String jwt) throws JwtVerificationException {
        // Implementation following jwtverifier.go:79-122
    }
    
    public Jwt verifyIdToken(String jwt) throws JwtVerificationException {
        // Implementation following jwtverifier.go:139-182
    }
}
```

**C#/.NET**

```csharp
// FoxJwtVerifier/JwtVerifier.cs
using Microsoft.Extensions.Caching.Memory;
using System;
using System.Collections.Generic;
using System.Threading;

namespace Fox.Jwt
{
    public class JwtVerifier
    {
        private const int DefaultLeeway = 120;
        private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(5);
        
        private readonly string _issuer;
        private readonly Dictionary<string, string> _claimsToValidate;
        private readonly IDiscovery _discovery;
        private readonly IAdaptor _adaptor;
        private int _leeway;
        private readonly IMemoryCache _metadataCache;
        private readonly SemaphoreSlim _cacheLock;
        
        public JwtVerifier(string issuer, Dictionary<string, string> claimsToValidate = null,
                          IDiscovery discovery = null, IAdaptor adaptor = null)
        {
            _issuer = issuer;
            _claimsToValidate = claimsToValidate ?? new Dictionary<string, string>();
            _discovery = discovery ?? new OidcDiscovery().New();
            _adaptor = adaptor ?? new DefaultAdaptor().New();
            _leeway = DefaultLeeway;
            _metadataCache = new MemoryCache(new MemoryCacheOptions());
            _cacheLock = new SemaphoreSlim(1, 1);
        }
        
        public void SetLeeway(int seconds) => _leeway = seconds;
        
        public Jwt VerifyAccessToken(string jwt)
        {
            // Implementation following jwtverifier.go:79-122
        }
        
        public Jwt VerifyIdToken(string jwt)
        {
            // Implementation following jwtverifier.go:139-182
        }
    }
}
```

### 3.2 Validation Flow Implementation

All SDKs must implement the validation flow from `jwtverifier.go:261-313`:

**Step 1: Empty String Check** (`jwtverifier.go:262-264`)
```
if jwt is empty:
    return JwtEmptyStringError
```

**Step 2: Format Validation** (`jwtverifier.go:266-270`)
```
if jwt does not match regex [a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+\.?([a-zA-Z0-9-_]+)[/a-zA-Z0-9-_]+?$:
    return JwtInvalidFormatError
```

**Step 3: Header Extraction and Decoding** (`jwtverifier.go:272-285`)
```
parts = split jwt by '.'
header = parts[0]
header = pad_base64(header)  // Add '=' padding if needed
headerDecoded = base64_decode(header)
if decode fails:
    return JwtHeaderNotBase64Error
headerJson = json_parse(headerDecoded)
if parse fails:
    return JwtHeaderNotJsonError
```

**Step 4: Header Validation** (`jwtverifier.go:287-310`)
```
if headerJson has fewer than 2 properties:
    return JwtHeaderMissingPropertiesError
if headerJson has more than 2 properties:
    return JwtHeaderTooManyPropertiesError
if 'alg' not in headerJson:
    return JwtHeaderMissingAlgError
if 'kid' not in headerJson:
    return JwtHeaderMissingKidError
if headerJson['alg'] != 'RS256':
    return JwtUnsupportedAlgError
```

**Step 5: Signature Verification** (via Adaptor)
```
metadata = get_cached_metadata(issuer + discovery.get_well_known_url())
claims = adaptor.decode(jwt, metadata['jwks_uri'])
```

**Step 6: Claims Validation** (order matters)

For Access Tokens:
```
validate_iss(claims['iss'])
validate_aud(claims['aud'])
validate_cid(claims['cid'])
validate_exp(claims['exp'])
validate_iat(claims['iat'])
```

For ID Tokens:
```
validate_iss(claims['iss'])
validate_aud(claims['aud'])
validate_exp(claims['exp'])
validate_iat(claims['iat'])
validate_nonce(claims['nonce'])  // Only if nonce configured
```

### 3.3 Caching Implementation

**Metadata Cache Implementation** (reference: `jwtverifier.go:235-259`)

```
function get_metadata():
    metadata_url = issuer + discovery.get_well_known_url()
    
    acquire_lock(metadata_mutex)
    try:
        if metadata_url in cache:
            return cache[metadata_url]
        
        response = http_get(metadata_url)
        if response.error:
            return MetadataFetchError
        
        metadata = json_parse(response.body)
        cache.set(metadata_url, metadata, ttl=5_minutes)
        return metadata
    finally:
        release_lock(metadata_mutex)
```

**JWK Set Cache Implementation** (reference: `lestrratGoJwx.go:32-49`)

```
function get_jwk_set(jwk_uri):
    acquire_lock(jwk_mutex)
    try:
        if jwk_uri in cache:
            return cache[jwk_uri]
        
        jwk_set = fetch_jwk_set(jwk_uri)
        if jwk_set.error:
            return error
        
        cache.set(jwk_uri, jwk_set, ttl=5_minutes)
        return jwk_set
    finally:
        release_lock(jwk_mutex)
```

### 3.4 Migration Guides

**Migration Guide Template:**

Each language-specific migration guide should include the following sections:

1. **Overview**: Brief description of changes and benefits of standardization.

2. **Breaking Changes**: List of API changes that may break existing integrations.

3. **Dependency Updates**: New dependencies required for the standardized implementation.

4. **Code Migration Examples**: Before/after code samples for common use cases.

5. **Configuration Migration**: How to migrate existing configuration to the new format.

6. **Error Handling Updates**: Changes to error types and handling patterns.

7. **Testing Recommendations**: How to verify the migration was successful.

---

## Phase 4: Rollout and Adoption

### 4.1 Semantic Versioning Strategy

All standardized SDKs should follow semantic versioning with the following conventions:

**Major Version (X.0.0)**: Increment for breaking changes to the public API, such as changes to method signatures, removal of deprecated methods, or changes to validation behavior that could affect existing integrations.

**Minor Version (0.X.0)**: Increment for new features that are backward compatible, such as new validation options, additional error types, or new configuration parameters.

**Patch Version (0.0.X)**: Increment for backward-compatible bug fixes, such as security patches, performance improvements, or documentation updates.

**Initial Standardized Release**: All SDKs should release their first standardized version as `2.0.0` to clearly indicate the breaking change from non-standardized implementations. This provides a clear demarcation point for users.

**Version Tagging Convention**:
```
v{major}.{minor}.{patch}[-{prerelease}][+{build}]

Examples:
  v2.0.0           - First standardized release
  v2.0.1           - Bug fix
  v2.1.0           - New feature (backward compatible)
  v2.1.0-beta.1    - Beta release
  v2.1.0-rc.1      - Release candidate
```

### 4.2 CI/CD Pipeline for Compliance

**Pipeline Stages:**

```yaml
# .github/workflows/compliance.yml
name: JWT Verifier Compliance Check

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  compliance-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Run Interface Compliance Check
        run: |
          fox-jwt-scanner check-interface \
            --sdk-path . \
            --language ${{ matrix.language }} \
            --fail-on-error
      
      - name: Run Validation Compliance Check
        run: |
          fox-jwt-scanner check-validation \
            --sdk-path . \
            --language ${{ matrix.language }} \
            --fail-on-error
      
      - name: Run Error Handling Compliance Check
        run: |
          fox-jwt-scanner check-errors \
            --sdk-path . \
            --language ${{ matrix.language }} \
            --fail-on-error
      
      - name: Run Caching Compliance Check
        run: |
          fox-jwt-scanner check-caching \
            --sdk-path . \
            --language ${{ matrix.language }} \
            --fail-on-error
      
      - name: Generate Compliance Report
        run: |
          fox-jwt-scanner report \
            --sdk-path . \
            --language ${{ matrix.language }} \
            --output compliance-report.json
      
      - name: Upload Compliance Report
        uses: actions/upload-artifact@v3
        with:
          name: compliance-report
          path: compliance-report.json

  integration-tests:
    needs: compliance-check
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Run Standard Integration Tests
        run: |
          fox-jwt-tester run \
            --sdk-path . \
            --language ${{ matrix.language }} \
            --test-suite standard
```

**Required Checks:**

All PRs to SDK repositories must pass the following checks before merge:

| Check | Threshold | Blocking |
|-------|-----------|----------|
| Interface Compliance | 100% | Yes |
| Validation Compliance | 100% | Yes |
| Error Handling Compliance | 90% | Yes |
| Caching Compliance | 100% | Yes |
| Unit Test Coverage | 80% | Yes |
| Integration Tests | 100% | Yes |

### 4.3 Update Automation Process

**Automated Dependency Updates:**

Use Dependabot or Renovate to automatically create PRs for dependency updates across all SDK repositories.

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "npm"  # or pip, maven, nuget, etc.
    directory: "/"
    schedule:
      interval: "weekly"
    labels:
      - "dependencies"
      - "automated"
    reviewers:
      - "fox-sdk-team"
```

**Automated Standard Updates:**

When the JWT authentication standard is updated, an automated process should create PRs across all SDK repositories with the necessary changes. This process involves updating the standard specification in a central repository, triggering a GitHub Action that generates language-specific patches, creating PRs in each SDK repository with the patches, and running compliance checks on each PR.

```yaml
# Central repository: .github/workflows/propagate-standard.yml
name: Propagate Standard Updates

on:
  push:
    branches: [main]
    paths:
      - 'standard/**'

jobs:
  propagate:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        sdk:
          - fox-jwt-verifier-python
          - fox-jwt-verifier-javascript
          - fox-jwt-verifier-java
          - fox-jwt-verifier-csharp
          # ... all 100+ SDKs
    steps:
      - name: Generate SDK-specific patch
        run: |
          fox-standard-updater generate-patch \
            --sdk ${{ matrix.sdk }} \
            --standard-version ${{ github.sha }}
      
      - name: Create PR in SDK repository
        run: |
          fox-standard-updater create-pr \
            --sdk ${{ matrix.sdk }} \
            --patch-file patch.diff \
            --title "Update to JWT standard v${{ github.sha }}"
```

---

## Phase 5: Monitoring and Maintenance

### 5.1 SDK Version Tracking

**Client Telemetry:**

Each SDK should include optional telemetry that reports the SDK version being used. This telemetry should be opt-in and privacy-respecting.

```
Telemetry Data Points:
  - SDK name (e.g., "fox-jwt-verifier-python")
  - SDK version (e.g., "2.1.0")
  - Language runtime version (e.g., "Python 3.11.2")
  - Operating system (e.g., "Linux")
  - Verification method used (e.g., "VerifyAccessToken")
  - Success/failure status
  - Error type (if failed)
```

**Version Dashboard:**

Create a dashboard that displays SDK version distribution across all clients, outdated SDK usage (versions more than 2 minor versions behind), SDK adoption trends over time, and geographic distribution of SDK usage.

**Database Schema:**

```sql
CREATE TABLE sdk_usage (
    id BIGSERIAL PRIMARY KEY,
    sdk_name VARCHAR(100) NOT NULL,
    sdk_version VARCHAR(20) NOT NULL,
    runtime_version VARCHAR(50),
    os VARCHAR(50),
    client_id VARCHAR(100),
    verification_method VARCHAR(50),
    success BOOLEAN,
    error_type VARCHAR(100),
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sdk_version (sdk_name, sdk_version),
    INDEX idx_timestamp (timestamp)
);
```

### 5.2 Non-Compliance Alerts

**Alert Definitions:**

```yaml
# alerts/jwt-compliance-alerts.yml
alerts:
  - name: sdk_compliance_below_threshold
    description: SDK compliance score dropped below 80%
    condition: compliance_score < 80
    severity: high
    channels:
      - slack: "#jwt-sdk-alerts"
      - email: "sdk-team@fox.com"
    
  - name: outdated_sdk_in_production
    description: Client using SDK version more than 2 minor versions behind
    condition: |
      current_version - client_version >= 2 minor versions
    severity: medium
    channels:
      - slack: "#jwt-sdk-alerts"
    
  - name: validation_failure_spike
    description: Sudden increase in JWT validation failures
    condition: |
      failure_rate > baseline_failure_rate * 2
      AND failure_count > 100
    severity: critical
    channels:
      - slack: "#jwt-sdk-alerts"
      - pagerduty: "jwt-oncall"
    
  - name: new_error_type_detected
    description: New error type not in standard error catalog
    condition: error_type NOT IN standard_error_types
    severity: medium
    channels:
      - slack: "#jwt-sdk-alerts"
```

**Alert Response Procedures:**

For high-severity alerts (compliance below threshold), the response should involve immediate investigation by the SDK team, root cause analysis within 24 hours, remediation plan within 48 hours, and fix deployed within 1 week.

For medium-severity alerts (outdated SDK), the response should involve notification to affected clients, migration guide provided, follow-up after 2 weeks, and escalation if no action taken.

For critical alerts (validation failure spike), the response should involve immediate page to on-call engineer, incident declared if affecting more than 1% of traffic, hotfix deployed within 4 hours, and post-incident review within 48 hours.

### 5.3 Standard Update Process

**Change Request Process:**

1. **Proposal**: Submit a change request to the JWT Standards Committee with rationale, impact analysis, and proposed implementation.

2. **Review**: Committee reviews the proposal, considering backward compatibility, security implications, and implementation complexity.

3. **Approval**: Changes require approval from at least 3 committee members and no blocking objections.

4. **Implementation**: Once approved, the change is implemented in the reference Go implementation first.

5. **Testing**: The change is tested against a suite of integration tests to ensure it doesn't break existing functionality.

6. **Documentation**: The standard documentation is updated to reflect the change.

7. **Propagation**: The change is propagated to all SDKs using the automated update process.

8. **Verification**: Compliance checks are run on all SDKs to ensure the change was correctly implemented.

**Deprecation Policy:**

When deprecating features or changing behavior, the following timeline should be followed:

| Phase | Duration | Action |
|-------|----------|--------|
| Announcement | T+0 | Deprecation announced in release notes and documentation |
| Warning | T+3 months | Deprecated features emit warnings when used |
| Migration | T+6 months | Migration guides published, support available |
| Removal | T+12 months | Deprecated features removed in next major version |

---

## Appendix A: Reference File Locations

| Component | File | Key Lines |
|-----------|------|-----------|
| JwtVerifier struct | `jwtverifier.go` | 40-50 |
| VerifyAccessToken | `jwtverifier.go` | 79-122 |
| VerifyIdToken | `jwtverifier.go` | 139-182 |
| JWT validation flow | `jwtverifier.go` | 261-313 |
| Metadata caching | `jwtverifier.go` | 37-38, 235-259 |
| Default leeway | `jwtverifier.go` | 69-70 |
| Discovery interface | `discovery/discovery.go` | 19-22 |
| OIDC Discovery | `discovery/oidc/oidc.go` | 21-32 |
| Adaptor interface | `adaptors/adaptor.go` | 19-23 |
| JWK caching | `adaptors/lestrratGoJwx/lestrratGoJwx.go` | 29-30, 32-49 |
| Error handling | `errors/JwtEmptyString.go` | 19-31 |
| Nonce generation | `utils/nonce.go` | 9-17 |

## Appendix B: Validation Claim Requirements

| Token Type | Claim | Required | Validation |
|------------|-------|----------|------------|
| Access Token | iss | Yes | Must match configured issuer |
| Access Token | aud | Yes | Must match configured audience (e.g., `api://default`) |
| Access Token | cid | Yes | Must match configured client ID |
| Access Token | exp | Yes | Must be > current_time - leeway |
| Access Token | iat | Yes | Must be < current_time + leeway |
| ID Token | iss | Yes | Must match configured issuer |
| ID Token | aud | Yes | Must match configured audience (Client ID) |
| ID Token | exp | Yes | Must be > current_time - leeway |
| ID Token | iat | Yes | Must be < current_time + leeway |
| ID Token | nonce | Conditional | Must match if configured |

## Appendix C: Standard Error Codes

| Error Code | Error Type | Message |
|------------|------------|---------|
| JWT_EMPTY | JwtEmptyStringError | "you must provide a jwt to verify" |
| JWT_INVALID_FORMAT | JwtInvalidFormatError | "token must contain at least 1 period ('.') and only characters 'a-Z 0-9 _'" |
| JWT_HEADER_NOT_BASE64 | JwtHeaderNotBase64Error | "the tokens header does not appear to be a base64 encoded string" |
| JWT_HEADER_NOT_JSON | JwtHeaderNotJsonError | "the tokens header is not a json object" |
| JWT_HEADER_MISSING_PROPS | JwtHeaderMissingPropertiesError | "the tokens header does not contain enough properties. Should contain `alg` and `kid`" |
| JWT_HEADER_TOO_MANY_PROPS | JwtHeaderTooManyPropertiesError | "the tokens header contains too many properties. Should only contain `alg` and `kid`" |
| JWT_HEADER_MISSING_ALG | JwtHeaderMissingAlgError | "the tokens header must contain an 'alg'" |
| JWT_HEADER_MISSING_KID | JwtHeaderMissingKidError | "the tokens header must contain a 'kid'" |
| JWT_UNSUPPORTED_ALG | JwtUnsupportedAlgError | "the only supported alg is RS256" |
| ISS_VALIDATION_FAILED | IssuerValidationError | "iss: {actual} does not match {expected}" |
| AUD_VALIDATION_FAILED | AudienceValidationError | "aud: {actual} does not match {expected}" |
| CID_VALIDATION_FAILED | ClientIdValidationError | "clientId: {actual} does not match {expected}" |
| TOKEN_EXPIRED | TokenExpiredError | "the token is expired" |
| TOKEN_FUTURE_IAT | TokenIssuedInFutureError | "the token was issued in the future" |
| NONCE_VALIDATION_FAILED | NonceValidationError | "nonce: {actual} does not match {expected}" |
| METADATA_FETCH_FAILED | MetadataFetchError | "request for metadata was not successful: {details}" |
| TOKEN_DECODE_FAILED | TokenDecodeError | "could not decode token: {details}" |

---

## Document Control

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2024-12-16 | Fox SDK Team | Initial release |

**Review Schedule**: This document should be reviewed quarterly or when significant changes to the JWT authentication standard are proposed.

**Feedback**: Submit feedback and change requests to the JWT Standards Committee via the internal ticketing system.
