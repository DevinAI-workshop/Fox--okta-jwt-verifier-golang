/**
 * Unified Authentication SDK
 * 
 * This SDK standardizes JWT authentication across client applications based on
 * the Go JWT verifier library (Fox--okta-jwt-verifier-golang).
 * 
 * Reference Implementation: jwtverifier.go
 * 
 * Key validation requirements aligned with Go JWT verifier:
 * - Access Token: iss, aud, cid, exp, iat validation
 * - ID Token: iss, aud, exp, iat, nonce validation
 * - Default leeway: 120 seconds (2 minutes)
 * - Algorithm: RS256 only
 * 
 * @version 1.0.0
 */

// Standard storage key for all client applications
const AUTH_STORAGE_KEY = 'auth_user';

// Default configuration values (aligned with jwtverifier.go:69-70)
const DEFAULT_LEEWAY = 120; // 2 minutes in seconds
const TOKEN_REFRESH_THRESHOLD = 5 * 60 * 1000; // 5 minutes in milliseconds
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes in milliseconds

// Standard API endpoints for all client applications
const API_ENDPOINTS = {
  SIGNIN: '/api/auth/signin',
  SIGNUP: '/api/auth/signup',
  REFRESH: '/api/auth/refresh',
  LOGOUT: '/api/auth/logout'
};

// Standard error messages (aligned with errors/JwtEmptyString.go and jwtverifier.go)
const ERROR_MESSAGES = {
  JWT_EMPTY: 'you must provide a jwt to verify',
  JWT_INVALID_FORMAT: "token must contain at least 1 period ('.') and only characters 'a-Z 0-9 _'",
  JWT_HEADER_NOT_BASE64: 'the tokens header does not appear to be a base64 encoded string',
  JWT_HEADER_NOT_JSON: 'the tokens header is not a json object',
  JWT_HEADER_MISSING_PROPERTIES: 'the tokens header does not contain enough properties. Should contain `alg` and `kid`',
  JWT_HEADER_TOO_MANY_PROPERTIES: 'the tokens header contains too many properties. Should only contain `alg` and `kid`',
  JWT_HEADER_MISSING_ALG: "the tokens header must contain an 'alg'",
  JWT_HEADER_MISSING_KID: "the tokens header must contain a 'kid'",
  JWT_UNSUPPORTED_ALG: 'the only supported alg is RS256',
  TOKEN_EXPIRED: 'the token is expired',
  TOKEN_ISSUED_IN_FUTURE: 'the token was issued in the future',
  ISS_VALIDATION_FAILED: 'iss: {actual} does not match {expected}',
  AUD_VALIDATION_FAILED: 'aud: {actual} does not match {expected}',
  CID_VALIDATION_FAILED: 'clientId: {actual} does not match {expected}',
  NONCE_VALIDATION_FAILED: 'nonce: {actual} does not match {expected}'
};

/**
 * AuthSDK - Unified Authentication SDK
 * 
 * Provides standardized authentication logic aligned with the Go JWT verifier.
 * All client applications should use this SDK for consistent auth behavior.
 */
class AuthSDK {
  /**
   * Create an AuthSDK instance
   * 
   * @param {Object} config - Configuration object
   * @param {string} config.issuer - The OIDC issuer URL (required)
   * @param {string} config.clientId - The OAuth2 client ID (required)
   * @param {string} [config.audience] - Expected audience claim (default: 'api://default')
   * @param {number} [config.leeway] - Clock skew tolerance in seconds (default: 120)
   * @param {string} [config.storageKey] - localStorage key for user data (default: 'auth_user')
   */
  constructor(config) {
    if (!config.issuer) {
      throw new Error('issuer is required');
    }
    if (!config.clientId) {
      throw new Error('clientId is required');
    }

    this.issuer = config.issuer;
    this.clientId = config.clientId;
    this.audience = config.audience || 'api://default';
    this.leeway = (config.leeway !== undefined ? config.leeway : DEFAULT_LEEWAY) * 1000; // Convert to ms
    this.storageKey = config.storageKey || AUTH_STORAGE_KEY;
    
    // Cache for metadata and JWK sets (aligned with jwtverifier.go:37-38)
    this._metadataCache = null;
    this._metadataCacheTime = 0;
    this._jwkSetCache = null;
    this._jwkSetCacheTime = 0;
  }

  /**
   * Set the leeway for time-based validation
   * Reference: jwtverifier.go:75-77
   * 
   * @param {number} seconds - Leeway in seconds
   */
  setLeeway(seconds) {
    this.leeway = seconds * 1000;
  }

  /**
   * Standardized user object format
   * 
   * This format unifies the different storage formats used by:
   * - client-app-2: {id, username, email, accessToken, roles}
   * - client-app-3: {id, username, firstName, lastName, token}
   * 
   * @param {Object} tokenData - Token data from authentication response
   * @returns {Object} Standardized user object
   */
  setUser(tokenData) {
    const user = {
      id: tokenData.sub || tokenData.id,
      username: tokenData.preferred_username || tokenData.username || tokenData.email,
      email: tokenData.email,
      firstName: tokenData.given_name || tokenData.firstName,
      lastName: tokenData.family_name || tokenData.lastName,
      accessToken: tokenData.access_token || tokenData.accessToken || tokenData.token,
      refreshToken: tokenData.refresh_token || tokenData.refreshToken,
      idToken: tokenData.id_token || tokenData.idToken,
      expiresAt: this._calculateExpiresAt(tokenData),
      roles: tokenData.roles || tokenData.groups || []
    };

    localStorage.setItem(this.storageKey, JSON.stringify(user));
    return user;
  }

  /**
   * Calculate expiration timestamp from token data
   * 
   * @param {Object} tokenData - Token data
   * @returns {number} Expiration timestamp in milliseconds
   * @private
   */
  _calculateExpiresAt(tokenData) {
    if (tokenData.exp) {
      return tokenData.exp * 1000;
    }
    if (tokenData.expires_in) {
      return Date.now() + (tokenData.expires_in * 1000);
    }
    if (tokenData.expiresAt) {
      return tokenData.expiresAt;
    }
    // Default to 1 hour if no expiration info
    return Date.now() + (60 * 60 * 1000);
  }

  /**
   * Get the current user from storage
   * 
   * @returns {Object|null} User object or null if not logged in
   */
  getUser() {
    const userStr = localStorage.getItem(this.storageKey);
    if (!userStr) {
      return null;
    }
    try {
      return JSON.parse(userStr);
    } catch (e) {
      return null;
    }
  }

  /**
   * Check if the current token is valid
   * 
   * Implements validation with 5-minute buffer before expiry for proactive refresh.
   * This is separate from the leeway which is for clock skew tolerance.
   * 
   * Reference: jwtverifier.go:214-219 (validateExp)
   * 
   * @returns {boolean} True if token is valid and not near expiry
   */
  isTokenValid() {
    const user = this.getUser();
    if (!user || !user.accessToken) {
      return false;
    }

    const now = Date.now();
    const expiryWithBuffer = user.expiresAt - TOKEN_REFRESH_THRESHOLD;
    return now < expiryWithBuffer;
  }

  /**
   * Check if token needs refresh (within 5-minute buffer)
   * 
   * @returns {boolean} True if token should be refreshed
   */
  shouldRefreshToken() {
    const user = this.getUser();
    if (!user || !user.accessToken) {
      return false;
    }

    const now = Date.now();
    const expiryWithBuffer = user.expiresAt - TOKEN_REFRESH_THRESHOLD;
    const isExpired = now >= user.expiresAt - this.leeway;
    
    return now >= expiryWithBuffer && !isExpired;
  }

  /**
   * Get standardized auth headers
   * 
   * Uses Bearer token format as required by the standard.
   * This replaces the x-access-token format used by client-app-2.
   * 
   * @returns {Object} Headers object with Authorization header
   */
  getAuthHeaders() {
    const user = this.getUser();
    if (!user || !user.accessToken) {
      return {};
    }
    return {
      'Authorization': `Bearer ${user.accessToken}`
    };
  }

  /**
   * Logout and clear stored user data
   */
  logout() {
    localStorage.removeItem(this.storageKey);
  }

  /**
   * Validate JWT structure
   * Reference: jwtverifier.go:261-313 (isValidJwt)
   * 
   * @param {string} jwt - JWT string to validate
   * @returns {Object} Validation result {valid: boolean, error?: string}
   */
  validateJwtStructure(jwt) {
    // Check for empty string (jwtverifier.go:262-264)
    if (!jwt || jwt.trim() === '') {
      return { valid: false, error: ERROR_MESSAGES.JWT_EMPTY };
    }

    // Check format with regex (jwtverifier.go:266-270)
    const jwtRegex = /^[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+\.?([a-zA-Z0-9-_]+)[/a-zA-Z0-9-_]*$/;
    if (!jwtRegex.test(jwt)) {
      return { valid: false, error: ERROR_MESSAGES.JWT_INVALID_FORMAT };
    }

    // Extract and decode header (jwtverifier.go:272-285)
    const parts = jwt.split('.');
    let header = parts[0];
    
    // Pad base64 if needed (jwtverifier.go:314-319)
    const padding = header.length % 4;
    if (padding) {
      header += '='.repeat(4 - padding);
    }

    let headerDecoded;
    try {
      headerDecoded = atob(header.replace(/-/g, '+').replace(/_/g, '/'));
    } catch (e) {
      return { valid: false, error: ERROR_MESSAGES.JWT_HEADER_NOT_BASE64 };
    }

    let headerJson;
    try {
      headerJson = JSON.parse(headerDecoded);
    } catch (e) {
      return { valid: false, error: ERROR_MESSAGES.JWT_HEADER_NOT_JSON };
    }

    // Validate header properties (jwtverifier.go:287-310)
    const headerKeys = Object.keys(headerJson);
    if (headerKeys.length < 2) {
      return { valid: false, error: ERROR_MESSAGES.JWT_HEADER_MISSING_PROPERTIES };
    }
    if (headerKeys.length > 2) {
      return { valid: false, error: ERROR_MESSAGES.JWT_HEADER_TOO_MANY_PROPERTIES };
    }
    if (!('alg' in headerJson)) {
      return { valid: false, error: ERROR_MESSAGES.JWT_HEADER_MISSING_ALG };
    }
    if (!('kid' in headerJson)) {
      return { valid: false, error: ERROR_MESSAGES.JWT_HEADER_MISSING_KID };
    }
    if (headerJson.alg !== 'RS256') {
      return { valid: false, error: ERROR_MESSAGES.JWT_UNSUPPORTED_ALG };
    }

    return { valid: true };
  }

  /**
   * Decode JWT payload without verification
   * 
   * @param {string} jwt - JWT string
   * @returns {Object|null} Decoded payload or null if invalid
   */
  decodeJwtPayload(jwt) {
    try {
      const parts = jwt.split('.');
      if (parts.length < 2) {
        return null;
      }
      
      let payload = parts[1];
      const padding = payload.length % 4;
      if (padding) {
        payload += '='.repeat(4 - padding);
      }
      
      const decoded = atob(payload.replace(/-/g, '+').replace(/_/g, '/'));
      return JSON.parse(decoded);
    } catch (e) {
      return null;
    }
  }

  /**
   * Validate issuer claim
   * Reference: jwtverifier.go:228-233 (validateIss)
   * 
   * @param {string} iss - Issuer claim from token
   * @returns {Object} Validation result
   */
  validateIss(iss) {
    if (iss !== this.issuer) {
      return {
        valid: false,
        error: ERROR_MESSAGES.ISS_VALIDATION_FAILED
          .replace('{actual}', iss)
          .replace('{expected}', this.issuer)
      };
    }
    return { valid: true };
  }

  /**
   * Validate audience claim
   * Reference: jwtverifier.go:200-205 (validateAudience)
   * 
   * @param {string} aud - Audience claim from token
   * @returns {Object} Validation result
   */
  validateAudience(aud) {
    if (aud !== this.audience) {
      return {
        valid: false,
        error: ERROR_MESSAGES.AUD_VALIDATION_FAILED
          .replace('{actual}', aud)
          .replace('{expected}', this.audience)
      };
    }
    return { valid: true };
  }

  /**
   * Validate client ID claim
   * Reference: jwtverifier.go:207-212 (validateClientId)
   * 
   * @param {string} cid - Client ID claim from token
   * @returns {Object} Validation result
   */
  validateClientId(cid) {
    if (cid !== this.clientId) {
      return {
        valid: false,
        error: ERROR_MESSAGES.CID_VALIDATION_FAILED
          .replace('{actual}', cid)
          .replace('{expected}', this.clientId)
      };
    }
    return { valid: true };
  }

  /**
   * Validate expiration claim
   * Reference: jwtverifier.go:214-219 (validateExp)
   * 
   * @param {number} exp - Expiration timestamp (seconds)
   * @returns {Object} Validation result
   */
  validateExp(exp) {
    const now = Date.now();
    const expMs = exp * 1000;
    
    if (now - this.leeway > expMs) {
      return { valid: false, error: ERROR_MESSAGES.TOKEN_EXPIRED };
    }
    return { valid: true };
  }

  /**
   * Validate issued-at claim
   * Reference: jwtverifier.go:221-226 (validateIat)
   * 
   * @param {number} iat - Issued-at timestamp (seconds)
   * @returns {Object} Validation result
   */
  validateIat(iat) {
    const now = Date.now();
    const iatMs = iat * 1000;
    
    if (now + this.leeway < iatMs) {
      return { valid: false, error: ERROR_MESSAGES.TOKEN_ISSUED_IN_FUTURE };
    }
    return { valid: true };
  }

  /**
   * Validate nonce claim (for ID tokens)
   * Reference: jwtverifier.go:192-198 (validateNonce)
   * 
   * @param {string} nonce - Nonce claim from token
   * @param {string} expectedNonce - Expected nonce value
   * @returns {Object} Validation result
   */
  validateNonce(nonce, expectedNonce) {
    if (expectedNonce && nonce !== expectedNonce) {
      return {
        valid: false,
        error: ERROR_MESSAGES.NONCE_VALIDATION_FAILED
          .replace('{actual}', nonce)
          .replace('{expected}', expectedNonce)
      };
    }
    return { valid: true };
  }

  /**
   * Validate access token claims
   * Reference: jwtverifier.go:79-122 (VerifyAccessToken)
   * 
   * Validation order: iss, aud, cid, exp, iat
   * 
   * @param {Object} claims - Token claims
   * @returns {Object} Validation result
   */
  validateAccessTokenClaims(claims) {
    // Validate iss (jwtverifier.go:96-99)
    let result = this.validateIss(claims.iss);
    if (!result.valid) {
      return { valid: false, error: `the \`Issuer\` was not able to be validated. ${result.error}` };
    }

    // Validate aud (jwtverifier.go:101-104)
    result = this.validateAudience(claims.aud);
    if (!result.valid) {
      return { valid: false, error: `the \`Audience\` was not able to be validated. ${result.error}` };
    }

    // Validate cid (jwtverifier.go:106-109)
    result = this.validateClientId(claims.cid);
    if (!result.valid) {
      return { valid: false, error: `the \`Client Id\` was not able to be validated. ${result.error}` };
    }

    // Validate exp (jwtverifier.go:111-114)
    result = this.validateExp(claims.exp);
    if (!result.valid) {
      return { valid: false, error: `the \`Expiration\` was not able to be validated. ${result.error}` };
    }

    // Validate iat (jwtverifier.go:116-119)
    result = this.validateIat(claims.iat);
    if (!result.valid) {
      return { valid: false, error: `the \`Issued At\` was not able to be validated. ${result.error}` };
    }

    return { valid: true, claims };
  }

  /**
   * Validate ID token claims
   * Reference: jwtverifier.go:139-182 (VerifyIdToken)
   * 
   * Validation order: iss, aud, exp, iat, nonce
   * 
   * @param {Object} claims - Token claims
   * @param {string} [expectedNonce] - Expected nonce value
   * @returns {Object} Validation result
   */
  validateIdTokenClaims(claims, expectedNonce) {
    // Validate iss (jwtverifier.go:156-159)
    let result = this.validateIss(claims.iss);
    if (!result.valid) {
      return { valid: false, error: `the \`Issuer\` was not able to be validated. ${result.error}` };
    }

    // Validate aud (jwtverifier.go:161-164)
    // For ID tokens, audience is typically the client ID
    const originalAudience = this.audience;
    this.audience = this.clientId;
    result = this.validateAudience(claims.aud);
    this.audience = originalAudience;
    if (!result.valid) {
      return { valid: false, error: `the \`Audience\` was not able to be validated. ${result.error}` };
    }

    // Validate exp (jwtverifier.go:166-169)
    result = this.validateExp(claims.exp);
    if (!result.valid) {
      return { valid: false, error: `the \`Expiration\` was not able to be validated. ${result.error}` };
    }

    // Validate iat (jwtverifier.go:171-174)
    result = this.validateIat(claims.iat);
    if (!result.valid) {
      return { valid: false, error: `the \`Issued At\` was not able to be validated. ${result.error}` };
    }

    // Validate nonce (jwtverifier.go:176-179)
    result = this.validateNonce(claims.nonce, expectedNonce);
    if (!result.valid) {
      return { valid: false, error: `the \`Nonce\` was not able to be validated. ${result.error}` };
    }

    return { valid: true, claims };
  }

  /**
   * Verify access token (structure and claims validation)
   * Reference: jwtverifier.go:79-122
   * 
   * Note: This performs client-side validation only. Full signature verification
   * requires server-side validation using the Go JWT verifier or equivalent.
   * 
   * @param {string} jwt - Access token to verify
   * @returns {Object} Verification result
   */
  verifyAccessToken(jwt) {
    // Validate structure (jwtverifier.go:80-83)
    const structureResult = this.validateJwtStructure(jwt);
    if (!structureResult.valid) {
      return { valid: false, error: `token is not valid: ${structureResult.error}` };
    }

    // Decode payload
    const claims = this.decodeJwtPayload(jwt);
    if (!claims) {
      return { valid: false, error: 'could not decode token' };
    }

    // Validate claims
    return this.validateAccessTokenClaims(claims);
  }

  /**
   * Verify ID token (structure and claims validation)
   * Reference: jwtverifier.go:139-182
   * 
   * Note: This performs client-side validation only. Full signature verification
   * requires server-side validation using the Go JWT verifier or equivalent.
   * 
   * @param {string} jwt - ID token to verify
   * @param {string} [expectedNonce] - Expected nonce value
   * @returns {Object} Verification result
   */
  verifyIdToken(jwt, expectedNonce) {
    // Validate structure (jwtverifier.go:140-143)
    const structureResult = this.validateJwtStructure(jwt);
    if (!structureResult.valid) {
      return { valid: false, error: `token is not valid: ${structureResult.error}` };
    }

    // Decode payload
    const claims = this.decodeJwtPayload(jwt);
    if (!claims) {
      return { valid: false, error: 'could not decode token' };
    }

    // Validate claims
    return this.validateIdTokenClaims(claims, expectedNonce);
  }

  /**
   * Refresh the access token
   * 
   * @returns {Promise<Object>} New user object with refreshed token
   * @throws {Error} If refresh fails
   */
  async refreshToken() {
    const user = this.getUser();
    if (!user || !user.refreshToken) {
      throw new Error('No refresh token available');
    }

    const response = await fetch(API_ENDPOINTS.REFRESH, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...this.getAuthHeaders()
      },
      body: JSON.stringify({
        refresh_token: user.refreshToken
      })
    });

    if (!response.ok) {
      throw new Error('Token refresh failed');
    }

    const tokenData = await response.json();
    return this.setUser(tokenData);
  }

  /**
   * Handle 401 errors with automatic token refresh
   * 
   * This implements the unified 401 error handling pattern required
   * for all client applications.
   * 
   * @param {Function} originalRequest - Function that returns a Promise for the original request
   * @returns {Promise<Response>} Response from retried request or throws error
   */
  async handle401Error(originalRequest) {
    try {
      await this.refreshToken();
      return await originalRequest();
    } catch (refreshError) {
      this.logout();
      window.location.href = '/login';
      throw refreshError;
    }
  }

  /**
   * Create an axios interceptor for automatic token refresh
   * 
   * @param {Object} axiosInstance - Axios instance to configure
   */
  configureAxiosInterceptor(axiosInstance) {
    // Request interceptor to add auth headers
    axiosInstance.interceptors.request.use(
      (config) => {
        const headers = this.getAuthHeaders();
        if (headers.Authorization) {
          config.headers.Authorization = headers.Authorization;
        }
        return config;
      },
      (error) => Promise.reject(error)
    );

    // Response interceptor for 401 handling
    axiosInstance.interceptors.response.use(
      (response) => response,
      async (error) => {
        const originalRequest = error.config;
        
        if (error.response?.status === 401 && !originalRequest._retry) {
          originalRequest._retry = true;
          
          try {
            await this.refreshToken();
            const headers = this.getAuthHeaders();
            originalRequest.headers.Authorization = headers.Authorization;
            return axiosInstance(originalRequest);
          } catch (refreshError) {
            this.logout();
            window.location.href = '/login';
            return Promise.reject(refreshError);
          }
        }
        
        return Promise.reject(error);
      }
    );
  }

  /**
   * Create a fetch wrapper with automatic token refresh
   * 
   * @param {string} url - Request URL
   * @param {Object} options - Fetch options
   * @returns {Promise<Response>} Fetch response
   */
  async fetchWithAuth(url, options = {}) {
    const headers = {
      ...options.headers,
      ...this.getAuthHeaders()
    };

    let response = await fetch(url, { ...options, headers });

    if (response.status === 401) {
      try {
        await this.refreshToken();
        const newHeaders = {
          ...options.headers,
          ...this.getAuthHeaders()
        };
        response = await fetch(url, { ...options, headers: newHeaders });
      } catch (refreshError) {
        this.logout();
        window.location.href = '/login';
        throw refreshError;
      }
    }

    return response;
  }

  /**
   * Login with credentials
   * 
   * @param {string} username - Username or email
   * @param {string} password - Password
   * @returns {Promise<Object>} User object
   */
  async login(username, password) {
    const response = await fetch(API_ENDPOINTS.SIGNIN, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ username, password })
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.message || 'Login failed');
    }

    const tokenData = await response.json();
    return this.setUser(tokenData);
  }

  /**
   * Register a new user
   * 
   * @param {Object} userData - User registration data
   * @returns {Promise<Object>} Registration response
   */
  async register(userData) {
    const response = await fetch(API_ENDPOINTS.SIGNUP, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(userData)
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.message || 'Registration failed');
    }

    return response.json();
  }

  /**
   * Generate a cryptographically secure nonce
   * Reference: utils/nonce.go
   * 
   * @returns {string} URL-safe base64 encoded nonce
   */
  static generateNonce() {
    const array = new Uint8Array(32);
    crypto.getRandomValues(array);
    return btoa(String.fromCharCode.apply(null, array))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }
}

/**
 * AuthVerify Component Helper
 * 
 * This helper provides token verification logic for React components.
 * It implements the 5-minute buffer before token expiry as specified.
 * 
 * Usage in React:
 * ```javascript
 * useEffect(() => {
 *   const authSDK = new AuthSDK({ issuer, clientId });
 *   const interval = setInterval(() => {
 *     AuthVerify.checkToken(authSDK, () => {
 *       // Handle logout
 *     });
 *   }, 60000); // Check every minute
 *   return () => clearInterval(interval);
 * }, []);
 * ```
 */
class AuthVerify {
  /**
   * Check token validity and handle expiration
   * 
   * @param {AuthSDK} authSDK - AuthSDK instance
   * @param {Function} onLogout - Callback when logout is required
   * @param {Function} [onRefresh] - Optional callback when refresh is needed
   */
  static async checkToken(authSDK, onLogout, onRefresh) {
    const user = authSDK.getUser();
    if (!user || !user.accessToken) {
      return;
    }

    // Check if token should be refreshed (within 5-minute buffer)
    if (authSDK.shouldRefreshToken()) {
      if (onRefresh) {
        try {
          await onRefresh();
        } catch (e) {
          onLogout();
        }
      } else {
        try {
          await authSDK.refreshToken();
        } catch (e) {
          onLogout();
        }
      }
      return;
    }

    // Check if token is expired
    if (!authSDK.isTokenValid()) {
      onLogout();
    }
  }

  /**
   * Parse JWT and check expiration with buffer
   * This is a simplified version for components that don't need full SDK
   * 
   * Reference: src/common/auth-verify.js in client-app-2
   * Updated to include 5-minute buffer
   * 
   * @param {string} token - JWT token
   * @param {Function} onLogout - Callback when logout is required
   */
  static checkTokenExpiry(token, onLogout) {
    if (!token) {
      return;
    }

    try {
      const parts = token.split('.');
      if (parts.length < 2) {
        return;
      }

      let payload = parts[1];
      const padding = payload.length % 4;
      if (padding) {
        payload += '='.repeat(4 - padding);
      }

      const decoded = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
      
      // Check with 5-minute buffer (TOKEN_REFRESH_THRESHOLD)
      if (decoded.exp * 1000 - TOKEN_REFRESH_THRESHOLD < Date.now()) {
        onLogout();
      }
    } catch (e) {
      // Invalid token format
    }
  }
}

// Export for different module systems
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { AuthSDK, AuthVerify, API_ENDPOINTS, ERROR_MESSAGES };
} else if (typeof window !== 'undefined') {
  window.AuthSDK = AuthSDK;
  window.AuthVerify = AuthVerify;
  window.AUTH_API_ENDPOINTS = API_ENDPOINTS;
  window.AUTH_ERROR_MESSAGES = ERROR_MESSAGES;
}

export { AuthSDK, AuthVerify, API_ENDPOINTS, ERROR_MESSAGES };
export default AuthSDK;
