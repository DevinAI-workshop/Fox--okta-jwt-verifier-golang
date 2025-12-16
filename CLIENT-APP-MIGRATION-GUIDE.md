# Client Application Migration Guide

This guide provides step-by-step instructions for migrating the three client applications (client-app-1, client-app-2, client-app-3) to use the standardized authentication SDK (`auth-sdk.js`).

## Overview

The standardized authentication SDK aligns with the Go JWT verifier library (`jwtverifier.go`) and addresses the following inconsistencies:

| Issue | client-app-1 | client-app-2 | client-app-3 | Standard |
|-------|--------------|--------------|--------------|----------|
| Token Storage | Redux | localStorage | localStorage | localStorage with `auth_user` key |
| Auth Header | Varies | `x-access-token` | `Authorization: Bearer` | `Authorization: Bearer` |
| API Endpoints | Varies | `/api/auth/*` | `/users/authenticate` | `/api/auth/*` |
| Token Refresh | Manual | None | On 401 | 5-minute buffer + 401 handling |

## Prerequisites

1. Copy `auth-sdk.js` to your project's `src/services/` or `src/_services/` directory
2. Install any required dependencies (none for vanilla JS, axios for interceptors)

## Migration: client-app-2

### Step 1: Update `src/services/auth.service.js`

Replace the existing auth service with the standardized SDK:

```javascript
// src/services/auth.service.js
import { AuthSDK, API_ENDPOINTS } from './auth-sdk';

const authSDK = new AuthSDK({
  issuer: process.env.REACT_APP_ISSUER || 'https://your-issuer.okta.com/oauth2/default',
  clientId: process.env.REACT_APP_CLIENT_ID || 'your-client-id',
  audience: 'api://default'
});

class AuthService {
  login(username, password) {
    return authSDK.login(username, password);
  }

  logout() {
    authSDK.logout();
  }

  register(username, email, password) {
    return authSDK.register({ username, email, password });
  }

  getCurrentUser() {
    return authSDK.getUser();
  }

  getAuthHeaders() {
    return authSDK.getAuthHeaders();
  }

  isTokenValid() {
    return authSDK.isTokenValid();
  }
}

export default new AuthService();
export { authSDK };
```

### Step 2: Update `src/App.js` (lines 32-39)

Replace the current user storage format:

```javascript
// Before (lines 32-39):
// const user = {
//   id: response.data.id,
//   username: response.data.username,
//   email: response.data.email,
//   accessToken: response.data.accessToken,
//   roles: response.data.roles
// };
// localStorage.setItem("user", JSON.stringify(user));

// After:
import { authSDK } from './services/auth.service';

// In your login handler:
const user = authSDK.setUser(response.data);
```

### Step 3: Update `src/App.js` (line 144) - Enable AuthVerify

Uncomment and update the AuthVerify component:

```javascript
// Before (line 144):
// <AuthVerify logOut={this.logOut}/>

// After:
import { AuthVerify } from './services/auth-sdk';

// In your component:
useEffect(() => {
  const interval = setInterval(() => {
    AuthVerify.checkToken(authSDK, () => {
      // Handle logout
      authSDK.logout();
      window.location.href = '/login';
    });
  }, 60000); // Check every minute
  return () => clearInterval(interval);
}, []);
```

### Step 4: Update `src/common/auth-verify.js` (line 21)

Add the 5-minute buffer before token expiry:

```javascript
// Before (line 21):
// if (decodedJwt.exp * 1000 < Date.now()) {
//   props.logOut();
// }

// After:
const TOKEN_REFRESH_THRESHOLD = 5 * 60 * 1000; // 5 minutes
if (decodedJwt.exp * 1000 - TOKEN_REFRESH_THRESHOLD < Date.now()) {
  // Attempt token refresh instead of immediate logout
  try {
    await authSDK.refreshToken();
  } catch (e) {
    props.logOut();
  }
}
```

### Step 5: Update Board Components (lines 32-34)

Update `src/components/board-admin.component.js`, `src/components/board-moderator.component.js`, and `src/components/board-user.component.js`:

```javascript
// Before (lines 32-34):
// headers: { 'x-access-token': user.accessToken }

// After:
import { authSDK } from '../services/auth.service';

// In your API calls:
headers: authSDK.getAuthHeaders()
```

### Step 6: Update `README.md` (lines 62-64)

Document the new Bearer token format:

```markdown
## Authentication

All API requests must include the Authorization header with a Bearer token:

```
Authorization: Bearer {accessToken}
```

This replaces the previous `x-access-token` header format.
```

---

## Migration: client-app-3

### Step 1: Update `src/_services/user.service.js`

Replace the existing user service:

```javascript
// src/_services/user.service.js
import { AuthSDK, API_ENDPOINTS } from './auth-sdk';

const authSDK = new AuthSDK({
  issuer: process.env.REACT_APP_ISSUER || 'https://your-issuer.okta.com/oauth2/default',
  clientId: process.env.REACT_APP_CLIENT_ID || 'your-client-id',
  audience: 'api://default'
});

export const userService = {
  login,
  logout,
  getAll
};

// Update line 17: Change endpoint from /users/authenticate to /api/auth/signin
async function login(username, password) {
  return authSDK.login(username, password);
}

function logout() {
  authSDK.logout();
}

async function getAll() {
  const response = await authSDK.fetchWithAuth('/users');
  return response.json();
}

export { authSDK };
```

### Step 2: Update Storage Format (lines 20-21)

The SDK automatically handles the standardized storage format:

```javascript
// Before (lines 20-21):
// localStorage.setItem('user', JSON.stringify({
//   id: user.id,
//   username: user.username,
//   firstName: user.firstName,
//   lastName: user.lastName,
//   token: user.token
// }));

// After (handled by authSDK.setUser):
// Storage format now includes:
// {
//   id, username, email, firstName, lastName,
//   accessToken, refreshToken, idToken,
//   expiresAt, roles
// }
```

### Step 3: Update 401 Error Handling (lines 45-48)

Replace the current 401 handling with token refresh:

```javascript
// Before (lines 45-48):
// if (response.status === 401) {
//   logout();
//   location.reload(true);
// }

// After:
// Use authSDK.fetchWithAuth() which automatically handles 401 with token refresh
// Or configure axios interceptor:
import axios from 'axios';
authSDK.configureAxiosInterceptor(axios);
```

### Step 4: Update `src/_helpers/fake-backend.js` (line 41)

The Bearer format is already correct, but update the mock user object:

```javascript
// Line 41 already uses: Authorization: 'Bearer ' + user.token

// Update mock user object to include standardized fields:
const user = {
  id: 1,
  username: 'test',
  email: 'test@example.com',
  firstName: 'Test',
  lastName: 'User',
  accessToken: 'fake-jwt-token',
  refreshToken: 'fake-refresh-token',
  expiresAt: Date.now() + 3600000, // 1 hour
  roles: ['user']
};
```

### Step 5: Update Redux Actions (`src/LoginPage/LoginPage.jsx` lines 35-36)

Update the login action to use the SDK:

```javascript
// Before (lines 35-36):
// dispatch(userActions.login(username, password));

// After:
import { authSDK } from '../_services/user.service';

const handleSubmit = async (e) => {
  e.preventDefault();
  try {
    await authSDK.login(username, password);
    history.push('/');
  } catch (error) {
    // Handle error
  }
};
```

---

## Migration: client-app-1

### Step 1: Create Auth Service

Create `src/services/auth.service.js`:

```javascript
import { AuthSDK } from './auth-sdk';

const authSDK = new AuthSDK({
  issuer: process.env.REACT_APP_ISSUER || 'https://your-issuer.okta.com/oauth2/default',
  clientId: process.env.REACT_APP_CLIENT_ID || 'your-client-id',
  audience: 'api://default'
});

export { authSDK };
export default authSDK;
```

### Step 2: Update Redux Actions

Update your authentication actions to use the SDK:

```javascript
// src/actions/authActions.js
import { authSDK } from '../services/auth.service';

export const LOGIN_SUCCESS = 'LOGIN_SUCCESS';
export const LOGIN_FAILURE = 'LOGIN_FAILURE';
export const LOGOUT = 'LOGOUT';

export const login = (username, password) => async (dispatch) => {
  try {
    const user = await authSDK.login(username, password);
    dispatch({ type: LOGIN_SUCCESS, payload: user });
    return user;
  } catch (error) {
    dispatch({ type: LOGIN_FAILURE, payload: error.message });
    throw error;
  }
};

export const logout = () => (dispatch) => {
  authSDK.logout();
  dispatch({ type: LOGOUT });
};

export const checkAuth = () => (dispatch) => {
  if (!authSDK.isTokenValid()) {
    dispatch(logout());
  }
};
```

### Step 3: Update API Calls

Update all API calls to use the standardized auth headers:

```javascript
// src/api/index.js
import axios from 'axios';
import { authSDK } from '../services/auth.service';

const api = axios.create({
  baseURL: process.env.REACT_APP_API_URL
});

// Configure interceptors for automatic token handling
authSDK.configureAxiosInterceptor(api);

export default api;
```

### Step 4: Update Higher-Order Components

If using HOCs for authentication, update them to use the SDK:

```javascript
// src/hoc/withAuth.js
import React from 'react';
import { authSDK } from '../services/auth.service';

const withAuth = (WrappedComponent) => {
  return class extends React.Component {
    componentDidMount() {
      if (!authSDK.isTokenValid()) {
        this.props.history.push('/login');
      }
    }

    render() {
      return <WrappedComponent {...this.props} authSDK={authSDK} />;
    }
  };
};

export default withAuth;
```

---

## Standardized API Endpoints

All three client apps should use these unified endpoints:

| Action | Endpoint | Method |
|--------|----------|--------|
| Login | `/api/auth/signin` | POST |
| Register | `/api/auth/signup` | POST |
| Refresh Token | `/api/auth/refresh` | POST |
| Logout | `/api/auth/logout` | POST |

---

## Validation Alignment with Go JWT Verifier

The SDK validates tokens according to the Go JWT verifier (`jwtverifier.go`):

### Access Token Validation Order (jwtverifier.go:79-122)
1. JWT Structure (empty, format, header)
2. Issuer (`iss`)
3. Audience (`aud`) - typically `api://default`
4. Client ID (`cid`)
5. Expiration (`exp`) with leeway
6. Issued At (`iat`) with leeway

### ID Token Validation Order (jwtverifier.go:139-182)
1. JWT Structure
2. Issuer (`iss`)
3. Audience (`aud`) - typically the Client ID
4. Expiration (`exp`) with leeway
5. Issued At (`iat`) with leeway
6. Nonce (if provided)

### Configuration Defaults
- **Leeway**: 120 seconds (2 minutes) - for clock skew tolerance
- **Token Refresh Threshold**: 5 minutes - proactive refresh before expiry
- **Algorithm**: RS256 only

---

## Testing the Migration

After migrating each app, verify:

1. **Login Flow**: User can log in and token is stored correctly
2. **Token Format**: Check localStorage for `auth_user` key with standardized format
3. **Auth Headers**: Verify requests use `Authorization: Bearer {token}`
4. **Token Refresh**: Token refreshes automatically within 5-minute buffer
5. **401 Handling**: Automatic refresh on 401, logout if refresh fails
6. **Logout**: User data is cleared from localStorage

### Test Script

```javascript
// Run in browser console after login
const user = JSON.parse(localStorage.getItem('auth_user'));
console.log('User object:', user);
console.log('Has accessToken:', !!user.accessToken);
console.log('Has expiresAt:', !!user.expiresAt);
console.log('Has refreshToken:', !!user.refreshToken);
console.log('Has roles:', Array.isArray(user.roles));
```

---

## Troubleshooting

### Common Issues

1. **Token not refreshing**: Ensure `refreshToken` is included in the auth response
2. **401 loops**: Check that the refresh endpoint is not also returning 401
3. **CORS errors**: Ensure the API allows the `Authorization` header
4. **Storage key mismatch**: Verify all code uses `auth_user` key (or configured key)

### Migration Checklist

- [ ] Copy `auth-sdk.js` to project
- [ ] Update auth service to use SDK
- [ ] Update token storage format
- [ ] Change auth header from `x-access-token` to `Authorization: Bearer`
- [ ] Update API endpoints to `/api/auth/*`
- [ ] Implement 5-minute refresh buffer
- [ ] Add 401 error handling with refresh
- [ ] Update Redux actions (if applicable)
- [ ] Test all authentication flows
- [ ] Update documentation
