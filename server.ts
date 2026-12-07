import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';

dotenv.config();

interface StoredAdminCredential {
  username: string;
  salt: string;
  passwordHash: string;
  createdAt: string;
  updatedAt: string;
}

interface StoredUserRecord {
  id: string;
  fullName: string;
  email: string;
  salt: string;
  passwordHash: string;
  status: 'active' | 'suspended';
  createdAt: string;
  lastLoginAt: string | null;
}

interface PublicUserSummary {
  id: string;
  fullName: string;
  email: string;
  status: 'active' | 'suspended';
  createdAt: string;
  lastLoginAt: string | null;
}

interface SessionRecord {
  userId: string;
  username: string;
  displayName: string;
  role: 'super_admin' | 'user';
  issuedAt: number;
  expiresAt: number;
}

interface ActivityEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorRole: 'super_admin' | 'user' | 'anonymous';
  event:
    | 'admin_initialized'
    | 'admin_login_success'
    | 'admin_login_failed'
    | 'user_registered'
    | 'user_login_success'
    | 'user_login_failed'
    | 'rate_limited'
    | 'logout'
    | 'password_updated'
    | 'profile_updated'
    | 'user_status_changed'
    | 'user_deleted'
    | 'unauthorized_admin_access';
  outcome: 'allowed' | 'blocked';
  ip: string;
  detail: string;
}

interface RateLimitState {
  failures: number[];
  blockedUntil: number;
}

interface AuthenticatedRequest extends Request {
  session?: SessionRecord;
  bearerToken?: string;
}

const PORT = Number(process.env.PORT) || 3000;
const SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const RATE_LIMIT_MAX_ATTEMPTS = 5;
const MAX_ACTIVITY_ENTRIES = 200;

const DATA_DIR = path.resolve(process.cwd(), 'data');
const ADMIN_CREDENTIAL_FILE = path.resolve(DATA_DIR, 'admin-auth.json');
const USERS_FILE = path.resolve(DATA_DIR, 'users.json');
const ACTIVITY_LOG_FILE = path.resolve(DATA_DIR, 'auth-activity.json');

const activeSessions = new Map<string, SessionRecord>();
const rateLimits = new Map<string, RateLimitState>();

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function hashPassword(password: string, salt?: string): { salt: string; hash: string } {
  const effectiveSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, effectiveSalt, 64, { N: 16384, r: 8, p: 1 });
  return {
    salt: effectiveSalt,
    hash: derived.toString('hex'),
  };
}

function safeEqualStrings(a: string, b: string): boolean {
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  if (aBuf.length !== bBuf.length) {
    crypto.timingSafeEqual(aBuf, aBuf);
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function verifyScryptPassword(password: string, salt: string, expectedHashHex: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  const expectedBuf = Buffer.from(expectedHashHex, 'hex');
  if (derived.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expectedBuf);
}

function readStoredAdminCredential(): StoredAdminCredential | null {
  try {
    if (!fs.existsSync(ADMIN_CREDENTIAL_FILE)) {
      return null;
    }
    const raw = fs.readFileSync(ADMIN_CREDENTIAL_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredAdminCredential>;
    if (
      typeof parsed.username === 'string' &&
      typeof parsed.salt === 'string' &&
      typeof parsed.passwordHash === 'string'
    ) {
      return {
        username: parsed.username,
        salt: parsed.salt,
        passwordHash: parsed.passwordHash,
        createdAt: typeof parsed.createdAt === 'string' ? parsed.createdAt : new Date().toISOString(),
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredAdminCredential(cred: StoredAdminCredential): void {
  ensureDataDir();
  fs.writeFileSync(ADMIN_CREDENTIAL_FILE, JSON.stringify(cred, null, 2), { mode: 0o600 });
}

function readUsers(): StoredUserRecord[] {
  try {
    if (!fs.existsSync(USERS_FILE)) {
      return [];
    }
    const raw = fs.readFileSync(USERS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeUsers(users: StoredUserRecord[]): void {
  ensureDataDir();
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), { mode: 0o600 });
}

function toPublicUser(user: StoredUserRecord): PublicUserSummary {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    status: user.status,
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt,
  };
}

function readActivityLog(): ActivityEntry[] {
  try {
    if (!fs.existsSync(ACTIVITY_LOG_FILE)) {
      return [];
    }
    const raw = fs.readFileSync(ACTIVITY_LOG_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function appendActivity(entry: Omit<ActivityEntry, 'id' | 'timestamp'>): void {
  ensureDataDir();
  const current = readActivityLog();
  const next: ActivityEntry[] = [
    {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...entry,
    },
    ...current,
  ].slice(0, MAX_ACTIVITY_ENTRIES);
  fs.writeFileSync(ACTIVITY_LOG_FILE, JSON.stringify(next, null, 2), { mode: 0o600 });
}

function getEnvAdminCredentials(): { username: string; password: string } | null {
  const envPassword = process.env.ADMIN_PASSWORD?.trim();
  if (!envPassword) {
    return null;
  }
  const envUsername = process.env.ADMIN_USERNAME?.trim() || 'admin';
  return {
    username: envUsername,
    password: envPassword,
  };
}

function getAdminConfigState(): { configured: boolean; source: 'env' | 'store' | 'unconfigured' } {
  if (getEnvAdminCredentials()) {
    return { configured: true, source: 'env' };
  }
  if (readStoredAdminCredential()) {
    return { configured: true, source: 'store' };
  }
  return { configured: false, source: 'unconfigured' };
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function checkRateLimit(bucketKey: string): { allowed: boolean; retryAfterSeconds: number; remaining: number } {
  const now = Date.now();
  const state = rateLimits.get(bucketKey);
  if (!state) {
    return { allowed: true, retryAfterSeconds: 0, remaining: RATE_LIMIT_MAX_ATTEMPTS };
  }

  if (state.blockedUntil > now) {
    return {
      allowed: false,
      retryAfterSeconds: Math.ceil((state.blockedUntil - now) / 1000),
      remaining: 0,
    };
  }

  const recent = state.failures.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  state.failures = recent;
  state.blockedUntil = 0;
  return {
    allowed: recent.length < RATE_LIMIT_MAX_ATTEMPTS,
    retryAfterSeconds: 0,
    remaining: Math.max(0, RATE_LIMIT_MAX_ATTEMPTS - recent.length),
  };
}

function recordFailure(bucketKey: string): { remaining: number; blocked: boolean; retryAfterSeconds: number } {
  const now = Date.now();
  const state = rateLimits.get(bucketKey) || { failures: [], blockedUntil: 0 };
  state.failures = state.failures.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  state.failures.push(now);

  if (state.failures.length >= RATE_LIMIT_MAX_ATTEMPTS) {
    state.blockedUntil = now + RATE_LIMIT_WINDOW_MS;
    rateLimits.set(bucketKey, state);
    return {
      remaining: 0,
      blocked: true,
      retryAfterSeconds: Math.ceil(RATE_LIMIT_WINDOW_MS / 1000),
    };
  }

  rateLimits.set(bucketKey, state);
  return {
    remaining: RATE_LIMIT_MAX_ATTEMPTS - state.failures.length,
    blocked: false,
    retryAfterSeconds: 0,
  };
}

function clearRateLimit(bucketKey: string): void {
  rateLimits.delete(bucketKey);
}

function pruneExpiredSessions(): void {
  const now = Date.now();
  for (const [token, session] of activeSessions.entries()) {
    if (session.expiresAt <= now) {
      activeSessions.delete(token);
    }
  }
}

function revokeUserSessions(userId: string): void {
  for (const [token, session] of activeSessions.entries()) {
    if (session.userId === userId) {
      activeSessions.delete(token);
    }
  }
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  return token.length > 0 ? token : null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  pruneExpiredSessions();
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const session = activeSessions.get(token);
  if (!session || session.expiresAt <= Date.now()) {
    activeSessions.delete(token);
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  req.session = session;
  req.bearerToken = token;
  next();
}

function requireSuperAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (!req.session || req.session.role !== 'super_admin') {
      appendActivity({
        actor: req.session?.username || 'unknown',
        actorRole: req.session?.role || 'anonymous',
        event: 'unauthorized_admin_access',
        outcome: 'blocked',
        ip: getClientIp(req),
        detail: `Non-admin account attempted to access ${req.path}.`,
      });
      res.status(403).json({ error: 'Administrator access required.' });
      return;
    }
    next();
  });
}

function validatePasswordStrength(password: string, minLength = 10): string | null {
  if (password.length < minLength) {
    return `Password must be at least ${minLength} characters long.`;
  }
  if (password.length > 128) {
    return 'Password must be 128 characters or fewer.';
  }
  const hasLetter = /[a-zA-Z]/.test(password);
  const hasNumberOrSymbol = /[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(password);
  if (!hasLetter || !hasNumberOrSymbol) {
    return 'Password must include both letters and at least one number or symbol.';
  }
  return null;
}

function isValidEmail(email: string): boolean {
  return email.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '16kb' }));

  app.use('/api', (_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Public bootstrap status (never leaks credentials, emails, or user records)
  app.get('/api/auth/status', (_req, res) => {
    const adminState = getAdminConfigState();
    res.json({
      adminConfigured: adminState.configured,
      adminSource: adminState.source,
    });
  });

  // One-time Super Admin initialization (permanently locked once configured)
  app.post('/api/auth/admin/setup', (req, res) => {
    const ip = getClientIp(req);
    const bucket = `admin-setup:${ip}`;
    const limit = checkRateLimit(bucket);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Too many attempts. Try again in ${limit.retryAfterSeconds} seconds.`,
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const adminState = getAdminConfigState();
    if (adminState.configured) {
      res.status(409).json({
        error: 'Administrator credentials are already configured. Public admin registration is disabled.',
      });
      return;
    }

    const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (rawUsername.length < 3 || rawUsername.length > 64 || !/^[a-zA-Z0-9._@-]+$/.test(rawUsername)) {
      res.status(400).json({
        error: 'Admin User ID must be 3–64 characters using letters, numbers, or . _ @ -',
      });
      return;
    }

    const passwordError = validatePasswordStrength(rawPassword, 10);
    if (passwordError) {
      res.status(400).json({ error: passwordError });
      return;
    }

    const { salt, hash } = hashPassword(rawPassword);
    const nowIso = new Date().toISOString();
    writeStoredAdminCredential({
      username: rawUsername,
      salt,
      passwordHash: hash,
      createdAt: nowIso,
      updatedAt: nowIso,
    });

    appendActivity({
      actor: rawUsername,
      actorRole: 'super_admin',
      event: 'admin_initialized',
      outcome: 'allowed',
      ip,
      detail: 'Super Admin credentials initialized via first-run setup.',
    });

    res.status(201).json({
      adminConfigured: true,
      message: 'Super Admin credentials saved. Sign in manually on the Admin Login page.',
    });
  });

  // Dedicated Super Admin Login
  app.post('/api/auth/admin/login', (req, res) => {
    const ip = getClientIp(req);
    const bucket = `admin-login:${ip}`;
    const limit = checkRateLimit(bucket);
    if (!limit.allowed) {
      appendActivity({
        actor: typeof req.body?.username === 'string' ? req.body.username.trim().slice(0, 64) || 'unknown' : 'unknown',
        actorRole: 'anonymous',
        event: 'rate_limited',
        outcome: 'blocked',
        ip,
        detail: `Admin login blocked by rate limiter (${limit.retryAfterSeconds}s remaining).`,
      });
      res.status(429).json({
        error: `Too many failed sign-in attempts. Wait ${limit.retryAfterSeconds} seconds before trying again.`,
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!username || !password) {
      res.status(400).json({ error: 'Admin User ID and Password are both required.' });
      return;
    }

    const envCreds = getEnvAdminCredentials();
    const storedCreds = readStoredAdminCredential();

    if (!envCreds && !storedCreds) {
      res.status(409).json({
        error: 'No Super Admin account is configured yet. Complete initial administrator setup first.',
      });
      return;
    }

    let valid = false;
    if (envCreds) {
      valid = safeEqualStrings(username, envCreds.username) && safeEqualStrings(password, envCreds.password);
    } else if (storedCreds) {
      valid =
        safeEqualStrings(username, storedCreds.username) &&
        verifyScryptPassword(password, storedCreds.salt, storedCreds.passwordHash);
    }

    if (!valid) {
      const failureResult = recordFailure(bucket);
      appendActivity({
        actor: username.slice(0, 64),
        actorRole: 'anonymous',
        event: 'admin_login_failed',
        outcome: 'blocked',
        ip,
        detail: failureResult.blocked
          ? 'Invalid admin credentials; rate limit cooldown triggered.'
          : `Invalid admin credentials (${failureResult.remaining} attempts remaining).`,
      });

      if (failureResult.blocked) {
        res.status(429).json({
          error: `Too many failed sign-in attempts. Wait ${failureResult.retryAfterSeconds} seconds before trying again.`,
          retryAfterSeconds: failureResult.retryAfterSeconds,
        });
        return;
      }

      res.status(401).json({
        error: 'Invalid Admin User ID or Password.',
        remainingAttempts: failureResult.remaining,
      });
      return;
    }

    clearRateLimit(bucket);
    pruneExpiredSessions();

    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    const session: SessionRecord = {
      userId: 'super_admin',
      username,
      displayName: 'Super Administrator',
      role: 'super_admin',
      issuedAt: now,
      expiresAt: now + SESSION_TTL_MS,
    };
    activeSessions.set(token, session);

    appendActivity({
      actor: username,
      actorRole: 'super_admin',
      event: 'admin_login_success',
      outcome: 'allowed',
      ip,
      detail: 'Super Admin authenticated manually.',
    });

    res.json({ token, session });
  });

  // Public Standard User Registration (always creates role: 'user')
  app.post('/api/auth/register', (req, res) => {
    const ip = getClientIp(req);
    const bucket = `user-register:${ip}`;
    const limit = checkRateLimit(bucket);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Too many registration requests. Try again in ${limit.retryAfterSeconds} seconds.`,
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : '';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (fullName.length < 2 || fullName.length > 80) {
      res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
      return;
    }

    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }

    const passwordError = validatePasswordStrength(password, 8);
    if (passwordError) {
      res.status(400).json({ error: passwordError });
      return;
    }

    const users = readUsers();
    const exists = users.some((u) => u.email.toLowerCase() === email);
    if (exists) {
      recordFailure(bucket);
      res.status(409).json({ error: 'An account with that email address already exists.' });
      return;
    }

    const { salt, hash } = hashPassword(password);
    const nowIso = new Date().toISOString();
    const newUser: StoredUserRecord = {
      id: crypto.randomUUID(),
      fullName,
      email,
      salt,
      passwordHash: hash,
      status: 'active',
      createdAt: nowIso,
      lastLoginAt: nowIso,
    };

    users.unshift(newUser);
    writeUsers(users);
    clearRateLimit(bucket);

    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    const session: SessionRecord = {
      userId: newUser.id,
      username: newUser.email,
      displayName: newUser.fullName,
      role: 'user',
      issuedAt: now,
      expiresAt: now + SESSION_TTL_MS,
    };
    activeSessions.set(token, session);

    appendActivity({
      actor: newUser.email,
      actorRole: 'user',
      event: 'user_registered',
      outcome: 'allowed',
      ip,
      detail: 'New standard user account registered.',
    });

    res.status(201).json({
      token,
      session,
      profile: toPublicUser(newUser),
    });
  });

  // Standard User Sign In
  app.post('/api/auth/login', (req, res) => {
    const ip = getClientIp(req);
    const bucket = `user-login:${ip}`;
    const limit = checkRateLimit(bucket);
    if (!limit.allowed) {
      appendActivity({
        actor: typeof req.body?.email === 'string' ? req.body.email.trim().slice(0, 80) || 'unknown' : 'unknown',
        actorRole: 'anonymous',
        event: 'rate_limited',
        outcome: 'blocked',
        ip,
        detail: `User login blocked by rate limiter (${limit.retryAfterSeconds}s remaining).`,
      });
      res.status(429).json({
        error: `Too many failed sign-in attempts. Wait ${limit.retryAfterSeconds} seconds before trying again.`,
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }

    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are both required.' });
      return;
    }

    const users = readUsers();
    const userIndex = users.findIndex((u) => safeEqualStrings(u.email.toLowerCase(), email));
    const user = userIndex >= 0 ? users[userIndex] : null;

    const valid = user ? verifyScryptPassword(password, user.salt, user.passwordHash) : false;

    if (!user || !valid) {
      const failureResult = recordFailure(bucket);
      appendActivity({
        actor: email.slice(0, 80),
        actorRole: 'anonymous',
        event: 'user_login_failed',
        outcome: 'blocked',
        ip,
        detail: failureResult.blocked
          ? 'Invalid user credentials; rate limit cooldown triggered.'
          : `Invalid user credentials (${failureResult.remaining} attempts remaining).`,
      });

      if (failureResult.blocked) {
        res.status(429).json({
          error: `Too many failed sign-in attempts. Wait ${failureResult.retryAfterSeconds} seconds before trying again.`,
          retryAfterSeconds: failureResult.retryAfterSeconds,
        });
        return;
      }

      res.status(401).json({
        error: 'Invalid email or password.',
        remainingAttempts: failureResult.remaining,
      });
      return;
    }

    if (user.status === 'suspended') {
      appendActivity({
        actor: user.email,
        actorRole: 'user',
        event: 'user_login_failed',
        outcome: 'blocked',
        ip,
        detail: 'Sign-in blocked because the account is suspended.',
      });
      res.status(403).json({
        error: 'This account has been suspended by an administrator.',
      });
      return;
    }

    clearRateLimit(bucket);
    pruneExpiredSessions();

    users[userIndex] = {
      ...user,
      lastLoginAt: new Date().toISOString(),
    };
    writeUsers(users);

    const token = crypto.randomBytes(32).toString('hex');
    const now = Date.now();
    const session: SessionRecord = {
      userId: user.id,
      username: user.email,
      displayName: user.fullName,
      role: 'user',
      issuedAt: now,
      expiresAt: now + SESSION_TTL_MS,
    };
    activeSessions.set(token, session);

    appendActivity({
      actor: user.email,
      actorRole: 'user',
      event: 'user_login_success',
      outcome: 'allowed',
      ip,
      detail: 'Standard user signed in.',
    });

    res.json({
      token,
      session,
      profile: toPublicUser(users[userIndex]),
    });
  });

  // Session inspection & logout
  app.get('/api/auth/session', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({
      authenticated: true,
      session: req.session,
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    const ip = getClientIp(req);
    if (req.bearerToken) {
      activeSessions.delete(req.bearerToken);
    }
    if (req.session) {
      appendActivity({
        actor: req.session.username,
        actorRole: req.session.role,
        event: 'logout',
        outcome: 'allowed',
        ip,
        detail: `${req.session.role === 'super_admin' ? 'Super Admin' : 'User'} signed out and session revoked.`,
      });
    }
    res.json({ ok: true });
  });

  // Standard User Self-Service Profile & Activity
  app.get('/api/user/profile', requireAuth, (req: AuthenticatedRequest, res) => {
    if (!req.session || req.session.role !== 'user') {
      res.status(403).json({ error: 'Standard user profile route only.' });
      return;
    }
    const users = readUsers();
    const user = users.find((u) => u.id === req.session?.userId);
    if (!user) {
      res.status(404).json({ error: 'User profile not found.' });
      return;
    }
    const personalActivity = readActivityLog()
      .filter((entry) => entry.actor.toLowerCase() === user.email.toLowerCase())
      .slice(0, 20);

    res.json({
      profile: toPublicUser(user),
      activity: personalActivity,
    });
  });

  app.patch('/api/user/profile', requireAuth, (req: AuthenticatedRequest, res) => {
    if (!req.session || req.session.role !== 'user') {
      res.status(403).json({ error: 'Standard user profile route only.' });
      return;
    }
    const users = readUsers();
    const idx = users.findIndex((u) => u.id === req.session?.userId);
    if (idx < 0) {
      res.status(404).json({ error: 'User profile not found.' });
      return;
    }

    const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : '';
    if (fullName.length < 2 || fullName.length > 80) {
      res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
      return;
    }

    users[idx] = {
      ...users[idx],
      fullName,
    };
    writeUsers(users);

    if (req.bearerToken) {
      activeSessions.set(req.bearerToken, {
        ...req.session,
        displayName: fullName,
      });
    }

    appendActivity({
      actor: users[idx].email,
      actorRole: 'user',
      event: 'profile_updated',
      outcome: 'allowed',
      ip: getClientIp(req),
      detail: `Updated display name to "${fullName}".`,
    });

    res.json({
      profile: toPublicUser(users[idx]),
      displayName: fullName,
    });
  });

  // Protected Super Admin Routes (strictly 403 for standard users)
  app.get('/api/admin/overview', requireSuperAdmin, (_req: AuthenticatedRequest, res) => {
    pruneExpiredSessions();
    const users = readUsers();
    const activity = readActivityLog();
    const adminState = getAdminConfigState();

    const activeUsers = users.filter((u) => u.status === 'active').length;
    const suspendedUsers = users.filter((u) => u.status === 'suspended').length;
    const blockedAttempts = activity.filter((a) => a.outcome === 'blocked').length;

    const userSignIns = activity.filter((a) => a.event === 'user_login_success').length;
    const userRegistrations = activity.filter((a) => a.event === 'user_registered').length;
    const userFailedLogins = activity.filter(
      (a) => a.event === 'user_login_failed' || a.event === 'rate_limited'
    ).length;
    const profileUpdates = activity.filter((a) => a.event === 'profile_updated').length;
    const logouts = activity.filter((a) => a.event === 'logout').length;
    const adminActions = activity.filter(
      (a) =>
        a.event === 'admin_login_success' ||
        a.event === 'user_status_changed' ||
        a.event === 'user_deleted' ||
        a.event === 'password_updated' ||
        a.event === 'admin_initialized'
    ).length;

    const totalLoginAttempts = userSignIns + userFailedLogins;
    const signInSuccessRate =
      totalLoginAttempts > 0 ? Math.round((userSignIns / totalLoginAttempts) * 100) : 0;

    // 7-day rolling daily buckets (UTC date keys)
    const today = new Date();
    const dailySeries: Array<{
      date: string;
      label: string;
      registrations: number;
      logins: number;
      blocked: number;
      total: number;
    }> = [];

    for (let offset = 6; offset >= 0; offset -= 1) {
      const day = new Date(today);
      day.setUTCDate(today.getUTCDate() - offset);
      const dateKey = day.toISOString().slice(0, 10);
      const label = day.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });

      const dayEvents = activity.filter((entry) => entry.timestamp.slice(0, 10) === dateKey);
      const registrations = dayEvents.filter((e) => e.event === 'user_registered').length;
      const logins = dayEvents.filter((e) => e.event === 'user_login_success').length;
      const blocked = dayEvents.filter((e) => e.outcome === 'blocked').length;

      dailySeries.push({
        date: dateKey,
        label,
        registrations,
        logins,
        blocked,
        total: dayEvents.length,
      });
    }

    // Per-user activity breakdown
    const activeUserSessionIds = new Set<string>();
    for (const sess of activeSessions.values()) {
      if (sess.role === 'user') {
        activeUserSessionIds.add(sess.userId);
      }
    }

    const userActivityBreakdown = users.map((user) => {
      const emailLower = user.email.toLowerCase();
      const matchingEvents = activity.filter((e) => e.actor.toLowerCase() === emailLower);
      const signIns = matchingEvents.filter(
        (e) => e.event === 'user_login_success' || e.event === 'user_registered'
      ).length;
      const failedAttempts = matchingEvents.filter((e) => e.outcome === 'blocked').length;
      const updates = matchingEvents.filter((e) => e.event === 'profile_updated').length;
      const latest = matchingEvents[0] || null;

      return {
        id: user.id,
        fullName: user.fullName,
        email: user.email,
        status: user.status,
        online: activeUserSessionIds.has(user.id),
        signInCount: signIns,
        failedAttempts,
        profileUpdates: updates,
        totalEvents: matchingEvents.length,
        lastActiveAt: latest ? latest.timestamp : user.lastLoginAt || user.createdAt,
        lastEvent: latest ? latest.event : 'user_registered',
      };
    });

    res.json({
      adminSource: adminState.source,
      users: users.map(toPublicUser),
      activity,
      summary: {
        registeredUsers: users.length,
        activeUsers,
        suspendedUsers,
        activeSessions: activeSessions.size,
        activeUserSessions: activeUserSessionIds.size,
        totalEvents: activity.length,
        blockedAttempts,
      },
      analytics: {
        signInSuccessRate,
        totalLoginAttempts,
        eventBreakdown: {
          registrations: userRegistrations,
          signIns: userSignIns,
          profileUpdates,
          logouts,
          blocked: userFailedLogins,
          adminActions,
        },
        dailySeries,
        userActivityBreakdown,
      },
    });
  });

  app.patch('/api/admin/users/:id/status', requireSuperAdmin, (req: AuthenticatedRequest, res) => {
    const targetId = req.params.id;
    const nextStatus = req.body?.status === 'suspended' ? 'suspended' : req.body?.status === 'active' ? 'active' : null;

    if (!nextStatus) {
      res.status(400).json({ error: 'Status must be "active" or "suspended".' });
      return;
    }

    const users = readUsers();
    const idx = users.findIndex((u) => u.id === targetId);
    if (idx < 0) {
      res.status(404).json({ error: 'User account not found.' });
      return;
    }

    users[idx] = {
      ...users[idx],
      status: nextStatus,
    };
    writeUsers(users);

    if (nextStatus === 'suspended') {
      revokeUserSessions(targetId);
    }

    appendActivity({
      actor: req.session?.username || 'super_admin',
      actorRole: 'super_admin',
      event: 'user_status_changed',
      outcome: 'allowed',
      ip: getClientIp(req),
      detail: `Changed ${users[idx].email} status to ${nextStatus}.`,
    });

    res.json({ user: toPublicUser(users[idx]) });
  });

  app.delete('/api/admin/users/:id', requireSuperAdmin, (req: AuthenticatedRequest, res) => {
    const targetId = req.params.id;
    const users = readUsers();
    const target = users.find((u) => u.id === targetId);
    if (!target) {
      res.status(404).json({ error: 'User account not found.' });
      return;
    }

    const remaining = users.filter((u) => u.id !== targetId);
    writeUsers(remaining);
    revokeUserSessions(targetId);

    appendActivity({
      actor: req.session?.username || 'super_admin',
      actorRole: 'super_admin',
      event: 'user_deleted',
      outcome: 'allowed',
      ip: getClientIp(req),
      detail: `Deleted user account ${target.email}.`,
    });

    res.json({ ok: true });
  });

  app.post('/api/admin/change-password', requireSuperAdmin, (req: AuthenticatedRequest, res) => {
    const ip = getClientIp(req);
    if (getEnvAdminCredentials()) {
      res.status(409).json({
        error: 'Super Admin credentials are managed via server environment variables (ADMIN_PASSWORD). Update them in Settings → Secrets.',
      });
      return;
    }

    const stored = readStoredAdminCredential();
    if (!stored) {
      res.status(404).json({ error: 'Stored administrator credential record not found.' });
      return;
    }

    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (!currentPassword || !verifyScryptPassword(currentPassword, stored.salt, stored.passwordHash)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }

    const strengthError = validatePasswordStrength(newPassword, 10);
    if (strengthError) {
      res.status(400).json({ error: strengthError });
      return;
    }

    const { salt, hash } = hashPassword(newPassword);
    writeStoredAdminCredential({
      username: stored.username,
      salt,
      passwordHash: hash,
      createdAt: stored.createdAt,
      updatedAt: new Date().toISOString(),
    });

    for (const [token, session] of activeSessions.entries()) {
      if (session.role === 'super_admin' && token !== req.bearerToken) {
        activeSessions.delete(token);
      }
    }

    appendActivity({
      actor: stored.username,
      actorRole: 'super_admin',
      event: 'password_updated',
      outcome: 'allowed',
      ip,
      detail: 'Super Admin password rotated with scrypt hashing.',
    });

    res.json({ ok: true, message: 'Administrator password updated successfully.' });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Keystone Auth server listening on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
