import test from 'node:test';
import assert from 'node:assert/strict';
import { signupSchema, loginSchema, submitSchema } from '../src/validators.js';
import { isAllowedOrigin } from '../src/server.js';

test('signup accepts a valid user and rejects weak passwords', () => {
  const valid = { email: 'learner@example.com', username: 'learner_01', password: 'a-long-password-123' };
  assert.equal(signupSchema.safeParse(valid).success, true);
  assert.equal(signupSchema.safeParse({ ...valid, password: 'short' }).success, false);
  assert.equal(signupSchema.safeParse({ ...valid, username: 'bad username' }).success, false);
});

test('login validates email and password shape', () => {
  assert.equal(loginSchema.safeParse({ email: 'learner@example.com', password: 'x' }).success, true);
  assert.equal(loginSchema.safeParse({ email: 'not-an-email', password: 'x' }).success, false);
});

test('exercise submissions reject missing or oversized answers', () => {
  assert.equal(submitSchema.safeParse({ answer: 'hola' }).success, true);
  assert.equal(submitSchema.safeParse({}).success, false);
  assert.equal(submitSchema.safeParse({ answer: 'x'.repeat(501) }).success, false);
  assert.equal(submitSchema.safeParse({ answer: 'hola', timeMs: -1 }).success, false);
});

test('allows same-machine LAN frontend origins used by Vite dev servers', () => {
  assert.equal(isAllowedOrigin('http://localhost:5173', ['http://localhost:5173']), true);
  assert.equal(isAllowedOrigin('http://10.108.117.153:5173', ['http://localhost:5173']), true);
  assert.equal(isAllowedOrigin('http://not-allowed.example:5173', ['http://localhost:5173']), false);
});
