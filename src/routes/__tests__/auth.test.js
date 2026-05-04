const express = require('express');
const request = require('supertest');

process.env.JWT_SECRET = 'test-secret';
process.env.JWT_EXPIRES_IN = '1h';

const authRoutes = require('../auth');

function createApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/auth', authRoutes);
  return app;
}

describe('Auth routes', () => {
  let app;

  beforeEach(() => {
    jest.resetModules();
    const routes = require('../auth');
    app = express();
    app.use(express.json());
    app.use('/api/auth', routes);
  });

  describe('POST /api/auth/register', () => {
    it('returns 400 when fields are missing', async () => {
      const res = await request(app).post('/api/auth/register').send({});
      expect(res.status).toBe(400);
    });

    it('registers a new user', async () => {
      const res = await request(app).post('/api/auth/register').send({
        username: 'alice',
        email: 'alice@example.com',
        password: 'password123',
      });
      expect(res.status).toBe(201);
      expect(res.body.user).toHaveProperty('id');
      expect(res.body.user.email).toBe('alice@example.com');
    });
  });

  describe('POST /api/auth/login', () => {
    it('returns 400 when fields are missing', async () => {
      const res = await request(app).post('/api/auth/login').send({});
      expect(res.status).toBe(400);
    });

    it('returns 401 for wrong credentials', async () => {
      const res = await request(app).post('/api/auth/login').send({
        email: 'nobody@example.com',
        password: 'wrong',
      });
      expect(res.status).toBe(401);
    });

    it('returns a token for valid credentials', async () => {
      await request(app).post('/api/auth/register').send({
        username: 'bob',
        email: 'bob@example.com',
        password: 'secret',
      });

      const res = await request(app).post('/api/auth/login').send({
        email: 'bob@example.com',
        password: 'secret',
      });
      expect(res.status).toBe(200);
      expect(res.body).toHaveProperty('token');
    });
  });

  describe('GET /api/auth/profile', () => {
    it('returns 401 without a token', async () => {
      const res = await request(app).get('/api/auth/profile');
      expect(res.status).toBe(401);
    });
  });
});
