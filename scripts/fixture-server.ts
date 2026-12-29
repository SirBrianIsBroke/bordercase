import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';

export type FixtureMode = 'vulnerable' | 'hardened';

interface FixtureIdentity {
  userId: string;
  tenantId: 'atlas' | 'nova';
  role: 'member' | 'admin';
}

const identities: Record<string, FixtureIdentity> = {
  'atlas-member': { userId: 'usr_atlas_1', tenantId: 'atlas', role: 'member' },
  'atlas-admin': { userId: 'usr_atlas_9', tenantId: 'atlas', role: 'admin' },
  'nova-member': { userId: 'usr_nova_1', tenantId: 'nova', role: 'member' },
};

const invoices = {
  inv_atlas_101: {
    id: 'inv_atlas_101',
    tenantId: 'atlas',
    amount: 18420,
    customer: 'Brightline Arts',
  },
  inv_nova_202: {
    id: 'inv_nova_202',
    tenantId: 'nova',
    amount: 7260,
    customer: 'Nova Touring',
  },
} as const;

function identityFrom(request: FastifyRequest): FixtureIdentity | undefined {
  const token = request.headers.authorization?.replace(/^Bearer\s+/i, '');
  return token ? identities[token] : undefined;
}

function escapeHtml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (character) =>
      ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;',
      })[character] ?? character,
  );
}

export function buildFixture(mode: FixtureMode): FastifyInstance {
  const app = Fastify({ logger: false, bodyLimit: 16 * 1024 });
  const resetAttempts = new Map<string, number>();
  const profile = {
    id: 'usr_atlas_1',
    tenantId: 'atlas',
    displayName: 'Atlas Member',
    role: 'member',
  };

  app.addHook('onRequest', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    reply.header('Cross-Origin-Resource-Policy', 'same-origin');
    const site = request.headers['sec-fetch-site'];
    if (!['127.0.0.1', 'localhost'].includes(request.hostname) ||
        (site && site !== 'same-origin' && site !== 'none')) {
      return reply.code(403).send({ error: 'local_fixture_only' });
    }
  });

  app.addHook('onSend', async (_request, reply, payload) => {
    if (mode === 'hardened') {
      reply.header('x-content-type-options', 'nosniff');
      reply.header('referrer-policy', 'strict-origin-when-cross-origin');
      reply.header('x-frame-options', 'DENY');
      reply.header(
        'content-security-policy',
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
      );
    }
    return payload;
  });

  app.get('/api/invoices/:invoiceId', async (request, reply) => {
    const identity = identityFrom(request);
    if (!identity) return reply.code(401).send({ error: 'authentication_required' });

    const { invoiceId } = request.params as { invoiceId: keyof typeof invoices };
    const invoice = invoices[invoiceId];
    if (!invoice) return reply.code(404).send({ error: 'not_found' });

    if (mode === 'hardened' && identity.tenantId !== invoice.tenantId) {
      return reply.code(404).send({ error: 'not_found' });
    }

    return { invoice };
  });

  app.post('/api/teams/:teamId/invitations', async (request, reply) => {
    const identity = identityFrom(request);
    if (!identity) return reply.code(401).send({ error: 'authentication_required' });

    const { teamId } = request.params as { teamId: 'atlas' | 'nova' };
    if (
      mode === 'hardened' &&
      (identity.tenantId !== teamId || identity.role !== 'admin')
    ) {
      return reply.code(403).send({ error: 'insufficient_scope' });
    }

    const body = request.body as { email?: string };
    return reply.code(201).send({
      invitation: {
        id: `invitation_${teamId}_${body.email ?? 'unknown'}`,
        teamId,
        email: body.email,
        status: 'pending',
      },
    });
  });

  app.get('/api/exports/:exportId', async (request, reply) => {
    const identity = identityFrom(request);
    if (mode === 'hardened' && !identity) {
      return reply.code(401).send({ error: 'authentication_required' });
    }

    return {
      export: {
        id: (request.params as { exportId: string }).exportId,
        tenantId: 'atlas',
        downloadUrl: 'https://downloads.example.test/private/atlas-q3.csv',
      },
    };
  });

  app.patch('/api/profile', async (request, reply) => {
    const identity = identityFrom(request);
    if (!identity) return reply.code(401).send({ error: 'authentication_required' });

    const body = request.body as { displayName?: string; role?: string };
    if (mode === 'vulnerable') {
      Object.assign(profile, body);
    } else if (typeof body.displayName === 'string') {
      profile.displayName = body.displayName;
    }

    return { profile };
  });

  app.post('/api/password-reset', async (request, reply) => {
    const runKey = request.headers['x-bordercase-run'] ?? request.ip;
    const key = Array.isArray(runKey) ? runKey[0] ?? request.ip : runKey;
    const attempts = (resetAttempts.get(key) ?? 0) + 1;
    resetAttempts.set(key, attempts);

    if (mode === 'hardened' && attempts > 4) {
      reply.header('retry-after', '60');
      return reply.code(429).send({ error: 'rate_limited', retryAfter: 60 });
    }

    return reply.code(202).send({ status: 'accepted' });
  });

  app.get('/api/session', async (request, reply) => {
    const origin = request.headers.origin;
    if (mode === 'vulnerable' && origin) {
      reply.header('access-control-allow-origin', origin);
      reply.header('access-control-allow-credentials', 'true');
    } else if (origin === 'https://app.example.test') {
      reply.header('access-control-allow-origin', origin);
      reply.header('access-control-allow-credentials', 'true');
    }

    return { session: { status: 'anonymous' } };
  });

  app.get('/preview', async (request, reply) => {
    const { name = 'there' } = request.query as { name?: string };
    const renderedName = mode === 'hardened' ? escapeHtml(name) : name;
    return reply
      .type('text/html; charset=utf-8')
      .send(`<!doctype html><title>Preview</title><h1>Hello, ${renderedName}</h1>`);
  });

  app.get('/health', async () => ({ status: 'ok', mode }));

  return app;
}
