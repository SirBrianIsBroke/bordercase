import { buildFixture } from './fixture-server.js';

const vulnerable = buildFixture('vulnerable');
const hardened = buildFixture('hardened');

await Promise.all([
  vulnerable.listen({ host: '127.0.0.1', port: 4311 }),
  hardened.listen({ host: '127.0.0.1', port: 4312 }),
]);

console.log('Vulnerable fixture: http://127.0.0.1:4311');
console.log('Hardened fixture:   http://127.0.0.1:4312');

async function shutdown() {
  await Promise.all([vulnerable.close(), hardened.close()]);
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
