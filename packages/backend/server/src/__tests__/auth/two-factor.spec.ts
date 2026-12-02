import { createHmac } from 'node:crypto';

import ava, { TestFn } from 'ava';

import { ConfigFactory } from '../../base';
import { AuthService } from '../../core/auth/service';
import { BackendRuntimeProvider } from '../../core/backend-runtime';
import {
  createTestingApp,
  currentUser,
  parseCookies,
  TestingApp,
} from '../utils';

const test = ava.serial as TestFn<{
  app: TestingApp;
}>;

function base32Decode(value: string) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let buffer = 0;
  let bits = 0;
  const output: number[] = [];
  for (const char of value) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(output);
}

// RFC 6238 with the defaults AFFiNE uses: HMAC-SHA1, 6 digits, 30 s steps.
function totp(secret: Buffer, step: number) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 1_000_000).padStart(6, '0');
}

test.before(async t => {
  t.context.app = await createTestingApp();
});

test.beforeEach(async t => {
  const { app } = t.context;
  await app.initTestingDB();
  const config = app.get(ConfigFactory);
  config.override({
    auth: { allowSignup: true, requireEmailDomainVerification: false },
    captcha: {
      enabled: false,
      config: {
        turnstile: { secret: '', siteKey: '', action: 'auth-sign-in' },
        challenge: { bits: 20 },
      },
    },
  });
  await app.get(BackendRuntimeProvider).onConfigChanged({
    updates: {
      auth: { allowSignup: true, requireEmailDomainVerification: false },
    },
  });
});

test.after.always(async t => {
  await t.context.app.close();
});

async function enroll(app: TestingApp) {
  const { prepareTwoFactor } = await app.gql<{
    prepareTwoFactor: { secret: string; uri: string };
  }>(`mutation { prepareTwoFactor { secret uri } }`);
  const secret = base32Decode(prepareTwoFactor.secret);
  const step = Math.floor(Date.now() / 30_000);
  const { confirmTwoFactor } = await app.gql<{ confirmTwoFactor: string[] }>(
    `mutation confirm($code: String!) { confirmTwoFactor(code: $code) }`,
    { code: totp(secret, step) }
  );
  return {
    secret,
    step,
    uri: prepareTwoFactor.uri,
    recovery: confirmTwoFactor,
  };
}

test('should withhold the session until the second factor is passed', async t => {
  const { app } = t.context;
  const user = await app.createUser('two-factor@affine.pro');
  await app.login(user);

  const { uri, recovery } = await enroll(app);
  t.true(uri.startsWith('otpauth://totp/'));
  t.is(recovery.length, 10);
  const status = await app.gql<{
    currentUser: {
      twoFactor: { enabled: boolean; recoveryCodesRemaining: number };
    };
  }>(`query { currentUser { twoFactor { enabled recoveryCodesRemaining } } }`);
  t.deepEqual(status.currentUser.twoFactor, {
    enabled: true,
    recoveryCodesRemaining: 10,
  });

  app.clearAuth();
  const first = await app
    .POST('/api/auth/sign-in')
    .send({ email: user.email, password: user.password })
    .expect(200);
  t.true(first.body.twoFactorRequired);
  t.truthy(first.body.twoFactorToken);
  t.falsy(first.body.id);
  t.falsy(first.body.email);
  t.falsy(parseCookies(first)[AuthService.sessionCookieName]);
  t.falsy(await currentUser(app));

  const wrong = await app
    .POST('/api/auth/sign-in/two-factor')
    .send({ token: first.body.twoFactorToken, code: 'aaaaa-aaaaa' })
    .expect(400);
  t.is(wrong.body.name, 'WRONG_TWO_FACTOR_CODE');

  const second = await app
    .POST('/api/auth/sign-in/two-factor')
    .send({ token: first.body.twoFactorToken, code: recovery[0] })
    .expect(200);
  t.is(second.body.id, user.id);
  t.truthy(parseCookies(second)[AuthService.sessionCookieName]);
  t.is((await currentUser(app))?.id, user.id);

  const reused = await app
    .POST('/api/auth/sign-in/two-factor')
    .send({ token: first.body.twoFactorToken, code: recovery[1] })
    .expect(400);
  t.is(reused.body.name, 'INVALID_TWO_FACTOR_CHALLENGE');
});

test('should require a current code to turn the second factor off', async t => {
  const { app } = t.context;
  const user = await app.createUser('two-factor-off@affine.pro');
  await app.login(user);
  const { secret, step } = await enroll(app);

  await t.throwsAsync(
    app.gql(`mutation { disableTwoFactor(code: "aaaaa-aaaaa") }`),
    { message: /wrong two-factor authentication code/i }
  );
  const { disableTwoFactor } = await app.gql<{ disableTwoFactor: boolean }>(
    `mutation off($code: String!) { disableTwoFactor(code: $code) }`,
    { code: totp(secret, step + 1) }
  );
  t.true(disableTwoFactor);

  app.clearAuth();
  const res = await app
    .POST('/api/auth/sign-in')
    .send({ email: user.email, password: user.password })
    .expect(200);
  t.is(res.body.id, user.id);
  t.falsy(res.body.twoFactorRequired);
});
