import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { api, cancelSessionRequests, nodeJoinSystemdCmd, skillPromptText, skillSetupCmd, state, t, validHarnessName } from '../web/core.js';
import { buildModalSpec } from '../web/modals.js';
import { renderEdgeProxyCardHtml, renderNetworkPreviewBox } from '../web/views.js';
import { TEXT } from '../web/i18n.js';

const id = 'a11ce123-4567-4890-9abc-def012345678';
const origin = 'https://hub.example.com';

test('Node installation pins the installer, preserves policy and never embeds the join key', () => {
  state.settings.hub_public_url = origin;
  const node = { require_gvisor: true, allowed_images: ['ghcr.io/team', 'registry.example.com:5000'], max_image_size_mb: 512, join_token: 'PRIVATE_MARKER' };
  const cmd = nodeJoinSystemdCmd(node);
  assert.ok(cmd.includes(`/releases/download/v${state.hubVersion}/install.sh`));
  assert.ok(cmd.includes(`node --version v${state.hubVersion} --hub-url '${origin}' --require-gvisor`));
  assert.match(cmd, /--allowed-images 'ghcr\.io\/team,registry\.example\.com:5000' --max-image-size-mb 512/);
  assert.doesNotMatch(cmd, /PRIVATE_MARKER|--join-token|\|/);
  assert.match(nodeJoinSystemdCmd({ colocated: true, allowed_images: [] }), /--hub-url 'http:\/\/127\.0\.0\.1:8081' --allowed-images none/);
  assert.equal(nodeJoinSystemdCmd({ allowed_images: ["registry'; echo"] }), '');
  state.settings.hub_public_url = origin + "'; echo";
  assert.equal(nodeJoinSystemdCmd(), '');
  state.settings.hub_public_url = origin;
});

test('Node install command preserves stdin and only uses sudo for non-root users', { skip: process.platform === 'win32' }, () => {
  state.settings.hub_public_url = origin;
  const cmd = nodeJoinSystemdCmd({ require_gvisor: true });
  // Stub the download and privilege boundary. The downloaded script must receive the original stdin.
  const stubs = `
    id() { echo "$USER_ID"; }
    sudo() { echo sudo; "$@"; }
    curl() {
      printf '%s\n' 'read -r value' 'echo "$value $*"' > "$4"
      return "$CURL_RESULT"
    }
  `;
  for (const shell of ['sh', 'bash']) {
    for (const uid of ['0', '1000']) {
      for (const status of ['0', '22']) {
        const result = spawnSync(shell, ['-c', stubs + cmd], {
          input: 'input\n', encoding: 'utf8', timeout: 5000,
          env: { PATH: process.env.PATH, USER_ID: uid, CURL_RESULT: status },
        });
        assert.equal(result.status, Number(status), result.stderr);
        const prefix = uid === '0' ? '' : 'sudo\n';
        assert.equal(result.stdout, status === '0'
          ? `${prefix}input node --version v${state.hubVersion} --hub-url ${origin} --require-gvisor\n` : '');
      }
    }
  }
});

test('local Harness names match the portable CLI filename rules', () => {
  for (const name of ['codex', 'claude-code', '1', 'a'.repeat(63)]) {
    assert.equal(validHarnessName(name), true, name);
  }
  for (const name of ['', 'a'.repeat(64), '../a', 'a\\b', 'A', '-a', 'a-', 'a\n', 'a b', 'con', 'com0', 'lpt9', 'nul', "a'b", '开发']) {
    assert.equal(validHarnessName(name), false, name);
  }
});

test('connect commands select the correct shared executable and public key ID', () => {
  state.settings.hub_public_url = 'HTTPS://Hub.example.com:443/';
  const args = " --harness codex connect --url '" + origin + "' --key-id " + id;
  assert.equal(skillSetupCmd('win', 'codex', id), '& "$env:USERPROFILE\\.config\\berth\\bin\\berth.exe"' + args);
  assert.equal(skillSetupCmd('unix', 'codex', id), '"$HOME/.config/berth/bin/berth"' + args);
});

test('untrusted inputs cannot become terminal snippets', () => {
  state.settings.hub_public_url = origin;
  assert.equal(skillSetupCmd('unix', 'bad;name', id), '');
  assert.equal(skillPromptText('bad;name'), '');
  assert.equal(skillSetupCmd('win', 'codex', id + ' & whoami'), '');
  assert.equal(skillSetupCmd('unknown', 'codex', id), '');
  for (const url of ['', 'https://user@hub.example.com', origin + "'; echo", origin + '/path']) {
    state.settings.hub_public_url = url;
    assert.equal(skillSetupCmd('unix', 'codex', id), '');
    assert.equal(skillPromptText('codex'), '');
  }
});

test('bilingual Connect modal keeps the secret separate from both copied instructions', () => {
  state.settings.hub_public_url = origin;
  for (const lang of ['zh', 'en']) {
    state.lang = lang;
    for (const os of ['win', 'unix']) {
      state.skillOs = os;
      state.modal = { type: 'agent_connect', agentName: '开发 <test>', agentId: id, token: 'PRIVATE_MARKER' };
      assert.doesNotMatch(buildModalSpec().body, /--harness/);
      state.modal.harness = 'claude-code';
      for (const token of ['PRIVATE_MARKER', 'ROTATED_MARKER']) {
        state.modal.token = token;
        const { body } = buildModalSpec();
        assert.match(body, /--harness claude-code connect/);
        assert.match(body, /value="claude-code"/);
        assert.ok(body.includes(t(os === 'win' ? 'skillTerminalWin' : 'skillTerminalUnix')));
        assert.ok(!body.includes(t(os === 'win' ? 'skillTerminalUnix' : 'skillTerminalWin')));
        assert.ok(body.includes(token));
        const prompt = skillPromptText('claude-code');
        assert.match(prompt, /--harness claude-code/);
        assert.ok(!prompt.includes(token) && !skillSetupCmd(os, 'claude-code', id).includes(token));
      }
    }
  }
});

test('DNS uses full hostnames from the draft, independent of ports and app label affixes', () => {
  const draft = {
    hub_public_url: 'https://Hub.Example.co.uk:8443',
    domain_pattern: 'https://app-{app}-web.apps.example.org:443',
  };
  for (const lang of ['zh', 'en']) {
    state.lang = lang;
    for (const proxy of ['nginx', 'caddy', 'cloudflare']) {
      state.proxyTab = proxy;
      const html = renderEdgeProxyCardHtml(draft);
      const table = html.match(/<table class="dns-records"[^>]*>(.*?)<\/table>/s)[1];
      assert.deepEqual([...table.matchAll(/data-copy="([^"]+)"/g)].map(m => m[1]), [
        'hub.example.co.uk', '*.apps.example.org',
      ]);
      assert.doesNotMatch(table, /127\.0\.0\.1|:8443|:808[12]|https?:|app-\*|\{app\}/);
      if (proxy === 'cloudflare') {
        assert.match(table, /CNAME/);
        assert.match(table, /&lt;UUID&gt;\.cfargotunnel\.com/);
        assert.doesNotMatch(table, /AAAA/);
        assert.ok(html.includes(t('dnsSharedTunnel')));
      } else {
        assert.match(table, /A \/ AAAA/);
        assert.doesNotMatch(table, /CNAME/);
      }
      assert.ok(html.includes(t('dnsRelativeHint')));
      assert.ok(html.includes(t(proxy === 'nginx' ? 'dnsNginxHttps' : 'dnsHttps')));
      assert.match(html, /docs\/operations\.md#https/);
    }
  }
  assert.doesNotMatch(renderNetworkPreviewBox(draft), /127\.0\.0\.1/);
});

test('DNS omits local addresses and invalid inputs and keeps each valid service independent', () => {
  state.proxyTab = 'nginx';
  for (const host of ['127.0.0.1', '[::1]', 'localhost', 'dev.localhost', '192.0.2.1', 'bad/<script>']) {
    const html = renderEdgeProxyCardHtml({ hub_public_url: `http://${host}:8081`, domain_pattern: '' });
    assert.ok(html.includes(t('dnsEmpty')));
    assert.doesNotMatch(html, /dns-records|<script>/);
  }
  const apps = renderEdgeProxyCardHtml({ hub_public_url: 'http://127.0.0.1', domain_pattern: '{app}.apps.example.org' });
  assert.match(apps, /data-copy="\*\.apps\.example\.org"/);
  assert.doesNotMatch(apps, /data-copy="127\.0\.0\.1"/);
  for (const pattern of ['{app}.localhost', 'https://{app}.app.localhost', 'bad/<script>']) {
    const html = renderEdgeProxyCardHtml({ hub_public_url: origin, domain_pattern: pattern });
    assert.match(html, /data-copy="hub\.example\.com"/);
    assert.doesNotMatch(html, /data-copy="\*\.|<script>/);
  }
});

test('expired session responses and malformed successes cannot update the console', async (context) => {
  let finish;
  context.mock.method(globalThis, 'fetch', (_path, opts) => {
    assert.equal(opts.redirect, 'error');
    return new Promise((resolve) => { finish = resolve; });
  });
  const pending = api('/api/v1/me');
  cancelSessionRequests();
  finish(Response.json({ username: 'old-session' }));
  await assert.rejects(pending, { name: 'AbortError' });
  const invalid = api('/api/v1/me');
  finish(new Response('malformed'));
  await assert.rejects(invalid);
});

test('console translations share keys and named placeholders', () => {
  const placeholders = (s) => s.match(/\{\w+\}/g)?.sort() || [];
  assert.deepEqual(Object.keys(TEXT.zh).sort(), Object.keys(TEXT.en).sort());
  for (const key of Object.keys(TEXT.en)) {
    assert.deepEqual(placeholders(TEXT.zh[key]), placeholders(TEXT.en[key]), key);
  }
  assert.ok(t('connectModalTitle', { name: '$&' }).includes('$&'));
});
