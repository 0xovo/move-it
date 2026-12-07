import { test, expect } from '@playwright/test';

async function mock(page, over = {}) {
  await page.addInitScript((over) => {
    window.calls = [];
    window.listeners = {};
    window.__TAURI__ = {
      app: { getVersion: async () => '0.1.0' },
      event: { listen: async (name, handler) => { window.listeners[name] = handler; return () => {}; } },
      core: { invoke: async (name, args) => {
        window.calls.push({ name, args });
        switch (name) {
          case 'welcome_start': return over.start || { device: 'Test laptop', paired: false, pipeSet: false, otherDevice: null };
          case 'home_state': return { lastSync: null, canUndo: false };
          case 'opened_moveit_file': return over.openedFile || null;
          case 'local_profiles': return [{ browser: 'brave', display: 'Brave', profiles: [{ slot: 'Default', name: 'Work' }] }];
          case 'local_browsers': return [{ browser: 'brave', display: 'Brave' }, { browser: 'chrome', display: 'Chrome' }];
          case 'local_preview': return { source: 'Brave', target: 'Chrome', logins: 148, passwords: 39, cookies: 0, extensions: 7, bookmarks: 22, history: 691, skipped: [] };
          case 'pipe_candidates': return over.pipeCandidates || [{ label: 'SHARED', kind: 'folder', path: '/mnt/install/moveit-box' }, { label: 'Another folder', kind: 'folder', path: null }];
          case 'pick_folder': return '/mnt/install/moveit-box';
          case 'pick_moveit_file': return '/mnt/install/moveit-box/work-brave.moveit';
          case 'use_pipe': return over.usePipe || { kind: 'folder', place: `${args.path}/Move It` };
          case 'pair_show_code': return { code: '482 913', thisDevice: 'Test laptop' };
          case 'export_moveit_file': return { fileName: 'work-brave.moveit', folder: args.folder, path: `${args.folder}/work-brave.moveit`, sizeBytes: 8200000 };
          case 'inspect_moveit_file': return { profileName: 'Work', browser: 'brave', browserDisplay: 'Brave', sealedAtUnix: 1796000000, logins: 148, passwords: 39, cookies: 0, extensions: 7, bookmarks: 22, history: 691 };
          case 'import_moveit_file':
            if (args.password === 'wrong') throw new Error('That password does not open this file');
            return { cookies: 0, logins: 0, historyUrls: 0, skipped: [] };
          case 'reveal_file': return null;
          case 'updater_context': return { packageManaged: false, githubUrl: 'https://github.com/0xovo/move-it/releases/latest' };
          case 'updater_check': return null;
          case 'engine_idle': return true;
          default: throw new Error(`Unexpected command: ${name}`);
        }
      } },
    };
  }, over);
}

test('export flow seals one profile into the shown file and folder', async ({ page }) => {
  await mock(page); await page.goto('/');
  await page.getByRole('button', { name: /Move it to a file/ }).click();
  await expect(page.locator('#file-export')).toBeVisible();
  await expect(page.locator('#export-folder-path')).toHaveText('/mnt/install/moveit-box');
  await page.locator('#export-continue').click();
  await expect(page.getByText('If you lose it, the file cannot be opened. There is no reset, and nobody can recover it.')).toBeVisible();
  await page.locator('#export-password').fill('hunter2');
  await page.locator('#export-password-continue').click();
  await expect(page.locator('#export-dest')).toContainText('work-brave.moveit');
  await expect(page.locator('#export-dest')).toContainText('/mnt/install/moveit-box/work-brave.moveit');
  await expect(page.getByText('The file goes to this folder and nowhere else.')).toBeVisible();
  await page.getByRole('button', { name: 'Seal it into this file' }).click();
  await expect(page.getByText('Your file is ready')).toBeVisible();
  const call = await page.evaluate(() => window.calls.find(c => c.name === 'export_moveit_file'));
  expect(call.args).toMatchObject({ browser: 'brave', slot: 'Default', folder: '/mnt/install/moveit-box', password: 'hunter2' });
  await page.getByRole('button', { name: 'Show the file' }).click();
  expect(await page.evaluate(() => window.calls.some(c => c.name === 'reveal_file' && c.args.path === '/mnt/install/moveit-box/work-brave.moveit'))).toBe(true);
});

test('import flow reads the file identity, refuses a wrong password, then brings it in', async ({ page }) => {
  await mock(page); await page.goto('/');
  await page.getByRole('button', { name: /Open a Move It file/ }).click();
  await expect(page.locator('#file-import')).toBeVisible();
  await expect(page.locator('#import-identity')).toContainText('work-brave.moveit');
  await expect(page.locator('#import-identity')).toContainText('Work');
  await expect(page.locator('#import-identity')).toContainText('148 logins and cookies');
  await expect(page.getByText('Lands as a new profile named Work').first()).toBeVisible();
  await page.locator('#import-continue').click();
  await page.locator('#import-password').fill('hunter2');
  await page.locator('#import-unlock').click();
  await expect(page.getByText('Ready to bring it in')).toBeVisible();
  await expect(page.locator('#import-backup-note')).toContainText('backs up');
  await page.locator('#import-bring').click();
  await expect(page.getByText('It is in')).toBeVisible();
  await expect(page.locator('#import-done-sub')).toContainText('Brave has a new profile, Work');
});

test('a wrong password stays on the password screen with the plain refusal', async ({ page }) => {
  await mock(page); await page.goto('/');
  await page.getByRole('button', { name: /Open a Move It file/ }).click();
  await page.locator('#import-continue').click();
  await page.locator('#import-password').fill('wrong');
  await page.locator('#import-unlock').click();
  await expect(page.getByText('Ready to bring it in')).toBeVisible();
  await page.locator('#import-bring').click();
  await expect(page.locator('#import-password-error')).toBeVisible();
  await expect(page.locator('#import-password-error')).toHaveText('That password does not open this file. Try again.');
  await expect(page.locator('#file-import [data-file-state="bringing"]')).toBeHidden();
});

test('a double clicked file opens straight into the import flow', async ({ page }) => {
  await mock(page, { openedFile: '/mnt/install/moveit-box/work-brave.moveit' });
  await page.goto('/');
  await expect(page.locator('#file-import')).toBeVisible();
  await expect(page.locator('#import-identity')).toContainText('work-brave.moveit');
});

test('pairing screen explains the code and its back button returns to welcome', async ({ page }) => {
  await mock(page, { start: { device: 'Test laptop', paired: false, pipeSet: true, otherDevice: null } });
  await page.goto('/');
  await page.locator('#pair-button').click();
  await expect(page.locator('#pair-code')).toHaveText('482 913');
  await expect(page.getByText('This code pairs your two computers, so each one can open the other\'s sealed box.')).toBeVisible();
  await expect(page.getByText('Write this code down, then type it in Move It on your other computer.')).toBeVisible();
  await expect(page.getByText('The code stops working in 10 minutes.')).toBeVisible();
  await expect(page.locator('#pair .qr, #pair canvas')).toHaveCount(0);
  await page.locator('#pair .btn-back').click();
  await expect(page.locator('#welcome')).toBeVisible();
});

test('pipe screen points one-off moves at the file mode and labels the folder as syncing', async ({ page }) => {
  await mock(page); await page.goto('/');
  await page.locator('#start-cross').click();
  await page.locator('#preview-button').click();
  await expect(page.locator('#pipe')).toBeVisible();
  await page.locator('#pipe-more summary').click();
  await expect(page.getByText('Keeps syncing through this folder')).toBeVisible();
  await page.getByRole('button', { name: 'Only moving once? Move it to a file instead' }).click();
  await expect(page.locator('#file-export')).toBeVisible();
});

test('a chosen folder that lands somewhere else stops the move with an explanation', async ({ page }) => {
  await mock(page, { usePipe: { kind: 'folder', place: '/home/user/Downloads/brave/1' } });
  await page.goto('/');
  await page.locator('#start-cross').click();
  await page.locator('#preview-button').click();
  await page.locator('#pipe-more summary').click();
  await page.getByRole('radio', { name: /SHARED/ }).click();
  await page.locator('#use-pipe').click();
  await expect(page.locator('#error')).toContainText('could not use the folder you chose (/mnt/install/moveit-box)');
  await expect(page.locator('#error')).toContainText('nothing was moved');
  await expect(page.locator('#pipe')).toBeVisible();
  await expect(page.locator('#pair')).toBeHidden();
});
