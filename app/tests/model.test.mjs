import { test } from 'node:test';
import assert from 'node:assert/strict';
import { aggregateKinds, kindSummaryText, reportLines, skipLines, formatAttentionLine, slotLabel, sourceProfileTitle, localProfileId, needsProfilePick, preselectedSlot, moveitFileName, joinDisplayPath, placeMatchesChoice, folderMismatchLine, isWrongPasswordError } from '../src/model.js';

test('kind summary names all data or a partial count', () => {
  assert.equal(kindSummaryText(5), 'All data');
  assert.equal(kindSummaryText(3), '3 of 5 kinds');
});

test('saved password count is the logins total, not logins plus passwords', () => {
  // Core passwords is a subset of logins (rows with a non-empty password
  // value), not a separate store. Summing them double-counts.
  // Staged Brave Profile 1 case: 1 login row, that row has a password.
  assert.equal(aggregateKinds({ logins: 1, passwords: 1 }).passwords, 1);
  // 3 exported logins, 2 with a password value: the move carries all 3.
  assert.equal(aggregateKinds({ logins: 3, passwords: 2 }).passwords, 3);
  assert.equal(aggregateKinds({ logins: 0, passwords: 0 }).passwords, 0);
});

test('sending shows what was sent, not zero received', () => {
  const lines = reportLines({ wroteBox: true, sentProfiles: 4, sentLogins: 35, sentHistoryUrls: 8554, sentCookies: 1, cookies: 0, logins: 0, historyUrls: 0, boxesRead: 0 });
  assert.equal(lines[0], 'Sent 4 profiles: 35 saved passwords, 8,554 history items, 1 website login');
  assert(!lines.some(s => /Received/.test(s)));
});

test('a box already waiting still counts as sent', () => {
  const lines = reportLines({ wroteBox: false, sentProfiles: 1, sentLogins: 1, sentHistoryUrls: 0, sentCookies: 0 });
  assert.match(lines[0], /^Sent 1 profile: 1 saved password/);
});

test('nothing to do says so', () => {
  assert.deepEqual(reportLines({ wroteBox: false }), ['Nothing new to move.']);
});

test('skip lines use plain wording', () => {
  const lines = skipLines({ boxesSkipped: 1, skipped: [] });
  assert.match(lines[0], /could not be read/);
});

test('attention lines drop App-Bound on Linux', () => {
  const line = formatAttentionLine({ browser: 'Brave', reason: '14 App-Bound cookies' });
  assert.match(line, /stay on this device/);
  assert.doesNotMatch(line, /App-Bound/i);
});

test('attention lines name Windows locks when on Windows', () => {
  const line = formatAttentionLine(
    { browser: 'Chrome', reason: '14 saved logins are App-Bound and cannot be moved' },
    { windows: true },
  );
  assert.match(line, /14 logins are locked by Chrome on Windows/);
});

test('slot label adds the profile name only when it differs from the folder', () => {
  assert.equal(slotLabel('Profile 1', '0xovo'), 'Profile 1 (0xovo)');
  assert.equal(slotLabel('Profile 1', 'Profile 1'), 'Profile 1');
  assert.equal(slotLabel('Default', ''), 'Default');
  assert.equal(slotLabel('Default', null), 'Default');
});

test('counts screen title names the browser and the picked profile', () => {
  assert.equal(sourceProfileTitle('Brave', 'Profile 1', '0xovo'), 'Brave / Profile 1 (0xovo)');
  assert.equal(sourceProfileTitle('Brave', 'Default', 'Default'), 'Brave / Default');
});

test('local profile id mirrors the core kind id', () => {
  assert.equal(localProfileId('Default'), 'local:default');
  assert.equal(localProfileId('Profile 1'), 'local:profile-1');
  assert.equal(localProfileId('Profile 12'), 'local:profile-12');
});

test('a pick is required only when a browser holds more than one profile', () => {
  assert.equal(needsProfilePick([]), false);
  assert.equal(needsProfilePick([{ slot: 'Default' }]), false);
  assert.equal(needsProfilePick([{ slot: 'Default' }, { slot: 'Profile 1' }]), true);
  assert.equal(needsProfilePick(null), false);
});

test('a lone profile is preselected, several are not', () => {
  assert.equal(preselectedSlot([{ slot: 'Profile 2' }]), 'Profile 2');
  assert.equal(preselectedSlot([{ slot: 'Default' }, { slot: 'Profile 1' }]), null);
  assert.equal(preselectedSlot([]), null);
});

test('sync already-present wording is aggregate, not per-place', () => {
  // The sync sums span every landing in every target, so the line must
  // not claim a single "here".
  const lines = reportLines({ cookies: 0, logins: 0, historyUrls: 0, alreadyPresentCookies: 2, alreadyPresentLogins: 1, boxesRead: 1 });
  assert(lines.some(l => /3 items were already in their targets and kept/.test(l)), lines.join(' | '));
  assert(!lines.some(l => /already here/.test(l)), lines.join(' | '));
});

test('a visits-only sync report does not also say nothing new to move', () => {
  const lines = reportLines({ cookies: 0, logins: 0, historyUrls: 0, historyVisitsMoved: 2 });
  assert(lines.some(l => /2 history visits moved/.test(l)), lines.join(' | '));
  assert(!lines.some(l => /Nothing new to move/.test(l)), lines.join(' | '));
});

test('local lines name unreadable, refused and conflict outcomes', () => {
  const lines = reportLines({
    summary: 'Moved 1; 1 saved password was refused in Google Chrome and did not land',
    logins: 1, historyUrls: 0, historyVisitsMoved: 0, cookies: 0,
    alreadyPresentLogins: 0, alreadyPresentCookies: 0,
    keptUnreadableCookies: 1, constraintSkippedLogins: 1, bookmarksConflict: 1,
    target: 'Google Chrome',
  }, { local: true });
  assert(lines.some(l => /could not be read and were kept untouched/.test(l)), lines.join(' | '));
  assert(lines.some(l => /was refused in Google Chrome and did not land/.test(l)), lines.join(' | '));
  assert(lines.some(l => /Bookmarks could not be merged/.test(l)), lines.join(' | '));
});

test('a .moveit file is named for its profile and browser', () => {
  assert.equal(moveitFileName('Work', 'Brave'), 'work-brave.moveit');
  assert.equal(moveitFileName('Profile 1', 'Google Chrome'), 'profile-1-google-chrome.moveit');
  assert.equal(moveitFileName('Default', 'Brave'), 'default-brave.moveit');
});

test('display path joins folder and file name once', () => {
  assert.equal(joinDisplayPath('/mnt/install/moveit-box', 'work-brave.moveit'), '/mnt/install/moveit-box/work-brave.moveit');
  assert.equal(joinDisplayPath('/mnt/install/moveit-box/', 'work-brave.moveit'), '/mnt/install/moveit-box/work-brave.moveit');
});

test('a pipe place must be the chosen folder or its Move It subfolder', () => {
  assert.equal(placeMatchesChoice('/mnt/install/moveit-box/Move It', '/mnt/install/moveit-box'), true);
  assert.equal(placeMatchesChoice('/mnt/install/moveit-box', '/mnt/install/moveit-box'), true);
  assert.equal(placeMatchesChoice('/home/user/Downloads/brave/1', '/mnt/install/moveit-box'), false);
  assert.equal(placeMatchesChoice('', '/mnt/install/moveit-box'), false);
  assert.equal(placeMatchesChoice('/mnt/install/moveit-box/Move It', ''), false);
});

test('the folder mismatch line names both folders and says nothing moved', () => {
  const line = folderMismatchLine('/home/user/Downloads/brave/1', '/mnt/install/moveit-box');
  assert.match(line, /could not use the folder you chose \(\/mnt\/install\/moveit-box\)/);
  assert.match(line, /Downloads\/brave\/1/);
  assert.match(line, /nothing was moved/);
});

test('windows places match their chosen folder (attack P2 regression)', () => {
  assert.equal(placeMatchesChoice('C:\\Users\\feras\\Sync\\Move It', 'C:\\Users\\feras\\Sync'), true);
  assert.equal(placeMatchesChoice('C:\\Users\\feras\\Sync\\Move It', 'C:\\Users\\feras\\Sync\\'), true);
  assert.equal(placeMatchesChoice('C:\\Users\\feras\\clone', 'C:\\Users\\feras\\clone'), true);
  assert.equal(placeMatchesChoice('/home/x/Sync/Move It/', '/home/x/Sync/'), true);
  assert.equal(placeMatchesChoice('C:\\Users\\feras\\Other\\Move It', 'C:\\Users\\feras\\Sync'), false);
});

test('display path and file name follow the rust slug and separator rules', () => {
  assert.equal(joinDisplayPath('C:\\Users\\feras\\Sync', 'work-brave.moveit'), 'C:\\Users\\feras\\Sync\\work-brave.moveit');
  assert.equal(joinDisplayPath('C:\\Users\\feras\\Sync\\', 'work-brave.moveit'), 'C:\\Users\\feras\\Sync\\work-brave.moveit');
  // JS slug is ASCII-only, exactly like the Rust slug: Café names caf-.
  assert.equal(moveitFileName('Café', 'Brave'), 'caf-brave.moveit');
  assert.equal(moveitFileName('x'.repeat(5000), 'Brave'), `${'x'.repeat(64)}-brave.moveit`);
});

test('slug parity table matches the rust slug (attack pass 2 regression)', () => {
  const cases = [
    [['', 'brave'], 'profile-brave.moveit'],
    [['Work', ''], 'work-profile.moveit'],
    [['', ''], 'profile-profile.moveit'],
    [['İ', 'brave'], 'profile-brave.moveit'],
    [['\u212A', 'brave'], 'profile-brave.moveit'],
    [['العمل', 'brave'], 'profile-brave.moveit'],
    [['Café', 'brave'], 'caf-brave.moveit'],
    [['Work', 'brave'], 'work-brave.moveit'],
  ];
  for (const [[p, b], want] of cases) assert.equal(moveitFileName(p, b), want, `(${p}, ${b})`);
});

test('windows places match case-insensitively, posix places do not (attack pass 2 regression)', () => {
  assert.equal(placeMatchesChoice('C:\\Users\\x\\Move It', 'c:\\Users\\x'), true);
  assert.equal(placeMatchesChoice('c:\\Users\\x\\Move It', 'C:\\Users\\x'), true);
  assert.equal(placeMatchesChoice('C:\\Users\\x', 'c:\\users\\X'), true);
  assert.equal(placeMatchesChoice('/a/b', '/A/B'), false);
  assert.equal(placeMatchesChoice('/a/b/Move It', '/A/B'), false);
});

test('a backslash in a posix path does not flip it to windows (attack pass 3 regression)', () => {
  // Genuinely different POSIX folders: the backslash is a filename
  // character, not a separator, and case still matters.
  assert.equal(placeMatchesChoice('/data/foo/bar', '/data/FOO\\bar'), false);
  // Its subfolder form: a Move It folder under the real folder must
  // not match the backslash-named folder either.
  assert.equal(placeMatchesChoice('/data/foo/bar/Move It', '/data/FOO\\bar'), false);
  // Identical POSIX paths containing a backslash still match exactly,
  // and a case difference alone still refuses.
  assert.equal(placeMatchesChoice('/data/FOO\\bar', '/data/FOO\\bar'), true);
  assert.equal(placeMatchesChoice('/data/foo\\bar', '/data/FOO\\bar'), false);
});

test('only a password refusal reads as a wrong password', () => {
  assert.equal(isWrongPasswordError(new Error('That password does not open this file')), true);
  assert.equal(isWrongPasswordError('wrong password'), true);
  assert.equal(isWrongPasswordError(new Error('Brave is open; close it completely and try again')), false);
  assert.equal(isWrongPasswordError(null), false);
});
