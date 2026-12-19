// End-to-end test: real ConfigSyncer (app side) -> real guardian-rs daemon -> hosts file.
// Skipped unless AMNISHIELD_E2E_DIR is set. Run via scripts/e2e_linux_guardian.sh.
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:amnshield_flutter/services/config_syncer.dart';

const _start = '# AmnShield Blocklist Start';
const _end = '# AmnShield Blocklist End';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final dir = Platform.environment['AMNISHIELD_E2E_DIR'];
  final skip = dir == null ? 'set AMNISHIELD_E2E_DIR (use scripts/e2e_linux_guardian.sh)' : false;

  group('App toggles -> guardian daemon -> hosts file', skip: skip, () {
    late File hosts;
    const userLines = ['127.0.0.1 localhost', '10.0.0.2 nas.local'];

    Future<String> readHosts() => hosts.readAsString();

    Future<void> waitFor(bool Function(String) ok, String what) async {
      final deadline = DateTime.now().add(const Duration(seconds: 12));
      String last = '';
      while (DateTime.now().isBefore(deadline)) {
        last = await readHosts();
        if (ok(last)) return;
        await Future<void>.delayed(const Duration(milliseconds: 150));
      }
      fail('Timed out waiting for: $what\nhosts was:\n${last.length > 600 ? last.substring(0, 600) : last}');
    }

    void userLinesIntact(String h) {
      for (final l in userLines) {
        expect(h.contains(l), isTrue, reason: 'user line "$l" must never be touched');
      }
    }

    bool clean(String h) => !h.contains(_start) && !h.contains('blocktest');

    setUp(() async {
      SharedPreferences.setMockInitialValues({});
      ConfigSyncer.windowsConfigPathOverride = null;
      ConfigSyncer.linuxSharedConfigDirOverride = '$dir/shared';
      hosts = File('$dir/hosts');
      await hosts.writeAsString('${userLines.join('\n')}\n');
      // start every scenario from a known, fully-off state
      await ConfigSyncer.syncConfig(
          customDomains: [], blockedApps: [], focusModeActive: false, adultPackActive: false, socialPackActive: false);
      await waitFor(clean, 'baseline clean');
    });

    test('shield off: custom domain is saved but nothing is written to hosts', () async {
      await ConfigSyncer.syncConfig(customDomains: ['blocktest.example'], focusModeActive: false);
      await Future<void>.delayed(const Duration(milliseconds: 1500));
      expect(clean(await readHosts()), isTrue);
    });

    test('shield on writes bare, www and IPv6 entries; user lines preserved', () async {
      await ConfigSyncer.syncConfig(customDomains: ['blocktest.example'], focusModeActive: true);
      await waitFor((h) => h.contains('127.0.0.1 blocktest.example'), 'entry written');
      final h = await readHosts();
      expect(h.contains('127.0.0.1 www.blocktest.example'), isTrue);
      expect(h.contains('::1 blocktest.example'), isTrue);
      expect(h.contains(_end), isTrue);
      userLinesIntact(h);
    });

    test('turning the shield (focus mode) off removes entries', () async {
      await ConfigSyncer.syncConfig(customDomains: ['blocktest.example'], focusModeActive: true);
      await waitFor((h) => h.contains('blocktest.example'), 'on');
      await ConfigSyncer.syncConfig(focusModeActive: false);
      await waitFor(clean, 'cleaned after shield off');
      userLinesIntact(await readHosts());
    });

    test('turning the web filter toggle off removes entries while shield stays on', () async {
      await ConfigSyncer.syncConfig(customDomains: ['blocktest.example'], focusModeActive: true);
      await waitFor((h) => h.contains('blocktest.example'), 'on');
      await ConfigSyncer.saveEngineToggles(webFilterEnabled: false);
      await ConfigSyncer.syncConfig();
      await waitFor(clean, 'cleaned after web filter off');
      userLinesIntact(await readHosts());
      await ConfigSyncer.saveEngineToggles(webFilterEnabled: true);
      await ConfigSyncer.syncConfig();
      await waitFor((h) => h.contains('blocktest.example'), 're-enabled');
    });

    test('removing a custom domain removes only that domain', () async {
      await ConfigSyncer.syncConfig(customDomains: ['blocktest.example', 'blocktest2.example'], focusModeActive: true);
      await waitFor((h) => h.contains('blocktest2.example'), 'both on');
      await ConfigSyncer.syncConfig(customDomains: ['blocktest2.example']);
      await waitFor((h) => !h.contains('127.0.0.1 blocktest.example') && h.contains('blocktest2.example'), 'one removed');
    });

    test('edge: URL, uppercase, www, duplicate and localhost inputs are normalised', () async {
      await ConfigSyncer.syncConfig(
        customDomains: ['HTTPS://WWW.BlockTest.Example/some/path?q=1', 'blocktest.example', 'localhost', 'nodot', 'bad domain.com'],
        focusModeActive: true,
      );
      await waitFor((h) => h.contains('127.0.0.1 blocktest.example'), 'normalised entry');
      final h = await readHosts();
      expect('127.0.0.1 blocktest.example'.allMatches(h).length, 1, reason: 'deduplicated');
      expect(h.contains('127.0.0.1 localhost\n'), isTrue);
      expect(h.contains('nodot'), isFalse);
      expect(h.contains('bad domain'), isFalse);
      expect(h.contains('/some/path'), isFalse);
    });

    test('social pack on adds social domains, off removes them', () async {
      await ConfigSyncer.syncConfig(socialPackActive: true, focusModeActive: true);
      await waitFor((h) => h.contains('127.0.0.1 facebook.com'), 'social on');
      await ConfigSyncer.syncConfig(socialPackActive: false);
      await waitFor(clean, 'social off');
    });

    test('adult pack (80k-domain list) applies and fully cleans up', () async {
      final sample = File('assets/blocklists/adult_domains.txt')
          .readAsLinesSync()
          .map((l) => l.trim().toLowerCase())
          .firstWhere((l) => RegExp(r'^[a-z0-9-]+(\.[a-z0-9-]+)+$').hasMatch(l) && !l.startsWith('www.'));
      final sw = Stopwatch()..start();
      await ConfigSyncer.syncConfig(adultPackActive: true, focusModeActive: true);
      await waitFor((h) => h.contains('127.0.0.1 $sample'), 'adult list applied');
      stdout.writeln('adult pack applied in ${sw.elapsedMilliseconds} ms');
      final h = await readHosts();
      expect(h.split('\n').length, greaterThan(10000));
      userLinesIntact(h);
      await ConfigSyncer.syncConfig(adultPackActive: false);
      await waitFor((x) => !x.contains(_start) && !x.contains(sample), 'adult list removed');
      expect((await readHosts()).trim().split('\n').length, userLines.length);
    });

    test('rapid toggling settles on the final state', () async {
      for (var i = 0; i < 12; i++) {
        await ConfigSyncer.syncConfig(customDomains: ['blocktest.example'], focusModeActive: i.isEven);
      }
      // last iteration i=11 -> focus off
      await waitFor(clean, 'final state off');
      await ConfigSyncer.syncConfig(focusModeActive: true);
      await waitFor((h) => h.contains('blocktest.example'), 'final state on');
    });
  });
}
