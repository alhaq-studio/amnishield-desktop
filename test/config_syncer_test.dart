import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:amnshield_flutter/services/config_syncer.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('ConfigSyncer Cross-Platform Tests', () {
    late Directory tempDir;
    late String tempConfigPath;

    setUp(() async {
      SharedPreferences.setMockInitialValues({});
      tempDir = await Directory.systemTemp.createTemp('amnishield_config_test_');
      tempConfigPath = '${tempDir.path}/config.json';
      ConfigSyncer.windowsConfigPathOverride = tempConfigPath;
    });

    tearDown(() async {
      ConfigSyncer.windowsConfigPathOverride = null;
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    test('Linux packaged install writes daemon config to the shared directory', () async {
      if (!Platform.isLinux) return;
      final sharedDir = await Directory.systemTemp.createTemp('amnishield_shared_cfg_');
      ConfigSyncer.windowsConfigPathOverride = null;
      ConfigSyncer.linuxSharedConfigDirOverride = sharedDir.path;
      try {
        await ConfigSyncer.syncConfig(
          blockedDomains: ['example.com'],
          focusModeActive: true,
          adultPackActive: false,
        );
        final written = File('${sharedDir.path}/config.json');
        expect(await written.exists(), isTrue);
        final decoded = jsonDecode(await written.readAsString()) as Map<String, dynamic>;
        expect(decoded['focus_mode_active'], isTrue);
        expect(decoded['web_filter_enabled'], isTrue);
        expect(decoded['banned_domains'], contains('example.com'));
        expect(await Directory(sharedDir.path).list().length, equals(1),
            reason: 'temp file must be renamed away');
      } finally {
        ConfigSyncer.linuxSharedConfigDirOverride = null;
        await sharedDir.delete(recursive: true);
      }
    });

    test('loadLocalConfig returns default settings', () async {
      final config = await ConfigSyncer.loadLocalConfig();

      expect(config['blocked_apps'], isEmpty);
      expect(config['blocked_domains'], isEmpty);
      expect(config['focus_mode_active'], isFalse);
      expect(config['password'], isEmpty);
      expect(config['theme'], equals('emerald'));
      expect(config['custom_whitelist'], isEmpty);
      expect(config['show_block_overlay'], isTrue);
      expect(config['app_blocker_enabled'], isTrue);
      expect(config['web_filter_enabled'], isTrue);
      expect(config['usage_tracker_enabled'], isTrue);
      expect(config['adult_pack_active'], isTrue);
      expect(config['social_pack_active'], isFalse);
      expect(config['sync_rules_enabled'], isTrue);
    });

    test('syncConfig updates SharedPreferences lists and flags', () async {
      await ConfigSyncer.syncConfig(
        blockedApps: ['discord.exe', 'steam.exe'],
        blockedDomains: ['example.com', 'badsite.org'],
        focusModeActive: true,
        adultPackActive: true,
        socialPackActive: false,
      );

      final config = await ConfigSyncer.loadLocalConfig();

      expect(config['blocked_apps'], equals(['discord.exe', 'steam.exe']));
      expect(config['blocked_domains'], equals(['example.com', 'badsite.org']));
      expect(config['focus_mode_active'], isTrue);
      expect(config['adult_pack_active'], isTrue);
      expect(config['social_pack_active'], isFalse);
    });

    test('disabling social pack and removing custom domains leaves zero trace in config.json', () async {
      // Enable social pack + custom domains
      await ConfigSyncer.syncConfig(
        customDomains: ['custom-distraction.example', 'another-site.example'],
        focusModeActive: true,
        adultPackActive: false,
        socialPackActive: true,
      );

      var diskJson = jsonDecode(await File(tempConfigPath).readAsString()) as Map<String, dynamic>;
      var diskDomains = List<String>.from(diskJson['banned_domains'] as List);
      expect(diskDomains, containsAll(['facebook.com', 'instagram.com', 'custom-distraction.example', 'another-site.example']));
      expect(diskJson['social_pack_active'], isTrue);

      // Turn off social pack and remove one custom domain
      await ConfigSyncer.syncConfig(
        customDomains: ['another-site.example'],
        focusModeActive: true,
        adultPackActive: false,
        socialPackActive: false,
      );

      diskJson = jsonDecode(await File(tempConfigPath).readAsString()) as Map<String, dynamic>;
      diskDomains = List<String>.from(diskJson['banned_domains'] as List);
      expect(diskDomains, isNot(contains('facebook.com')));
      expect(diskDomains, isNot(contains('instagram.com')));
      expect(diskDomains, isNot(contains('custom-distraction.example')));
      expect(diskDomains, equals(['another-site.example']));
      expect(diskJson['social_pack_active'], isFalse);

      // Clear remaining custom domains
      await ConfigSyncer.syncConfig(
        customDomains: const [],
        focusModeActive: true,
        adultPackActive: false,
        socialPackActive: false,
      );

      diskJson = jsonDecode(await File(tempConfigPath).readAsString()) as Map<String, dynamic>;
      expect(diskJson['banned_domains'], isEmpty);
      expect(diskJson['custom_domains'], isEmpty);
    });

    test('saveEngineToggles updates engine settings', () async {
      await ConfigSyncer.saveEngineToggles(
        appBlockerEnabled: false,
        webFilterEnabled: true,
        usageTrackerEnabled: false,
      );

      final config = await ConfigSyncer.loadLocalConfig();

      expect(config['app_blocker_enabled'], isFalse);
      expect(config['web_filter_enabled'], isTrue);
      expect(config['usage_tracker_enabled'], isFalse);
    });

    test('saveCustomWhitelist and saveTheme persist values correctly', () async {
      await ConfigSyncer.saveCustomWhitelist(['allowed.org', 'edu.org']);
      await ConfigSyncer.saveTheme('dark');

      final config = await ConfigSyncer.loadLocalConfig();

      expect(config['custom_whitelist'], equals(['allowed.org', 'edu.org']));
      expect(config['theme'], equals('dark'));
    });

    test('saveSyncSettings persists cloud sync options', () async {
      await ConfigSyncer.saveSyncSettings(
        syncRulesEnabled: false,
        syncAppUsageEnabled: true,
        syncWebUsageEnabled: false,
        smartRecommendationsEnabled: true,
      );

      final config = await ConfigSyncer.loadLocalConfig();

      expect(config['sync_rules_enabled'], isFalse);
      expect(config['sync_app_usage_enabled'], isTrue);
      expect(config['sync_web_usage_enabled'], isFalse);
      expect(config['smart_recommendations_enabled'], isTrue);
    });

    test('onboarding state persistence works as expected', () async {
      expect(await ConfigSyncer.isOnboardingCompleted(), isFalse);

      await ConfigSyncer.saveOnboardingCompleted(true);
      expect(await ConfigSyncer.isOnboardingCompleted(), isTrue);
    });
  });
}
