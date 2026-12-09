import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:amnshield_flutter/services/extension_enforcer_service.dart';

void main() {
  group('ExtensionEnforcerService Store IDs and ExtensionSettings JSON', () {
    test('uses canonical Chrome Web Store and Microsoft Edge Add-ons IDs and URLs', () {
      expect(
        ExtensionEnforcerService.webstoreExtensionId,
        equals('llbdoeiphjhnjlohogddiignodbmlomo'),
      );
      expect(
        ExtensionEnforcerService.edgeAddonsExtensionId,
        equals('efdpcgkjbapgkncdgnimpeddblnhbaac'),
      );
      expect(
        ExtensionEnforcerService.chromeUpdateUrl,
        equals('https://clients2.google.com/service/update2/crx'),
      );
      expect(
        ExtensionEnforcerService.edgeUpdateUrl,
        equals('https://edge.microsoft.com/extensionwebstorebase/v1/crx'),
      );
    });

    test('mergeExtensionSettingsJson adds AmniShield while preserving other extensions', () {
      final existing = jsonEncode({
        'caebpeaablfnmkfbmfnecpbjlgbbfomb': {
          'installation_mode': 'force_installed',
          'update_url': 'https://edge.microsoft.com/extensionwebstorebase/v1/crx',
        },
        ExtensionEnforcerService.webstoreExtensionId: {
          'installation_mode': 'force_installed',
          'update_url': ExtensionEnforcerService.chromeUpdateUrl,
        },
      });

      final merged = ExtensionEnforcerService.mergeExtensionSettingsJson(
        existing,
        extensionId: ExtensionEnforcerService.edgeAddonsExtensionId,
        updateUrl: ExtensionEnforcerService.edgeUpdateUrl,
        enforce: true,
        legacyRemoveIds: const [ExtensionEnforcerService.webstoreExtensionId],
      );

      expect(merged, isNotNull);
      final decoded = jsonDecode(merged!) as Map<String, dynamic>;
      expect(decoded.containsKey('caebpeaablfnmkfbmfnecpbjlgbbfomb'), isTrue);
      expect(decoded.containsKey(ExtensionEnforcerService.webstoreExtensionId), isFalse);
      expect(decoded[ExtensionEnforcerService.edgeAddonsExtensionId], equals({
        'installation_mode': 'force_installed',
        'update_url': ExtensionEnforcerService.edgeUpdateUrl,
        'toolbar_pin': 'force_pinned',
      }));
    });

    test('mergeExtensionSettingsJson preserves other entries when disabling and returns null when empty', () {
      final existing = jsonEncode({
        'otherextensionid1234567890abcdef': {
          'installation_mode': 'allowed',
        },
        ExtensionEnforcerService.edgeAddonsExtensionId: {
          'installation_mode': 'force_installed',
          'update_url': ExtensionEnforcerService.edgeUpdateUrl,
        },
      });

      final afterRemoveOne = ExtensionEnforcerService.mergeExtensionSettingsJson(
        existing,
        extensionId: ExtensionEnforcerService.edgeAddonsExtensionId,
        updateUrl: ExtensionEnforcerService.edgeUpdateUrl,
        enforce: false,
      );

      expect(afterRemoveOne, isNotNull);
      final decoded = jsonDecode(afterRemoveOne!) as Map<String, dynamic>;
      expect(decoded.containsKey('otherextensionid1234567890abcdef'), isTrue);
      expect(decoded.containsKey(ExtensionEnforcerService.edgeAddonsExtensionId), isFalse);

      final afterRemoveLast = ExtensionEnforcerService.mergeExtensionSettingsJson(
        afterRemoveOne,
        extensionId: 'otherextensionid1234567890abcdef',
        updateUrl: '',
        enforce: false,
      );

      expect(afterRemoveLast, isNull);
    });
  });
}
