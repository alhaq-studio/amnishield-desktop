import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:shared_preferences/shared_preferences.dart';

class ExtensionEnforcerService {
  static const String _keyExtensionEnforced = 'extension_protection_enforced';

  // Production Store Extension IDs & Update URLs
  static const String webstoreExtensionId = 'llbdoeiphjhnjlohogddiignodbmlomo'; // Chrome Web Store
  static const String edgeAddonsExtensionId = 'efdpcgkjbapgkncdgnimpeddblnhbaac'; // Microsoft Edge Add-ons
  static const String chromeUpdateUrl = 'https://clients2.google.com/service/update2/crx';
  static const String edgeUpdateUrl = 'https://edge.microsoft.com/extensionwebstorebase/v1/crx';
  static const String amngazeWebstoreExtensionId = 'opchbfkgkhchldkjhkcjhijogldbflna';

  static const String windowsConfigDir = r'C:\ProgramData\AmnShield';
  static const String windowsEnforcementPath = r'C:\ProgramData\AmnShield\enforcement.json';

  /// Pure helper to merge or remove a single extension's policy inside Chromium ExtensionSettings JSON.
  /// Preserves unrelated extensions (e.g., corporate or other accountability policies).
  /// Returns null when the resulting settings map is empty.
  static String? mergeExtensionSettingsJson(
    String? existingJson, {
    required String extensionId,
    required String updateUrl,
    required bool enforce,
    List<String> legacyRemoveIds = const [],
  }) {
    final Map<String, dynamic> settingsMap = {};
    if (existingJson != null && existingJson.trim().isNotEmpty) {
      try {
        final decoded = jsonDecode(existingJson);
        if (decoded is Map) {
          decoded.forEach((key, value) {
            settingsMap[key.toString()] = value;
          });
        }
      } catch (_) {
        // Ignore malformed existing JSON and start clean
      }
    }

    for (final legacyId in legacyRemoveIds) {
      settingsMap.remove(legacyId);
    }

    if (enforce) {
      settingsMap[extensionId] = {
        'installation_mode': 'force_installed',
        'update_url': updateUrl,
        'toolbar_pin': 'force_pinned',
      };
    } else {
      settingsMap.remove(extensionId);
    }

    if (settingsMap.isEmpty) {
      return null;
    }
    return jsonEncode(settingsMap);
  }

  static Future<bool> isEnforced() async {
    final prefs = await SharedPreferences.getInstance();
    if (!kIsWeb && Platform.isWindows) {
      try {
        final file = File(windowsEnforcementPath);
        if (await file.exists()) {
          final raw = await file.readAsString();
          final decoded = jsonDecode(raw);
          if (decoded is Map && decoded['extension_enforced'] is bool) {
            final fileVal = decoded['extension_enforced'] as bool;
            if (prefs.getBool(_keyExtensionEnforced) != fileVal) {
              await prefs.setBool(_keyExtensionEnforced, fileVal);
            }
            return fileVal;
          }
        }
      } catch (e) {
        debugPrint('[ExtensionEnforcer] Could not read enforcement.json: $e');
      }
    }
    return prefs.getBool(_keyExtensionEnforced) ?? false;
  }

  static Future<bool> setEnforcement(bool enable) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_keyExtensionEnforced, enable);

    if (kIsWeb || !Platform.isWindows) return true;

    // Persist enforcement.json for the Windows Guardian service
    try {
      final dir = Directory(windowsConfigDir);
      if (!await dir.exists()) {
        await dir.create(recursive: true);
      }
      final file = File(windowsEnforcementPath);
      await file.writeAsString(const JsonEncoder.withIndent('  ').convert({
        'extension_enforced': enable,
      }));
    } catch (e) {
      debugPrint('[ExtensionEnforcer] Could not write enforcement.json: $e');
    }

    // Prefer delegating HKLM registry enforcement to the LocalSystem Guardian service
    if (await _notifyGuardianService(enable)) {
      return true;
    }

    // Fallback: direct HKLM registry policy update (requires Administrator privileges)
    try {
      if (enable) {
        return await _applyRegistryPolicy();
      } else {
        return await _removeRegistryPolicy();
      }
    } catch (e) {
      debugPrint('[ExtensionEnforcer] Registry policy update error: $e');
      return false;
    }
  }

  static Future<bool> _notifyGuardianService(bool enable) async {
    final client = HttpClient();
    client.connectionTimeout = const Duration(milliseconds: 1500);
    try {
      final request = await client.postUrl(Uri.parse('http://127.0.0.1:48192/enforcement'));
      request.headers.contentType = ContentType.json;
      request.write(jsonEncode({'enabled': enable}));
      final response = await request.close().timeout(const Duration(milliseconds: 1500));
      if (response.statusCode == HttpStatus.ok) {
        final body = await utf8.decoder.bind(response).join();
        final decoded = jsonDecode(body);
        if (decoded is Map && decoded['success'] == true) {
          return true;
        }
      }
    } catch (_) {
      // Guardian service may not be running as Windows Service; fallback to PowerShell
    } finally {
      client.close(force: true);
    }
    return false;
  }

  static Future<bool> _applyRegistryPolicy() async {
    if (kIsWeb || !Platform.isWindows) return false;

    final psScript = '''
\$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Web.Extensions
\$ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer

function Set-BrowserPolicy {
  param(
    [string]\$PolicyPath,
    [string]\$ExtId,
    [string]\$UpdateUrl,
    [string]\$IncognitoName,
    [string]\$GuestName,
    [string[]]\$LegacyRemoveIds
  )

  # Clean legacy ExtensionInstallForcelist entries for AmniShield only
  \$flPath = "\$PolicyPath\\ExtensionInstallForcelist"
  if (Test-Path \$flPath) {
    \$props = Get-ItemProperty -Path \$flPath -ErrorAction SilentlyContinue
    if (\$props) {
      foreach (\$p in \$props.PSObject.Properties) {
        if (\$p.Name -notlike "PS*" -and \$p.Value -is [string]) {
          foreach (\$lid in @('$webstoreExtensionId', '$edgeAddonsExtensionId', '$amngazeWebstoreExtensionId')) {
            if (\$p.Value.StartsWith("\$lid;", [System.StringComparison]::OrdinalIgnoreCase)) {
              Remove-ItemProperty -Path \$flPath -Name \$p.Name -ErrorAction SilentlyContinue
            }
          }
        }
      }
    }
  }

  if (!(Test-Path \$PolicyPath)) { New-Item -Path \$PolicyPath -Force | Out-Null }

  \$map = @{}
  \$existing = (Get-ItemProperty -Path \$PolicyPath -Name 'ExtensionSettings' -ErrorAction SilentlyContinue).ExtensionSettings
  if (\$existing) {
    try {
      \$parsed = \$ser.DeserializeObject(\$existing)
      if (\$parsed -is [System.Collections.IDictionary]) {
        foreach (\$k in \$parsed.Keys) { \$map[\$k] = \$parsed[\$k] }
      }
    } catch {}
  }

  foreach (\$rid in \$LegacyRemoveIds) {
    if (\$map.ContainsKey(\$rid)) { \$map.Remove(\$rid) | Out-Null }
  }

  \$map[\$ExtId] = @{
    installation_mode = 'force_installed'
    update_url = \$UpdateUrl
    toolbar_pin = 'force_pinned'
  }

  Set-ItemProperty -Path \$PolicyPath -Name 'ExtensionSettings' -Value (\$ser.Serialize(\$map)) -Type String -Force
  Set-ItemProperty -Path \$PolicyPath -Name \$IncognitoName -Value 1 -Type DWord -Force
  Set-ItemProperty -Path \$PolicyPath -Name \$GuestName -Value 0 -Type DWord -Force
}

Set-BrowserPolicy -PolicyPath 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome' -ExtId '$webstoreExtensionId' -UpdateUrl '$chromeUpdateUrl' -IncognitoName 'IncognitoModeAvailability' -GuestName 'BrowserGuestModeEnabled' -LegacyRemoveIds @()
Set-BrowserPolicy -PolicyPath 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -ExtId '$edgeAddonsExtensionId' -UpdateUrl '$edgeUpdateUrl' -IncognitoName 'InPrivateModeAvailability' -GuestName 'AllowGuestMode' -LegacyRemoveIds @('$webstoreExtensionId')
''';

    final result = await Process.run('powershell', ['-NoProfile', '-Command', psScript]);
    debugPrint('[ExtensionEnforcer] Enforcement applied result code: ${result.exitCode}');
    if (result.stderr.toString().isNotEmpty) {
      debugPrint('[ExtensionEnforcer] stderr: ${result.stderr}');
    }
    return result.exitCode == 0;
  }

  static Future<bool> _removeRegistryPolicy() async {
    if (kIsWeb || !Platform.isWindows) return false;

    final psScript = '''
\$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Web.Extensions
\$ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer

function Remove-BrowserPolicy {
  param(
    [string]\$PolicyPath,
    [string[]]\$ExtIdsToRemove,
    [string]\$IncognitoName,
    [string]\$GuestName
  )

  \$flPath = "\$PolicyPath\\ExtensionInstallForcelist"
  if (Test-Path \$flPath) {
    \$props = Get-ItemProperty -Path \$flPath -ErrorAction SilentlyContinue
    if (\$props) {
      foreach (\$p in \$props.PSObject.Properties) {
        if (\$p.Name -notlike "PS*" -and \$p.Value -is [string]) {
          foreach (\$lid in @('$webstoreExtensionId', '$edgeAddonsExtensionId', '$amngazeWebstoreExtensionId')) {
            if (\$p.Value.StartsWith("\$lid;", [System.StringComparison]::OrdinalIgnoreCase)) {
              Remove-ItemProperty -Path \$flPath -Name \$p.Name -ErrorAction SilentlyContinue
            }
          }
        }
      }
    }
  }

  if (!(Test-Path \$PolicyPath)) { return }

  \$existing = (Get-ItemProperty -Path \$PolicyPath -Name 'ExtensionSettings' -ErrorAction SilentlyContinue).ExtensionSettings
  if (\$existing) {
    try {
      \$parsed = \$ser.DeserializeObject(\$existing)
      if (\$parsed -is [System.Collections.IDictionary]) {
        \$map = @{}
        foreach (\$k in \$parsed.Keys) { \$map[\$k] = \$parsed[\$k] }
        foreach (\$eid in \$ExtIdsToRemove) {
          if (\$map.ContainsKey(\$eid)) { \$map.Remove(\$eid) | Out-Null }
        }
        if (\$map.Count -eq 0) {
          Remove-ItemProperty -Path \$PolicyPath -Name 'ExtensionSettings' -ErrorAction SilentlyContinue
        } else {
          Set-ItemProperty -Path \$PolicyPath -Name 'ExtensionSettings' -Value (\$ser.Serialize(\$map)) -Type String -Force
        }
      }
    } catch {}
  }

  Remove-ItemProperty -Path \$PolicyPath -Name \$IncognitoName -ErrorAction SilentlyContinue
  Remove-ItemProperty -Path \$PolicyPath -Name \$GuestName -ErrorAction SilentlyContinue
}

Remove-BrowserPolicy -PolicyPath 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome' -ExtIdsToRemove @('$webstoreExtensionId') -IncognitoName 'IncognitoModeAvailability' -GuestName 'BrowserGuestModeEnabled'
Remove-BrowserPolicy -PolicyPath 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -ExtIdsToRemove @('$edgeAddonsExtensionId', '$webstoreExtensionId') -IncognitoName 'InPrivateModeAvailability' -GuestName 'AllowGuestMode'
''';

    final result = await Process.run('powershell', ['-NoProfile', '-Command', psScript]);
    debugPrint('[ExtensionEnforcer] Enforcement removal result code: ${result.exitCode}');
    if (result.stderr.toString().isNotEmpty) {
      debugPrint('[ExtensionEnforcer] stderr: ${result.stderr}');
    }
    return result.exitCode == 0;
  }
}
