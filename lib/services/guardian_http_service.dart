import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show rootBundle;
import 'config_syncer.dart';
import 'extension_enforcer_service.dart';
import 'license_service.dart';

class GuardianHttpService {
  static HttpServer? _server;
  static bool _isRunning = false;
  static List<String>? _cachedAdultDomains;

  static bool get isRunning => _isRunning;

  static Future<void> start({int port = 48192}) async {
    if (kIsWeb || _isRunning) return;

    try {
      // Bind to 127.0.0.1:<port> using standard non-admin socket binding
      _server = await HttpServer.bind(
        InternetAddress.loopbackIPv4,
        port,
        shared: true,
      );
      _isRunning = true;
      debugPrint('[GuardianHttpService] HTTP API server listening on http://127.0.0.1:$port/');

      _server!.listen((HttpRequest request) async {
        _handleRequest(request);
      }, onError: (e) {
        debugPrint('[GuardianHttpService] Server error: $e');
      });
    } catch (e) {
      _isRunning = false;
      debugPrint('[GuardianHttpService] Failed to bind HTTP server on 48192: $e');
    }
  }

  static Future<void> stop() async {
    if (kIsWeb) return;
    _isRunning = false;
    await _server?.close(force: true);
    _server = null;
  }

  static bool isAllowedOrigin(String origin) {
    if (origin.isEmpty) return true;
    final lower = origin.toLowerCase();
    return lower.startsWith('chrome-extension://') ||
        lower.startsWith('moz-extension://') ||
        lower == 'http://localhost' ||
        lower.startsWith('http://localhost:') ||
        lower == 'http://127.0.0.1' ||
        lower.startsWith('http://127.0.0.1:') ||
        lower == 'https://app.amnishield.com';
  }

  static Future<void> _handleRequest(HttpRequest request) async {
    final response = request.response;
    final origin = request.headers.value('origin') ?? '';

    if (!isAllowedOrigin(origin)) {
      response.statusCode = HttpStatus.forbidden;
      await response.close();
      return;
    }

    if (origin.isNotEmpty) {
      response.headers.add('Access-Control-Allow-Origin', origin);
      response.headers.add('Vary', 'Origin');
    }
    response.headers.add('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    response.headers.add('Access-Control-Allow-Headers', 'Content-Type, Authorization');

    if (request.method == 'OPTIONS') {
      response.statusCode = HttpStatus.noContent;
      await response.close();
      return;
    }

    if (request.uri.path == '/status' || request.uri.path == '/') {
      final config = await ConfigSyncer.loadLocalConfig();

      final focusModeActive = config['focus_mode_active'] ?? true;
      final appBlockerEnabled = config['app_blocker_enabled'] ?? true;
      final webFilterEnabled = config['web_filter_enabled'] ?? true;

      final isWebActive = focusModeActive && webFilterEnabled;
      final isAppActive = focusModeActive && appBlockerEnabled;

      final customDomains = List<String>.from(config['blocked_domains'] ?? []);
      final adultActive = config['adult_pack_active'] ?? true;
      final socialActive = config['social_pack_active'] ?? false;

      final allDomains = <String>{};

      if (isWebActive) {
        allDomains.addAll(customDomains.map((d) => d.trim().toLowerCase()));

        if (socialActive) {
          allDomains.addAll([
            'facebook.com', 'www.facebook.com', 'fb.com', 'instagram.com', 'www.instagram.com',
            'twitter.com', 'www.twitter.com', 'x.com', 'www.x.com', 'tiktok.com', 'www.tiktok.com',
            'reddit.com', 'www.reddit.com', 'snapchat.com', 'www.snapchat.com'
          ]);
        }

        if (adultActive) {
          try {
            if (_cachedAdultDomains == null) {
              final byteData = await rootBundle.load('assets/blocklists/adult_domains.txt');
              final data = utf8.decode(
                byteData.buffer.asUint8List(byteData.offsetInBytes, byteData.lengthInBytes),
                allowMalformed: true,
              );
              final parsed = <String>[];
              for (final line in data.split('\n')) {
                final trimmed = line.trim().toLowerCase();
                if (trimmed.isNotEmpty && !trimmed.startsWith('#')) {
                  parsed.add(trimmed);
                }
              }
              _cachedAdultDomains = parsed;
            }
            allDomains.addAll(_cachedAdultDomains!);
          } catch (e) {
            debugPrint('[GuardianHttpService] Error loading adult pack asset: $e');
          }
        }
      }

      final isPrem = await LicenseService.isPremium();
      final isEnforced = await ExtensionEnforcerService.isEnforced();

      final statusJson = {
        'status': 'online',
        'service_mode': 'desktop_app',
        'extension_enforced': isEnforced,
        'is_premium': isPrem,
        'web_filter_enabled': isWebActive,
        'focus_mode_active': focusModeActive,
        'adult_pack_active': adultActive,
        'social_pack_active': socialActive,
        'custom_domains': customDomains,
        'windows_custom_domains': customDomains,
        'banned_apps_count': isAppActive ? (config['blocked_apps'] as List? ?? []).length : 0,
        'banned_domains_count': allDomains.length,
        'banned_domains': allDomains.toList(),
      };

      response.statusCode = HttpStatus.ok;
      response.headers.contentType = ContentType.json;
      response.write(jsonEncode(statusJson));
      await response.close();
      return;
    }

    if ((request.uri.path == '/update-domains' || request.uri.path == '/update-domains/') && request.method == 'POST') {
      try {
        final content = await utf8.decoder.bind(request).join();
        final body = jsonDecode(content) as Map<String, dynamic>;
        final newDomains = List<String>.from(body['blocked_domains'] ?? []);

        final config = await ConfigSyncer.loadLocalConfig();
        final apps = List<String>.from(config['blocked_apps'] ?? []);
        final focus = config['focus_mode_active'] ?? true;
        final adult = config['adult_pack_active'] ?? false;
        final social = config['social_pack_active'] ?? false;

        await ConfigSyncer.syncConfig(
          blockedApps: apps,
          customDomains: newDomains,
          focusModeActive: focus,
          adultPackActive: adult,
          socialPackActive: social,
        );

        response.statusCode = HttpStatus.ok;
        response.headers.contentType = ContentType.json;
        response.write(jsonEncode({'success': true, 'updated_domains': newDomains}));
        await response.close();
        return;
      } catch (e) {
        response.statusCode = HttpStatus.badRequest;
        response.write(jsonEncode({'error': e.toString()}));
        await response.close();
        return;
      }
    }

    if ((request.uri.path == '/enforcement' || request.uri.path == '/enforcement/') && request.method == 'POST') {
      try {
        final content = await utf8.decoder.bind(request).join();
        final body = jsonDecode(content);
        if (body is! Map<String, dynamic> || body['enabled'] is! bool) {
          response.statusCode = HttpStatus.badRequest;
          response.headers.contentType = ContentType.json;
          response.write(jsonEncode({'success': false, 'error': 'Missing boolean enabled field'}));
          await response.close();
          return;
        }
        final enabled = body['enabled'] as bool;
        final ok = await ExtensionEnforcerService.setEnforcement(enabled);

        response.statusCode = HttpStatus.ok;
        response.headers.contentType = ContentType.json;
        response.write(jsonEncode({'success': ok, 'extension_enforced': enabled}));
        await response.close();
        return;
      } catch (e) {
        response.statusCode = HttpStatus.badRequest;
        response.headers.contentType = ContentType.json;
        response.write(jsonEncode({'success': false, 'error': e.toString()}));
        await response.close();
        return;
      }
    }

    response.statusCode = HttpStatus.notFound;
    await response.close();
  }
}
