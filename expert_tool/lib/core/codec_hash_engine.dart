import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

class ChecksumSummary {
  const ChecksumSummary({
    required this.byteLength,
    required this.crc32Hex,
    required this.adler32Hex,
    required this.md5Hex,
    required this.sha1Hex,
    required this.sha256Hex,
    required this.sha384Hex,
    required this.sha512Hex,
    this.hmacSha256Hex,
  });

  final int byteLength;
  final String crc32Hex;
  final String adler32Hex;
  final String md5Hex;
  final String sha1Hex;
  final String sha256Hex;
  final String sha384Hex;
  final String sha512Hex;
  final String? hmacSha256Hex;
}

class DecodedJwt {
  const DecodedJwt({
    required this.headerJson,
    required this.payloadJson,
    required this.signatureBase64Url,
    this.issuedAtIso,
    this.expiresAtIso,
  });

  final String headerJson;
  final String payloadJson;
  final String signatureBase64Url;
  final String? issuedAtIso;
  final String? expiresAtIso;
}

class CodecHashEngine {
  const CodecHashEngine._();

  static final List<int> _crc32Table = _buildCrc32Table();
  static const _base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  static List<int> _buildCrc32Table() {
    final table = List<int>.filled(256, 0);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) {
        c = (c & 1) != 0 ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[n] = c & 0xFFFFFFFF;
    }
    return table;
  }

  static int crc32(Uint8List bytes) {
    var crc = 0xFFFFFFFF;
    for (final b in bytes) {
      crc = _crc32Table[(crc ^ b) & 0xFF] ^ (crc >>> 8);
    }
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
  }

  static int adler32(Uint8List bytes) {
    var a = 1;
    var b = 0;
    const mod = 65521;
    for (final byte in bytes) {
      a = (a + byte) % mod;
      b = (b + a) % mod;
    }
    return ((b << 16) | a) & 0xFFFFFFFF;
  }

  static ChecksumSummary computeChecksums(Uint8List bytes, {String? hmacKey}) {
    String? hmacHex;
    if (hmacKey != null && hmacKey.isNotEmpty) {
      final hmac = crypto.Hmac(crypto.sha256, utf8.encode(hmacKey));
      hmacHex = hmac.convert(bytes).toString();
    }
    return ChecksumSummary(
      byteLength: bytes.length,
      crc32Hex: crc32(bytes).toRadixString(16).padLeft(8, '0'),
      adler32Hex: adler32(bytes).toRadixString(16).padLeft(8, '0'),
      md5Hex: crypto.md5.convert(bytes).toString(),
      sha1Hex: crypto.sha1.convert(bytes).toString(),
      sha256Hex: crypto.sha256.convert(bytes).toString(),
      sha384Hex: crypto.sha384.convert(bytes).toString(),
      sha512Hex: crypto.sha512.convert(bytes).toString(),
      hmacSha256Hex: hmacHex,
    );
  }

  static String toHex(Uint8List bytes) =>
      bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  static String toBase64(Uint8List bytes) => base64.encode(bytes);

  static String toBase64UrlNoPad(Uint8List bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  static Uint8List fromBase64Any(String input) {
    var s = input.trim().replaceAll(RegExp(r'\s+'), '');
    s = s.replaceAll('-', '+').replaceAll('_', '/');
    while (s.length % 4 != 0) {
      s += '=';
    }
    return Uint8List.fromList(base64.decode(s));
  }

  static String toBase32(Uint8List bytes) {
    if (bytes.isEmpty) return '';
    final out = StringBuffer();
    var buffer = 0;
    var bitsLeft = 0;
    for (final b in bytes) {
      buffer = (buffer << 8) | (b & 0xFF);
      bitsLeft += 8;
      while (bitsLeft >= 5) {
        bitsLeft -= 5;
        out.write(_base32Alphabet[(buffer >> bitsLeft) & 0x1F]);
      }
    }
    if (bitsLeft > 0) {
      out.write(_base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
    }
    while (out.length % 8 != 0) {
      out.write('=');
    }
    return out.toString();
  }

  static Uint8List fromBase32(String input) {
    final cleaned = input.trim().toUpperCase().replaceAll(RegExp(r'[\s=-]+'), '');
    if (cleaned.isEmpty) return Uint8List(0);
    final out = <int>[];
    var buffer = 0;
    var bitsLeft = 0;
    for (var i = 0; i < cleaned.length; i++) {
      final idx = _base32Alphabet.indexOf(cleaned[i]);
      if (idx < 0) {
        throw FormatException('Invalid Base32 char: ${cleaned[i]}');
      }
      buffer = (buffer << 5) | idx;
      bitsLeft += 5;
      if (bitsLeft >= 8) {
        bitsLeft -= 8;
        out.add((buffer >> bitsLeft) & 0xFF);
      }
    }
    return Uint8List.fromList(out);
  }

  static String urlEncode(String input) => Uri.encodeComponent(input);

  static String urlDecode(String input) => Uri.decodeComponent(input);

  static String htmlEscape(String input) => const HtmlEscape().convert(input);

  static String unicodeEscape(String input) {
    final sb = StringBuffer();
    for (final rune in input.runes) {
      if (rune <= 0xFFFF) {
        sb.write('\\u${rune.toRadixString(16).padLeft(4, '0').toUpperCase()}');
      } else {
        sb.write('\\u{${rune.toRadixString(16).toUpperCase()}}');
      }
    }
    return sb.toString();
  }

  static String unicodeUnescape(String input) {
    var s = input.replaceAllMapped(
      RegExp(r'\\u\{([0-9a-fA-F]+)\}'),
      (m) => String.fromCharCode(int.parse(m.group(1)!, radix: 16)),
    );
    s = s.replaceAllMapped(
      RegExp(r'\\u([0-9a-fA-F]{4})'),
      (m) => String.fromCharCode(int.parse(m.group(1)!, radix: 16)),
    );
    return s;
  }

  /// Pure structural JWT decoder (no verification; pure inspection tool).
  static DecodedJwt decodeJwt(String token) {
    final parts = token.trim().split('.');
    if (parts.length < 2 || parts.length > 3) {
      throw const FormatException('JWT は 2〜3 セグメント（header.payload.signature）である必要があります');
    }
    const encoder = JsonEncoder.withIndent('  ');
    final headerMap = jsonDecode(utf8.decode(fromBase64Any(parts[0])));
    final payloadObj = jsonDecode(utf8.decode(fromBase64Any(parts[1])));
    String? iatIso;
    String? expIso;
    if (payloadObj is Map<String, dynamic>) {
      final iat = payloadObj['iat'];
      if (iat is num) {
        iatIso = DateTime.fromMillisecondsSinceEpoch(iat.toInt() * 1000, isUtc: true).toIso8601String();
      }
      final exp = payloadObj['exp'];
      if (exp is num) {
        expIso = DateTime.fromMillisecondsSinceEpoch(exp.toInt() * 1000, isUtc: true).toIso8601String();
      }
    }
    return DecodedJwt(
      headerJson: encoder.convert(headerMap),
      payloadJson: encoder.convert(payloadObj),
      signatureBase64Url: parts.length == 3 ? parts[2] : '',
      issuedAtIso: iatIso,
      expiresAtIso: expIso,
    );
  }
}
