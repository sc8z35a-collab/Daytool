import 'dart:convert';
import 'dart:typed_data';

class EndianDecodedValues {
  const EndianDecodedValues({
    required this.uint8,
    required this.int8,
    this.uint16Le,
    this.uint16Be,
    this.int16Le,
    this.int16Be,
    this.uint32Le,
    this.uint32Be,
    this.int32Le,
    this.int32Be,
    this.float32Le,
    this.float32Be,
    this.uint64Le,
    this.uint64Be,
    this.float64Le,
    this.float64Be,
  });

  final int uint8;
  final int int8;
  final int? uint16Le;
  final int? uint16Be;
  final int? int16Le;
  final int? int16Be;
  final int? uint32Le;
  final int? uint32Be;
  final int? int32Le;
  final int? int32Be;
  final double? float32Le;
  final double? float32Be;
  final BigInt? uint64Le;
  final BigInt? uint64Be;
  final double? float64Le;
  final double? float64Be;
}

class HexBitwiseEngine {
  const HexBitwiseEngine._();

  static Uint8List? parseHexBytes(String input) {
    final cleaned = input
        .replaceAll(RegExp(r'0x', caseSensitive: false), '')
        .replaceAll(RegExp(r'[\s,:_-]+'), '');
    if (cleaned.isEmpty) return Uint8List(0);
    if (cleaned.length.isOdd || !RegExp(r'^[0-9a-fA-F]+$').hasMatch(cleaned)) {
      return null;
    }
    final out = Uint8List(cleaned.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(cleaned.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static Uint8List utf8Bytes(String text) => Uint8List.fromList(utf8.encode(text));

  static String formatHexDump(Uint8List bytes, {int maxBytes = 4096, int bytesPerRow = 16}) {
    final len = bytes.length < maxBytes ? bytes.length : maxBytes;
    final sb = StringBuffer();
    for (var off = 0; off < len; off += bytesPerRow) {
      sb.write(off.toRadixString(16).padLeft(8, '0').toUpperCase());
      sb.write('  ');
      final ascii = StringBuffer();
      for (var i = 0; i < bytesPerRow; i++) {
        if (i == 8) sb.write(' ');
        if (off + i < len) {
          final b = bytes[off + i];
          sb.write(b.toRadixString(16).padLeft(2, '0').toUpperCase());
          sb.write(' ');
          ascii.write(b >= 0x20 && b <= 0x7E ? String.fromCharCode(b) : '.');
        } else {
          sb.write('   ');
          ascii.write(' ');
        }
      }
      sb.write(' |$ascii|');
      if (off + bytesPerRow < len) sb.writeln();
    }
    if (bytes.length > maxBytes) {
      sb.writeln();
      sb.write('... (${bytes.length - maxBytes} bytes truncated for display)');
    }
    return sb.toString();
  }

  static String detectMagicFileType(Uint8List bytes) {
    if (bytes.isEmpty) return 'Empty (0 bytes)';
    bool startsWith(List<int> sig, [int offset = 0]) {
      if (bytes.length < offset + sig.length) return false;
      for (var i = 0; i < sig.length; i++) {
        if (bytes[offset + i] != sig[i]) return false;
      }
      return true;
    }

    if (startsWith([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return 'PNG Image';
    if (startsWith([0xFF, 0xD8, 0xFF])) return 'JPEG Image';
    if (startsWith([0x47, 0x49, 0x46, 0x38])) return 'GIF Image';
    if (startsWith([0x52, 0x49, 0x46, 0x46]) && startsWith([0x57, 0x45, 0x42, 0x50], 8)) {
      return 'WebP Image';
    }
    if (startsWith([0x52, 0x49, 0x46, 0x46]) && startsWith([0x57, 0x41, 0x56, 0x45], 8)) {
      return 'WAV Audio (RIFF)';
    }
    if (startsWith([0x66, 0x4C, 0x61, 0x43])) return 'FLAC Audio';
    if (startsWith([0x4F, 0x67, 0x67, 0x53])) return 'Ogg / Opus Container';
    if (startsWith([0x25, 0x50, 0x44, 0x46, 0x2D])) return 'PDF Document';
    if (startsWith([0x50, 0x4B, 0x03, 0x04])) return 'ZIP / APK / DOCX / JAR Archive';
    if (startsWith([0x1F, 0x8B, 0x08])) return 'GZIP Compressed Stream';
    if (startsWith([0x28, 0xB5, 0x2F, 0xFD])) return 'Zstandard (zstd) Stream';
    if (startsWith([0x7F, 0x45, 0x4C, 0x46])) {
      final cls = bytes.length > 4 ? (bytes[4] == 2 ? '64-bit' : '32-bit') : '';
      return 'ELF Executable / Shared Library ($cls)';
    }
    if (startsWith([0x00, 0x61, 0x73, 0x6D])) return 'WebAssembly Binary (.wasm)';
    if (startsWith([0x64, 0x65, 0x78, 0x0A])) return 'Android Dalvik Executable (.dex)';
    if (startsWith([0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66])) return 'SQLite 3 Database';
    if (startsWith([0x66, 0x74, 0x79, 0x70], 4)) return 'ISO Base Media (MP4 / MOV / HEIF)';
    if (startsWith([0x1A, 0x45, 0xDF, 0xA3])) return 'Matroska / WebM (EBML)';
    if (startsWith([0xCA, 0xFE, 0xBA, 0xBE])) return 'Java Class / Mach-O Fat Binary';
    if (startsWith([0x4D, 0x5A])) return 'PE / DOS Executable (.exe / .dll)';

    // Heuristic: printable UTF-8 text
    try {
      final sample = bytes.length > 512 ? bytes.sublist(0, 512) : bytes;
      final decoded = utf8.decode(sample);
      final trimmed = decoded.trimLeft();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'UTF-8 JSON / Structured Text';
      if (trimmed.startsWith('<?xml') || trimmed.startsWith('<html') || trimmed.startsWith('<!DOCTYPE')) {
        return 'UTF-8 XML / HTML';
      }
      return 'UTF-8 Plain Text';
    } catch (_) {
      return 'Raw Binary Data';
    }
  }

  static EndianDecodedValues? decodeAtOffset(Uint8List bytes, int offset) {
    if (offset < 0 || offset >= bytes.length) return null;
    final bd = ByteData.sublistView(bytes, offset);
    final rem = bytes.length - offset;

    BigInt? readU64(Endian e) {
      if (rem < 8) return null;
      var acc = BigInt.zero;
      for (var i = 0; i < 8; i++) {
        final idx = e == Endian.big ? i : (7 - i);
        acc = (acc << 8) | BigInt.from(bytes[offset + idx]);
      }
      return acc;
    }

    return EndianDecodedValues(
      uint8: bd.getUint8(0),
      int8: bd.getInt8(0),
      uint16Le: rem >= 2 ? bd.getUint16(0, Endian.little) : null,
      uint16Be: rem >= 2 ? bd.getUint16(0, Endian.big) : null,
      int16Le: rem >= 2 ? bd.getInt16(0, Endian.little) : null,
      int16Be: rem >= 2 ? bd.getInt16(0, Endian.big) : null,
      uint32Le: rem >= 4 ? bd.getUint32(0, Endian.little) : null,
      uint32Be: rem >= 4 ? bd.getUint32(0, Endian.big) : null,
      int32Le: rem >= 4 ? bd.getInt32(0, Endian.little) : null,
      int32Be: rem >= 4 ? bd.getInt32(0, Endian.big) : null,
      float32Le: rem >= 4 ? bd.getFloat32(0, Endian.little) : null,
      float32Be: rem >= 4 ? bd.getFloat32(0, Endian.big) : null,
      uint64Le: readU64(Endian.little),
      uint64Be: readU64(Endian.big),
      float64Le: rem >= 8 ? bd.getFloat64(0, Endian.little) : null,
      float64Be: rem >= 8 ? bd.getFloat64(0, Endian.big) : null,
    );
  }

  static int rotateLeft32(int value, int shift) {
    final s = shift & 31;
    final v = value & 0xFFFFFFFF;
    return (((v << s) | (v >>> (32 - s))) & 0xFFFFFFFF);
  }

  static int rotateRight32(int value, int shift) {
    final s = shift & 31;
    final v = value & 0xFFFFFFFF;
    return (((v >>> s) | (v << (32 - s))) & 0xFFFFFFFF);
  }

  static int toSigned32(int u32) {
    final v = u32 & 0xFFFFFFFF;
    return v >= 0x80000000 ? v - 0x100000000 : v;
  }
}
