import 'dart:convert';

import 'package:flutter/foundation.dart';

/// Mutable byte buffer for secrets typed in PASS (master password, passphrases, recovery
/// codes, protected values). Unlike Dart [String]s it can be overwritten: [clear] fills
/// it with zeros, and [takeCopy] hands a separate copy to the platform channel (which is
/// zeroed after the call). Text never goes through an IME when the PASS keypad is used.
class PassSecureBuffer extends ChangeNotifier {
  PassSecureBuffer({this.capacity = 512})
      : _bytes = Uint8List(RangeError.checkNotNegative(capacity, 'capacity'));

  final int capacity;
  Uint8List _bytes;
  int _length = 0;
  bool _disposed = false;

  int get byteLength => _length;
  bool get isEmpty => _length == 0;
  bool get isNotEmpty => _length > 0;

  /// Number of characters (Unicode scalar values).
  int get charLength {
    var n = 0;
    for (var i = 0; i < _length; i++) {
      if ((_bytes[i] & 0xC0) != 0x80) n++;
    }
    return n;
  }

  /// Appends one character (or any short string, e.g. from the IME fallback).
  bool add(String text) {
    if (_disposed) return false;
    final enc = utf8.encode(text);
    try {
      if (_length + enc.length > capacity) return false;
      _bytes.setRange(_length, _length + enc.length, enc);
      _length += enc.length;
      notifyListeners();
      return true;
    } finally {
      enc.fillRange(0, enc.length, 0);
    }
  }

  /// Removes the last character (a whole UTF-8 sequence).
  void backspace() {
    if (_disposed || _length == 0) return;
    var i = _length - 1;
    while (i > 0 && (_bytes[i] & 0xC0) == 0x80) {
      i--;
    }
    _bytes.fillRange(i, _length, 0);
    _length = i;
    notifyListeners();
  }

  /// A fresh copy for one platform call; the caller (PassChannel) zero-fills it.
  Uint8List takeCopy() =>
      _disposed ? Uint8List(0) : Uint8List.fromList(Uint8List.sublistView(_bytes, 0, _length));

  /// Constant-time-ish comparison with another buffer (both stay in memory only).
  bool sameAs(PassSecureBuffer other) {
    if (_disposed || other._disposed) return false;
    var diff = _length ^ other._length;
    final maxLen = _length > other._length ? _length : other._length;
    for (var i = 0; i < maxLen; i++) {
      final a = i < _length ? _bytes[i] : 0;
      final b = i < other._length ? other._bytes[i] : 0;
      diff |= a ^ b;
    }
    return diff == 0;
  }

  /// Text for an explicit, temporary "show" (press-and-hold). Avoid keeping it.
  String reveal() =>
      _disposed ? '' : utf8.decode(Uint8List.sublistView(_bytes, 0, _length), allowMalformed: true);

  /// Replaces the content (IME fallback field for Japanese protected values).
  bool setText(String text) {
    if (_disposed) return false;
    final hadContent = _length > 0;
    final enc = utf8.encode(text);
    try {
      clear(notify: false);
      if (enc.length > capacity) {
        if (hadContent) notifyListeners();
        return false;
      }
      _bytes.setRange(0, enc.length, enc);
      _length = enc.length;
      notifyListeners();
      return true;
    } finally {
      enc.fillRange(0, enc.length, 0);
    }
  }

  void clear({bool notify = true}) {
    if (_disposed) return;
    _bytes.fillRange(0, _bytes.length, 0);
    _length = 0;
    if (notify) notifyListeners();
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _bytes.fillRange(0, _bytes.length, 0);
    _length = 0;
    _bytes = Uint8List(0);
    super.dispose();
  }
}
