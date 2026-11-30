import 'dart:convert';

import 'package:flutter/foundation.dart';

/// Mutable byte buffer for secrets typed in PASS (master password, passphrases, recovery
/// codes, protected values). Unlike Dart [String]s it can be overwritten: [clear] fills
/// it with zeros, and [takeCopy] hands a separate copy to the platform channel (which is
/// zeroed after the call). Text never goes through an IME when the PASS keypad is used.
class PassSecureBuffer extends ChangeNotifier {
  PassSecureBuffer({this.capacity = 512}) : _bytes = Uint8List(capacity);

  final int capacity;
  Uint8List _bytes;
  int _length = 0;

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
    final enc = utf8.encode(text);
    if (_length + enc.length > capacity) return false;
    _bytes.setRange(_length, _length + enc.length, enc);
    _length += enc.length;
    enc.fillRange(0, enc.length, 0);
    notifyListeners();
    return true;
  }

  /// Removes the last character (a whole UTF-8 sequence).
  void backspace() {
    if (_length == 0) return;
    var i = _length - 1;
    while (i > 0 && (_bytes[i] & 0xC0) == 0x80) {
      i--;
    }
    _bytes.fillRange(i, _length, 0);
    _length = i;
    notifyListeners();
  }

  /// A fresh copy for one platform call; the caller (PassChannel) zero-fills it.
  Uint8List takeCopy() => Uint8List.fromList(Uint8List.sublistView(_bytes, 0, _length));

  /// Constant-time-ish comparison with another buffer (both stay in memory only).
  bool sameAs(PassSecureBuffer other) {
    if (other._length != _length) return false;
    var diff = 0;
    for (var i = 0; i < _length; i++) {
      diff |= _bytes[i] ^ other._bytes[i];
    }
    return diff == 0;
  }

  /// Text for an explicit, temporary "show" (press-and-hold). Avoid keeping it.
  String reveal() => utf8.decode(Uint8List.sublistView(_bytes, 0, _length), allowMalformed: true);

  /// Replaces the content (IME fallback field for Japanese protected values).
  void setText(String text) {
    clear(notify: false);
    add(text);
  }

  void clear({bool notify = true}) {
    _bytes.fillRange(0, capacity, 0);
    _length = 0;
    if (notify) notifyListeners();
  }

  @override
  void dispose() {
    _bytes.fillRange(0, capacity, 0);
    _length = 0;
    _bytes = Uint8List(0);
    super.dispose();
  }
}
