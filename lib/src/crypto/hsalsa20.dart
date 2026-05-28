import 'dart:typed_data';

/// HSalsa20 core (golang.org/x/crypto/salsa20/salsa), used for XSalsa20 subkey expansion.
void hsalsa20(
  Uint8List out,
  Uint8List input16,
  Uint8List key32,
  Uint8List constant16,
) {
  if (out.length != 32) {
    throw ArgumentError('out must be 32 bytes');
  }
  if (input16.length != 16) {
    throw ArgumentError('input must be 16 bytes');
  }
  if (key32.length != 32) {
    throw ArgumentError('key must be 32 bytes');
  }
  if (constant16.length != 16) {
    throw ArgumentError('constant must be 16 bytes');
  }

  var x0 = _load32le(constant16, 0) & 0xffffffff;
  var x1 = _load32le(key32, 0);
  var x2 = _load32le(key32, 4);
  var x3 = _load32le(key32, 8);
  var x4 = _load32le(key32, 12);
  var x5 = _load32le(constant16, 4);
  var x6 = _load32le(input16, 0);
  var x7 = _load32le(input16, 4);
  var x8 = _load32le(input16, 8);
  var x9 = _load32le(input16, 12);
  var x10 = _load32le(constant16, 8);
  var x11 = _load32le(key32, 16);
  var x12 = _load32le(key32, 20);
  var x13 = _load32le(key32, 24);
  var x14 = _load32le(key32, 28);
  var x15 = _load32le(constant16, 12);

  for (var i = 0; i < 20; i += 2) {
    var u = (x0 + x12) & 0xffffffff;
    x4 ^= _rotl32(u, 7);
    u = (x4 + x0) & 0xffffffff;
    x8 ^= _rotl32(u, 9);
    u = (x8 + x4) & 0xffffffff;
    x12 ^= _rotl32(u, 13);
    u = (x12 + x8) & 0xffffffff;
    x0 ^= _rotl32(u, 18);

    u = (x5 + x1) & 0xffffffff;
    x9 ^= _rotl32(u, 7);
    u = (x9 + x5) & 0xffffffff;
    x13 ^= _rotl32(u, 9);
    u = (x13 + x9) & 0xffffffff;
    x1 ^= _rotl32(u, 13);
    u = (x1 + x13) & 0xffffffff;
    x5 ^= _rotl32(u, 18);

    u = (x10 + x6) & 0xffffffff;
    x14 ^= _rotl32(u, 7);
    u = (x14 + x10) & 0xffffffff;
    x2 ^= _rotl32(u, 9);
    u = (x2 + x14) & 0xffffffff;
    x6 ^= _rotl32(u, 13);
    u = (x6 + x2) & 0xffffffff;
    x10 ^= _rotl32(u, 18);

    u = (x15 + x11) & 0xffffffff;
    x3 ^= _rotl32(u, 7);
    u = (x3 + x15) & 0xffffffff;
    x7 ^= _rotl32(u, 9);
    u = (x7 + x3) & 0xffffffff;
    x11 ^= _rotl32(u, 13);
    u = (x11 + x7) & 0xffffffff;
    x15 ^= _rotl32(u, 18);

    u = (x0 + x3) & 0xffffffff;
    x1 ^= _rotl32(u, 7);
    u = (x1 + x0) & 0xffffffff;
    x2 ^= _rotl32(u, 9);
    u = (x2 + x1) & 0xffffffff;
    x3 ^= _rotl32(u, 13);
    u = (x3 + x2) & 0xffffffff;
    x0 ^= _rotl32(u, 18);

    u = (x5 + x4) & 0xffffffff;
    x6 ^= _rotl32(u, 7);
    u = (x6 + x5) & 0xffffffff;
    x7 ^= _rotl32(u, 9);
    u = (x7 + x6) & 0xffffffff;
    x4 ^= _rotl32(u, 13);
    u = (x4 + x7) & 0xffffffff;
    x5 ^= _rotl32(u, 18);

    u = (x10 + x9) & 0xffffffff;
    x11 ^= _rotl32(u, 7);
    u = (x11 + x10) & 0xffffffff;
    x8 ^= _rotl32(u, 9);
    u = (x8 + x11) & 0xffffffff;
    x9 ^= _rotl32(u, 13);
    u = (x9 + x8) & 0xffffffff;
    x10 ^= _rotl32(u, 18);

    u = (x15 + x14) & 0xffffffff;
    x12 ^= _rotl32(u, 7);
    u = (x12 + x15) & 0xffffffff;
    x13 ^= _rotl32(u, 9);
    u = (x13 + x12) & 0xffffffff;
    x14 ^= _rotl32(u, 13);
    u = (x14 + x13) & 0xffffffff;
    x15 ^= _rotl32(u, 18);
  }

  _store32le(out, 0, x0);
  _store32le(out, 4, x5);
  _store32le(out, 8, x10);
  _store32le(out, 12, x15);
  _store32le(out, 16, x6);
  _store32le(out, 20, x7);
  _store32le(out, 24, x8);
  _store32le(out, 28, x9);
}

int _load32le(Uint8List b, int offset) {
  return b[offset] |
      (b[offset + 1] << 8) |
      (b[offset + 2] << 16) |
      (b[offset + 3] << 24);
}

void _store32le(Uint8List b, int offset, int value) {
  b[offset] = value & 0xff;
  b[offset + 1] = (value >> 8) & 0xff;
  b[offset + 2] = (value >> 16) & 0xff;
  b[offset + 3] = (value >> 24) & 0xff;
}

int _rotl32(int value, int shift) =>
    ((value << shift) | (value >> (32 - shift))) & 0xffffffff;
