/// Content addresses: names made by hashing bytes with sha256, as types.
///
/// An [ObjectId] names bytes: it is their sha256. It is made only here: by
/// [ObjectId.of], from the bytes it hashes, or where a name is read back, by
/// [ObjectId.parse] from hex or [ObjectId.fromDigest] from its 32 bytes. So
/// code holding one never asks whether it is well formed. A [FileSetId]
/// names a set of files, each a [ListedPath] and the [ObjectId] of its
/// bytes, by the listing `shasum -a 256` prints for them, so the shell can
/// check it. A [BuildId] names a built module, written `sha256:<hex>`.
/// Other kinds of name extend [Sha256Name], and two kinds with the
/// same bytes are never equal while each keeps the `==` and `runtimeType` it
/// inherits. Classes, not extension types, since a `String` can be cast to
/// an extension type and skip every check.
///
/// The [sha256] every name is made with is here too, as FIPS 180-4 defines
/// it. This package imports only `dart:typed_data` and touches no file, so
/// it can be used where `dart:io` cannot.
library;

import 'dart:typed_data';

final _hex = RegExp(r'^[0-9a-f]{64}$');
const _hexDigits = '0123456789abcdef';

/// A sha256 used as a name: 32 bytes, written in text as lower-case hex.
/// Each kind of name extends it. It is `base`, so a kind cannot `implement`
/// it and skip the constructor's check.
abstract base class Sha256Name {
  /// [digest] as a name. Anything but 32 bytes is a bug in the kind that
  /// passed it, so it throws an [ArgumentError].
  Sha256Name(Uint8List digest) : _bytes = Uint8List.fromList(digest) {
    if (digest.length != 32) {
      throw ArgumentError.value(digest.length, 'digest', 'is not 32 bytes');
    }
  }

  final Uint8List _bytes;

  /// The 32 bytes [s] spells, or null unless it is a sha256 in lower-case
  /// hex: what a kind's `parse` reads.
  static Uint8List? digestOfHex(String s) => _hex.hasMatch(s)
      ? Uint8List.fromList([
          for (var i = 0; i < 64; i += 2)
            int.parse(s.substring(i, i + 2), radix: 16),
        ])
      : null;

  /// The 32 bytes.
  Uint8List get bytes => _bytes.asUnmodifiableView();

  /// The bytes in lower-case hex: how the name is written in text.
  late final String hex = String.fromCharCodes([
    for (final b in _bytes) ...[
      _hexDigits.codeUnitAt(b >> 4),
      _hexDigits.codeUnitAt(b & 0xf),
    ],
  ]);

  /// Equal only to the same kind of name with the same bytes, where the
  /// kind is [runtimeType]. A kind must not override this, [hashCode] or
  /// [runtimeType], though `base` cannot stop it: overriding this makes
  /// equality between two kinds depend on which one is asked, overriding
  /// [hashCode] puts equal names in different buckets so a set or map
  /// misses them, and overriding [runtimeType] lets one kind pass as
  /// another.
  @override
  bool operator ==(Object other) {
    if (other is! Sha256Name || other.runtimeType != runtimeType) return false;
    for (var i = 0; i < 32; i++) {
      if (other._bytes[i] != _bytes[i]) return false;
    }
    return true;
  }

  /// All the bytes, not just the first few, though they look random: a name
  /// read back from text or bytes has whatever bytes its sender chose.
  /// [Object.hashAll]'s seed changes with each run, which makes such names
  /// hard to aim at one bucket, though it is not a cryptographic hash. Not
  /// cached: that seed is not promised to be the same in another isolate,
  /// and a name can be sent to one.
  @override
  int get hashCode => Object.hashAll(_bytes);

  @override
  String toString() => hex;
}

/// The name of some bytes: their sha256.
final class ObjectId extends Sha256Name {
  ObjectId._(super.digest);

  /// The id of [bytes].
  factory ObjectId.of(Uint8List bytes) => ObjectId._(sha256(bytes));

  /// [s] as an id, read back from text; null unless it is a sha256 in
  /// lower-case hex.
  static ObjectId? parse(String s) => switch (Sha256Name.digestOfHex(s)) {
    final d? => ObjectId._(d),
    null => null,
  };

  /// [digest] as an id, read back from bytes; null unless it is 32 bytes.
  static ObjectId? fromDigest(Uint8List digest) =>
      digest.length == 32 ? ObjectId._(digest) : null;
}

/// The name of a set of files: the sha256 of the listing `shasum -a 256`
/// prints for them, a line `<id>  ./<path>` for each, in the byte order of
/// their paths. So a person can compute it without this code, from the
/// set's root:
///
///     find . -type f -print0 | LC_ALL=C sort -z |
///       xargs -0 shasum -a 256 | shasum -a 256
///
/// with a test such as `-name '*.dart'` after `-type f` when only some files
/// are in the set. Which files those are is the caller's to say: this names
/// the set it is given, and reads no file.
final class FileSetId extends Sha256Name {
  FileSetId._(super.digest);

  /// The id of [files]: each file's path, mapped to the id of its bytes, so
  /// a path is in the set once. Null when there are none, since the recipe
  /// gives the empty set two names: on macOS `xargs` does not run `shasum`
  /// when it is given no paths, and on Linux it runs it once, on no input.
  static FileSetId? of(Map<ListedPath, ObjectId> files) {
    if (files.isEmpty) return null;
    final sorted = files.entries.toList()
      ..sort((a, b) => a.key._path.compareTo(b.key._path));
    final listing = [
      for (final MapEntry(:key, :value) in sorted) '${value.hex}  ./$key\n',
    ].join();
    // Every path is ASCII, so the listing's code units are its bytes.
    return FileSetId._(sha256(Uint8List.fromList(listing.codeUnits)));
  }

  /// [s] as an id, read back from text; null unless it is a sha256 in
  /// lower-case hex.
  static FileSetId? parse(String s) => switch (Sha256Name.digestOfHex(s)) {
    final d? => FileSetId._(d),
    null => null,
  };

  /// [digest] as an id, read back from bytes; null unless it is 32 bytes.
  static FileSetId? fromDigest(Uint8List digest) =>
      digest.length == 32 ? FileSetId._(digest) : null;
}

/// The name of a built module, as the image tooling that built it reports
/// it. Unlike the other kinds it is written with a prefix, `sha256:<hex>`,
/// and only so: [toString] gives that form, so interpolating one writes it
/// right, and [parse] reads only that form. [hex] is still the bare digest.
/// It has no `of`: the tooling hashes a build, not this code.
final class BuildId extends Sha256Name {
  BuildId._(super.digest);

  static const _prefix = 'sha256:';

  /// [s] as an id, read back from text; null unless it is `sha256:`
  /// followed by a sha256 in lower-case hex, with nothing around them.
  static BuildId? parse(String s) => !s.startsWith(_prefix)
      ? null
      : switch (Sha256Name.digestOfHex(s.substring(_prefix.length))) {
          final d? => BuildId._(d),
          null => null,
        };

  /// [digest] as an id, read back from bytes; null unless it is 32 bytes.
  static BuildId? fromDigest(Uint8List digest) =>
      digest.length == 32 ? BuildId._(digest) : null;

  /// `sha256:<hex>`: how a build is written in text.
  @override
  String toString() => '$_prefix$hex';
}

/// A file's path in a set a [FileSetId] names, from the set's root, as
/// `find` prints it but without the `./` it starts with: parts joined by
/// `/`, none of them empty, `.` or `..`. Each part is printable ASCII with no
/// backslash: `shasum` escapes a backslash or a newline, and in ASCII a
/// path's code units are its bytes, so sorting paths as strings sorts them
/// as `sort` does.
final class ListedPath {
  ListedPath._(this._path);

  final String _path;

  /// [s] as a path; null unless it is one `find` could print.
  static ListedPath? parse(String s) =>
      s.split('/').every((n) => n != '.' && n != '..' && _part.hasMatch(n))
      ? ListedPath._(s)
      : null;

  @override
  bool operator ==(Object other) => other is ListedPath && other._path == _path;

  @override
  int get hashCode => _path.hashCode;

  @override
  String toString() => _path;
}

/// A part of a [ListedPath]: printable ASCII, no `/` or backslash.
final _part = RegExp(r'^[\x20-\x2e\x30-\x5b\x5d-\x7e]+$');

/// The sha256 of [message], as FIPS 180-4 defines it. Words live in
/// `Uint32List`s, which keep only the low 32 bits of what is stored; the
/// working variables are masked by hand.
Uint8List sha256(Uint8List message) {
  final length = message.length;
  // The message, a 1 bit, zeros to 8 bytes short of a whole block, then the
  // message's length in bits as a 64-bit big-endian number.
  final padded = Uint8List((length + 8) ~/ 64 * 64 + 64)
    ..setRange(0, length, message)
    ..[length] = 0x80;
  final bits = length * 8;
  final view = ByteData.sublistView(padded)
    ..setUint32(padded.length - 8, bits ~/ 0x100000000)
    ..setUint32(padded.length - 4, bits % 0x100000000);

  final state = Uint32List.fromList(_initial);
  final w = Uint32List(64);
  for (var block = 0; block < padded.length; block += 64) {
    for (var t = 0; t < 16; t++) {
      w[t] = view.getUint32(block + 4 * t);
    }
    for (var t = 16; t < 64; t++) {
      final x = w[t - 15], y = w[t - 2];
      w[t] =
          w[t - 16] +
          (_rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)) +
          w[t - 7] +
          (_rotr(y, 17) ^ _rotr(y, 19) ^ (y >> 10));
    }
    var [a, b, c, d, e, f, g, h] = state;
    for (var t = 0; t < 64; t++) {
      final t1 =
          (h +
              (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) +
              ((e & f) ^ ((e ^ _mask) & g)) +
              _k[t] +
              w[t]) &
          _mask;
      final t2 =
          ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) +
              ((a & b) ^ (a & c) ^ (b & c))) &
          _mask;
      h = g;
      g = f;
      f = e;
      e = (d + t1) & _mask;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & _mask;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }
  final digest = Uint8List(32);
  final out = ByteData.sublistView(digest);
  for (var i = 0; i < 8; i++) {
    out.setUint32(4 * i, state[i]);
  }
  return digest;
}

const _mask = 0xffffffff;

int _rotr(int x, int n) => ((x >> n) | (x << (32 - n))) & _mask;

/// The first 32 bits of the fractional parts of the square roots of the
/// first 8 primes.
const _initial = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, //
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The first 32 bits of the fractional parts of the cube roots of the first
/// 64 primes.
const _k = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, //
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
