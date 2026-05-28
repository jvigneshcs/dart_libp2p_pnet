import 'dart:typed_data';

/// Minimal byte connection used by PNET before [dart_libp2p] `TransportConn` integration.
///
/// Phase 3 will adapt [TransportConn] to this shape via a thin wrapper.
abstract class PnetByteConn {
  /// Read bytes from the connection.
  ///
  /// If [length] is set, returns **up to** [length] bytes (may be shorter at EOF).
  /// If [length] is null, returns all currently available bytes (may be empty).
  Future<Uint8List> read([int? length]);

  /// Write bytes to the connection.
  Future<void> write(Uint8List data);

  /// Whether the connection is closed.
  bool get isClosed;

  /// Close the connection.
  Future<void> close();

  /// Prepend bytes for the next [read] (multistream/Noise leftover support).
  void pushBack(Uint8List data);
}
